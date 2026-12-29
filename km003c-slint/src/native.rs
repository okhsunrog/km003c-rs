use crate::{App, CAPACITY, FilesTab, Meter, backend, chart, files};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use km003c_lib::{Preferences, SampleRate, Session, Timeline, TimelineCapacity};
use slint::wgpu_31::WGPUConfiguration;
use slint::{ComponentHandle, VecModel};
use slint_realtime_plot::required_wgpu_settings;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::live::{self, Pump};
use files::{Dirs, FileHost};

pub const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// A USB reset re-enumerates the device. On Android that would need a new
/// permission grant, and macOS handles it badly, so only reset elsewhere.
pub const USB_RESET: bool = !cfg!(any(target_os = "android", target_os = "macos"));

pub fn main() {
    #[cfg(not(target_os = "android"))]
    tracing_subscriber::fmt::init();
    run(desktop_dirs(), |_| {});
}

/// The preferences in the user's config directory, and recordings in
/// Documents/KM003C; both in `KM003C_HOME` when it is set, as tests do.
#[cfg(not(target_os = "android"))]
fn desktop_dirs() -> Dirs {
    if let Some(home) = std::env::var_os("KM003C_HOME").map(std::path::PathBuf::from) {
        return Dirs {
            preferences: home.join("preferences.json"),
            recordings: home.join("KM003C"),
        };
    }
    let config = dirs::config_dir().unwrap_or_else(std::env::temp_dir).join("km003c");
    let documents = dirs::document_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(std::env::temp_dir);
    Dirs {
        preferences: config.join("preferences.json"),
        recordings: documents.join("KM003C"),
    }
}

#[cfg(target_os = "android")]
fn desktop_dirs() -> Dirs {
    unreachable!("Android starts in android_main")
}

/// Choose what draws the window, and tell whether it can draw the chart's
/// lines: a graphics card; or without one, as in a virtual machine or over a
/// remote desktop, the driver that does the same on the processor (WARP on
/// Windows, lavapipe on Linux); or without that, plain software, which cannot.
fn select_renderer(runtime: &tokio::runtime::Runtime) -> bool {
    let error = match slint::BackendSelector::new()
        .require_wgpu_31(WGPUConfiguration::Automatic(required_wgpu_settings(
            CAPACITY,
            chart::SERIES.len(),
        )))
        .select()
    {
        Ok(()) => return true,
        Err(error) => error,
    };
    warn!("No graphics card to draw with: {error}");
    #[cfg(not(target_os = "android"))]
    if std::env::var_os(ON_PROCESSOR).is_none() && runtime.block_on(any_adapter()) {
        let error = start_again_on_the_processor();
        warn!("Could not start again to draw on the processor: {error}");
    }
    #[cfg(target_os = "android")]
    let _ = runtime;
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("skia-software".into())
        .select()
        .expect("software can always draw");
    false
}

/// Has Slint take drivers that draw on the processor too; it reads this only
/// from the environment.
#[cfg(not(target_os = "android"))]
const ON_PROCESSOR: &str = "SLINT_WGPU_CPU";

/// Whether there is any driver to draw with, on whatever hardware.
#[cfg(not(target_os = "android"))]
async fn any_adapter() -> bool {
    use slint::wgpu_31::wgpu;
    let backends = wgpu::Backends::from_env().unwrap_or_default();
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends,
        ..wgpu::InstanceDescriptor::new_without_display_handle()
    });
    !instance.enumerate_adapters(backends).await.is_empty()
}

/// Run the app anew in place of this one, drawing on the processor. Returns
/// only when that fails.
#[cfg(not(target_os = "android"))]
fn start_again_on_the_processor() -> std::io::Error {
    let program = match std::env::current_exe() {
        Ok(program) => program,
        Err(error) => return error,
    };
    let mut command = std::process::Command::new(program);
    command.args(std::env::args_os().skip(1)).env(ON_PROCESSOR, "1");
    #[cfg(unix)]
    {
        std::os::unix::process::CommandExt::exec(&mut command)
    }
    #[cfg(not(unix))]
    match command.status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => error,
    }
}

/// Run the app; `customize` adjusts the window before it is shown.
fn run(dirs: Dirs, customize: impl FnOnce(&App)) {
    let Dirs {
        preferences: preferences_file,
        recordings,
    } = dirs;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("failed to start the Tokio runtime");

    let headless = backend::is_headless(std::env::var("SLINT_BACKEND").ok().as_deref());
    // Slint's automatic selector supports the MCP headless backend. Its
    // rasterizer is software-only, so it cannot satisfy a WGPU request.
    let gpu_charts = !headless && select_renderer(&runtime);

    let preferences = Preferences::load(&preferences_file);
    let initial_rate = preferences.sample_rate;

    let app = App::new().expect("failed to create the window");
    app.set_gpu_charts_available(gpu_charts);
    customize(&app);
    crate::preferences::apply(&app, &preferences);
    crate::about::install(&app, &crate::share::server());
    let _scale = crate::scale::install(&app, preferences.ui_scale);
    app.global::<FilesTab>()
        .set_recordings_dir(recordings.display().to_string().into());

    let live = Timeline::live(TimelineCapacity {
        samples: chart::LIVE_SAMPLES,
        ..TimelineCapacity::default()
    });
    let chart = chart::install(&app, Some(live), &preferences);
    live::set_chart(chart.clone());
    chart::set_sharer(
        &chart,
        crate::share::HttpSharer {
            runtime: runtime.handle().clone(),
            server: crate::share::server(),
        },
    );
    #[cfg(not(target_os = "android"))]
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(target_os = "android")]
    let arguments: Vec<std::ffi::OsString> = Vec::new();
    let replay = match replay_arguments(&arguments) {
        Ok(replay) => replay,
        Err(error) => {
            eprintln!("km003c-slint: {error}");
            std::process::exit(2);
        }
    };
    let argument = arguments.into_iter().next().filter(|_| replay.is_none());
    let open_live = argument.is_none();
    // The argument is a capture file, or a link to a shared one.
    let link = argument
        .as_ref()
        .and_then(|argument| argument.to_str())
        .filter(|argument| !std::path::Path::new(argument).exists())
        .and_then(crate::share::link_id);
    let capture_path = argument.filter(|_| link.is_none()).map(std::path::PathBuf::from);
    let open = chart::install_files(&app, &chart, capture_path, recordings.clone(), runtime.handle());
    if let Some(link) = link {
        chart::open_link(&app, &chart, &link, None);
    }
    install_capture_list(&app, &recordings, open);

    let replaying = replay.is_some();
    if replaying {
        app.global::<Meter>().set_replay("Replay".into());
    }
    let (session, events) = {
        let _guard = runtime.enter();
        match replay {
            Some((capture, options)) => Session::replay(capture, options),
            None => Session::spawn(),
        }
    };
    let (commands, command_rx) = mpsc::unbounded_channel();
    let pump = Pump::new(
        session.clone(),
        app.as_weak(),
        FileHost { folder: recordings },
        initial_rate,
        preferences.pd_trace_enabled,
        preferences.identify_in_captures,
    );
    let pump = runtime.spawn(pump.run(events, command_rx));
    if replaying {
        // The replay connects by itself.
    } else if open_live && backend::auto_connect(std::env::var("KM003C_AUTO_CONNECT").ok().as_deref()) {
        let _ = session.connect(initial_rate, USB_RESET);
    } else {
        app.global::<Meter>()
            .set_status("Connect the KM003C to start measuring".into());
    }

    live::install_controls(&app, &session, &commands, &chart);
    {
        let session = session.clone();
        let weak = app.as_weak();
        app.global::<Meter>().on_reconnect(move || {
            let rate = weak
                .upgrade()
                .and_then(|app| {
                    SampleRate::ALL
                        .get(app.global::<Meter>().get_rate_index().max(0) as usize)
                        .copied()
                })
                .unwrap_or(initial_rate);
            let _ = session.disconnect();
            let _ = session.connect(rate, USB_RESET);
        });
    }
    crate::firmware::set_runtime(runtime.handle().clone());
    {
        let weak = app.as_weak();
        crate::firmware::install(
            &app,
            &session,
            Rc::new(move || {
                if let Some(app) = weak.upgrade() {
                    app.global::<Meter>().invoke_reconnect();
                }
            }),
        );
    }
    // Closing the window during an installation could leave the meter in
    // its bootloader.
    app.window().on_close_requested(|| {
        if crate::firmware::installing() {
            slint::CloseRequestResponse::KeepWindowShown
        } else {
            slint::CloseRequestResponse::HideWindow
        }
    });
    let preferences = crate::preferences::Keeper::new(&app, &chart, preferences, move |preferences| {
        if let Err(error) = preferences.save(&preferences_file) {
            warn!("Could not save preferences to {}: {error}", preferences_file.display());
        }
    });

    if gpu_charts {
        install_renderer(&app, chart);
    } else {
        info!("Drawing without a graphics adapter: the chart shows no lines");
    }
    app.run().expect("event loop failed");

    preferences.store_now();
    // Stopping the pump drops its recordings, which finishes a running one
    // and its table; wait for that however long the table takes.
    pump.abort();
    let _ = runtime.block_on(pump);
    // An installation goes on after the window closes, as when Android
    // recreates the activity: let it finish before the runtime stops.
    crate::firmware::wait_for_install(Duration::from_secs(180));
    let _ = session.disconnect();
    runtime.shutdown_timeout(Duration::from_secs(5));
}

/// The Files tab's list of the captures in the recordings folder.
fn install_capture_list(app: &App, recordings: &std::path::Path, open: chart::Opener) {
    let paths = Rc::new(RefCell::new(Vec::new()));
    {
        let weak = app.as_weak();
        let paths = paths.clone();
        let recordings = recordings.to_path_buf();
        app.global::<FilesTab>().on_captures_refresh(move || {
            let Some(app) = weak.upgrade() else { return };
            let captures = files::captures(&recordings);
            let rows: Vec<_> = captures.iter().map(|capture| capture.row.clone()).collect();
            *paths.borrow_mut() = captures.into_iter().map(|capture| capture.path).collect();
            app.global::<FilesTab>()
                .set_capture_rows(Rc::new(VecModel::from(rows)).into());
        });
    }
    {
        // A capture just recorded shows on the chart, where it is saved as
        // something else.
        let open = open.clone();
        let recordings = recordings.to_path_buf();
        app.global::<FilesTab>()
            .on_recorded(move |name| open(Some(recordings.join(name.as_str()))));
    }
    let weak = app.as_weak();
    app.global::<FilesTab>().on_capture_open(move |index| {
        let path = paths.borrow().get(index.max(0) as usize).cloned();
        if let (Some(path), Some(app)) = (path, weak.upgrade()) {
            app.set_tab(0);
            open(Some(path));
        }
    });
}

/// Render the chart before every frame.
fn install_renderer(app: &App, chart: chart::Shared) {
    let mut cache = None;
    let weak = app.as_weak();
    app.window()
        .set_rendering_notifier(move |state, graphics_api| match state {
            slint::RenderingState::BeforeRendering => {
                if let Some(app) = weak.upgrade() {
                    chart.borrow().render(&app, graphics_api, &mut cache);
                }
            }
            slint::RenderingState::RenderingTeardown => cache = None,
            _ => {}
        })
        .expect("Unable to set rendering notifier");
}

/// `--replay FILE [--speed N] [--once]`: play a capture as if its meter
/// were connected, for trying the app without one.
fn replay_arguments(
    arguments: &[std::ffi::OsString],
) -> Result<Option<(km003c_lib::capture::Capture, km003c_lib::session::ReplayOptions)>, String> {
    if arguments.first().is_none_or(|first| first != "--replay") {
        return Ok(None);
    }
    let path = arguments.get(1).ok_or("--replay needs a .km003c recording")?;
    let mut options = km003c_lib::session::ReplayOptions::default();
    let mut rest = arguments[2..].iter();
    while let Some(argument) = rest.next() {
        match argument.to_str() {
            Some("--speed") => {
                options.speed = rest
                    .next()
                    .and_then(|speed| speed.to_str())
                    .and_then(|speed| speed.parse().ok())
                    .filter(|speed: &f64| speed.is_finite() && *speed > 0.0)
                    .ok_or("--speed needs a number above 0")?;
            }
            Some("--once") => options.looped = false,
            _ => return Err(format!("unknown argument {}", argument.to_string_lossy())),
        }
    }
    let bytes = std::fs::read(path).map_err(|error| format!("cannot read {}: {error}", path.to_string_lossy()))?;
    let capture = km003c_lib::capture::Capture::read(&bytes)
        .map_err(|error| format!("{} does not open: {error}", path.to_string_lossy()))?;
    Ok(Some((capture, options)))
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
// Android hands the app over by value; this is its entry point.
#[allow(clippy::needless_pass_by_value)]
fn android_main(app: slint::android::AndroidApp) {
    use slint::android::android_activity::WindowManagerFlags;

    // Android recreates the activity on configuration changes such as a theme
    // switch, calling android_main again in the same process. The tracing
    // subscriber is process-global and panics if installed twice.
    static LOGGING: std::sync::Once = std::sync::Once::new();
    LOGGING.call_once(|| {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::util::SubscriberInitExt as _;
        use tracing_subscriber::{Layer as _, filter::LevelFilter, filter::Targets};

        // Debug and trace log every USB packet, hundreds per second at 1000 SPS.
        // nusb warns on every connection that Android refuses zero-copy
        // buffers, then falls back to ordinary ones.
        let filter = Targets::new()
            .with_default(LevelFilter::INFO)
            .with_target("nusb", LevelFilter::ERROR);
        tracing_subscriber::registry()
            .with(paranoid_android::layer("km003c").with_ansi(false).with_filter(filter))
            .init();
    });
    // A meter is watched rather than touched, so keep the screen on while the
    // app is in front. The flag only affects this window.
    app.set_window_flags(WindowManagerFlags::KEEP_SCREEN_ON, WindowManagerFlags::empty());

    // Settings stay private to the app. Recordings go to its
    // external files directory, which adb and file managers can read.
    let internal = app.internal_data_path().unwrap_or_else(std::env::temp_dir);
    let dirs = Dirs {
        preferences: internal.join("preferences.json"),
        recordings: app
            .external_data_path()
            .unwrap_or_else(|| internal.clone())
            .join("recordings"),
    };

    slint::android::init(app.clone()).expect("failed to initialize the Slint Android backend");
    run(dirs, |ui| crate::dynamic_colors::apply(ui, &app));
}
