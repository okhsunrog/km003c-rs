use crate::{App, CAPACITY, FilesTab, Meter, backend, chart, files};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use km003c_lib::{DeviceState, Preferences, RecordingFormat, SampleRate, Session, Timeline, TimelineCapacity};
use slint::wgpu_31::WGPUConfiguration;
use slint::{ComponentHandle, VecModel};
use slint_realtime_plot::required_wgpu_settings;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::live::{self, FilesUpdate, Host, Pump, RecordAs};
use files::{Dirs, Files};

const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// A USB reset re-enumerates the device. On Android that would need a new
/// permission grant, and macOS handles it badly, so only reset elsewhere.
const USB_RESET: bool = !cfg!(any(target_os = "android", target_os = "macos"));

pub fn main() {
    #[cfg(not(target_os = "android"))]
    tracing_subscriber::fmt::init();
    run(desktop_dirs(), |_| {});
}

/// The preferences in the user's config directory, the journal of a running
/// recording in the local data directory, and recordings in Documents/KM003C.
#[cfg(not(target_os = "android"))]
fn desktop_dirs() -> Dirs {
    let config = dirs::config_dir().unwrap_or_else(std::env::temp_dir).join("km003c");
    let data = dirs::data_local_dir().unwrap_or_else(std::env::temp_dir).join("km003c");
    let documents = dirs::document_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(std::env::temp_dir);
    Dirs {
        preferences: config.join("preferences.json"),
        journal: data.join("journal"),
        recordings: documents.join("KM003C"),
    }
}

#[cfg(target_os = "android")]
fn desktop_dirs() -> Dirs {
    unreachable!("Android starts in android_main")
}

/// Run the app; `customize` adjusts the window before it is shown.
fn run(dirs: Dirs, customize: impl FnOnce(&App)) {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("failed to start the Tokio runtime");

    let headless = backend::is_headless(std::env::var("SLINT_BACKEND").ok().as_deref());
    if !headless {
        slint::BackendSelector::new()
            .require_wgpu_31(WGPUConfiguration::Automatic(required_wgpu_settings(
                CAPACITY,
                chart::SERIES.len(),
            )))
            .select()
            .expect("Unable to create Slint backend with WGPU renderer");
    }
    // Slint's automatic selector supports the MCP headless backend. Its
    // rasterizer is software-only, so it cannot satisfy a WGPU request.

    let dirs = Arc::new(dirs);
    let preferences = Preferences::load(&dirs.preferences);
    let initial_rate = preferences.sample_rate;

    let app = App::new().expect("failed to create the window");
    app.set_gpu_charts_available(!headless);
    customize(&app);
    crate::preferences::apply(&app, &preferences);
    crate::about::install(&app, &crate::share::server());
    let _scale = crate::scale::install(&app, preferences.ui_scale);
    app.global::<FilesTab>()
        .set_recordings_dir(dirs.recordings.display().to_string().into());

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
    let open = chart::install_files(&app, &chart, capture_path, dirs.recordings.clone(), runtime.handle());
    if let Some(link) = link {
        chart::open_link(&app, &chart, &link, None);
    }
    install_capture_list(&app, &dirs.recordings, open);

    let replaying = replay.is_some();
    let (session, events) = {
        let _guard = runtime.enter();
        match replay {
            Some((capture, options)) => Session::replay(capture, options),
            None => Session::spawn(),
        }
    };
    let (commands, command_rx) = mpsc::unbounded_channel();
    recover(runtime.handle(), dirs.journal.clone(), app.as_weak());
    let pump = Pump::new(
        session.clone(),
        app.as_weak(),
        Files::new(dirs.clone()),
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
    let path = dirs.preferences.clone();
    let preferences = crate::preferences::Keeper::new(&app, &chart, preferences, move |preferences| {
        if let Err(error) = preferences.save(&path) {
            warn!("Could not save preferences to {}: {error}", path.display());
        }
    });

    if headless {
        info!("Headless MCP inspection uses software rendering; GPU charts require a windowed backend");
    } else {
        install_renderer(&app, chart);
    }
    app.run().expect("event loop failed");

    preferences.store_now();
    // Stopping the pump drops its files, which finishes a running recording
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

/// Files on disk, and finding the meter again by discovery.
impl Host for Files {
    fn start_recording(&mut self, record_as: RecordAs, identify: bool, device: Option<&DeviceState>) -> FilesUpdate {
        Files::start_recording(self, record_as, identify, device)
    }
    fn stop_recording(&mut self) -> FilesUpdate {
        Files::stop_recording(self)
    }
    fn record_frame(&mut self, frame: &km003c_lib::bytes::Bytes, rate: SampleRate) -> FilesUpdate {
        Files::record_frame(self, frame, rate)
    }
    fn request_catalog(&mut self, session: &Session, connected: bool) -> FilesUpdate {
        Files::request_catalog(self, session, connected)
    }
    fn catalog(&mut self, catalog: Vec<km003c_lib::LogMetadata>) -> FilesUpdate {
        Files::catalog(self, catalog)
    }
    fn download(
        &mut self,
        index: usize,
        format: Option<RecordingFormat>,
        session: &Session,
        connected: bool,
    ) -> FilesUpdate {
        Files::download(self, index, format, session, connected)
    }
    fn downloaded(&mut self, log: km003c_lib::OfflineLog, device: Option<&DeviceState>) -> FilesUpdate {
        Files::downloaded(self, log, device)
    }
    fn offline_failed(&mut self, error: String) -> FilesUpdate {
        Files::offline_failed(self, error)
    }
    fn device_disconnected(&mut self) -> FilesUpdate {
        Files::device_disconnected(self)
    }
    fn poll(&mut self) -> FilesUpdate {
        Files::poll(self)
    }
    fn reconnect(&mut self, session: &Session, rate: SampleRate) {
        let session = session.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RECONNECT_DELAY).await;
            let _ = session.connect(rate, USB_RESET);
        });
    }
}

/// `--replay FILE [--speed N] [--once]`: play a capture as if its meter
/// were connected, for trying the app without one.
fn replay_arguments(
    arguments: &[std::ffi::OsString],
) -> Result<Option<(km003c_lib::capture::Capture, km003c_lib::session::ReplayOptions)>, String> {
    if arguments.first().is_none_or(|first| first != "--replay") {
        return Ok(None);
    }
    let path = arguments.get(1).ok_or("--replay needs a .km003c capture")?;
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
        .map_err(|error| format!("{} is not a capture: {error}", path.to_string_lossy()))?;
    Ok(Some((capture, options)))
}

/// Convert the journals of recordings an earlier run did not finish.
fn recover(runtime: &tokio::runtime::Handle, journal: std::path::PathBuf, app: slint::Weak<App>) {
    runtime.spawn_blocking(move || match km003c_lib::recover_interrupted(&journal) {
        Ok(outcomes) => {
            for outcome in &outcomes {
                match &outcome.result {
                    Ok(summary) => info!("Recovered {} samples to {}", summary.rows, summary.path.display()),
                    Err(error) => warn!("Could not recover {}: {error}", outcome.journal.display()),
                }
            }
            if let Some(message) = files::recovery_message(&outcomes) {
                live::apply_files(&app, FilesUpdate::status(message));
            }
        }
        Err(error) => warn!("Could not look for interrupted recordings: {error}"),
    });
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

    // Settings and journals stay private to the app. Recordings go to its
    // external files directory, which adb and file managers can read.
    let internal = app.internal_data_path().unwrap_or_else(std::env::temp_dir);
    let dirs = Dirs {
        preferences: internal.join("preferences.json"),
        journal: internal.join("journal"),
        recordings: app
            .external_data_path()
            .unwrap_or_else(|| internal.clone())
            .join("recordings"),
    };

    slint::android::init(app.clone()).expect("failed to initialize the Slint Android backend");
    run(dirs, |ui| crate::dynamic_colors::apply(ui, &app));
}
