use crate::{App, AppSettings, CAPACITY, Chart, FilesTab, Meter, backend, chart, files};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use km003c_lib::{
    AppearanceTheme, DeviceState, MeasurementSample, Preferences, RecordingFormat, SampleRate, Session, Timeline,
    TimelineCapacity,
};
use slint::wgpu_31::WGPUConfiguration;
use slint::{ComponentHandle, VecModel};
use slint_realtime_plot::required_wgpu_settings;
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::live::{self, FilesUpdate, Host, Pump, RecordAs, rate_index};
use files::{Dirs, Files};

const RECONNECT_DELAY: Duration = Duration::from_secs(1);
/// How often changed settings are written.
const PREFERENCES_INTERVAL: Duration = Duration::from_secs(2);

/// A USB reset re-enumerates the device. On Android that would need a new
/// permission grant, and macOS handles it badly, so only reset elsewhere.
const USB_RESET: bool = !cfg!(any(target_os = "android", target_os = "macos"));

fn record_index(preferences: &Preferences) -> i32 {
    let record_as = if preferences.record_captures {
        RecordAs::Capture
    } else {
        RecordAs::Table(preferences.recording_format)
    };
    RecordAs::ALL.iter().position(|&r| r == record_as).unwrap_or(0) as i32
}

fn record_at(index: i32) -> RecordAs {
    RecordAs::at(index)
}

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

/// The UI's settings as preferences, keeping the fields it has no control for.
fn current_preferences(app: &App, chart: &chart::Shared, saved: &Preferences) -> Preferences {
    let mut preferences = saved.clone();
    preferences.theme = match app.global::<AppSettings>().get_theme_index() {
        1 => AppearanceTheme::Light,
        2 => AppearanceTheme::Dark,
        _ => AppearanceTheme::System,
    };
    if let Some(&rate) = SampleRate::ALL.get(app.global::<Meter>().get_rate_index().max(0) as usize) {
        preferences.sample_rate = rate;
    }
    preferences.time_window_seconds = Some(f64::from(app.global::<Chart>().get_time_window()));
    preferences.chart_series = chart.borrow().shown_series();
    (preferences.y_scale, preferences.y_ranges) = chart.borrow().y_scale();
    match record_at(app.global::<FilesTab>().get_recording_format_index()) {
        RecordAs::Capture => preferences.record_captures = true,
        RecordAs::Table(format) => {
            preferences.record_captures = false;
            preferences.recording_format = format;
        }
    }
    preferences.pd_hide_good_crc = app.global::<AppSettings>().get_pd_hide_good_crc();
    preferences.pd_trace_enabled = app.global::<AppSettings>().get_pd_trace_enabled();
    preferences.identify_in_captures = app.global::<AppSettings>().get_identify_in_captures();
    preferences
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
    app.global::<AppSettings>().set_theme_index(match preferences.theme {
        AppearanceTheme::System => 0,
        AppearanceTheme::Light => 1,
        AppearanceTheme::Dark => 2,
    });
    app.global::<Meter>().set_rate_index(rate_index(initial_rate) as i32);
    if let Some(seconds) = preferences.time_window_seconds {
        app.global::<Chart>().set_time_window(seconds as f32);
    }
    app.global::<FilesTab>()
        .set_recording_format_index(record_index(&preferences));
    app.global::<AppSettings>()
        .set_pd_hide_good_crc(preferences.pd_hide_good_crc);
    app.global::<AppSettings>()
        .set_pd_trace_enabled(preferences.pd_trace_enabled);
    app.global::<AppSettings>()
        .set_identify_in_captures(preferences.identify_in_captures);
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
    let argument = std::env::args_os().nth(1);
    #[cfg(target_os = "android")]
    let argument: Option<std::ffi::OsString> = None;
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

    let (session, events) = {
        let _guard = runtime.enter();
        Session::spawn()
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
    runtime.spawn(pump.run(events, command_rx));
    if open_live && backend::auto_connect(std::env::var("KM003C_AUTO_CONNECT").ok().as_deref()) {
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
    // Settings are written when they change, checked on a timer so a pinch
    // zoom does not write the file on every frame.
    let saved_preferences = Rc::new(RefCell::new(preferences));
    let save_preferences = {
        let weak = app.as_weak();
        let saved = saved_preferences.clone();
        let path = dirs.preferences.clone();
        let chart = chart.clone();
        move || {
            let Some(app) = weak.upgrade() else {
                return;
            };
            let current = current_preferences(&app, &chart, &saved.borrow());
            if current == *saved.borrow() {
                return;
            }
            if let Err(error) = current.save(&path) {
                warn!("Could not save preferences to {}: {error}", path.display());
            }
            *saved.borrow_mut() = current;
        }
    };
    let preferences_timer = slint::Timer::default();
    preferences_timer.start(
        slint::TimerMode::Repeated,
        PREFERENCES_INTERVAL,
        save_preferences.clone(),
    );

    if headless {
        info!("Headless MCP inspection uses software rendering; GPU charts require a windowed backend");
    } else {
        install_renderer(&app, chart);
    }
    app.run().expect("event loop failed");

    save_preferences();
    let _ = session.disconnect();
    // Dropping the runtime drops a running recorder, which writes its file.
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
    fn start_recording(
        &mut self,
        record_as: RecordAs,
        identify: bool,
        device: Option<&DeviceState>,
        origin: Option<MeasurementSample>,
    ) -> FilesUpdate {
        Files::start_recording(self, record_as, identify, device, origin)
    }
    fn stop_recording(&mut self) -> FilesUpdate {
        Files::stop_recording(self)
    }
    fn push(&mut self, samples: &[MeasurementSample]) -> FilesUpdate {
        Files::push(self, samples)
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
fn android_main(app: slint::android::AndroidApp) {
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
    use slint::android::android_activity::WindowManagerFlags;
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
