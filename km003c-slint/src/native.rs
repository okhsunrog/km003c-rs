use crate::{App, CAPACITY, Viewer, backend, files, viewer};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use km003c_lib::uom::si::electric_potential::volt;
use km003c_lib::{
    AppearanceTheme, DeviceState, MeasurementAccumulator, MeasurementSample, Metric, Preferences, RecordingFormat,
    SampleRate, Session, SessionEvent, Timeline, TimelineCapacity,
};
use slint::wgpu_31::WGPUConfiguration;
use slint::{ComponentHandle, VecModel};
use slint_realtime_plot::required_wgpu_settings;
use tokio::sync::mpsc;
use tracing::{info, warn};

use files::{Dirs, Files, FilesUpdate, RecordAs};

const RECONNECT_DELAY: Duration = Duration::from_secs(1);
const READOUT_INTERVAL: Duration = Duration::from_millis(100);
/// PD status arrives with every poll; the CC readout does not need that rate.
const PD_STATUS_INTERVAL: Duration = Duration::from_millis(250);
/// How often recording progress and finished files are checked.
const FILES_INTERVAL: Duration = Duration::from_millis(250);
/// How often changed settings are written.
const PREFERENCES_INTERVAL: Duration = Duration::from_secs(2);

/// A USB reset re-enumerates the device. On Android that would need a new
/// permission grant, and macOS handles it badly, so only reset elsewhere.
const USB_RESET: bool = !cfg!(any(target_os = "android", target_os = "macos"));

/// The readouts: voltage, and current and power whichever way they flow.
const READOUT_METRICS: [Metric; 3] = [Metric::Voltage, Metric::Current, Metric::Power];

/// Requests from the UI thread to the task that owns the files.
#[derive(Debug, Clone, Copy)]
enum UiCommand {
    StartRecording(RecordAs),
    StopRecording,
    LoadCatalog,
    /// Download a recording from the meter to a file in the format, or to
    /// the chart without one.
    DownloadOffline(usize, Option<RecordingFormat>),
    SetPdTrace(bool),
    /// Include the meter's serial number and UUID in captures.
    SetIdentify(bool),
}

fn rate_index(rate: SampleRate) -> usize {
    usize::from(rate.index())
}

fn record_index(preferences: &Preferences) -> i32 {
    let record_as = if preferences.record_captures {
        RecordAs::Capture
    } else {
        RecordAs::Table(preferences.recording_format)
    };
    RecordAs::ALL.iter().position(|&r| r == record_as).unwrap_or(0) as i32
}

fn record_at(index: i32) -> RecordAs {
    RecordAs::ALL
        .get(index.max(0) as usize)
        .copied()
        .unwrap_or(RecordAs::Capture)
}

/// The table format for exports of the meter's own recordings, which hold
/// measurements only.
fn export_format_at(index: i32) -> RecordingFormat {
    match record_at(index) {
        RecordAs::Table(format) => format,
        RecordAs::Capture => RecordingFormat::default(),
    }
}

pub fn main() {
    #[cfg(not(target_os = "android"))]
    tracing_subscriber::fmt::init();
    run(desktop_dirs(), |_| {});
}

/// The egui app uses the same preferences file and journal directory.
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
fn current_preferences(app: &App, chart: &viewer::Shared, saved: &Preferences) -> Preferences {
    let mut preferences = saved.clone();
    preferences.theme = match app.get_theme_index() {
        1 => AppearanceTheme::Light,
        2 => AppearanceTheme::Dark,
        _ => AppearanceTheme::System,
    };
    if let Some(&rate) = SampleRate::ALL.get(app.get_rate_index().max(0) as usize) {
        preferences.sample_rate = rate;
    }
    preferences.time_window_seconds = Some(f64::from(app.global::<Viewer>().get_time_window()));
    preferences.chart_series = chart.borrow().shown_series();
    match record_at(app.get_recording_format_index()) {
        RecordAs::Capture => preferences.record_captures = true,
        RecordAs::Table(format) => {
            preferences.record_captures = false;
            preferences.recording_format = format;
        }
    }
    preferences.pd_hide_good_crc = app.get_pd_hide_good_crc();
    preferences.pd_trace_enabled = app.get_pd_trace_enabled();
    preferences.identify_in_captures = app.get_identify_in_captures();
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
                viewer::SERIES.len(),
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
    app.set_theme_index(match preferences.theme {
        AppearanceTheme::System => 0,
        AppearanceTheme::Light => 1,
        AppearanceTheme::Dark => 2,
    });
    app.set_rate_index(rate_index(initial_rate) as i32);
    if let Some(seconds) = preferences.time_window_seconds {
        app.global::<Viewer>().set_time_window(seconds as f32);
    }
    app.set_recording_format_index(record_index(&preferences));
    app.set_pd_hide_good_crc(preferences.pd_hide_good_crc);
    app.set_pd_trace_enabled(preferences.pd_trace_enabled);
    app.set_identify_in_captures(preferences.identify_in_captures);
    app.set_recordings_dir(dirs.recordings.display().to_string().into());

    let live = Timeline::live(TimelineCapacity {
        samples: viewer::LIVE_SAMPLES,
        ..TimelineCapacity::default()
    });
    let chart = viewer::install(&app, Some(live), &preferences.chart_series);
    CHART.set(Some(chart.clone()));
    viewer::set_sharer(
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
    let open = viewer::install_files(&app, &chart, capture_path, dirs.recordings.clone(), runtime.handle());
    if let Some(link) = link {
        viewer::open_link(&app, &chart, &link, None);
    }
    install_capture_list(&app, &dirs.recordings, open);

    let (session, events) = {
        let _guard = runtime.enter();
        Session::spawn()
    };
    let (commands, command_rx) = mpsc::unbounded_channel();
    let pump = Pump::new(
        session.clone(),
        app.as_weak(),
        dirs.clone(),
        initial_rate,
        preferences.pd_trace_enabled,
        preferences.identify_in_captures,
    );
    runtime.spawn(pump.run(events, command_rx));
    if open_live && backend::auto_connect(std::env::var("KM003C_AUTO_CONNECT").ok().as_deref()) {
        let _ = session.connect(initial_rate, USB_RESET);
    } else {
        app.set_status("Connect the KM003C to start measuring".into());
    }

    {
        let session = session.clone();
        app.on_rate_selected(move |index| {
            if let Some(&rate) = SampleRate::ALL.get(index as usize) {
                let _ = session.set_sample_rate(rate);
            }
        });
    }
    {
        let session = session.clone();
        let weak = app.as_weak();
        app.on_toggle_streaming(move || {
            if let Some(app) = weak.upgrade() {
                let _ = session.set_streaming(!app.get_streaming());
            }
        });
    }
    {
        let session = session.clone();
        let weak = app.as_weak();
        app.on_reconnect(move || {
            let rate = weak
                .upgrade()
                .and_then(|app| SampleRate::ALL.get(app.get_rate_index().max(0) as usize).copied())
                .unwrap_or(initial_rate);
            let _ = session.disconnect();
            let _ = session.connect(rate, USB_RESET);
        });
    }
    {
        let commands = commands.clone();
        let weak = app.as_weak();
        app.on_start_recording(move || {
            if let Some(app) = weak.upgrade() {
                let record_as = record_at(app.get_recording_format_index());
                let _ = commands.send(UiCommand::StartRecording(record_as));
            }
        });
    }
    {
        let commands = commands.clone();
        app.on_stop_recording(move || {
            let _ = commands.send(UiCommand::StopRecording);
        });
    }
    // The format applies when the next recording or export starts.
    app.on_recording_format_selected(|_| {});
    {
        let commands = commands.clone();
        app.on_offline_load(move || {
            let _ = commands.send(UiCommand::LoadCatalog);
        });
    }
    {
        let commands = commands.clone();
        let weak = app.as_weak();
        app.on_offline_export(move |index| {
            if let Some(app) = weak.upgrade() {
                let format = export_format_at(app.get_recording_format_index());
                let _ = commands.send(UiCommand::DownloadOffline(index.max(0) as usize, Some(format)));
            }
        });
    }
    {
        let commands = commands.clone();
        app.on_offline_open(move |index| {
            let _ = commands.send(UiCommand::DownloadOffline(index.max(0) as usize, None));
        });
    }
    {
        let commands = commands.clone();
        app.on_pd_trace_changed(move |enabled| {
            let _ = commands.send(UiCommand::SetPdTrace(enabled));
        });
    }
    {
        let commands = commands.clone();
        app.on_identify_changed(move |identify| {
            let _ = commands.send(UiCommand::SetIdentify(identify));
        });
    }

    {
        let weak = app.as_weak();
        let chart = chart.clone();
        app.on_pd_filter_changed(move |_| {
            if let Some(app) = weak.upgrade() {
                viewer::set_entry_filter(&app, &chart);
            }
        });
    }
    {
        let weak = app.as_weak();
        let chart = chart.clone();
        app.on_clear_live(move || {
            if let Some(app) = weak.upgrade() {
                viewer::clear_live(&app, &chart);
            }
        });
    }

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
fn install_capture_list(app: &App, recordings: &std::path::Path, open: viewer::Opener) {
    let paths = Rc::new(RefCell::new(Vec::new()));
    {
        let weak = app.as_weak();
        let paths = paths.clone();
        let recordings = recordings.to_path_buf();
        app.on_captures_refresh(move || {
            let Some(app) = weak.upgrade() else { return };
            let captures = files::captures(&recordings);
            let rows: Vec<_> = captures.iter().map(|capture| capture.row.clone()).collect();
            *paths.borrow_mut() = captures.into_iter().map(|capture| capture.path).collect();
            app.set_capture_rows(Rc::new(VecModel::from(rows)).into());
        });
    }
    let weak = app.as_weak();
    app.on_capture_open(move |index| {
        let path = paths.borrow().get(index.max(0) as usize).cloned();
        if let (Some(path), Some(app)) = (path, weak.upgrade()) {
            app.set_tab(0);
            open(Some(path));
        }
    });
}

/// Render the chart before every frame.
fn install_renderer(app: &App, chart: viewer::Shared) {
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

/// Readout values handed to the UI thread.
#[derive(Default)]
struct Readout {
    status: Option<String>,
    device: Option<String>,
    rate_index: Option<i32>,
    streaming: Option<bool>,
    connected: Option<bool>,
    measurement: Option<MeasurementSample>,
    live: Option<bool>,
}

fn update_ui(app: &slint::Weak<App>, readout: Readout) {
    let _ = app.upgrade_in_event_loop(move |app| {
        if let Some(status) = readout.status {
            app.set_status(status.into());
        }
        if let Some(live) = readout.live {
            app.set_measurement_live(live);
        }
        if let Some(device) = readout.device {
            app.set_device(device.into());
        }
        if let Some(index) = readout.rate_index {
            app.set_rate_index(index);
        }
        if let Some(streaming) = readout.streaming {
            app.set_streaming(streaming);
        }
        if let Some(connected) = readout.connected {
            app.set_connected(connected);
            if !connected {
                app.set_streaming(false);
            }
        }
        if let Some(sample) = readout.measurement {
            app.set_has_reading(true);
            app.set_measurement_live(true);
            app.set_sample_age_seconds(0.0);
            let [voltage, current, power] = READOUT_METRICS.map(|metric| metric.value(&sample));
            app.set_voltage_text(format!("{voltage:.3}").into());
            app.set_current_text(format!("{current:.3}").into());
            app.set_power_text(format!("{power:.3}").into());
            app.set_quality_text(
                format!(
                    "{:.1} s · {} samples · {} missing · {} discarded",
                    sample.elapsed_seconds(),
                    sample.sample_index + 1,
                    sample.cumulative_missing_samples,
                    sample.cumulative_discarded_repeats
                )
                .into(),
            );
        }
        app.window().request_redraw();
    });
}

fn apply_files(app: &slint::Weak<App>, update: FilesUpdate) {
    let FilesUpdate {
        recording,
        progress,
        elapsed_seconds,
        status,
        offline_busy,
        offline_status,
        offline_rows,
        open_stored,
    } = update;
    if let Some((name, view)) = open_stored {
        let _ = app.upgrade_in_event_loop(move |app| {
            if let Some(chart) = CHART.with_borrow(Clone::clone) {
                app.set_tab(0);
                viewer::open_stored(&app, &chart, &name, &view);
            }
        });
    }
    if recording.is_none()
        && progress.is_none()
        && elapsed_seconds.is_none()
        && status.is_none()
        && offline_busy.is_none()
        && offline_status.is_none()
        && offline_rows.is_none()
    {
        return;
    }
    let _ = app.upgrade_in_event_loop(move |app| {
        if let Some(recording) = recording {
            app.set_recording(recording);
            if !recording {
                app.invoke_captures_refresh();
            }
        }
        if let Some(progress) = progress {
            app.set_recording_progress(progress.into());
        }
        if let Some(seconds) = elapsed_seconds {
            app.set_recording_seconds(seconds);
        }
        if let Some(status) = status {
            app.set_recording_status(status.into());
        }
        if let Some(busy) = offline_busy {
            app.set_offline_busy(busy);
        }
        if let Some(status) = offline_status {
            app.set_offline_status(status.into());
        }
        if let Some(rows) = offline_rows {
            app.set_offline_rows(Rc::new(VecModel::from(rows)).into());
        }
    });
}

thread_local! {
    /// The chart, owned by the UI thread.
    static CHART: RefCell<Option<viewer::Shared>> = const { RefCell::new(None) };
}

/// Add data to the meter's document on the UI thread; `pd_summary` also
/// updates the PD line under the readouts.
fn feed(app: &slint::Weak<App>, pd_summary: bool, feed: impl FnOnce(&mut Timeline) + Send + 'static) {
    let _ = app.upgrade_in_event_loop(move |app| {
        let Some(chart) = CHART.with_borrow(Clone::clone) else {
            return;
        };
        viewer::feed_live(&app, &chart, feed);
        if pd_summary && let Some(summary) = viewer::with_live(&chart, summarize_pd) {
            app.set_pd_summary(summary.into());
        }
    });
}

/// The sink, the power contract and the CC lines in one line.
fn summarize_pd(timeline: &Timeline) -> String {
    let sink = match timeline.sink_attached() {
        Some(true) => "Sink attached",
        Some(false) => "No sink",
        None => "Sink: detecting…",
    };
    let mut summary = format!("{sink} · Contract: {}", timeline.contract());
    if let Some(status) = timeline.last_status() {
        summary += &format!(
            " · CC1 {:.2} V · CC2 {:.2} V",
            status.cc1.get::<volt>(),
            status.cc2.get::<volt>()
        );
    }
    summary
}

/// Turns session events into plot samples, files and UI updates.
struct Pump {
    session: Session,
    app: slint::Weak<App>,
    dirs: Arc<Dirs>,
    accumulator: MeasurementAccumulator,
    rate: SampleRate,
    last_readout: Instant,
    last_pd_status: Instant,
    pd_trace_enabled: bool,
    identify: bool,
    device: Option<Arc<DeviceState>>,
    latest: Option<MeasurementSample>,
    files: Files,
}

impl Pump {
    fn new(
        session: Session,
        app: slint::Weak<App>,
        dirs: Arc<Dirs>,
        rate: SampleRate,
        pd_trace_enabled: bool,
        identify: bool,
    ) -> Self {
        Self {
            session,
            app,
            files: Files::new(dirs.clone()),
            dirs,
            accumulator: MeasurementAccumulator::default(),
            rate,
            last_readout: Instant::now() - READOUT_INTERVAL,
            last_pd_status: Instant::now() - PD_STATUS_INTERVAL,
            pd_trace_enabled,
            identify,
            device: None,
            latest: None,
        }
    }

    async fn run(
        mut self,
        mut events: mpsc::UnboundedReceiver<SessionEvent>,
        mut commands: mpsc::UnboundedReceiver<UiCommand>,
    ) {
        self.recover();
        let mut files_tick = tokio::time::interval(FILES_INTERVAL);
        loop {
            tokio::select! {
                event = events.recv() => match event {
                    Some(event) => self.event(event),
                    None => break,
                },
                Some(command) = commands.recv() => self.command(command),
                _ = files_tick.tick() => apply_files(&self.app, self.files.poll()),
            }
        }
    }

    /// Convert the journals of recordings an earlier run did not finish.
    fn recover(&self) {
        let journal = self.dirs.journal.clone();
        let app = self.app.clone();
        tokio::task::spawn_blocking(move || match km003c_lib::recover_interrupted(&journal) {
            Ok(outcomes) => {
                for outcome in &outcomes {
                    match &outcome.result {
                        Ok(summary) => info!("Recovered {} samples to {}", summary.rows, summary.path.display()),
                        Err(error) => warn!("Could not recover {}: {error}", outcome.journal.display()),
                    }
                }
                if let Some(message) = files::recovery_message(&outcomes) {
                    apply_files(
                        &app,
                        FilesUpdate {
                            status: Some(message),
                            ..FilesUpdate::default()
                        },
                    );
                }
            }
            Err(error) => warn!("Could not look for interrupted recordings: {error}"),
        });
    }

    fn command(&mut self, command: UiCommand) {
        let update = match command {
            UiCommand::StartRecording(record_as) => {
                self.files
                    .start_recording(record_as, self.identify, self.device.as_deref(), self.latest)
            }
            UiCommand::StopRecording => self.files.stop_recording(),
            UiCommand::LoadCatalog => self.files.request_catalog(&self.session, self.device.is_some()),
            UiCommand::DownloadOffline(index, format) => {
                self.files.download(index, format, &self.session, self.device.is_some())
            }
            UiCommand::SetIdentify(identify) => {
                self.identify = identify;
                if let Some(device) = &self.device {
                    self.send_capture_metadata(device);
                }
                FilesUpdate::default()
            }
            UiCommand::SetPdTrace(enabled) => {
                self.pd_trace_enabled = enabled;
                if self.device.is_some() {
                    let _ = self.session.set_pd_trace_enabled(enabled);
                }
                FilesUpdate::default()
            }
        };
        apply_files(&self.app, update);
    }

    fn event(&mut self, event: SessionEvent) {
        let status = |text: String| Readout {
            status: Some(text),
            live: Some(false),
            ..Readout::default()
        };
        match event {
            SessionEvent::Samples(samples) => self.samples(samples),
            SessionEvent::StreamingStopped => update_ui(
                &self.app,
                Readout {
                    streaming: Some(false),
                    ..status("Paused".to_string())
                },
            ),
            SessionEvent::StreamingStarted(new_rate) => {
                // The chart places samples by time, so a new rate continues
                // it; the gap before the first new sample is no loss.
                if new_rate == self.rate {
                    self.accumulator.reset_continuity();
                } else {
                    self.accumulator.reset();
                }
                self.rate = new_rate;
                feed(&self.app, false, Timeline::reset_continuity);
                update_ui(
                    &self.app,
                    Readout {
                        status: Some(format!("Streaming at {new_rate}")),
                        streaming: Some(true),
                        rate_index: Some(rate_index(new_rate) as i32),
                        ..Readout::default()
                    },
                );
            }
            SessionEvent::PdEvents(events) => {
                feed(&self.app, true, move |timeline| {
                    timeline.push_pd_events(&events, km003c_lib::runtime::Instant::now());
                });
            }
            SessionEvent::PdStatusUpdate(status) => {
                let now = Instant::now();
                let summary = now.duration_since(self.last_pd_status) >= PD_STATUS_INTERVAL;
                if summary {
                    self.last_pd_status = now;
                }
                feed(&self.app, summary, move |timeline| {
                    timeline.push_status(status, km003c_lib::runtime::Instant::now());
                });
            }
            SessionEvent::PdTrace(trace) => feed(&self.app, false, move |timeline| timeline.push_trace(&trace)),
            SessionEvent::Frame { frame, rate } => {
                apply_files(&self.app, self.files.record_frame(&frame, rate));
                let _ = self.app.upgrade_in_event_loop(move |_| {
                    if let Some(chart) = CHART.with_borrow(Clone::clone) {
                        viewer::keep_live_frame(&chart, &frame, rate);
                    }
                });
            }
            SessionEvent::Connected(state) => {
                info!("Connected to {} (FW {})", state.model(), state.firmware_version());
                feed(&self.app, true, Timeline::device_connected);
                // The responses are kept too, so that any part of the data can
                // be saved as a capture; a new connection starts without them.
                let _ = self.session.set_frame_forwarding(true);
                self.send_capture_metadata(&state);
                if self.pd_trace_enabled {
                    let _ = self.session.set_pd_trace_enabled(true);
                }
                update_ui(
                    &self.app,
                    Readout {
                        status: Some("Connected".to_string()),
                        connected: Some(true),
                        device: Some(format!(
                            "{} · FW {} · SN {}",
                            state.model(),
                            state.firmware_version(),
                            state.info.serial_id
                        )),
                        ..Readout::default()
                    },
                );
                self.device = Some(state);
            }
            SessionEvent::WaitingForDevice => update_ui(&self.app, status("Waiting for the KM003C...".to_string())),
            SessionEvent::ConnectionFailed {
                error,
                retry_when_present,
            } => {
                warn!("Connection failed: {error}");
                update_ui(&self.app, status(format!("Connection failed: {error}")));
                if retry_when_present {
                    schedule_reconnect(&self.session, self.rate);
                }
            }
            SessionEvent::Disconnected { retry_when_present } => {
                update_ui(
                    &self.app,
                    Readout {
                        connected: Some(false),
                        ..status("Disconnected".to_string())
                    },
                );
                self.device = None;
                apply_files(&self.app, self.files.device_disconnected());
                // The data and the contract stay: the sink may still be plugged in.
                feed(&self.app, false, Timeline::device_disconnected);
                let _ = self.app.upgrade_in_event_loop(|app| app.set_pd_summary("".into()));
                if retry_when_present {
                    schedule_reconnect(&self.session, self.rate);
                }
            }
            SessionEvent::OfflineCatalog(catalog) => apply_files(&self.app, self.files.catalog(catalog)),
            SessionEvent::OfflineLogDownloaded(log) => {
                apply_files(&self.app, self.files.downloaded(log, self.device.as_deref()));
            }
            SessionEvent::OfflineOperationFailed(error) => apply_files(&self.app, self.files.offline_failed(error)),
            SessionEvent::Error(error) => {
                warn!("Session error: {error}");
                update_ui(&self.app, status(format!("Error: {error}")));
            }
            _ => {}
        }
    }

    /// Tell the chart who the meter's data comes from, for the parts saved
    /// from it.
    fn send_capture_metadata(&self, device: &DeviceState) {
        let metadata = km003c_lib::capture::CaptureMetadata::from_device(device, self.identify);
        let _ = self.app.upgrade_in_event_loop(move |_| {
            if let Some(chart) = CHART.with_borrow(Clone::clone) {
                viewer::set_live_metadata(&chart, metadata);
            }
        });
    }

    fn samples(&mut self, samples: Vec<km003c_lib::AdcQueueSample>) {
        let measurements: Vec<_> = samples
            .iter()
            .filter_map(|&sample| self.accumulator.push(sample, self.rate))
            .collect();
        let rate = self.rate;
        feed(&self.app, false, move |timeline| {
            timeline.push_samples(&samples, rate);
        });
        let Some(&latest) = measurements.last() else {
            return;
        };
        self.latest = Some(latest);
        apply_files(&self.app, self.files.push(&measurements));
        if self.last_readout.elapsed() >= READOUT_INTERVAL {
            self.last_readout = Instant::now();
            update_ui(
                &self.app,
                Readout {
                    measurement: Some(latest),
                    ..Readout::default()
                },
            );
        }
    }
}

fn schedule_reconnect(session: &Session, rate: SampleRate) {
    let session = session.clone();
    tokio::spawn(async move {
        tokio::time::sleep(RECONNECT_DELAY).await;
        let _ = session.connect(rate, USB_RESET);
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
