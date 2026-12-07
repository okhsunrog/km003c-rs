#[cfg(target_arch = "wasm32")]
mod browser_devices;
mod capture_recording;
mod chart_view;
mod events;
mod firmware_io;
mod firmware_ui;
mod gpu_plot;
mod measurement_ui;
mod metric_color;
mod offline;
mod panels;
mod pd_tracks;
mod saving;
mod timeline_view;

use chart_view::{TimeView, VerticalScale};
use eframe::egui;
use egui_plot::{Plot, PlotBounds};
use gpu_plot::{GpuPlot, GpuPlotItem, Series};
#[cfg(not(target_arch = "wasm32"))]
use km003c_lib::RecoveryOutcome;
use km003c_lib::runtime::Instant;
use km003c_lib::uom::si::electric_charge::milliampere_hour;
use km003c_lib::uom::si::electric_potential::volt;
use km003c_lib::uom::si::energy::milliwatt_hour;
use km003c_lib::uom::si::time::{millisecond, second};
use km003c_lib::{
    AppearanceTheme, DeviceState, LogMetadata, Metric, OfflineExport, OfflineExportEvent, OfflineRecordingView,
    PlotScaleMode, PlotScaleSettings, Preferences, Recorder, RecordingEvent, RecordingFormat, RecordingMetadata,
    RecordingSummary, SampleRate, Session, SessionEvent, Timeline, TimelineCapacity,
};
use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::thread::JoinHandle;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{info, warn};

use panels::configure_appearance;
pub(crate) use panels::readable_color;

/// Where the app keeps its files. The Slint GUI uses the same ones on the
/// desktop, so both remember the same settings.
struct AppDirs {
    #[cfg(not(target_arch = "wasm32"))]
    preferences: Option<PathBuf>,
    journal: PathBuf,
}

impl AppDirs {
    #[cfg(not(target_arch = "wasm32"))]
    fn locate() -> Self {
        Self {
            preferences: dirs::config_dir().map(|dir| dir.join("km003c").join("preferences.json")),
            journal: dirs::data_local_dir()
                .unwrap_or_else(std::env::temp_dir)
                .join("km003c")
                .join("journal"),
        }
    }
    #[cfg(target_arch = "wasm32")]
    fn locate() -> Self {
        Self {
            journal: PathBuf::new(),
        }
    }

    #[cfg_attr(
        target_arch = "wasm32",
        allow(clippy::unused_self, reason = "browsers keep no preferences file")
    )]
    fn load_preferences(&self) -> Preferences {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.preferences.as_deref().map(Preferences::load).unwrap_or_default()
        }
        #[cfg(target_arch = "wasm32")]
        {
            web_sys::window()
                .and_then(|w| w.local_storage().ok().flatten())
                .and_then(|storage| storage.get_item("km003c.preferences").ok().flatten())
                .and_then(|json| serde_json::from_str(&json).ok())
                .unwrap_or_default()
        }
    }
}

#[cfg(target_arch = "wasm32")]
type BrowserDeviceResult = Result<(nusb::Device, Option<String>), String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlotSource {
    Live,
    Offline,
    /// An opened `.km003c` capture.
    Capture,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AppTab {
    Charts,
    Recordings,
    Firmware,
}

/// Time window for plot display
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeWindow {
    Sec2,
    Sec10,
    Sec30,
    Min1,
    Min5,
    All,
}

impl TimeWindow {
    fn seconds(self) -> Option<f64> {
        match self {
            Self::Sec2 => Some(2.0),
            Self::Sec10 => Some(10.0),
            Self::Sec30 => Some(30.0),
            Self::Min1 => Some(60.0),
            Self::Min5 => Some(300.0),
            Self::All => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Sec2 => "2 sec",
            Self::Sec10 => "10 sec",
            Self::Sec30 => "30 sec",
            Self::Min1 => "1 min",
            Self::Min5 => "5 min",
            Self::All => "All",
        }
    }

    fn all() -> &'static [Self] {
        &[Self::Sec2, Self::Sec10, Self::Sec30, Self::Min1, Self::Min5, Self::All]
    }

    /// The option for a saved window width, 30 s when none matches.
    fn from_seconds(seconds: Option<f64>) -> Self {
        Self::all()
            .iter()
            .copied()
            .find(|window| window.seconds() == seconds)
            .unwrap_or(Self::Sec30)
    }
}

/// What a save dialog's path is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SaveTarget {
    Live,
    Buffer,
    Offline,
    Capture,
    /// A range of the shown data, as a new capture
    Selection,
}

/// What the live timeline keeps. The sample count matches the GPU plot's
/// live ring.
const LIVE_CAPACITY: TimelineCapacity = TimelineCapacity {
    samples: 100_000,
    statuses: 1 << 18,
    pd_entries: 50_000,
    trace_entries: 10_000,
};

struct PowerMonitorApp {
    firmware: firmware_ui::FirmwareUi,
    /// Live measurements, PD messages, status and firmware trace on the
    /// meter's clock.
    live: Arc<Timeline>,
    /// Events from the device session
    session_events: mpsc::UnboundedReceiver<SessionEvent>,
    /// Command handle of the device session
    session: Session,
    /// Device state (available after connection)
    device_state: Option<Arc<DeviceState>>,
    /// Identity and firmware associated with live data, retained across detach.
    measurement_source: Option<Arc<DeviceState>>,
    /// Connection status string
    status: String,
    theme: AppearanceTheme,
    ui_scale: f32,
    last_sample_at: Option<Instant>,
    combine_charts: bool,
    visible_channels: [bool; 3],
    pd_overlay: bool,
    chart_clip: egui::Rect,
    pd_track_rect: Option<egui::Rect>,
    zoom_focus: Option<chart_view::ZoomFocus>,
    track_layout: Option<pd_tracks::TrackLayout>,
    /// Is streaming active
    streaming: bool,
    /// Current sample rate (synced with device)
    current_rate: SampleRate,
    /// Selected sample rate in UI (may differ while changing)
    selected_rate: SampleRate,
    /// Time window for plot display
    time_window: TimeWindow,
    /// Total samples received
    total_samples: u64,
    /// Dropped sample count
    dropped_samples: u64,
    /// Duplicate, stale, or invalid-sequence samples excluded from measurements
    discarded_repeats: u64,
    /// Current readings for display
    current_voltage: f64,
    current_current: f64,
    current_power: f64,
    /// Metric selected independently for each plot
    plot_metrics: [Metric; 3],
    gpu_plots: Option<[RefCell<GpuPlot>; 3]>,
    plot_scales: [PlotScaleSettings; 3],
    vertical_scales: [VerticalScale; 3],
    extents: [RefCell<gpu_plot::ExtentCache>; 3],
    time_view: TimeView,
    /// User pause acknowledged by the acquisition worker.
    measurement_paused: bool,
    chart_rects: [Option<egui::Rect>; 3],
    dragging_plot: bool,
    shared_cursor: Option<f64>,
    active_tab: AppTab,
    settings_open: bool,
    stream_command_pending: bool,
    acquisition_requested: bool,
    /// Preferred output format for live capture
    recording_format: RecordingFormat,
    /// Active or finalizing background recorder
    recorder: Option<Recorder>,
    /// A save dialog open in the background, and what its path is for.
    pending_save: Option<(SaveTarget, tokio::sync::oneshot::Receiver<Option<std::path::PathBuf>>)>,
    /// Last recorder status shown to the user
    recording_status: String,
    /// The `.km003c` capture being recorded
    capture: Option<capture_recording::CaptureRecording>,
    capture_status: String,
    /// The `.km003c` capture being viewed
    capture_view: Option<Arc<timeline_view::CaptureDocument>>,
    capture_open: Option<tokio::sync::oneshot::Receiver<timeline_view::PickedFile>>,
    /// Number of the selected PD entry in the shown timeline
    selected_pd: Option<u64>,
    /// Scroll the message list to the selection on the next frame
    scroll_to_selected: bool,
    /// A time range selected on the charts, in chart seconds
    range_selection: Option<[f64; 2]>,
    /// Where a Shift-drag selection started
    selecting_from: Option<f64>,
    /// The live responses as a capture, for saving a selected range
    live_capture: km003c_lib::capture::Capture,
    /// Summary of the last completed recording
    last_recording: Option<RecordingSummary>,
    /// Device-side offline recording catalog
    offline_catalog: Vec<LogMetadata>,
    /// Selected catalog row
    offline_selected: Option<usize>,
    /// Downloaded offline recording and plot data
    offline_view: Option<Arc<OfflineRecordingView>>,
    /// Device identity retained with the downloaded recording for export
    offline_device_metadata: Option<RecordingMetadata>,
    /// Whether a device catalog or download operation is running
    offline_busy: bool,
    /// Offline browser and export status
    offline_status: String,
    /// Background export of a downloaded offline recording
    offline_export: Option<OfflineExport>,
    /// Data source currently rendered by the three plots
    plot_source: PlotSource,
    pd_packets: bool,
    pd_log_open: bool,
    /// List device diagnostics among the PD messages
    pd_show_diagnostics: bool,
    /// Leave GoodCRC acknowledgements out of the list and the markers
    pd_hide_good_crc: bool,
    /// Keep the live message list at its newest row
    pd_auto_scroll: bool,
    /// Whether the USB task should drain the firmware PD trace queues
    pd_trace_enabled: bool,
    /// Whether to perform USB reset on connect
    #[cfg(not(target_arch = "wasm32"))]
    usb_reset: bool,
    /// An attempted connection has not yet produced a result.
    connection_attempt_in_flight: bool,
    #[cfg(target_arch = "wasm32")]
    chooser: Option<mpsc::UnboundedReceiver<BrowserDeviceResult>>,
    #[cfg(target_arch = "wasm32")]
    selected_serial: Option<String>,
    #[cfg(target_arch = "wasm32")]
    browser_devices: browser_devices::BrowserDevices,
    /// User intent, retained while a connection or disconnect is in progress.
    auto_connect_enabled: bool,
    /// Time of the next automatic probe while the KM003C is absent.
    reconnect_at: Option<Instant>,
    /// Preference file and recording journal locations
    dirs: AppDirs,
    /// Preferences as last written, to save only changes
    saved_preferences: Preferences,
    /// Conversion of journals that earlier runs left behind
    #[cfg(not(target_arch = "wasm32"))]
    recovery: Option<JoinHandle<std::io::Result<Vec<RecoveryOutcome>>>>,
}

impl PowerMonitorApp {
    const RECONNECT_DELAY: Duration = Duration::from_secs(1);

    fn new(
        session: Session,
        session_events: mpsc::UnboundedReceiver<SessionEvent>,
        preferences: Preferences,
        dirs: AppDirs,
    ) -> Self {
        let rate = preferences.sample_rate;
        #[cfg(not(target_arch = "wasm32"))]
        let journal = dirs.journal.clone();
        #[cfg(not(target_arch = "wasm32"))]
        let recovery = std::thread::Builder::new()
            .name("km003c-recovery".to_string())
            .spawn(move || km003c_lib::recover_interrupted(&journal))
            .map_err(|error| warn!("Could not start recording recovery: {error}"))
            .ok();
        Self {
            firmware: firmware_ui::FirmwareUi::default(),
            live: Arc::new(Timeline::live(LIVE_CAPACITY)),
            session_events,
            session,
            device_state: None,
            measurement_source: None,
            status: if cfg!(target_arch = "wasm32") {
                "Press Start to begin measuring"
            } else {
                "Connecting..."
            }
            .to_string(),
            theme: preferences.theme,
            ui_scale: preferences.ui_scale.clamp(1.0, 2.0),
            last_sample_at: None,
            combine_charts: preferences.combine_charts,
            visible_channels: preferences.visible_channels,
            pd_overlay: preferences.pd_overlay,
            chart_clip: egui::Rect::NOTHING,
            pd_track_rect: None,
            zoom_focus: None,
            track_layout: None,
            streaming: false,
            current_rate: rate,
            selected_rate: rate,
            time_window: TimeWindow::from_seconds(preferences.time_window_seconds),
            total_samples: 0,
            dropped_samples: 0,
            discarded_repeats: 0,
            current_voltage: 0.0,
            current_current: 0.0,
            current_power: 0.0,
            plot_metrics: preferences.plot_metrics,
            gpu_plots: None,
            plot_scales: preferences.plot_scales.map(PlotScaleSettings::sanitized),
            extents: Default::default(),
            vertical_scales: std::array::from_fn(|_| VerticalScale::default()),
            time_view: TimeView::default(),
            measurement_paused: false,
            chart_rects: [None; 3],
            dragging_plot: false,
            shared_cursor: None,
            active_tab: AppTab::Charts,
            settings_open: false,
            stream_command_pending: false,
            acquisition_requested: !cfg!(target_arch = "wasm32"),
            recording_format: preferences.recording_format,
            recorder: None,
            recording_status: "Not recording".to_string(),
            capture: None,
            capture_status: String::new(),
            capture_view: None,
            capture_open: None,
            selected_pd: None,
            scroll_to_selected: false,
            range_selection: None,
            selecting_from: None,
            live_capture: km003c_lib::capture::Capture::default(),
            last_recording: None,
            offline_catalog: Vec::new(),
            offline_selected: None,
            offline_view: None,
            offline_device_metadata: None,
            offline_busy: false,
            offline_status: "Catalog not loaded".to_string(),
            offline_export: None,
            plot_source: PlotSource::Live,
            pd_packets: preferences.pd_packet_view,
            pd_log_open: false,
            pd_show_diagnostics: false,
            pd_hide_good_crc: preferences.pd_hide_good_crc,
            pd_auto_scroll: true,
            pd_trace_enabled: preferences.pd_trace_enabled,
            #[cfg(not(target_arch = "wasm32"))]
            usb_reset: !cfg!(target_os = "macos"),
            connection_attempt_in_flight: !cfg!(target_arch = "wasm32"),
            pending_save: None,
            #[cfg(target_arch = "wasm32")]
            chooser: None,
            #[cfg(target_arch = "wasm32")]
            selected_serial: preferences.last_device_serial.clone(),
            #[cfg(target_arch = "wasm32")]
            browser_devices: browser_devices::BrowserDevices::new(),
            auto_connect_enabled: true,
            reconnect_at: None,
            dirs,
            saved_preferences: preferences,
            #[cfg(not(target_arch = "wasm32"))]
            recovery,
        }
    }

    fn init_gpu(&mut self, cc: &eframe::CreationContext<'_>) {
        let state = cc.wgpu_render_state.as_ref().expect("wgpu renderer is required");
        self.gpu_plots = Some(std::array::from_fn(|_| RefCell::new(GpuPlot::new(state.clone()))));
    }

    fn preferences(&self) -> Preferences {
        let mut preferences = self.saved_preferences.clone();
        preferences.combine_charts = self.combine_charts;
        preferences.visible_channels = self.visible_channels;
        preferences.pd_overlay = self.pd_overlay;
        preferences.pd_packet_view = self.pd_packets;
        preferences.theme = self.theme;
        preferences.ui_scale = self.ui_scale;
        preferences.sample_rate = self.selected_rate;
        preferences.time_window_seconds = self.time_window.seconds();
        preferences.plot_metrics = self.plot_metrics;
        preferences.plot_scales = self.plot_scales.map(PlotScaleSettings::sanitized);
        #[cfg(target_arch = "wasm32")]
        {
            preferences.last_device_serial = self.selected_serial.clone();
        }
        preferences.recording_format = self.recording_format;
        preferences.pd_trace_enabled = self.pd_trace_enabled;
        preferences.pd_hide_good_crc = self.pd_hide_good_crc;
        preferences
    }

    /// Write the preferences when a setting changed.
    fn save_preferences(&mut self) {
        let preferences = self.preferences();
        if preferences == self.saved_preferences {
            return;
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(path) = &self.dirs.preferences
            && let Err(error) = preferences.save(path)
        {
            warn!("Could not save preferences to {}: {error}", path.display());
        }
        #[cfg(target_arch = "wasm32")]
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten())
            && let Ok(json) = serde_json::to_string(&preferences)
        {
            let _ = storage.set_item("km003c.preferences", &json);
        }
        self.saved_preferences = preferences;
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn poll_recovery(&mut self) {
        if !self.recovery.as_ref().is_some_and(JoinHandle::is_finished) {
            return;
        }
        let outcomes = match self.recovery.take().map(JoinHandle::join) {
            Some(Ok(Ok(outcomes))) => outcomes,
            Some(Ok(Err(error))) => {
                self.recording_status = format!("Could not look for interrupted recordings: {error}");
                return;
            }
            _ => return,
        };
        let messages = outcomes
            .iter()
            .map(|outcome| match &outcome.result {
                Ok(summary) => format!(
                    "Recovered an interrupted recording: {} samples in {}",
                    summary.rows,
                    summary.path.display()
                ),
                Err(error) => format!(
                    "Could not recover {}: {error}; the journal is kept",
                    outcome.journal.display()
                ),
            })
            .collect::<Vec<_>>();
        for message in &messages {
            info!("{message}");
        }
        if !messages.is_empty() {
            self.recording_status = messages.join("\n");
        }
    }

    fn request_connection(&mut self, show_connecting: bool) {
        if self.connection_attempt_in_flight || self.device_state.is_some() {
            return;
        }

        self.connection_attempt_in_flight = true;
        self.reconnect_at = None;
        if show_connecting {
            self.acquisition_requested = true;
            self.auto_connect_enabled = true;
            self.status = "Connecting...".to_string();
        }
        #[cfg(not(target_arch = "wasm32"))]
        let result = self.session.connect(self.selected_rate, self.usb_reset);
        #[cfg(target_arch = "wasm32")]
        let result = self.session.connect_selected(
            self.selected_rate,
            false,
            self.selected_serial
                .clone()
                .map(km003c_lib::DeviceSelector::SerialNumber)
                .unwrap_or_default(),
        );
        if let Err(error) = result {
            self.connection_attempt_in_flight = false;
            self.status = error.to_string();
        }
    }

    fn retry_connection_if_due(&mut self, now: Instant) {
        if self.reconnect_at.is_some_and(|retry_at| now >= retry_at) {
            self.request_connection(false);
        }
    }

    fn reset_view(&mut self) {
        self.extents = Default::default();
        self.track_layout = None;
        self.zoom_focus = None;
        self.pd_track_rect = None;
        self.chart_clip = egui::Rect::NOTHING;
        self.time_view.live();
        self.range_selection = None;
        self.selecting_from = None;
        self.shared_cursor = None;
        for scale in &mut self.vertical_scales {
            scale.reset();
        }
    }

    fn accept_measurement_source(&mut self, state: &Arc<DeviceState>) {
        let same_source = self.measurement_source.as_ref().is_some_and(|previous| {
            previous.hardware_id == state.hardware_id
                && RecordingMetadata::from(previous.as_ref()) == RecordingMetadata::from(state.as_ref())
                && previous.info.fw_date == state.info.fw_date
        });
        if !same_source {
            self.stop_recording();
            self.clear_data();
            self.current_voltage = 0.0;
            self.current_current = 0.0;
            self.current_power = 0.0;
        }
        self.measurement_source = Some(Arc::clone(state));
    }

    fn clear_data(&mut self) {
        self.reset_view();
        Arc::make_mut(&mut self.live).clear();
        self.live_capture = km003c_lib::capture::Capture::default();
        self.selected_pd = None;
        self.last_sample_at = None;
        if let Some(plots) = &self.gpu_plots {
            for plot in plots {
                plot.borrow_mut().invalidate();
            }
        }
        self.total_samples = 0;
        self.dropped_samples = 0;
        self.discarded_repeats = 0;
        info!("Data cleared");
    }
}

impl PowerMonitorApp {
    fn render_ui(&mut self, ui: &mut egui::Ui) {
        self.ui_scale = ui.ctx().zoom_factor();
        self.process_messages();
        self.firmware.poll();
        if self.firmware.installing && ui.ctx().input(|i| i.viewport().close_requested()) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::CancelClose);
        }

        // Request repaints - fast when streaming, slower when idle
        if self.streaming && self.plot_source == PlotSource::Live {
            ui.ctx().request_repaint_after(Duration::from_millis(16)); // ~60fps when streaming
        } else {
            ui.ctx().request_repaint_after(Duration::from_millis(100)); // 10fps when idle
        }

        egui::Panel::top("header").show(ui, |ui| {
            self.header_bar(ui);
            self.measurement_cards(ui);
            self.pd_status_line(ui);
            ui.add_enabled_ui(!self.firmware.usb_busy, |ui| self.acquisition_controls(ui));
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.active_tab, AppTab::Charts, "Charts");
                ui.selectable_value(&mut self.active_tab, AppTab::Recordings, "Recordings");
                ui.selectable_value(&mut self.active_tab, AppTab::Firmware, "Firmware");
            });
        });
        egui::Panel::bottom("status").show(ui, |ui| {
            let capture_status = if self.capture_status.is_empty() {
                String::new()
            } else {
                format!(" · {}", self.capture_status)
            };
            ui.small(format!(
                "{} samples · {} missing · {} discarded · {}{capture_status}",
                self.total_samples, self.dropped_samples, self.discarded_repeats, self.recording_status
            ));
        });
        egui::CentralPanel::default().show(ui, |ui| match self.active_tab {
            AppTab::Charts => self.plots_panel(ui),
            AppTab::Recordings => {
                ui.add_enabled_ui(!self.firmware.usb_busy, |ui| {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        self.live_capture_section(ui);
                        self.offline_recordings_section(ui);
                    })
                });
            }
            AppTab::Firmware => self.firmware_panel(ui),
        });
        if !self.firmware.usb_busy {
            self.settings_window(ui.ctx());
        }
    }
}

impl eframe::App for PowerMonitorApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    info!("Starting POWER-Z KM003C GUI application");

    let dirs = AppDirs::locate();
    let preferences = dirs.load_preferences();
    let (session, session_events) = Session::spawn();

    // Run egui application
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Wgpu,
        wgpu_options: gpu_plot::wgpu_options(),
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1024.0, 768.0])
            .with_title("POWER-Z KM003C Monitor"),
        ..Default::default()
    };

    let mut app = PowerMonitorApp::new(session, session_events, preferences, dirs);
    // `km003c-egui capture.km003c` opens the capture.
    if let Some(path) = std::env::args_os().nth(1).map(std::path::PathBuf::from) {
        let name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        match std::fs::read(&path)
            .map_err(|error| error.to_string())
            .and_then(|bytes| timeline_view::CaptureDocument::read(name, &bytes))
        {
            Ok(document) => app.show_capture(document),
            Err(error) => app.capture_status = format!("Cannot open {}: {error}", path.display()),
        }
    }

    eframe::run_native(
        "POWER-Z KM003C Monitor",
        options,
        Box::new(|cc| {
            configure_appearance(&cc.egui_ctx, &app.saved_preferences);
            app.init_gpu(cc);
            // Open USB only after window initialization succeeds.
            if let Err(error) = app.session.connect(app.current_rate, app.usb_reset) {
                // Otherwise the Start button would wait for an attempt that
                // never began.
                app.connection_attempt_in_flight = false;
                app.status = error.to_string();
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use eframe::egui;
    use km003c_lib::pd::PdEventData;
    use km003c_lib::{OfflineLog, read_recording};

    /// An app whose session has no device task behind it. It saves no
    /// preferences and journals into a directory of its own.
    pub(super) fn test_app() -> (PowerMonitorApp, mpsc::UnboundedSender<SessionEvent>) {
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let (session, _commands) = Session::detached();
        let dirs = AppDirs {
            preferences: None,
            journal: std::env::temp_dir().join(format!("km003c-egui-test-journal-{}", std::process::id())),
        };
        (
            PowerMonitorApp::new(session, event_rx, Preferences::default(), dirs),
            event_tx,
        )
    }

    /// Three samples captured from a KM003C.
    pub(super) fn captured_offline_log() -> OfflineLog {
        use km003c_lib::uom::si::electric_charge::microampere_hour;
        use km003c_lib::uom::si::energy::microwatt_hour;
        use km003c_lib::uom::si::f64::{ElectricCharge, Energy, Time};

        let bytes = [
            "81494c0021f0e2ff56ebffffb998ffff",
            "bcaa89006e25f2ff2dd5f8fff7fdd6ff",
            "cf2a8900947dfeffa1a2f3ffe04da8ff",
        ]
        .into_iter()
        .flat_map(|sample| hex::decode(sample).unwrap())
        .collect::<Vec<_>>();
        let mut filename_raw = [0; 16];
        filename_raw[..5].copy_from_slice(b"A01.d");
        OfflineLog::from_bytes(
            LogMetadata {
                filename_raw,
                completion_marker: km003c_lib::offline::LOG_METADATA_FINISHED,
                sample_count: 3,
                interval: Time::new::<millisecond>(10_000.0),
                max_samples: 10_000,
                reserved_0x16: 0,
                recorded_duration: Time::new::<second>(20.0),
                final_charge: ElectricCharge::new::<microampere_hour>(-810_335.0),
                final_energy: Energy::new::<microwatt_hour>(-5_747_232.0),
                data_offset: 0,
                reserved_0x28: [0; 4],
                checksum: 0,
            },
            &bytes,
        )
        .unwrap()
    }

    fn test_negotiation() -> Vec<km003c_lib::PdEvent> {
        [
            "a1612c9101082cd102002cc103002cb10400454106003c21dcc0",
            "8210dc700323",
            "a305",
            "a607",
        ]
        .into_iter()
        .map(|hex_data| km003c_lib::PdEvent {
            timestamp: km003c_lib::DeviceTime::from_millis(0),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: km003c_lib::Sop::Sop,
                wire_data: hex::decode(hex_data).unwrap().into(),
            },
        })
        .collect()
    }

    #[test]
    fn a_contract_survives_a_meter_reconnect() {
        let (mut app, usb_tx) = test_app();
        usb_tx.send(SessionEvent::PdEvents(test_negotiation())).unwrap();
        app.process_messages();
        assert_eq!(app.live.contract().to_string(), "PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A");

        usb_tx
            .send(SessionEvent::Disconnected {
                retry_when_present: true,
            })
            .unwrap();
        app.process_messages();

        assert_eq!(app.live.contract().stage(), km003c_lib::PdContractStage::Active);
    }

    #[test]
    fn live_pd_messages_share_the_chart_and_keep_their_selection() {
        let (mut app, tx) = test_app();
        tx.send(SessionEvent::Samples(
            (0..50).map(|t| test_measurement(t * 20)).collect(),
        ))
        .unwrap();
        tx.send(SessionEvent::PdEvents(test_negotiation())).unwrap();
        app.process_messages();
        let timeline = app.shown_timeline().unwrap();
        assert_eq!(timeline.pd_entries().len(), 4);
        // The negotiation sits at meter time 0, the start of the chart.
        app.shared_cursor = Some(0.0);
        app.chart_clicked([0.0, 1.0]);
        let selected = app.selected_pd.unwrap();
        assert!(app.scroll_to_selected);
        assert_eq!(app.selected_index(&timeline), timeline.pd_index(selected));

        app.acquisition_requested = false;
        tx.send(SessionEvent::StreamingStopped).unwrap();
        tx.send(SessionEvent::PdEvents(test_negotiation())).unwrap();
        app.process_messages();
        assert_eq!(app.live.pd_entries().len(), 4);
        app.acquisition_requested = true;
        tx.send(SessionEvent::StreamingStarted(SampleRate::Sps50)).unwrap();
        tx.send(SessionEvent::PdEvents(test_negotiation())).unwrap();
        app.process_messages();
        assert_eq!(app.live.pd_entries().len(), 8);
        assert_eq!(app.selected_index(&app.live), timeline.pd_index(selected));
    }

    fn test_device(serial: &str, hardware: u8, version: &str, date: &str) -> Arc<DeviceState> {
        Arc::new(DeviceState {
            info: km003c_lib::DeviceInfo {
                model: "KM003C".into(),
                serial_id: serial.into(),
                fw_version: version.into(),
                fw_date: date.into(),
                ..Default::default()
            },
            hardware_id: km003c_lib::HardwareId::from_bytes([hardware; 12]),
            auth_level: 1,
            adcqueue_enabled: true,
        })
    }

    fn test_measurement(timestamp_ms: u32) -> km003c_lib::AdcQueueSample {
        km003c_lib::AdcQueueSample::from_raw(
            km003c_lib::AdcQueueSampleRaw {
                timestamp: km003c_lib::DeviceTime::from_millis(timestamp_ms),
                vbus_uv: 5_000_000,
                ibus_ua: 1_000_000,
                cc1_raw: 0,
                cc2_raw: 0,
                vdp_raw: 0,
                vdm_raw: 0,
            },
            SampleRate::Sps50,
        )
    }

    #[test]
    fn different_meter_or_firmware_starts_a_new_measurement_history() {
        for replacement in [
            test_device("B", 2, "2.0.7", "2026.1.1"),
            test_device("A", 2, "2.0.7", "2026.1.1"),
            test_device("B", 1, "2.0.7", "2026.1.1"),
            test_device("A", 1, "2.0.6", "2026.1.1"),
            test_device("A", 1, "2.0.7", "2026.1.2"),
        ] {
            let (mut app, tx) = test_app();
            tx.send(SessionEvent::Connected(test_device("A", 1, "2.0.7", "2026.1.1")))
                .unwrap();
            tx.send(SessionEvent::Samples(vec![
                test_measurement(100),
                test_measurement(120),
            ]))
            .unwrap();
            tx.send(SessionEvent::PdEvents(test_negotiation())).unwrap();
            app.process_messages();
            assert!(app.live.samples().back().unwrap().value.energy_uwh > 0.0);
            assert_eq!(app.live.contract().stage(), km003c_lib::PdContractStage::Active);
            app.time_view.history = Some([0., 0.01]);
            tx.send(SessionEvent::Disconnected {
                retry_when_present: false,
            })
            .unwrap();
            app.process_messages();
            tx.send(SessionEvent::Connected(Arc::clone(&replacement))).unwrap();
            app.process_messages();
            assert!(app.live.samples().is_empty());
            assert!(app.time_view.history.is_none());
            assert_eq!(app.total_samples, 0);
            assert_eq!(app.current_voltage, 0.0);
            assert_eq!(app.live.contract().stage(), km003c_lib::PdContractStage::None);
            assert!(app.live.pd_entries().is_empty());
            tx.send(SessionEvent::Samples(vec![test_measurement(500)])).unwrap();
            app.process_messages();
            let sample = &app.live.samples().back().unwrap().value;
            assert_eq!(sample.elapsed_us, 0);
            assert_eq!(sample.sample_index, 0);
            assert_eq!(sample.energy_uwh, 0.0);
            assert_eq!(
                RecordingMetadata::from(app.measurement_source.as_ref().unwrap().as_ref()),
                RecordingMetadata::from(replacement.as_ref())
            );
        }
    }

    #[test]
    fn reconnecting_the_same_meter_keeps_the_buffer_identity_and_integrals() {
        let (mut app, tx) = test_app();
        let meter = test_device("A", 1, "2.0.7", "2026.1.1");
        tx.send(SessionEvent::Connected(Arc::clone(&meter))).unwrap();
        tx.send(SessionEvent::Samples(vec![
            test_measurement(100),
            test_measurement(120),
        ]))
        .unwrap();
        tx.send(SessionEvent::PdEvents(test_negotiation())).unwrap();
        app.process_messages();
        let last = app.live.samples().back().unwrap().value;
        tx.send(SessionEvent::Disconnected {
            retry_when_present: false,
        })
        .unwrap();
        app.process_messages();
        assert!(app.measurement_source.is_some());
        tx.send(SessionEvent::Connected(meter)).unwrap();
        tx.send(SessionEvent::StreamingStarted(SampleRate::Sps50)).unwrap();
        tx.send(SessionEvent::Samples(vec![test_measurement(500)])).unwrap();
        app.process_messages();
        assert_eq!(app.live.samples().len(), 3);
        assert_eq!(app.live.contract().stage(), km003c_lib::PdContractStage::Active);
        assert!(app.live.contract().is_carried_over());
        let resumed = &app.live.samples().back().unwrap().value;
        assert_eq!(resumed.elapsed_us, last.elapsed_us);
        assert_eq!(resumed.energy_uwh, last.energy_uwh);
        assert_eq!(resumed.sample_index, last.sample_index + 1);
    }

    #[test]
    fn pause_retains_measurements_and_resumes_in_the_same_file() {
        let (mut app, tx) = test_app();
        let dir = std::env::temp_dir().join(format!("km003c-pause-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        tx.send(SessionEvent::Connected(test_device("A", 1, "2.0.7", "test")))
            .unwrap();
        tx.send(SessionEvent::StreamingStarted(SampleRate::Sps50)).unwrap();
        app.process_messages();
        let (session, mut commands) = Session::detached();
        app.session = session;
        let file = dir.join("readings.parquet");
        app.start_recording_at(&file);
        tx.send(SessionEvent::Samples(vec![test_measurement(20)])).unwrap();
        app.pause_acquisition();
        assert!(matches!(
            commands.try_recv(),
            Ok(km003c_lib::SessionCommand::SetStreaming(false))
        ));
        tx.send(SessionEvent::StreamingStopped).unwrap();
        tx.send(SessionEvent::Samples(vec![test_measurement(40)])).unwrap();
        app.process_messages();
        assert!(app.measurement_paused);
        assert_eq!(app.total_samples, 1);
        assert_eq!(app.recorder.as_ref().unwrap().summary().rows, 1);
        app.start_acquisition();
        assert!(matches!(
            commands.try_recv(),
            Ok(km003c_lib::SessionCommand::SetStreaming(true))
        ));
        tx.send(SessionEvent::StreamingStarted(SampleRate::Sps50)).unwrap();
        tx.send(SessionEvent::Samples(vec![test_measurement(100)])).unwrap();
        app.process_messages();
        assert!(!app.measurement_paused);
        assert_eq!(app.total_samples, 2);
        assert_eq!(app.recorder.as_ref().unwrap().summary().rows, 2);
        app.stop_recording();
        let deadline = Instant::now() + Duration::from_secs(10);
        while app.recorder.is_some() {
            app.poll_recording();
            assert!(Instant::now() < deadline, "file did not finish");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(read_recording(&file).unwrap().height(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn chart_input_zooms_only_time_and_synchronizes_all_three_axes() {
        let (mut app, _tx) = test_app();
        app.combine_charts = false;
        app.visible_channels = [true; 3];
        app.time_window = TimeWindow::Min5;
        let ctx = egui::Context::default();
        configure_appearance(&ctx, &Preferences::default());
        let frame = |app: &mut PowerMonitorApp, events, time| {
            let output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(853.0, 666.0))),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| app.render_ui(ui),
            );
            output.drop_without_applying_deltas();
        };
        frame(&mut app, vec![], 0.0);
        frame(&mut app, vec![], 0.1);
        let bounds = || {
            std::array::from_fn::<_, 3, _>(|index| {
                *egui_plot::PlotMemory::load(&ctx, egui::Id::new(("measurement_plot", index)))
                    .unwrap()
                    .transform()
                    .bounds()
            })
        };
        let before = bounds();
        let pointer = app.chart_rects[1].unwrap().center();
        frame(
            &mut app,
            vec![
                egui::Event::PointerMoved(pointer),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    phase: egui::TouchPhase::Move,
                    delta: egui::vec2(0.0, 50.0),
                    modifiers: egui::Modifiers::CTRL,
                },
            ],
            0.2,
        );
        let after = bounds();
        assert!(after[0].width() < before[0].width());
        assert!(
            after[0].width() > 120.0,
            "zoom must not jump to a shorter range when the stream is new"
        );
        for index in 0..3 {
            assert_eq!(after[index].range_x(), after[0].range_x());
            assert_eq!(after[index].range_y(), before[index].range_y());
        }
        assert!(app.shared_cursor.is_some());
        // A typical laptop at the default 150% UI scale must show all charts.
        assert!(app.chart_rects[2].unwrap().bottom() <= 666.0);
        for time in [1.0, 1.1] {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(682.0, 512.0))),
                    time: Some(time),
                    ..Default::default()
                },
                |ui| app.render_ui(ui),
            )
            .drop_without_applying_deltas();
        }
        assert!(app.chart_rects[2].unwrap().bottom() <= 512.0);
    }

    #[test]
    fn channels_share_one_frame_and_keep_pd_aligned_when_voltage_is_hidden() {
        let (mut app, _tx) = test_app();
        app.show_capture(
            timeline_view::CaptureDocument::read("test".into(), include_bytes!("../tests/fixtures/negotiation.km003c"))
                .unwrap(),
        );
        let ctx = egui::Context::default();
        let draw = |app: &mut PowerMonitorApp| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(960., 720.))),
                    ..Default::default()
                },
                |ui| app.render_ui(ui),
            )
            .drop_without_applying_deltas();
        };
        app.visible_channels = [true; 3];
        draw(&mut app);
        draw(&mut app);
        let frame = app.chart_rects[0].unwrap();
        assert_eq!(app.chart_rects, [Some(frame); 3]);
        assert!(frame.contains_rect(app.pd_track_rect.unwrap()));
        app.visible_channels = [false, true, false];
        draw(&mut app);
        assert!(app.chart_rects[0].is_none() && app.chart_rects[2].is_none());
        assert!(app.chart_rects[1].unwrap().contains_rect(app.pd_track_rect.unwrap()));
        app.pd_overlay = false;
        draw(&mut app);
        assert!(app.pd_track_rect.unwrap().top() >= app.chart_rects[1].unwrap().bottom());
        app.visible_channels = [false; 3];
        draw(&mut app);
        assert_eq!(app.chart_rects, [None; 3]);
        assert!(app.pd_track_rect.is_none());
    }

    #[test]
    fn wheel_pans_and_zoom_anchors_on_pd_lanes() {
        let (mut app, _tx) = test_app();
        let doc =
            timeline_view::CaptureDocument::read("test".into(), include_bytes!("../tests/fixtures/negotiation.km003c"))
                .unwrap();
        app.show_capture(doc);
        app.pd_packets = true;
        app.time_view.history = Some([9.0, 11.0]);
        let ctx = egui::Context::default();
        let draw = |app: &mut PowerMonitorApp, events, time| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(960., 720.))),
                    events,
                    time: Some(time),
                    ..Default::default()
                },
                |ui| app.render_ui(ui),
            )
            .drop_without_applying_deltas();
        };
        draw(&mut app, vec![], 0.);
        draw(&mut app, vec![], 0.1);
        let lane = app.pd_track_rect.unwrap();
        for (i, modifiers) in [egui::Modifiers::CTRL, egui::Modifiers::NONE].into_iter().enumerate() {
            let pointer = egui::pos2(
                lane.center().x,
                if i == 0 { lane.top() + 5. } else { lane.bottom() - 5. },
            );
            let [from, to] = app.time_view.history.unwrap();
            draw(
                &mut app,
                vec![
                    egui::Event::PointerMoved(pointer),
                    egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        phase: egui::TouchPhase::Move,
                        delta: egui::vec2(0., 30.),
                        modifiers,
                    },
                ],
                1.0 + i as f64,
            );
            let [left, right] = app.time_view.history.unwrap();
            if modifiers.ctrl {
                assert!(right - left < to - from);
                assert!((right + left - to - from).abs() < 1e-5, "center stays under pointer");
            } else {
                assert!(left < from);
                assert!((right - left - (to - from)).abs() < 1e-5);
            }
        }
    }

    #[test]
    fn smallest_window_at_double_scale_keeps_a_chart_viewport() {
        let (mut app, _tx) = test_app();
        app.combine_charts = false;
        app.visible_channels = [true; 3];
        let ctx = egui::Context::default();
        for time in [0.0, 0.1] {
            ctx.run_ui(
                egui::RawInput {
                    // 640 × 480 physical pixels at 200% interface scale.
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(320.0, 240.0))),
                    time: Some(time),
                    ..Default::default()
                },
                |ui| app.render_ui(ui),
            )
            .drop_without_applying_deltas();
        }
        let plot = app.chart_rects[0].unwrap();
        assert!(plot.top() < 200.0, "the header must leave room for a chart: {plot:?}");
        assert!(app.chart_rects[2].unwrap().bottom() > app.chart_clip.bottom());
    }

    #[test]
    fn wheel_on_a_short_chart_pans_time_without_scrolling_the_page() {
        let (mut app, _tx) = test_app();
        app.combine_charts = false;
        app.visible_channels = [true; 3];
        let ctx = egui::Context::default();
        let draw = |app: &mut PowerMonitorApp, time, events| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(426.0, 320.0))),
                    time: Some(time),
                    events,
                    ..Default::default()
                },
                |ui| app.render_ui(ui),
            )
            .drop_without_applying_deltas();
        };
        draw(&mut app, 0.0, vec![]);
        draw(&mut app, 0.1, vec![]);
        assert!(app.chart_rects[2].unwrap().bottom() > app.chart_clip.bottom());
        let before = app.chart_rects[2].unwrap().top();
        let rect = app.chart_rects[0].unwrap();
        let pointer = egui::pos2(rect.center().x, rect.top() + 8.0);
        draw(
            &mut app,
            0.2,
            vec![
                egui::Event::PointerMoved(pointer),
                egui::Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    phase: egui::TouchPhase::Move,
                    delta: egui::vec2(0.0, -1000.0),
                    modifiers: egui::Modifiers::NONE,
                },
            ],
        );
        for i in 3..12 {
            draw(&mut app, f64::from(i) / 10.0, vec![]);
        }
        assert_eq!(app.chart_rects[2].unwrap().top(), before);
        assert!(
            app.time_view.history.is_some(),
            "wheel over a chart must pan time even in a short window"
        );
    }

    #[test]
    fn preferences_follow_the_controls() {
        let (mut app, _usb_tx) = test_app();
        app.selected_rate = SampleRate::Sps1000;
        app.time_window = TimeWindow::All;
        app.pd_hide_good_crc = false;

        let preferences = app.preferences();

        assert_eq!(preferences.sample_rate, SampleRate::Sps1000);
        assert_eq!(preferences.time_window_seconds, None);
        assert!(!preferences.pd_hide_good_crc);
        assert_eq!(
            TimeWindow::from_seconds(preferences.time_window_seconds),
            TimeWindow::All
        );
    }

    #[test]
    fn contract_label_stays_two_lines_inside_the_sidebar_column() {
        let ctx = egui::Context::default();
        let short = contract_label_size(&ctx, "—");
        let long = contract_label_size(&ctx, "Requesting PDO#6 (Raw=0x6303A83B) · accepted, waiting for PS_RDY");

        let column_cap = (280.0_f32 - 110.0).max(100.0);
        assert_eq!(short, long);
        assert!(
            (short.x - column_cap).abs() < 1.0,
            "contract column should stay at the sidebar cap {column_cap}, got {short:?}"
        );
        assert!(
            (24.0..40.0).contains(&short.y),
            "expected a fixed two-line row, got short={short:?} long={long:?}"
        );
    }

    fn contract_label_size(ctx: &egui::Context, text: &str) -> egui::Vec2 {
        let mut size = egui::Vec2::ZERO;
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0))),
            ..Default::default()
        };
        for _ in 0..3 {
            ctx.run_ui(input.clone(), |ui| {
                let origin = ui.cursor().min;
                let mut column = ui.new_child(
                    egui::UiBuilder::new().max_rect(egui::Rect::from_min_size(origin, egui::vec2(280.0, 400.0))),
                );
                let max_col_width = (column.available_width() - 110.0).max(100.0);
                egui::Grid::new("pd_status_grid")
                    .num_columns(2)
                    .max_col_width(max_col_width)
                    .spacing([10.0, 4.0])
                    .show(&mut column, |ui| {
                        ui.label("Contract:");
                        size = crate::panels::contract_label(ui, text).rect.size();
                        ui.end_row();
                    });
            })
            .drop_without_applying_deltas();
        }
        size
    }

    #[test]
    fn downloaded_offline_log_becomes_the_active_plot_source() {
        let (mut app, usb_tx) = test_app();
        app.plot_metrics[0] = Metric::Cc1;

        usb_tx
            .send(SessionEvent::OfflineLogDownloaded(captured_offline_log()))
            .unwrap();
        app.process_messages();

        assert_eq!(app.plot_source, PlotSource::Offline);
        assert_eq!(app.time_window, TimeWindow::All);
        assert_eq!(app.plot_metrics[0], Metric::Voltage);
        assert_eq!(app.offline_view.as_ref().unwrap().samples.len(), 3);
        assert!(!app.offline_busy);
    }

    #[test]
    fn empty_offline_catalog_clears_selection() {
        let (mut app, usb_tx) = test_app();
        app.offline_selected = Some(2);

        usb_tx.send(SessionEvent::OfflineCatalog(Vec::new())).unwrap();
        app.process_messages();

        assert!(app.offline_catalog.is_empty());
        assert_eq!(app.offline_selected, None);
        assert!(app.offline_status.contains("No offline recordings"));
    }

    #[test]
    #[ignore = "requires a connected KM003C"]
    fn hardware_offline_flow_pauses_and_resumes_streaming() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let (session, mut usb_rx) = Session::spawn();
            session.connect(SampleRate::Sps50, false).unwrap();

            let startup_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let mut device_state = None;
            let mut streaming = false;
            while !(device_state.is_some() && streaming) {
                let message = tokio::time::timeout_at(startup_deadline, usb_rx.recv())
                    .await
                    .expect("device did not connect before the deadline")
                    .expect("USB task exited during connection");
                match message {
                    SessionEvent::Connected(state) => device_state = Some(state),
                    SessionEvent::StreamingStarted(SampleRate::Sps50) => streaming = true,
                    _ => {}
                }
            }

            session.request_offline_catalog().unwrap();
            let operation_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let mut stopped = false;
            let catalog = loop {
                let message = tokio::time::timeout_at(operation_deadline, usb_rx.recv())
                    .await
                    .expect("offline catalog request did not finish before the deadline")
                    .expect("USB task exited during offline catalog request");
                match message {
                    SessionEvent::StreamingStopped => stopped = true,
                    SessionEvent::OfflineCatalog(catalog) => {
                        assert!(stopped, "catalog arrived before streaming was paused");
                        break catalog;
                    }
                    SessionEvent::OfflineOperationFailed(error) => panic!("offline catalog failed: {error}"),
                    _ => {}
                }
            };
            loop {
                let message = tokio::time::timeout_at(operation_deadline, usb_rx.recv())
                    .await
                    .expect("streaming did not resume after catalog request")
                    .expect("USB task exited before streaming resumed");
                if matches!(message, SessionEvent::StreamingStarted(SampleRate::Sps50)) {
                    break;
                }
            }

            let mut downloaded_log = None;
            if let Some(metadata) = catalog.first().cloned() {
                session.download_offline_log(metadata.clone()).unwrap();
                let download_deadline = tokio::time::Instant::now() + Duration::from_secs(20);
                let mut stopped = false;
                let mut downloaded = false;
                let mut resumed = false;
                while !(downloaded && resumed) {
                    let message = tokio::time::timeout_at(download_deadline, usb_rx.recv())
                        .await
                        .expect("offline download did not finish before the deadline")
                        .expect("USB task exited during offline download");
                    match message {
                        SessionEvent::StreamingStopped => stopped = true,
                        SessionEvent::OfflineLogDownloaded(log) => {
                            assert!(stopped, "offline log arrived before streaming was paused");
                            assert_eq!(log.metadata, metadata);
                            assert_eq!(log.samples.len(), usize::from(metadata.sample_count));
                            downloaded_log = Some(log);
                            downloaded = true;
                        }
                        SessionEvent::StreamingStarted(SampleRate::Sps50) => resumed = true,
                        SessionEvent::OfflineOperationFailed(error) => panic!("offline download failed: {error}"),
                        _ => {}
                    }
                }
            }

            session.disconnect().unwrap();
            drop(session);
            // The event channel closes once the session task has exited.
            tokio::time::timeout(Duration::from_secs(5), async { while usb_rx.recv().await.is_some() {} })
                .await
                .expect("USB task did not stop after disconnect");

            if let Some(log) = downloaded_log {
                let device_state = device_state.expect("connected device state was not retained");
                let recording_metadata = RecordingMetadata::from(device_state.as_ref());
                let expected_rows = log.samples.len();
                let expected_charge_uah = log
                    .metadata
                    .final_charge
                    .get::<km003c_lib::uom::si::electric_charge::microampere_hour>();
                let expected_energy_uwh = log
                    .metadata
                    .final_energy
                    .get::<km003c_lib::uom::si::energy::microwatt_hour>();
                let view = Arc::new(OfflineRecordingView::new(log));
                assert_eq!(view.samples.last().unwrap().charge_uah, expected_charge_uah);
                assert_eq!(view.samples.last().unwrap().energy_uwh, expected_energy_uwh);

                for format in RecordingFormat::ALL {
                    let path = std::env::temp_dir().join(format!(
                        "km003c-egui-hardware-offline-{}.{}",
                        std::process::id(),
                        format.extension()
                    ));
                    let mut export =
                        OfflineExport::start(path.clone(), format, recording_metadata.clone(), Arc::clone(&view))
                            .unwrap();
                    let export_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                    let rows = loop {
                        match export.poll_event() {
                            Some(OfflineExportEvent::Finished { rows, .. }) => break rows,
                            Some(OfflineExportEvent::Failed(error)) => panic!("offline export failed: {error}"),
                            Some(event) => panic!("unexpected export event: {event:?}"),
                            None => {
                                assert!(
                                    tokio::time::Instant::now() < export_deadline,
                                    "offline export did not finish before the deadline"
                                );
                                tokio::time::sleep(Duration::from_millis(10)).await;
                            }
                        }
                    };
                    assert_eq!(rows, expected_rows);
                    let dataframe = read_recording(&path).unwrap();
                    assert_eq!(dataframe.shape(), (expected_rows, 22));
                    assert_eq!(
                        dataframe
                            .column("charge_uah")
                            .unwrap()
                            .f64()
                            .unwrap()
                            .get(expected_rows - 1),
                        Some(expected_charge_uah)
                    );
                    assert_eq!(
                        dataframe
                            .column("energy_uwh")
                            .unwrap()
                            .f64()
                            .unwrap()
                            .get(expected_rows - 1),
                        Some(expected_energy_uwh)
                    );
                    std::fs::remove_file(path).unwrap();
                }
            }
        });
    }
}

#[cfg(target_arch = "wasm32")]
fn main() {
    use wasm_bindgen::JsCast;
    let _ = eframe::WebLogger::init(log::LevelFilter::Info);
    wasm_bindgen_futures::spawn_local(async {
        let canvas = web_sys::window()
            .unwrap()
            .document()
            .unwrap()
            .get_element_by_id("km003c")
            .unwrap()
            .dyn_into::<web_sys::HtmlCanvasElement>()
            .unwrap();
        let (session, events) = Session::spawn();
        let result = eframe::WebRunner::new()
            .start(
                canvas,
                eframe::WebOptions {
                    wgpu_options: gpu_plot::wgpu_options(),
                    ..Default::default()
                },
                Box::new(move |cc| {
                    let dirs = AppDirs::locate();
                    let preferences = dirs.load_preferences();
                    configure_appearance(&cc.egui_ctx, &preferences);
                    let mut app = PowerMonitorApp::new(session, events, preferences, dirs);
                    app.init_gpu(cc);
                    Ok(Box::new(app))
                }),
            )
            .await;
        if let Some(notice) = web_sys::window()
            .unwrap()
            .document()
            .unwrap()
            .get_element_by_id("notice")
        {
            match result {
                Ok(()) => notice.remove(),
                Err(error) => {
                    notice.set_text_content(Some(&format!("Could not start egui (WebGPU required): {error:?}")));
                }
            }
        }
    });
}
