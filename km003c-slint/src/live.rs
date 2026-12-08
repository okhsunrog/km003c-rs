//! The meter's session turned into readings, chart data and files, the same
//! on the desktop, Android and in the browser. What differs between them, the
//! files and how a meter is found again, is behind [`Host`].

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use km003c_lib::bytes::Bytes;
use km003c_lib::runtime::Instant;
use km003c_lib::uom::si::electric_charge::milliampere_hour;
use km003c_lib::uom::si::electric_potential::volt;
use km003c_lib::uom::si::energy::milliwatt_hour;
use km003c_lib::uom::si::time::second;
use km003c_lib::{
    DeviceState, LogMetadata, MeasurementAccumulator, MeasurementSample, Metric, OfflineLog, OfflineRecordingView,
    RecordingFormat, SampleRate, Session, SessionEvent, Timeline,
};
use slint::{ComponentHandle, VecModel};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::{App, AppSettings, FilesTab, InfoRow, Meter, MeterSettings, OfflineRow, chart};

const READOUT_INTERVAL: Duration = Duration::from_millis(100);
/// PD status arrives with every poll; the CC readout does not need that rate.
const PD_STATUS_INTERVAL: Duration = Duration::from_millis(250);
/// How often recording progress and finished files are checked.
const FILES_INTERVAL: Duration = Duration::from_millis(250);

/// The readouts: voltage, and current and power whichever way they flow.
const READOUT_METRICS: [Metric; 3] = [Metric::Voltage, Metric::Current, Metric::Power];

/// What the record button writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordAs {
    /// A `.km003c` capture: every response, PD included, which the chart
    /// opens again.
    Capture,
    /// A table of the measurements for other tools.
    Table(RecordingFormat),
}

impl RecordAs {
    /// In the order of the Files tab's choice.
    pub const ALL: [Self; 3] = [
        Self::Capture,
        Self::Table(RecordingFormat::Parquet),
        Self::Table(RecordingFormat::Csv),
    ];

    pub fn at(index: i32) -> Self {
        Self::ALL.get(index.max(0) as usize).copied().unwrap_or(Self::Capture)
    }
}

/// Requests from the UI thread to the pump.
#[derive(Debug, Clone, Copy)]
pub enum UiCommand {
    StartRecording(RecordAs),
    StopRecording,
    LoadCatalog,
    /// Download a recording from the meter to a file in the format, or to
    /// the chart without one.
    DownloadOffline(usize, Option<RecordingFormat>),
    SetPdTrace(bool),
    /// Include the meter's serial number and UUID in captures.
    SetIdentify(bool),
    /// Read the meter's settings for the Settings tab.
    ReadSettings,
}

/// Changes to the Files tab.
#[derive(Debug, Default)]
pub struct FilesUpdate {
    pub recording: Option<bool>,
    pub progress: Option<String>,
    pub elapsed_seconds: Option<i32>,
    pub status: Option<String>,
    pub offline_busy: Option<bool>,
    pub offline_status: Option<String>,
    pub offline_rows: Option<Vec<OfflineRow>>,
    /// A recording downloaded from the meter to show on the chart, with its name.
    pub open_stored: Option<(String, OfflineRecordingView)>,
}

impl FilesUpdate {
    pub fn status(status: impl Into<String>) -> Self {
        Self {
            status: Some(status.into()),
            ..Self::default()
        }
    }

    pub fn offline_status(status: impl Into<String>, busy: bool) -> Self {
        Self {
            offline_status: Some(status.into()),
            offline_busy: Some(busy),
            ..Self::default()
        }
    }
}

/// What the platform does with the meter's data: files on the desktop and
/// Android, memory and downloads in the browser.
pub trait Host {
    /// Start recording; a capture includes the meter's serial number and
    /// UUID when `identify` is set.
    fn start_recording(
        &mut self,
        record_as: RecordAs,
        identify: bool,
        device: Option<&DeviceState>,
        origin: Option<MeasurementSample>,
    ) -> FilesUpdate;
    fn stop_recording(&mut self) -> FilesUpdate;
    /// Measurements for a table being recorded.
    fn push(&mut self, samples: &[MeasurementSample]) -> FilesUpdate;
    /// A response of the meter for a capture being recorded.
    fn record_frame(&mut self, frame: &Bytes, rate: SampleRate) -> FilesUpdate;
    fn request_catalog(&mut self, session: &Session, connected: bool) -> FilesUpdate;
    fn catalog(&mut self, catalog: Vec<LogMetadata>) -> FilesUpdate;
    /// Download a catalog entry, for a file in `format` or the chart.
    fn download(
        &mut self,
        index: usize,
        format: Option<RecordingFormat>,
        session: &Session,
        connected: bool,
    ) -> FilesUpdate;
    fn downloaded(&mut self, log: OfflineLog, device: Option<&DeviceState>) -> FilesUpdate;
    fn offline_failed(&mut self, error: String) -> FilesUpdate;
    fn device_disconnected(&mut self) -> FilesUpdate;
    /// Progress and finished files, now and then.
    fn poll(&mut self) -> FilesUpdate;
    /// Connect again once the meter is back.
    fn reconnect(&mut self, session: &Session, rate: SampleRate);
}

/// The table format for exports of the meter's own recordings, which hold
/// measurements only.
fn export_format_at(index: i32) -> RecordingFormat {
    match RecordAs::at(index) {
        RecordAs::Table(format) => format,
        RecordAs::Capture => RecordingFormat::default(),
    }
}

/// Wire the controls that drive the session, the files and the chart's PD
/// options, the same on every platform. Connecting is the platform's.
pub fn install_controls(
    app: &App,
    session: &Session,
    commands: &mpsc::UnboundedSender<UiCommand>,
    chart: &chart::Shared,
) {
    {
        let commands = commands.clone();
        app.global::<MeterSettings>().on_refresh(move || {
            let _ = commands.send(UiCommand::ReadSettings);
        });
    }
    {
        let session = session.clone();
        let weak = app.as_weak();
        app.global::<MeterSettings>().on_change(move |name, value| {
            if let Some(change) = setting_change(&name, value) {
                let _ = session.write_settings(vec![change]);
                show_settings(&weak, None, Some("Saving on the meter…".to_string()));
            }
        });
    }
    {
        let session = session.clone();
        app.global::<Meter>().on_rate_selected(move |index| {
            if let Some(&rate) = SampleRate::ALL.get(index as usize) {
                let _ = session.set_sample_rate(rate);
            }
        });
    }
    {
        let session = session.clone();
        let weak = app.as_weak();
        app.global::<Meter>().on_toggle_streaming(move || {
            if let Some(app) = weak.upgrade() {
                let _ = session.set_streaming(!app.global::<Meter>().get_streaming());
            }
        });
    }
    {
        let commands = commands.clone();
        let weak = app.as_weak();
        app.global::<FilesTab>().on_start_recording(move || {
            if let Some(app) = weak.upgrade() {
                let record_as = RecordAs::at(app.global::<FilesTab>().get_recording_format_index());
                let _ = commands.send(UiCommand::StartRecording(record_as));
            }
        });
    }
    {
        let commands = commands.clone();
        app.global::<FilesTab>().on_stop_recording(move || {
            let _ = commands.send(UiCommand::StopRecording);
        });
    }
    // The format applies when the next recording or export starts.
    app.global::<FilesTab>().on_recording_format_selected(|_| {});
    {
        let commands = commands.clone();
        app.global::<FilesTab>().on_offline_load(move || {
            let _ = commands.send(UiCommand::LoadCatalog);
        });
    }
    {
        let commands = commands.clone();
        let weak = app.as_weak();
        app.global::<FilesTab>().on_offline_export(move |index| {
            if let Some(app) = weak.upgrade() {
                let format = export_format_at(app.global::<FilesTab>().get_recording_format_index());
                let _ = commands.send(UiCommand::DownloadOffline(index.max(0) as usize, Some(format)));
            }
        });
    }
    {
        let commands = commands.clone();
        app.global::<FilesTab>().on_offline_open(move |index| {
            let _ = commands.send(UiCommand::DownloadOffline(index.max(0) as usize, None));
        });
    }
    {
        let commands = commands.clone();
        app.global::<AppSettings>().on_pd_trace_changed(move |enabled| {
            let _ = commands.send(UiCommand::SetPdTrace(enabled));
        });
    }
    {
        let commands = commands.clone();
        app.global::<AppSettings>().on_identify_changed(move |identify| {
            let _ = commands.send(UiCommand::SetIdentify(identify));
        });
    }

    {
        let weak = app.as_weak();
        let chart = chart.clone();
        app.global::<AppSettings>().on_pd_filter_changed(move |_| {
            if let Some(app) = weak.upgrade() {
                chart::set_entry_filter(&app, &chart);
            }
        });
    }
    {
        let weak = app.as_weak();
        let chart = chart.clone();
        app.global::<Meter>().on_clear_live(move || {
            if let Some(app) = weak.upgrade() {
                chart::clear_live(&app, &chart);
            }
        });
    }
}

/// The Files tab's line for a recording stored on the meter.
pub fn offline_row(metadata: &LogMetadata) -> OfflineRow {
    OfflineRow {
        name: metadata.filename_lossy().as_ref().into(),
        detail: format!(
            "{} samples · every {} s · {:.0} s · {:.1} mAh · {:.1} mWh",
            metadata.sample_count,
            metadata.interval.get::<second>(),
            metadata.recorded_duration.get::<second>(),
            metadata.final_charge.get::<milliampere_hour>(),
            metadata.final_energy.get::<milliwatt_hour>()
        )
        .into(),
    }
}

/// A downloaded recording, to show on the chart.
pub fn open_on_chart(log: OfflineLog) -> FilesUpdate {
    let view = OfflineRecordingView::new(log);
    let name = view.log.metadata.filename_lossy().into_owned();
    FilesUpdate {
        open_stored: Some((format!("{name} · stored on the meter"), view)),
        ..FilesUpdate::offline_status(format!("Opened {name}"), false)
    }
}

thread_local! {
    /// The chart, owned by the UI thread.
    static CHART: RefCell<Option<chart::Shared>> = const { RefCell::new(None) };
}

/// Make `chart` the one the meter's data goes to.
pub fn set_chart(chart: chart::Shared) {
    CHART.set(Some(chart));
}

fn with_chart(read: impl FnOnce(&chart::Shared)) {
    if let Some(chart) = CHART.with_borrow(Clone::clone) {
        read(&chart);
    }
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
            app.global::<Meter>().set_status(status.into());
        }
        if let Some(live) = readout.live {
            app.global::<Meter>().set_measurement_live(live);
        }
        if let Some(device) = readout.device {
            app.global::<Meter>().set_device(device.into());
        }
        if let Some(index) = readout.rate_index {
            app.global::<Meter>().set_rate_index(index);
        }
        if let Some(streaming) = readout.streaming {
            app.global::<Meter>().set_streaming(streaming);
        }
        if let Some(connected) = readout.connected {
            app.global::<Meter>().set_connected(connected);
            if !connected {
                app.global::<Meter>().set_streaming(false);
            }
        }
        if let Some(sample) = readout.measurement {
            app.global::<Meter>().set_has_reading(true);
            app.global::<Meter>().set_measurement_live(true);
            app.global::<Meter>().set_sample_age_seconds(0.0);
            let [voltage, current, power] = READOUT_METRICS.map(|metric| metric.value(&sample));
            app.global::<Meter>().set_voltage_text(format!("{voltage:.3}").into());
            app.global::<Meter>().set_current_text(format!("{current:.3}").into());
            app.global::<Meter>().set_power_text(format!("{power:.3}").into());
            app.global::<Meter>().set_quality_text(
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

/// Show the status of a connection attempt made outside the session, as
/// the browser's device dialog is.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub fn show_status(app: &slint::Weak<App>, status: impl Into<String>) {
    update_ui(
        app,
        Readout {
            status: Some(status.into()),
            ..Readout::default()
        },
    );
}

pub fn apply_files(app: &slint::Weak<App>, update: FilesUpdate) {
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
            with_chart(|chart| {
                app.set_tab(0);
                chart::open_stored(&app, chart, &name, &view);
            });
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
            app.global::<FilesTab>().set_recording(recording);
            if !recording {
                app.global::<FilesTab>().invoke_captures_refresh();
            }
        }
        if let Some(progress) = progress {
            app.global::<FilesTab>().set_recording_progress(progress.into());
        }
        if let Some(seconds) = elapsed_seconds {
            app.global::<FilesTab>().set_recording_seconds(seconds);
        }
        if let Some(status) = status {
            app.global::<FilesTab>().set_recording_status(status.into());
        }
        if let Some(busy) = offline_busy {
            app.global::<FilesTab>().set_offline_busy(busy);
        }
        if let Some(status) = offline_status {
            app.global::<FilesTab>().set_offline_status(status.into());
        }
        if let Some(rows) = offline_rows {
            app.global::<FilesTab>()
                .set_offline_rows(Rc::new(VecModel::from(rows)).into());
        }
    });
}

/// Add data to the meter's document on the UI thread; `pd_summary` also
/// updates the PD line under the readouts.
fn feed(app: &slint::Weak<App>, pd_summary: bool, feed: impl FnOnce(&mut Timeline) + Send + 'static) {
    let _ = app.upgrade_in_event_loop(move |app| {
        with_chart(|chart| {
            chart::feed_live(&app, chart, feed);
            if pd_summary && let Some(summary) = chart::with_live(chart, summarize_pd) {
                app.global::<Meter>().set_pd_summary(summary.into());
            }
        });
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

fn row(label: &str, value: impl Into<slint::SharedString>) -> InfoRow {
    InfoRow {
        label: label.into(),
        value: value.into(),
    }
}

/// What the meter tells about itself when it connects.
fn show_meter_info(app: &slint::Weak<App>, device: &DeviceState) {
    let info = &device.info;
    let rows = vec![
        row("Model", info.model.as_str()),
        row("Firmware", format!("{} ({})", info.fw_version, info.fw_date)),
        row("Hardware", info.hw_version.as_str()),
        row("Made", info.mfg_date.as_str()),
        row("Serial", info.serial_id.as_str()),
        row("Hardware ID", device.hardware_id.to_string()),
        row("Authorization level", device.auth_level.to_string()),
    ];
    let serial = info.serial_id.clone();
    let _ = app.upgrade_in_event_loop(move |app| {
        app.global::<MeterSettings>()
            .set_info(Rc::new(VecModel::from(rows)).into());
        crate::firmware::set_meter_serial(&serial);
    });
}

fn show_settings(app: &slint::Weak<App>, rows: Option<Vec<InfoRow>>, status: Option<String>) {
    let _ = app.upgrade_in_event_loop(move |app| {
        if let Some(rows) = rows {
            app.global::<MeterSettings>()
                .set_rows(Rc::new(VecModel::from(rows)).into());
        }
        if let Some(status) = status {
            app.global::<MeterSettings>().set_status(status.into());
        }
    });
}

/// The meter's settings as the Settings tab lists them.
fn settings_rows(settings: &km003c_lib::Settings) -> Vec<InfoRow> {
    settings
        .described_fixed()
        .into_iter()
        .map(|(label, value)| row(label, value))
        .collect()
}

/// Set the Settings tab's controls to the meter's settings.
fn show_changeable_settings(app: &slint::Weak<App>, settings: &km003c_lib::Settings) {
    use km003c_lib::uom::si::ratio::percent;
    let seconds = |time: Option<km003c_lib::uom::si::f64::Time>| time.map(|time| time.get::<second>().round() as u16);
    let index_of = |table: [Option<u16>; 4], value: Option<u16>| {
        table.iter().position(|&entry| entry == value).unwrap_or(0) as i32
    };
    let language = settings.language() as i32;
    let brightness = settings.brightness().get::<percent>() as f32;
    let dim = index_of(km003c_lib::DIM_DELAYS, seconds(settings.auto_dim_timeout()));
    let saver = index_of(
        km003c_lib::SCREEN_SAVER_DELAYS,
        seconds(settings.screen_saver_timeout()),
    );
    let theme = settings.theme() as i32;
    let orientation = settings.screen_orientation() as i32;
    let auto_rotate = settings.auto_rotate();
    let _ = app.upgrade_in_event_loop(move |app| {
        app.global::<MeterSettings>().set_language(language);
        app.global::<MeterSettings>().set_brightness(brightness);
        app.global::<MeterSettings>().set_dim(dim);
        app.global::<MeterSettings>().set_saver(saver);
        app.global::<MeterSettings>().set_theme(theme);
        app.global::<MeterSettings>().set_orientation(orientation);
        app.global::<MeterSettings>().set_auto_rotate(auto_rotate);
        app.global::<MeterSettings>().set_known(true);
    });
}

/// The change the Settings tab asks for with `name` and `value`.
fn setting_change(name: &str, value: i32) -> Option<km003c_lib::SettingChange> {
    use km003c_lib::{Language, ScreenOrientation, SettingChange, ThemeColor};
    let index = usize::try_from(value).ok()?;
    Some(match name {
        "language" => SettingChange::Language(if value == 0 {
            Language::Chinese
        } else {
            Language::English
        }),
        "brightness" => SettingChange::Brightness(u8::try_from(value).ok()?),
        "dim" => SettingChange::DimAfter(*km003c_lib::DIM_DELAYS.get(index)?),
        "saver" => SettingChange::ScreenSaverAfter(*km003c_lib::SCREEN_SAVER_DELAYS.get(index)?),
        "theme" => SettingChange::Theme(
            [
                ThemeColor::Blue,
                ThemeColor::Green,
                ThemeColor::Pink,
                ThemeColor::Orange,
                ThemeColor::Yellow,
                ThemeColor::DarkGreen,
                ThemeColor::Cyan,
            ]
            .get(index)
            .copied()?,
        ),
        "orientation" => SettingChange::ScreenOrientation(
            [
                ScreenOrientation::Up,
                ScreenOrientation::Right,
                ScreenOrientation::Down,
                ScreenOrientation::Left,
            ]
            .get(index)
            .copied()?,
        ),
        _ => return None,
    })
}

pub fn rate_index(rate: SampleRate) -> usize {
    usize::from(rate.index())
}

/// Turns session events into readings, chart data and files.
pub struct Pump<H: Host> {
    session: Session,
    app: slint::Weak<App>,
    host: H,
    accumulator: MeasurementAccumulator,
    rate: SampleRate,
    last_readout: Instant,
    last_pd_status: Instant,
    pd_trace_enabled: bool,
    identify: bool,
    device: Option<Arc<DeviceState>>,
    latest: Option<MeasurementSample>,
}

impl<H: Host> Pump<H> {
    pub fn new(
        session: Session,
        app: slint::Weak<App>,
        host: H,
        rate: SampleRate,
        pd_trace_enabled: bool,
        identify: bool,
    ) -> Self {
        Self {
            session,
            app,
            host,
            accumulator: MeasurementAccumulator::default(),
            rate,
            // In the browser the clock starts with the page, so an interval
            // back from now may not exist yet; the first update then waits
            // for one interval.
            last_readout: Instant::now()
                .checked_sub(READOUT_INTERVAL)
                .unwrap_or_else(Instant::now),
            last_pd_status: Instant::now()
                .checked_sub(PD_STATUS_INTERVAL)
                .unwrap_or_else(Instant::now),
            pd_trace_enabled,
            identify,
            device: None,
            latest: None,
        }
    }

    pub async fn run(
        mut self,
        mut events: mpsc::UnboundedReceiver<SessionEvent>,
        mut commands: mpsc::UnboundedReceiver<UiCommand>,
    ) {
        let mut next_poll = Instant::now() + FILES_INTERVAL;
        loop {
            let wait = next_poll.saturating_duration_since(Instant::now());
            tokio::select! {
                event = events.recv() => match event {
                    Some(event) => self.event(event),
                    None => break,
                },
                Some(command) = commands.recv() => self.command(command),
                () = km003c_lib::runtime::sleep(wait) => {
                    apply_files(&self.app, self.host.poll());
                    next_poll = Instant::now() + FILES_INTERVAL;
                }
            }
        }
    }

    fn command(&mut self, command: UiCommand) {
        let update = match command {
            UiCommand::StartRecording(record_as) => {
                self.host
                    .start_recording(record_as, self.identify, self.device.as_deref(), self.latest)
            }
            UiCommand::StopRecording => self.host.stop_recording(),
            UiCommand::LoadCatalog => self.host.request_catalog(&self.session, self.device.is_some()),
            UiCommand::DownloadOffline(index, format) => {
                self.host.download(index, format, &self.session, self.device.is_some())
            }
            UiCommand::SetIdentify(identify) => {
                self.identify = identify;
                if let Some(device) = &self.device {
                    self.send_capture_metadata(device);
                }
                FilesUpdate::default()
            }
            UiCommand::ReadSettings => {
                if self.device.is_some() {
                    let _ = self.session.request_settings();
                    show_settings(&self.app, None, Some("Reading the meter's settings…".to_string()));
                } else {
                    show_settings(
                        &self.app,
                        Some(Vec::new()),
                        Some("Connect the KM003C to read its settings".to_string()),
                    );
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
                    timeline.push_pd_events(&events, Instant::now());
                });
            }
            SessionEvent::PdStatusUpdate(status) => {
                let now = Instant::now();
                let summary = now.duration_since(self.last_pd_status) >= PD_STATUS_INTERVAL;
                if summary {
                    self.last_pd_status = now;
                }
                feed(&self.app, summary, move |timeline| {
                    timeline.push_status(status, Instant::now());
                });
            }
            SessionEvent::PdTrace(trace) => feed(&self.app, false, move |timeline| timeline.push_trace(&trace)),
            SessionEvent::Frame { frame, rate } => {
                apply_files(&self.app, self.host.record_frame(&frame, rate));
                let _ = self.app.upgrade_in_event_loop(move |_| {
                    with_chart(|chart| chart::keep_live_frame(chart, &frame, rate));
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
                show_meter_info(&self.app, &state);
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
                    self.host.reconnect(&self.session, self.rate);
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
                show_settings(&self.app, Some(Vec::new()), Some(String::new()));
                let _ = self.app.upgrade_in_event_loop(|app| {
                    app.global::<MeterSettings>()
                        .set_info(Rc::new(VecModel::default()).into());
                    app.global::<MeterSettings>().set_known(false);
                });
                apply_files(&self.app, self.host.device_disconnected());
                // The data and the contract stay: the sink may still be plugged in.
                feed(&self.app, false, Timeline::device_disconnected);
                let _ = self
                    .app
                    .upgrade_in_event_loop(|app| app.global::<Meter>().set_pd_summary("".into()));
                if retry_when_present {
                    self.host.reconnect(&self.session, self.rate);
                }
            }
            SessionEvent::OfflineCatalog(catalog) => apply_files(&self.app, self.host.catalog(catalog)),
            SessionEvent::OfflineLogDownloaded(log) => {
                apply_files(&self.app, self.host.downloaded(log, self.device.as_deref()));
            }
            SessionEvent::OfflineOperationFailed(error) => apply_files(&self.app, self.host.offline_failed(error)),
            SessionEvent::Settings(settings) => {
                show_settings(&self.app, Some(settings_rows(&settings)), Some(String::new()));
                show_changeable_settings(&self.app, &settings);
            }
            SessionEvent::SettingsFailed(error) => show_settings(&self.app, None, Some(error)),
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
            with_chart(|chart| chart::set_live_metadata(chart, metadata));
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
        apply_files(&self.app, self.host.push(&measurements));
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
