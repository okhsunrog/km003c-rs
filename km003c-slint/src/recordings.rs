//! The Files tab's work, the same on every platform: recording captures and
//! the tables made of them, and listing, opening and exporting the
//! recordings stored on the meter. Where the results go is the platform's
//! ([`Host`]): files on the desktop and Android, downloads in the browser.

use std::io::{Seek, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::Duration;

use km003c_lib::bytes::Bytes;
use km003c_lib::capture::{CaptureMetadata, CaptureWriter};
use km003c_lib::runtime::{Instant, SystemTime, UnloadGuard};
use km003c_lib::uom::si::electric_charge::milliampere_hour;
use km003c_lib::uom::si::energy::milliwatt_hour;
use km003c_lib::uom::si::time::second;
use km003c_lib::{
    DeviceState, HardwareId, LogMetadata, Marker, MarkerKind, OfflineExport, OfflineExportEvent, OfflineLog,
    OfflineRecordingView, RecordingFormat, RecordingMetadata, SampleRate, Session,
};

use crate::OfflineRow;

/// What the record button writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordAs {
    /// A `.km003c` capture: every response, PD included, which the chart
    /// opens again.
    Capture,
    /// Tables of the measurements and the PD messages for other tools, made
    /// of the capture when it stops: the capture is what survives a crash.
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

    /// The tables it makes, if any.
    pub const fn table(self) -> Option<RecordingFormat> {
        match self {
            Self::Capture => None,
            Self::Table(format) => Some(format),
        }
    }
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
    fn status(status: impl Into<String>) -> Self {
        Self {
            status: Some(status.into()),
            ..Self::default()
        }
    }

    fn offline_status(status: impl Into<String>, busy: bool) -> Self {
        Self {
            offline_status: Some(status.into()),
            offline_busy: Some(busy),
            ..Self::default()
        }
    }

    /// A recording that ended, with what became of it.
    fn stopped(status: String) -> Self {
        Self {
            recording: Some(false),
            progress: Some(String::new()),
            ..Self::status(status)
        }
    }
}

/// A capture that stopped recording, for [`Host::save`].
pub struct Recorded<W> {
    /// The name [`Host::create`] gave it.
    pub name: String,
    pub sink: W,
    pub responses: u64,
    /// The tables to make of it.
    pub table: Option<RecordingFormat>,
}

/// What [`Host::save`] did: what to say now, and where to hear what to say
/// when the rest, such as writing the tables, is done.
pub struct Saved {
    pub status: String,
    pub rest: Option<Receiver<String>>,
}

/// What differs between the platforms: where recordings go, and how a meter
/// is found again.
pub trait Host {
    /// What a capture is written to while it records.
    type Sink: Write + Seek;

    /// A place for a new capture, and its file name.
    fn create(&mut self) -> Result<(String, Self::Sink), String>;
    /// What to say while the capture called `name` records.
    fn describe(&self, name: &str, table: Option<RecordingFormat>) -> String;
    /// Keep a capture that ended and make its tables.
    fn save(&mut self, recorded: Recorded<Self::Sink>) -> Saved;
    /// Where the export of a stored recording called `name` goes.
    fn export_path(&mut self, name: &str) -> Result<PathBuf, String>;
    /// What to say of `what`, such as "5 samples", written to `name`.
    fn written(&self, what: &str, name: &str) -> String;
    /// Connect again once the meter is back.
    fn reconnect(&mut self, session: &Session, rate: SampleRate);
}

/// How long a recording waits for a meter that went away, as `km003c
/// record` does.
const PATIENCE: Duration = Duration::from_secs(5 * 60);

/// A capture being recorded from the session's responses.
struct Recording<W: Write + Seek> {
    writer: CaptureWriter<W>,
    name: String,
    responses: u64,
    started: Instant,
    table: Option<RecordingFormat>,
    /// The meter it records; another one is another recording.
    meter: (HardwareId, String),
    link: Link,
    last_response: Instant,
    /// The browser keeps the recording in memory, so it asks before the
    /// page closes.
    unload: UnloadGuard,
}

/// What tells one meter from another: its chip's number and its serial.
fn identity(device: &DeviceState) -> (HardwareId, String) {
    (device.hardware_id.clone(), device.info.serial_id.clone())
}

/// Whether the meter being recorded is there.
#[derive(Clone, Copy)]
enum Link {
    Up,
    /// Gone since its last response.
    Away(Instant),
    /// Back after so long; its first response is still to come.
    Back(Duration),
}

/// A capture saved whose tables are being written.
struct Saving {
    rest: Receiver<String>,
    _unload: UnloadGuard,
}

/// What the Files tab does with the recordings stored on the meter.
enum Stored {
    Idle,
    /// Waiting for the meter's list.
    Listing,
    /// Waiting for a recording: for a file, or the chart without one. The
    /// meter it comes from is noted now, as it may be gone at the end.
    Downloading(Option<(RecordingFormat, RecordingMetadata)>),
    /// Writing the file, for which the meter is no longer needed.
    Exporting(OfflineExport),
}

impl Stored {
    const fn needs_meter(&self) -> bool {
        matches!(self, Self::Listing | Self::Downloading(_))
    }
}

/// The recordings: the one running, those being saved and those stored on
/// the meter.
pub struct Recordings<H: Host> {
    host: H,
    current: Option<Recording<H::Sink>>,
    /// What captures saved are still doing. A recording may start and stop
    /// again before the tables of the last one are written.
    saving: Vec<Saving>,
    catalog: Vec<LogMetadata>,
    stored: Stored,
    patience: Duration,
}

impl<H: Host> Recordings<H> {
    pub const fn new(host: H) -> Self {
        Self {
            host,
            current: None,
            saving: Vec::new(),
            catalog: Vec::new(),
            stored: Stored::Idle,
            patience: PATIENCE,
        }
    }

    /// Start recording; the capture includes the meter's serial number and
    /// UUID when `identify` is set.
    pub fn start(&mut self, record_as: RecordAs, identify: bool, device: Option<&DeviceState>) -> FilesUpdate {
        let Some(device) = device else {
            return FilesUpdate::status("Connect the KM003C before recording");
        };
        if self.current.is_some() {
            return FilesUpdate::default();
        }
        if self.stored.needs_meter() {
            return FilesUpdate::status("Wait for the meter's recording to finish downloading");
        }
        let table = record_as.table();
        let started = self.host.create().and_then(|(name, sink)| {
            CaptureWriter::new(sink, &CaptureMetadata::from_device(device, identify), false)
                .map(|writer| (name, writer))
                .map_err(|error| error.to_string())
        });
        let (name, writer) = match started {
            Ok(started) => started,
            Err(error) => return FilesUpdate::status(format!("Could not start recording: {error}")),
        };
        let status = self.host.describe(&name, table);
        self.current = Some(Recording {
            writer,
            name,
            responses: 0,
            started: Instant::now(),
            table,
            meter: identity(device),
            link: Link::Up,
            last_response: Instant::now(),
            unload: UnloadGuard::new(),
        });
        FilesUpdate {
            recording: Some(true),
            progress: Some("0 responses".to_string()),
            ..FilesUpdate::status(status)
        }
    }

    pub fn stop(&mut self) -> FilesUpdate {
        self.finish().map(FilesUpdate::stopped).unwrap_or_default()
    }

    /// Write a response of the meter to the capture being recorded.
    pub fn record(&mut self, frame: &Bytes, rate: SampleRate) -> FilesUpdate {
        let Some(recording) = &mut self.current else {
            return FilesUpdate::default();
        };
        let written = recording.writer.record(frame, rate).and_then(|()| {
            recording.responses += 1;
            recording.last_response = Instant::now();
            // After the response, whose time tells whether the meter's clock
            // started over.
            if let Link::Back(away) = recording.link {
                recording.link = Link::Up;
                let text = format!("back after {:.1} s", away.as_secs_f64());
                recording.writer.mark(&Marker::now(MarkerKind::Reconnected, text))?;
            }
            Ok(())
        });
        match written {
            Ok(()) => FilesUpdate::default(),
            Err(error) => self.give_up(&error.to_string()),
        }
    }

    /// End a recording that cannot go on, and say why.
    fn give_up(&mut self, reason: &str) -> FilesUpdate {
        let saved = self.finish().unwrap_or_default();
        FilesUpdate::stopped(format!("Recording stopped: {reason}. {saved}"))
    }

    /// End the capture being recorded and save it; what to say.
    fn finish(&mut self) -> Option<String> {
        let Recording {
            writer,
            name,
            responses,
            table,
            unload,
            ..
        } = self.current.take()?;
        let sink = match writer.finish() {
            Ok(sink) => sink,
            Err(error) => return Some(format!("Saving {name} failed: {error}")),
        };
        let saved = self.host.save(Recorded {
            name,
            sink,
            responses,
            table,
        });
        self.saving
            .extend(saved.rest.map(|rest| Saving { rest, _unload: unload }));
        Some(saved.status)
    }

    /// Ask the session for the meter's list. The session drops such
    /// requests while no meter is connected, so they would never be
    /// answered.
    pub fn list_stored(&mut self, session: &Session, connected: bool) -> FilesUpdate {
        if !matches!(self.stored, Stored::Idle) || self.current.is_some() {
            return FilesUpdate::default();
        }
        if !connected {
            return FilesUpdate::offline_status("Connect the KM003C to load its recordings", false);
        }
        if session.request_offline_catalog().is_err() {
            return FilesUpdate::offline_status("The device session has stopped", false);
        }
        self.stored = Stored::Listing;
        FilesUpdate::offline_status("Loading the catalog…", true)
    }

    pub fn listed(&mut self, catalog: Vec<LogMetadata>) -> FilesUpdate {
        if matches!(self.stored, Stored::Listing) {
            self.stored = Stored::Idle;
        }
        let status = match catalog.len() {
            0 => "No recordings stored on the meter".to_string(),
            1 => "1 recording".to_string(),
            count => format!("{count} recordings"),
        };
        let rows = catalog.iter().map(offline_row).collect();
        self.catalog = catalog;
        FilesUpdate {
            offline_rows: Some(rows),
            ..FilesUpdate::offline_status(status, false)
        }
    }

    /// Download a recording stored on the meter; [`Self::downloaded`] then
    /// writes it to a file in `format`, or shows it on the chart without
    /// one.
    pub fn download(
        &mut self,
        index: usize,
        format: Option<RecordingFormat>,
        session: &Session,
        device: Option<&DeviceState>,
    ) -> FilesUpdate {
        if !matches!(self.stored, Stored::Idle) || self.current.is_some() {
            return FilesUpdate::default();
        }
        let Some(device) = device else {
            return FilesUpdate::offline_status("Connect the KM003C to read its recordings", false);
        };
        let Some(metadata) = self.catalog.get(index).cloned() else {
            return FilesUpdate::default();
        };
        let name = metadata.filename_lossy().into_owned();
        if session.download_offline_log(metadata).is_err() {
            return FilesUpdate::offline_status("The device session has stopped", false);
        }
        self.stored = Stored::Downloading(format.map(|format| (format, RecordingMetadata::from(device))));
        FilesUpdate::offline_status(format!("Downloading {name}…"), true)
    }

    pub fn downloaded(&mut self, log: OfflineLog) -> FilesUpdate {
        let Stored::Downloading(file) = std::mem::replace(&mut self.stored, Stored::Idle) else {
            return FilesUpdate::default();
        };
        let view = OfflineRecordingView::new(log);
        let Some((format, metadata)) = file else {
            let name = view.log.metadata.filename_lossy().into_owned();
            return FilesUpdate {
                open_stored: Some((format!("{name} · stored on the meter"), view)),
                ..FilesUpdate::offline_status(format!("Opened {name}"), false)
            };
        };
        let name = format!(
            "{}-{}.{}",
            view.log.metadata.export_stem(),
            unix_seconds(),
            format.extension()
        );
        let export = self.host.export_path(&name).and_then(|path| {
            OfflineExport::start(path, format, metadata, Arc::new(view)).map_err(|error| error.to_string())
        });
        match export {
            Ok(export) => {
                self.stored = Stored::Exporting(export);
                FilesUpdate::offline_status(format!("Writing {name}…"), true)
            }
            Err(error) => FilesUpdate::offline_status(format!("Could not export: {error}"), false),
        }
    }

    /// The session could not list or download.
    pub fn stored_failed(&mut self, error: String) -> FilesUpdate {
        if self.stored.needs_meter() {
            self.stored = Stored::Idle;
        }
        FilesUpdate::offline_status(error, !matches!(self.stored, Stored::Idle))
    }

    /// The meter went away: forget its list, and let the recording wait for
    /// it. A file being written goes on.
    pub fn disconnected(&mut self) -> FilesUpdate {
        let mut update = self.wait_for_meter();
        if self.stored.needs_meter() {
            self.stored = Stored::Idle;
            update.offline_busy = Some(false);
            update.offline_status = Some("The meter disconnected".to_string());
        }
        self.catalog.clear();
        update.offline_rows = Some(Vec::new());
        update
    }

    /// Mark in the capture where the meter went away.
    fn wait_for_meter(&mut self) -> FilesUpdate {
        let Some(recording) = &mut self.current else {
            return FilesUpdate::default();
        };
        if matches!(recording.link, Link::Away(_)) {
            return FilesUpdate::default();
        }
        recording.link = Link::Away(recording.last_response);
        // Nothing to place a marker at before the first response.
        if recording.responses > 0
            && let Err(error) = recording
                .writer
                .mark(&Marker::now(MarkerKind::Disconnected, "connection lost"))
        {
            return self.give_up(&error.to_string());
        }
        FilesUpdate::status(format!(
            "The meter went away; the recording waits {} minutes for it",
            self.patience.as_secs() / 60
        ))
    }

    /// A meter connected: the recording that waited for it goes on.
    pub fn connected(&mut self, device: &DeviceState) -> FilesUpdate {
        let Some(recording) = &mut self.current else {
            return FilesUpdate::default();
        };
        let Link::Away(since) = recording.link else {
            return FilesUpdate::default();
        };
        if recording.meter != identity(device) {
            return self.give_up("another meter connected");
        }
        if recording.responses == 0 {
            recording.link = Link::Up;
            return FilesUpdate::status(self.host.describe(&recording.name, recording.table));
        }
        let away = since.elapsed();
        recording.link = Link::Back(away);
        if let Err(error) = recording.writer.reconnected(away) {
            return self.give_up(&error.to_string());
        }
        FilesUpdate::status(format!(
            "The meter is back after {:.0} s; the recording goes on",
            away.as_secs_f64()
        ))
    }

    /// Progress and finished files, now and then.
    pub fn poll(&mut self) -> FilesUpdate {
        let mut update = match &self.current {
            Some(Recording {
                link: Link::Away(since),
                ..
            }) if since.elapsed() >= self.patience => self.give_up("the meter did not come back"),
            _ => FilesUpdate::default(),
        };
        if let Some(recording) = &self.current {
            let elapsed = recording.started.elapsed();
            update.elapsed_seconds = Some(elapsed.as_secs().min(i32::MAX as u64) as i32);
            update.progress = Some(format!(
                "{} responses · {:.1} s",
                recording.responses,
                elapsed.as_secs_f64()
            ));
        }
        self.saving.retain(|saving| match saving.rest.try_recv() {
            Ok(status) => {
                update.status = Some(status);
                false
            }
            Err(TryRecvError::Empty) => true,
            Err(TryRecvError::Disconnected) => {
                update.status = Some(NO_TABLE.to_string());
                false
            }
        });
        if let Stored::Exporting(export) = &mut self.stored
            && let Some(event) = export.poll_event()
        {
            self.stored = Stored::Idle;
            let status = match event {
                OfflineExportEvent::Finished { path, rows } => {
                    let name = path.file_name().unwrap_or_default().to_string_lossy();
                    self.host.written(&format!("{rows} samples"), &name)
                }
                OfflineExportEvent::Failed(error) => format!("Could not export: {error}"),
                event => format!("Export ended: {event:?}"),
            };
            update.offline_status = Some(status);
            update.offline_busy = Some(false);
        }
        update
    }

    /// Connect again once the meter is back.
    pub fn reconnect(&mut self, session: &Session, rate: SampleRate) {
        self.host.reconnect(session, rate);
    }
}

/// Said when the tables of a capture ended without a word.
const NO_TABLE: &str = "The table could not be written; the capture is kept";

// A page that closes runs nothing more, so this is for the others.
#[cfg(not(target_arch = "wasm32"))]
impl<H: Host> Drop for Recordings<H> {
    /// The app closes: finish the capture being recorded, whose last seconds
    /// are still in memory, and wait for the tables being written. An export
    /// waits for its own file.
    fn drop(&mut self) {
        if let Some(status) = self.finish() {
            tracing::info!("{status}");
        }
        for saving in self.saving.drain(..) {
            match saving.rest.recv() {
                Ok(status) => tracing::info!("{status}"),
                Err(_) => tracing::warn!("{NO_TABLE}"),
            }
        }
    }
}

/// The Files tab's line for a recording stored on the meter.
fn offline_row(metadata: &LogMetadata) -> OfflineRow {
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

/// The host's time, for file names unique to the second.
pub fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::Cursor;
    use std::rc::Rc;
    use std::sync::mpsc;

    use km003c_lib::SessionEvent;
    use km003c_lib::capture::Capture;
    use km003c_lib::session::{ReplayOptions, SessionCommand};
    use km003c_lib::uom::si::electric_charge::microampere_hour;
    use km003c_lib::uom::si::energy::microwatt_hour;
    use km003c_lib::uom::si::f64::{ElectricCharge, Energy, Time};

    /// A capture saved, and the sender for the rest of its work.
    type Kept = (Vec<u8>, Option<mpsc::Sender<String>>);

    /// Keeps captures in memory and hands out the senders for their rest.
    #[derive(Default)]
    struct MemoryHost {
        saved: Rc<RefCell<Vec<Kept>>>,
        exports: PathBuf,
    }

    impl Host for MemoryHost {
        type Sink = Cursor<Vec<u8>>;

        fn create(&mut self) -> Result<(String, Self::Sink), String> {
            Ok(("run.km003c".to_string(), Cursor::default()))
        }
        fn describe(&self, name: &str, table: Option<RecordingFormat>) -> String {
            format!("to {name}, table {table:?}")
        }
        fn save(&mut self, recorded: Recorded<Self::Sink>) -> Saved {
            let (sender, rest) = recorded.table.map(|_| mpsc::channel()).unzip();
            self.saved.borrow_mut().push((recorded.sink.into_inner(), sender));
            Saved {
                status: format!("kept {} responses", recorded.responses),
                rest,
            }
        }
        fn export_path(&mut self, name: &str) -> Result<PathBuf, String> {
            Ok(self.exports.join(name))
        }
        fn written(&self, what: &str, name: &str) -> String {
            format!("{what} in {name}")
        }
        fn reconnect(&mut self, _: &Session, _: SampleRate) {}
    }

    /// A meter and its first responses, from a capture.
    async fn meter(responses: usize) -> (Arc<DeviceState>, Vec<(Bytes, SampleRate)>) {
        let capture = Capture::read(include_bytes!("../tests/fixtures/negotiation.km003c")).unwrap();
        let (session, mut events) = Session::replay(
            capture,
            ReplayOptions {
                speed: 1000.0,
                looped: false,
            },
        );
        session.set_frame_forwarding(true).unwrap();
        let (mut device, mut frames) = (None, Vec::new());
        while frames.len() < responses {
            match events.recv().await.unwrap() {
                SessionEvent::Connected(state) => device = Some(state),
                SessionEvent::Frame { frame, rate } => frames.push((frame, rate)),
                SessionEvent::Disconnected { .. } => panic!("the capture has fewer responses"),
                _ => {}
            }
        }
        (device.unwrap(), frames)
    }

    /// One sample read from a KM003C.
    fn stored() -> (LogMetadata, OfflineLog) {
        let sample = [
            0x81, 0x49, 0x4c, 0x00, 0x21, 0xf0, 0xe2, 0xff, 0x56, 0xeb, 0xff, 0xff, 0xb9, 0x98, 0xff, 0xff,
        ];
        let metadata = LogMetadata {
            filename_raw: *b"A01.d\0\0\0\0\0\0\0\0\0\0\0",
            completion_marker: km003c_lib::offline::LOG_METADATA_FINISHED,
            sample_count: 1,
            interval: Time::new::<second>(10.0),
            max_samples: 10_000,
            reserved_0x16: 0,
            recorded_duration: Time::new::<second>(0.0),
            final_charge: ElectricCharge::new::<microampere_hour>(-5_290.0),
            final_energy: Energy::new::<microwatt_hour>(-26_439.0),
            data_offset: 0,
            reserved_0x28: [0; 4],
            checksum: 0,
        };
        let log = OfflineLog::from_bytes(metadata.clone(), &sample).unwrap();
        (metadata, log)
    }

    #[tokio::test]
    async fn a_recording_is_saved_when_it_stops() {
        let (device, frames) = meter(20).await;
        let host = MemoryHost::default();
        let saved = host.saved.clone();
        let mut recordings = Recordings::new(host);

        let update = recordings.start(RecordAs::Capture, false, None);
        assert_eq!(update.status.as_deref(), Some("Connect the KM003C before recording"));
        assert_eq!(update.recording, None);

        let update = recordings.start(RecordAs::Capture, false, Some(&device));
        assert_eq!(update.recording, Some(true));
        assert_eq!(update.status.as_deref(), Some("to run.km003c, table None"));
        for (frame, rate) in &frames {
            recordings.record(frame, *rate);
        }
        assert!(recordings.poll().progress.unwrap().starts_with("20 responses · "));
        let update = recordings.stop();
        assert_eq!(
            (update.recording, update.status.as_deref()),
            (Some(false), Some("kept 20 responses"))
        );
        assert_eq!(recordings.stop().recording, None, "stopped already");
        let capture = Capture::read(&saved.borrow()[0].0).unwrap();
        assert!(!capture.truncated && capture.adc_sample_count() > 0);
    }

    #[tokio::test]
    async fn a_recording_goes_on_when_the_meter_is_back() {
        let (device, frames) = meter(30).await;
        let host = MemoryHost::default();
        let saved = host.saved.clone();
        let mut recordings = Recordings::new(host);
        recordings.start(RecordAs::Capture, false, Some(&device));
        let record = |recordings: &mut Recordings<MemoryHost>, frames: &[(Bytes, SampleRate)]| {
            for (frame, rate) in frames {
                assert_eq!(recordings.record(frame, *rate).recording, None);
            }
        };
        record(&mut recordings, &frames[..20]);

        let update = recordings.disconnected();
        assert_eq!(update.recording, None, "it goes on");
        assert!(update.status.unwrap().contains("waits 5 minutes"));
        // Reconnect disconnects again; that is no second absence.
        assert_eq!(recordings.disconnected().status, None);
        assert!(recordings.connected(&device).status.unwrap().contains("goes on"));
        assert_eq!(recordings.connected(&device).status, None);
        record(&mut recordings, &frames[20..]);

        // Unplugged from its power: its clock starts over.
        recordings.disconnected();
        recordings.connected(&device);
        record(&mut recordings, &frames[..10]);
        assert_eq!(recordings.stop().status.as_deref(), Some("kept 40 responses"));

        let capture = Capture::read(&saved.borrow()[0].0).unwrap();
        let kinds: Vec<_> = capture.markers.iter().map(|marker| marker.marker.kind).collect();
        assert_eq!(
            kinds,
            [
                MarkerKind::Disconnected,
                MarkerKind::Reconnected,
                MarkerKind::Disconnected,
                MarkerKind::Reconnected
            ]
        );
        assert_eq!(capture.clock_restarts.len(), 1, "only the second time");
        let times: Vec<_> = capture.measurements().iter().map(|sample| sample.elapsed_us).collect();
        assert!(times.is_sorted());
    }

    #[tokio::test]
    async fn a_recording_ends_with_another_meter_or_none() {
        let (device, frames) = meter(5).await;
        let host = MemoryHost::default();
        let saved = host.saved.clone();
        let mut recordings = Recordings::new(host);
        recordings.start(RecordAs::Capture, false, Some(&device));
        // Before its first response there is nothing to mark.
        recordings.disconnected();
        assert_eq!(
            recordings.connected(&device).status.as_deref(),
            Some("to run.km003c, table None")
        );
        for (frame, rate) in &frames {
            recordings.record(frame, *rate);
        }
        recordings.disconnected();
        let mut other = (*device).clone();
        other.hardware_id = HardwareId::from_bytes([7; km003c_lib::auth::HARDWARE_ID_SIZE]);
        let update = recordings.connected(&other);
        assert_eq!(update.recording, Some(false));
        assert_eq!(
            update.status.as_deref(),
            Some("Recording stopped: another meter connected. kept 5 responses")
        );

        recordings.start(RecordAs::Capture, false, Some(&other));
        assert!(recordings.poll().recording.is_none());
        recordings.disconnected();
        assert!(recordings.poll().recording.is_none(), "still waiting");
        recordings.patience = Duration::ZERO;
        let update = recordings.poll();
        assert_eq!(update.recording, Some(false));
        assert_eq!(update.elapsed_seconds, None);
        assert!(update.status.unwrap().contains("did not come back"));
        assert_eq!(saved.borrow().len(), 2);
    }

    #[tokio::test]
    async fn the_tables_of_every_recording_report_when_done() {
        let (device, _) = meter(1).await;
        let host = MemoryHost::default();
        let saved = host.saved.clone();
        let mut recordings = Recordings::new(host);
        for _ in 0..2 {
            recordings.start(RecordAs::Table(RecordingFormat::Csv), false, Some(&device));
            recordings.stop();
        }
        assert_eq!(recordings.poll().status, None, "both are being written");
        // The first of two, which a second recording must not forget.
        let first = saved.borrow_mut()[0].1.take().unwrap();
        first.send("first done".to_string()).unwrap();
        assert_eq!(recordings.poll().status.as_deref(), Some("first done"));
        // The second gives up without a word.
        saved.borrow_mut()[1].1.take();
        assert_eq!(recordings.poll().status.as_deref(), Some(NO_TABLE));
        assert_eq!(recordings.poll().status, None);
    }

    #[tokio::test]
    async fn the_meters_list_needs_the_meter() {
        let (session, mut commands) = Session::detached();
        let mut recordings = Recordings::new(MemoryHost::default());
        let (device, _) = meter(1).await;

        assert_eq!(recordings.list_stored(&session, false).offline_busy, Some(false));
        assert!(commands.try_recv().is_err(), "nothing would answer the request");
        assert_eq!(recordings.list_stored(&session, true).offline_busy, Some(true));
        assert!(matches!(commands.try_recv(), Ok(SessionCommand::RequestOfflineCatalog)));

        // The meter is busy with it, so a recording waits.
        let update = recordings.start(RecordAs::Capture, false, Some(&device));
        assert_eq!(update.recording, None);
        assert!(update.status.unwrap().starts_with("Wait for"));

        let update = recordings.disconnected();
        assert_eq!(update.offline_busy, Some(false));
        assert_eq!(update.offline_status.as_deref(), Some("The meter disconnected"));
        assert_eq!(
            recordings.start(RecordAs::Capture, false, Some(&device)).recording,
            Some(true)
        );
    }

    #[tokio::test]
    async fn a_stored_recording_opens_or_exports_though_the_meter_goes() {
        let (session, _commands) = Session::detached();
        let (device, _) = meter(1).await;
        let exports = std::env::temp_dir().join(format!("km003c-slint-stored-{}", std::process::id()));
        std::fs::create_dir_all(&exports).unwrap();
        let mut recordings = Recordings::new(MemoryHost {
            exports: exports.clone(),
            ..MemoryHost::default()
        });
        let (metadata, log) = stored();
        recordings.listed(vec![metadata]);

        let update = recordings.download(0, None, &session, Some(&device));
        assert_eq!(update.offline_status.as_deref(), Some("Downloading A01.d…"));
        let update = recordings.downloaded(log.clone());
        assert_eq!(update.offline_busy, Some(false));
        assert_eq!(update.open_stored.unwrap().0, "A01.d · stored on the meter");

        recordings.download(0, Some(RecordingFormat::Csv), &session, Some(&device));
        assert_eq!(recordings.downloaded(log.clone()).offline_busy, Some(true));
        // Writing the file does not need the meter: still busy with it.
        let update = recordings.disconnected();
        assert_eq!((update.offline_busy, update.offline_status), (None, None));
        let update = loop {
            let update = recordings.poll();
            if update.offline_busy.is_some() {
                break update;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(update.offline_busy, Some(false));
        assert!(update.offline_status.unwrap().starts_with("1 samples in km003c-A01-"));
        assert_eq!(std::fs::read_dir(&exports).unwrap().count(), 1);
        std::fs::remove_dir_all(exports).unwrap();

        // An answer to a download given up is not shown.
        assert!(recordings.downloaded(log).open_stored.is_none());
    }
}
