//! The Files tab's work, the same on every platform: recording captures, and
//! listing and opening the recordings stored on the meter. Where captures
//! are kept is the platform's ([`Host`]): files on the desktop and Android,
//! memory in the browser. Saving them as something else is the chart's.

use std::io::{Seek, Write};
use std::time::Duration;

use km003c_lib::bytes::Bytes;
use km003c_lib::capture::{CaptureError, CaptureMetadata, CaptureWriter, CapturedMarker};
use km003c_lib::runtime::{Instant, UnloadGuard};
use km003c_lib::uom::si::electric_charge::milliampere_hour;
use km003c_lib::uom::si::energy::milliwatt_hour;
use km003c_lib::uom::si::time::second;
use km003c_lib::{
    DeviceState, HardwareId, LogMetadata, Marker, MarkerKind, OfflineLog, OfflineLogView, SampleRate, Session,
    TableMetadata,
};

use crate::OfflineRow;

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
    /// A capture that ended and was kept, by its name, to show on the chart.
    pub recorded: Option<Recorded>,
    /// Marks of the recording running, for the live chart.
    pub marks: Vec<LiveMark>,
    /// A recording downloaded from the meter to show on the chart, with its
    /// name and the meter it came from.
    pub open_stored: Option<(String, OfflineLogView, TableMetadata)>,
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
}

/// What the live chart learns of a running recording's marks.
#[derive(Debug, PartialEq, Eq)]
pub enum LiveMark {
    /// One was placed at the newest data; with `ask` the user did, who may
    /// now say what it marks.
    Added { id: u64, marker: Marker, ask: bool },
    /// The recording ended, and its marks with it.
    Ended,
}

/// A change to a mark of the running recording, by its number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkEdit {
    /// What it marks.
    Text(u64, String),
    Remove(u64),
}

/// A capture that ended.
#[derive(Debug, PartialEq, Eq)]
pub struct Recorded {
    pub name: String,
    /// The user stopped it, and is there to see it.
    pub stopped: bool,
}

/// What differs between the platforms: where captures are kept, and how a
/// meter is found again.
pub trait Host {
    /// What a capture is written to while it records.
    type Sink: Write + Seek;

    /// A place for a new capture, and its file name.
    fn create(&mut self) -> Result<(String, Self::Sink), String>;
    /// Keep the capture called `name`, which ended; what to say.
    fn keep(&mut self, name: &str, sink: Self::Sink, responses: u64) -> Result<String, String>;
    /// Give the capture called `name`, just kept, these marks instead of
    /// the ones it has.
    fn mark_again(&mut self, name: &str, marks: &[CapturedMarker]) -> Result<(), String>;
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
    /// The meter it records; another one is another recording.
    meter: (HardwareId, String),
    link: Link,
    last_response: Instant,
    marks: Vec<RecordedMark>,
    marks_made: u64,
    /// The file's marks are not these any more: some were changed after
    /// they were written.
    marks_changed: bool,
    /// The browser keeps the recording in memory, so it asks before the
    /// page closes.
    _unload: UnloadGuard,
}

/// A mark of the running recording.
struct RecordedMark {
    id: u64,
    captured: CapturedMarker,
    /// It is in the file. One the user placed waits for its text first.
    written: bool,
}

impl<W: Write + Seek> Recording<W> {
    /// Mark the newest data; `ask` when the user did, who then says why.
    fn mark(&mut self, marker: Marker, ask: bool) -> Result<LiveMark, CaptureError> {
        let time_ms = self.writer.latest_ms();
        if !ask {
            self.writer.mark_at(time_ms, &marker)?;
        }
        let id = self.marks_made;
        self.marks_made += 1;
        self.marks.push(RecordedMark {
            id,
            captured: CapturedMarker {
                time_ms,
                marker: marker.clone(),
            },
            written: !ask,
        });
        Ok(LiveMark::Added { id, marker, ask })
    }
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

/// What the Files tab does with the recordings stored on the meter.
enum Stored {
    Idle,
    /// Waiting for the meter's list.
    Listing,
    /// Waiting for a recording, with the meter it comes from.
    Downloading(TableMetadata),
}

/// The recordings: the one running and those stored on the meter.
pub struct Recordings<H: Host> {
    host: H,
    current: Option<Recording<H::Sink>>,
    catalog: Vec<LogMetadata>,
    stored: Stored,
    patience: Duration,
}

impl<H: Host> Recordings<H> {
    pub const fn new(host: H) -> Self {
        Self {
            host,
            current: None,
            catalog: Vec::new(),
            stored: Stored::Idle,
            patience: PATIENCE,
        }
    }

    /// Start recording; the capture includes the meter's serial number and
    /// UUID when `identify` is set.
    pub fn start(&mut self, identify: bool, device: Option<&DeviceState>) -> FilesUpdate {
        let Some(device) = device else {
            return FilesUpdate::status("Connect the KM003C before recording");
        };
        if self.current.is_some() {
            return FilesUpdate::default();
        }
        if !matches!(self.stored, Stored::Idle) {
            return FilesUpdate::status("Wait for the meter's log to finish downloading");
        }
        let started = self.host.create().and_then(|(name, sink)| {
            CaptureWriter::new(sink, &metadata(device, identify), false)
                .map(|writer| (name, writer))
                .map_err(|error| error.to_string())
        });
        let (name, writer) = match started {
            Ok(started) => started,
            Err(error) => return FilesUpdate::status(format!("Could not start recording: {error}")),
        };
        let status = format!("Recording {name}");
        self.current = Some(Recording {
            writer,
            name,
            responses: 0,
            started: Instant::now(),
            meter: identity(device),
            link: Link::Up,
            last_response: Instant::now(),
            marks: Vec::new(),
            marks_made: 0,
            marks_changed: false,
            _unload: UnloadGuard::new(),
        });
        FilesUpdate {
            recording: Some(true),
            progress: Some("0 responses".to_string()),
            ..FilesUpdate::status(status)
        }
    }

    pub fn stop(&mut self) -> FilesUpdate {
        self.finish(true, None)
    }

    /// Write a response of the meter to the capture being recorded.
    pub fn record(&mut self, frame: &Bytes, rate: SampleRate) -> FilesUpdate {
        let Some(recording) = &mut self.current else {
            return FilesUpdate::default();
        };
        let mut marks = Vec::new();
        let written = recording.writer.record(frame, rate).and_then(|()| {
            recording.responses += 1;
            recording.last_response = Instant::now();
            // After the response, whose time tells whether the meter's clock
            // started over.
            if let Link::Back(away) = recording.link {
                recording.link = Link::Up;
                let text = format!("back after {:.1} s", away.as_secs_f64());
                marks.push(recording.mark(Marker::now(MarkerKind::Reconnected, text), false)?);
            }
            Ok(())
        });
        match written {
            Ok(()) => FilesUpdate {
                marks,
                ..FilesUpdate::default()
            },
            Err(error) => self.give_up(&error.to_string()),
        }
    }

    /// Mark this moment of the recording, for the user.
    pub fn mark(&mut self) -> FilesUpdate {
        let Some(recording) = &mut self.current else {
            return FilesUpdate::default();
        };
        // Nothing to place it at before the first response.
        if recording.responses == 0 {
            return FilesUpdate::status("Nothing is recorded yet to mark");
        }
        match recording.mark(Marker::now(MarkerKind::Note, ""), true) {
            Ok(mark) => FilesUpdate {
                marks: vec![mark],
                ..FilesUpdate::default()
            },
            Err(error) => self.give_up(&error.to_string()),
        }
    }

    /// Change a mark of the recording. Its text goes to the file as soon as
    /// it is there, so that a crash keeps it; what changes after that is put
    /// right when the recording ends.
    pub fn edit_mark(&mut self, edit: MarkEdit) -> FilesUpdate {
        let Some(recording) = &mut self.current else {
            return FilesUpdate::default();
        };
        let (MarkEdit::Text(id, _) | MarkEdit::Remove(id)) = edit;
        let Some(index) = recording.marks.iter().position(|mark| mark.id == id) else {
            return FilesUpdate::default();
        };
        match edit {
            MarkEdit::Remove(_) => {
                recording.marks_changed |= recording.marks.remove(index).written;
            }
            MarkEdit::Text(_, text) => {
                let mark = &mut recording.marks[index];
                recording.marks_changed |= mark.written && mark.captured.marker.text != text;
                mark.captured.marker.text = text;
                if !mark.written {
                    mark.written = true;
                    if let Err(error) = recording.writer.mark_at(mark.captured.time_ms, &mark.captured.marker) {
                        return self.give_up(&error.to_string());
                    }
                }
            }
        }
        FilesUpdate::default()
    }

    /// End a recording that cannot go on, and say why.
    fn give_up(&mut self, reason: &str) -> FilesUpdate {
        self.finish(false, Some(reason))
    }

    /// End the capture being recorded and keep it.
    fn finish(&mut self, stopped: bool, reason: Option<&str>) -> FilesUpdate {
        let Some(Recording {
            writer,
            name,
            responses,
            marks,
            marks_changed,
            ..
        }) = self.current.take()
        else {
            return FilesUpdate::default();
        };
        let kept = writer
            .finish()
            .map_err(|error| error.to_string())
            .and_then(|sink| self.host.keep(&name, sink, responses))
            .map(|kept| {
                if !marks_changed && marks.iter().all(|mark| mark.written) {
                    return kept;
                }
                let marks: Vec<_> = marks.into_iter().map(|mark| mark.captured).collect();
                match self.host.mark_again(&name, &marks) {
                    Ok(()) => kept,
                    Err(error) => format!("{kept}, but not the last changes to its marks: {error}"),
                }
            });
        let recorded = kept.is_ok().then_some(Recorded {
            name: name.clone(),
            stopped,
        });
        let kept = kept.unwrap_or_else(|error| format!("Saving {name} failed: {error}"));
        FilesUpdate {
            recording: Some(false),
            progress: Some(String::new()),
            recorded,
            marks: vec![LiveMark::Ended],
            ..FilesUpdate::status(match reason {
                Some(reason) => format!("Recording stopped: {reason}. {kept}"),
                None => kept,
            })
        }
    }

    /// Ask the session for the meter's list. The session drops such
    /// requests while no meter is connected, so they would never be
    /// answered.
    pub fn list_stored(&mut self, session: &Session, connected: bool) -> FilesUpdate {
        if !matches!(self.stored, Stored::Idle) || self.current.is_some() {
            return FilesUpdate::default();
        }
        if !connected {
            return FilesUpdate::offline_status("Connect the KM003C to load its logs", false);
        }
        if session.request_offline_catalog().is_err() {
            return FilesUpdate::offline_status("The device session has stopped", false);
        }
        self.stored = Stored::Listing;
        FilesUpdate::offline_status("Loading the list…", true)
    }

    pub fn listed(&mut self, catalog: Vec<LogMetadata>) -> FilesUpdate {
        if matches!(self.stored, Stored::Listing) {
            self.stored = Stored::Idle;
        }
        let status = match catalog.len() {
            0 => "The meter has no logs".to_string(),
            1 => "1 log".to_string(),
            count => format!("{count} logs"),
        };
        let rows = catalog.iter().map(offline_row).collect();
        self.catalog = catalog;
        FilesUpdate {
            offline_rows: Some(rows),
            ..FilesUpdate::offline_status(status, false)
        }
    }

    /// Download a recording stored on the meter, to show it on the chart.
    pub fn download(&mut self, index: usize, session: &Session, device: Option<&DeviceState>) -> FilesUpdate {
        if !matches!(self.stored, Stored::Idle) || self.current.is_some() {
            return FilesUpdate::default();
        }
        let Some(device) = device else {
            return FilesUpdate::offline_status("Connect the KM003C to read its logs", false);
        };
        let Some(metadata) = self.catalog.get(index).cloned() else {
            return FilesUpdate::default();
        };
        let name = metadata.filename_lossy().into_owned();
        if session.download_offline_log(metadata).is_err() {
            return FilesUpdate::offline_status("The device session has stopped", false);
        }
        self.stored = Stored::Downloading(TableMetadata::from(device));
        FilesUpdate::offline_status(format!("Downloading {name}…"), true)
    }

    pub fn downloaded(&mut self, log: OfflineLog) -> FilesUpdate {
        let Stored::Downloading(meter) = std::mem::replace(&mut self.stored, Stored::Idle) else {
            return FilesUpdate::default();
        };
        let view = OfflineLogView::new(log);
        let name = view.log.metadata.filename_lossy().into_owned();
        FilesUpdate {
            open_stored: Some((format!("{name} · stored on the meter"), view, meter)),
            ..FilesUpdate::offline_status(format!("Opened {name}"), false)
        }
    }

    /// The session could not list or download.
    pub fn stored_failed(&mut self, error: String) -> FilesUpdate {
        self.stored = Stored::Idle;
        FilesUpdate::offline_status(error, false)
    }

    /// The meter went away: forget its list, and let the recording wait for
    /// it.
    pub fn disconnected(&mut self) -> FilesUpdate {
        let mut update = self.wait_for_meter();
        if !matches!(self.stored, Stored::Idle) {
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
        let mut marks = Vec::new();
        // Nothing to place a marker at before the first response.
        if recording.responses > 0 {
            match recording.mark(Marker::now(MarkerKind::Disconnected, "connection lost"), false) {
                Ok(mark) => marks.push(mark),
                Err(error) => return self.give_up(&error.to_string()),
            }
        }
        FilesUpdate {
            marks,
            ..FilesUpdate::status(format!(
                "The meter went away; the recording waits {} minutes for it",
                self.patience.as_secs() / 60
            ))
        }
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
            return FilesUpdate::status(format!("Recording {}", recording.name));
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

    /// Progress, now and then.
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
        update
    }

    /// Connect again once the meter is back.
    pub fn reconnect(&mut self, session: &Session, rate: SampleRate) {
        self.host.reconnect(session, rate);
    }
}

// A page that closes runs nothing more, so this is for the others.
#[cfg(not(target_arch = "wasm32"))]
impl<H: Host> Drop for Recordings<H> {
    /// The app closes: finish the capture being recorded, whose last seconds
    /// are still in memory.
    fn drop(&mut self) {
        if let Some(status) = self.finish(false, None).status {
            tracing::info!("{status}");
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

/// What a recording says of the meter and of the app that made it.
pub fn metadata(device: &DeviceState, identify: bool) -> CaptureMetadata {
    CaptureMetadata::from_device(device, identify).with_software(concat!("km003c-rs ", env!("CARGO_PKG_VERSION")))
}

/// A name for a recording made now, after the local date and time:
/// `km003c-2026-12-27-150834`.
pub fn name_now() -> String {
    chrono::Local::now().format("km003c-%Y-%m-%d-%H%M%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::Cursor;
    use std::rc::Rc;
    use std::sync::Arc;

    use km003c_lib::SessionEvent;
    use km003c_lib::capture::Capture;
    use km003c_lib::session::{ReplayOptions, SessionCommand};
    use km003c_lib::uom::si::electric_charge::microampere_hour;
    use km003c_lib::uom::si::energy::microwatt_hour;
    use km003c_lib::uom::si::f64::{ElectricCharge, Energy, Time};

    /// Keeps captures in memory.
    #[derive(Default)]
    struct MemoryHost {
        kept: Rc<RefCell<Vec<Vec<u8>>>>,
    }

    impl Host for MemoryHost {
        type Sink = Cursor<Vec<u8>>;

        fn create(&mut self) -> Result<(String, Self::Sink), String> {
            Ok(("run.km003c".to_string(), Cursor::default()))
        }
        fn keep(&mut self, _: &str, sink: Self::Sink, responses: u64) -> Result<String, String> {
            self.kept.borrow_mut().push(sink.into_inner());
            Ok(format!("kept {responses} responses"))
        }
        fn mark_again(&mut self, _: &str, marks: &[CapturedMarker]) -> Result<(), String> {
            let mut kept = self.kept.borrow_mut();
            let last = kept.last_mut().unwrap();
            *last = km003c_lib::capture::replace_markers(last, marks).unwrap();
            Ok(())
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
        let kept = host.kept.clone();
        let mut recordings = Recordings::new(host);

        let update = recordings.start(false, None);
        assert_eq!(update.status.as_deref(), Some("Connect the KM003C before recording"));
        assert_eq!(update.recording, None);

        let update = recordings.start(false, Some(&device));
        assert_eq!(update.recording, Some(true));
        assert_eq!(update.status.as_deref(), Some("Recording run.km003c"));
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
        let capture = Capture::read(&kept.borrow()[0]).unwrap();
        assert!(!capture.truncated && capture.adc_sample_count() > 0);
    }

    #[tokio::test]
    async fn a_recording_goes_on_when_the_meter_is_back() {
        let (device, frames) = meter(30).await;
        let host = MemoryHost::default();
        let kept = host.kept.clone();
        let mut recordings = Recordings::new(host);
        recordings.start(false, Some(&device));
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

        let capture = Capture::read(&kept.borrow()[0]).unwrap();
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

    /// The number of the mark an update placed for the user.
    fn asked(update: &FilesUpdate) -> u64 {
        match update.marks[..] {
            [LiveMark::Added { id, ask: true, .. }] => id,
            ref marks => panic!("{marks:?}"),
        }
    }

    #[tokio::test]
    async fn marks_land_where_they_were_placed_with_what_they_say_in_the_end() {
        let (device, frames) = meter(30).await;
        let host = MemoryHost::default();
        let kept = host.kept.clone();
        let mut recordings = Recordings::new(host);
        assert!(recordings.mark().marks.is_empty(), "nothing records");
        recordings.start(false, Some(&device));
        assert!(recordings.mark().status.unwrap().contains("Nothing is recorded yet"));
        let record = |recordings: &mut Recordings<MemoryHost>, frames: &[(Bytes, SampleRate)]| {
            for (frame, rate) in frames {
                recordings.record(frame, *rate);
            }
        };
        record(&mut recordings, &frames[..10]);
        let first = asked(&recordings.mark());
        // The recording goes on while the user types.
        record(&mut recordings, &frames[10..20]);
        recordings.disconnected();
        recordings.connected(&device);
        recordings.edit_mark(MarkEdit::Text(first, "phone plugged in".into()));
        record(&mut recordings, &frames[20..]);
        let mistaken = asked(&recordings.mark());
        recordings.edit_mark(MarkEdit::Text(mistaken, "oops".into()));
        // One is still without its text when it stops.
        asked(&recordings.mark());
        assert_eq!(recordings.stop().marks, [LiveMark::Ended]);
        let marks = |index: usize| {
            let capture = Capture::read(&kept.borrow()[index]).unwrap();
            assert!(!capture.truncated);
            capture
                .markers
                .into_iter()
                .map(|marker| (marker.time_ms, marker.marker.text))
                .collect::<Vec<_>>()
        };
        let told = marks(0);
        assert_eq!(told[0].1, "phone plugged in");
        assert!(told[0].0 < told[1].0, "where it was placed, not where it was told");
        let texts: Vec<_> = told[1..].iter().map(|(_, text)| text.as_str()).collect();
        assert_eq!(texts[0], "connection lost");
        assert!(texts[1].starts_with("back after"));
        assert_eq!(texts[2..], ["oops", ""]);

        // Changed and removed after the file had them.
        recordings.start(false, Some(&device));
        record(&mut recordings, &frames);
        let [named, removed] = [0, 1].map(|_| {
            let id = asked(&recordings.mark());
            recordings.edit_mark(MarkEdit::Text(id, "first thought".into()));
            id
        });
        recordings.edit_mark(MarkEdit::Text(named, "second thought".into()));
        recordings.edit_mark(MarkEdit::Remove(removed));
        recordings.edit_mark(MarkEdit::Remove(99));
        recordings.stop();
        let texts: Vec<_> = marks(1).into_iter().map(|(_, text)| text).collect();
        assert_eq!(texts, ["second thought"]);
    }

    #[tokio::test]
    async fn a_recording_ends_with_another_meter_or_none() {
        let (device, frames) = meter(5).await;
        let host = MemoryHost::default();
        let kept = host.kept.clone();
        let mut recordings = Recordings::new(host);
        recordings.start(false, Some(&device));
        // Before its first response there is nothing to mark.
        recordings.disconnected();
        assert_eq!(
            recordings.connected(&device).status.as_deref(),
            Some("Recording run.km003c")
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

        recordings.start(false, Some(&other));
        assert!(recordings.poll().recording.is_none());
        recordings.disconnected();
        assert!(recordings.poll().recording.is_none(), "still waiting");
        recordings.patience = Duration::ZERO;
        let update = recordings.poll();
        assert_eq!(update.recording, Some(false));
        assert_eq!(update.elapsed_seconds, None);
        assert!(update.status.unwrap().contains("did not come back"));
        assert_eq!(kept.borrow().len(), 2);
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
        let update = recordings.start(false, Some(&device));
        assert_eq!(update.recording, None);
        assert!(update.status.unwrap().starts_with("Wait for"));

        let update = recordings.disconnected();
        assert_eq!(update.offline_busy, Some(false));
        assert_eq!(update.offline_status.as_deref(), Some("The meter disconnected"));
        assert_eq!(recordings.start(false, Some(&device)).recording, Some(true));
    }

    #[tokio::test]
    async fn a_stored_recording_opens_with_the_meter_it_came_from() {
        let (session, _commands) = Session::detached();
        let (device, _) = meter(1).await;
        let mut recordings = Recordings::new(MemoryHost::default());
        let (metadata, log) = stored();
        recordings.listed(vec![metadata]);

        let update = recordings.download(0, &session, Some(&device));
        assert_eq!(update.offline_status.as_deref(), Some("Downloading A01.d…"));
        let update = recordings.downloaded(log.clone());
        assert_eq!(update.offline_busy, Some(false));
        let (name, view, meter) = update.open_stored.unwrap();
        assert_eq!(name, "A01.d · stored on the meter");
        assert_eq!((view.samples.len(), meter.model.as_str()), (1, "KM003C"));
        // An answer to a download given up is not shown.
        recordings.listed(vec![view.log.metadata.clone()]);
        recordings.download(0, &session, Some(&device));
        recordings.disconnected();
        assert!(recordings.downloaded(log).open_stored.is_none());
    }
}
