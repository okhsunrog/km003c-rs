//! The Files tab: live recording, the captures in the recordings folder,
//! recovery of interrupted recordings, and export of the recordings stored on
//! the meter.

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use km003c_lib::SampleRate;
use km003c_lib::bytes::Bytes;
use km003c_lib::capture::{CAPTURE_EXTENSION, Capture, CaptureMetadata, CaptureWriter};

use km003c_lib::uom::si::electric_charge::milliampere_hour;
use km003c_lib::uom::si::energy::milliwatt_hour;
use km003c_lib::uom::si::time::second;
use km003c_lib::{
    DeviceState, LogMetadata, MeasurementSample, OfflineExport, OfflineExportEvent, OfflineLog, OfflineRecordingView,
    Recorder, RecordingEvent, RecordingFormat, RecordingMetadata, RecoveryOutcome, Session,
};

use crate::OfflineRow;

/// Where the app keeps its files.
#[derive(Debug, Clone)]
pub struct Dirs {
    pub preferences: PathBuf,
    /// Journals of running captures; see [`km003c_lib::Recorder`].
    pub journal: PathBuf,
    /// Recordings and exports.
    pub recordings: PathBuf,
}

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
}

/// A capture being recorded from the session's responses.
struct CaptureRecording {
    writer: CaptureWriter<BufWriter<File>>,
    path: PathBuf,
    responses: u64,
    started: Instant,
}

impl CaptureRecording {
    fn finish(self) -> String {
        let name = display_name(&self.path);
        let finished = self
            .writer
            .finish()
            .map_err(|error| error.to_string())
            .and_then(|sink| sink.into_inner().map_err(|error| error.into_error().to_string()))
            .and_then(|file| file.sync_all().map_err(|error| error.to_string()));
        match finished {
            Ok(()) => format!("Saved {} responses to {name}", self.responses),
            Err(error) => format!("Saving {name} failed: {error}"),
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
}

pub struct Files {
    dirs: Arc<Dirs>,
    recorder: Option<Recorder>,
    capture: Option<CaptureRecording>,
    catalog: Vec<LogMetadata>,
    export: Option<OfflineExport>,
    /// What the download in progress is for: a file in this format, or the
    /// chart when `None`.
    export_format: Option<RecordingFormat>,
    offline_busy: bool,
}

impl Files {
    pub fn new(dirs: Arc<Dirs>) -> Self {
        Self {
            dirs,
            recorder: None,
            capture: None,
            catalog: Vec::new(),
            export: None,
            export_format: None,
            offline_busy: false,
        }
    }

    fn recording(&self) -> bool {
        self.recorder.is_some() || self.capture.is_some()
    }

    /// Start recording; a capture includes the meter's serial number and
    /// UUID when `identify` is set.
    pub fn start_recording(
        &mut self,
        record_as: RecordAs,
        identify: bool,
        device: Option<&DeviceState>,
        origin: Option<MeasurementSample>,
    ) -> FilesUpdate {
        let Some(device) = device else {
            return FilesUpdate::status("Connect the KM003C before recording");
        };
        if self.recording() {
            return FilesUpdate::default();
        }
        if self.offline_busy {
            return FilesUpdate::status("Wait for the meter's recording to finish downloading");
        }
        if let Err(error) = std::fs::create_dir_all(&self.dirs.recordings) {
            return FilesUpdate::status(format!("Cannot create {}: {error}", self.dirs.recordings.display()));
        }
        let format = match record_as {
            RecordAs::Capture => return self.start_capture(device, identify),
            RecordAs::Table(format) => format,
        };
        let path = self.dirs.recordings.join(file_name("km003c-live", format));
        match Recorder::start(
            path,
            format,
            RecordingMetadata::from(device),
            origin,
            &self.dirs.journal,
        ) {
            Ok(recorder) => {
                let status = format!("Recording to {}", display_name(recorder.path()));
                self.recorder = Some(recorder);
                FilesUpdate {
                    recording: Some(true),
                    progress: Some("0 samples".to_string()),
                    status: Some(status),
                    ..FilesUpdate::default()
                }
            }
            Err(error) => FilesUpdate::status(format!("Could not start recording: {error}")),
        }
    }

    fn start_capture(&mut self, device: &DeviceState, identify: bool) -> FilesUpdate {
        let path = self.dirs.recordings.join(capture_file_name("km003c-live"));
        let started = File::create(&path).map_err(|error| error.to_string()).and_then(|file| {
            CaptureWriter::new(
                BufWriter::new(file),
                &CaptureMetadata::from_device(device, identify),
                false,
            )
            .map_err(|error| error.to_string())
        });
        match started {
            Ok(writer) => {
                let status = format!("Recording to {}", display_name(&path));
                self.capture = Some(CaptureRecording {
                    writer,
                    path,
                    responses: 0,
                    started: Instant::now(),
                });
                FilesUpdate {
                    recording: Some(true),
                    progress: Some("0 responses".to_string()),
                    status: Some(status),
                    ..FilesUpdate::default()
                }
            }
            Err(error) => FilesUpdate::status(format!("Could not start recording: {error}")),
        }
    }

    /// Write a response of the meter to the capture being recorded.
    pub fn record_frame(&mut self, frame: &Bytes, rate: SampleRate) -> FilesUpdate {
        let Some(capture) = &mut self.capture else {
            return FilesUpdate::default();
        };
        match capture.writer.record(frame, rate) {
            Ok(()) => {
                capture.responses += 1;
                FilesUpdate::default()
            }
            Err(error) => {
                let saved = self.capture.take().map(CaptureRecording::finish).unwrap_or_default();
                FilesUpdate {
                    recording: Some(false),
                    progress: Some(String::new()),
                    status: Some(format!("Recording stopped: {error}. {saved}")),
                    ..FilesUpdate::default()
                }
            }
        }
    }

    pub fn stop_recording(&mut self) -> FilesUpdate {
        if let Some(capture) = self.capture.take() {
            return FilesUpdate {
                recording: Some(false),
                progress: Some(String::new()),
                status: Some(capture.finish()),
                ..FilesUpdate::default()
            };
        }
        let Some(recorder) = &mut self.recorder else {
            return FilesUpdate::default();
        };
        recorder.request_finish();
        FilesUpdate {
            recording: Some(false),
            status: Some(format!("Writing {}…", display_name(recorder.path()))),
            ..FilesUpdate::default()
        }
    }

    pub fn push(&mut self, samples: &[MeasurementSample]) -> FilesUpdate {
        let Some(recorder) = &mut self.recorder else {
            return FilesUpdate::default();
        };
        match recorder.push(samples) {
            Ok(()) => FilesUpdate::default(),
            Err(error) => {
                recorder.request_finish();
                FilesUpdate {
                    recording: Some(false),
                    status: Some(error.to_string()),
                    ..FilesUpdate::default()
                }
            }
        }
    }

    /// Ask the session for the catalog. The session drops offline requests
    /// while no meter is connected, so they would never be answered.
    pub fn request_catalog(&mut self, session: &Session, connected: bool) -> FilesUpdate {
        if self.offline_busy || self.recording() {
            return FilesUpdate::default();
        }
        if !connected {
            return FilesUpdate::offline_status("Connect the KM003C to load its recordings", false);
        }
        self.offline_busy = true;
        if session.request_offline_catalog().is_err() {
            self.offline_busy = false;
            return FilesUpdate::offline_status("The device session has stopped", false);
        }
        FilesUpdate::offline_status("Loading the catalog…", true)
    }

    pub fn catalog(&mut self, catalog: Vec<LogMetadata>) -> FilesUpdate {
        self.offline_busy = false;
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

    /// Download a catalog entry; [`Self::downloaded`] then writes it to a
    /// file in `format`, or shows it on the chart without one.
    pub fn download(
        &mut self,
        index: usize,
        format: Option<RecordingFormat>,
        session: &Session,
        connected: bool,
    ) -> FilesUpdate {
        if self.offline_busy || self.recording() {
            return FilesUpdate::default();
        }
        if !connected {
            return FilesUpdate::offline_status("Connect the KM003C to read its recordings", false);
        }
        let Some(metadata) = self.catalog.get(index).cloned() else {
            return FilesUpdate::default();
        };
        let name = metadata.filename_lossy().into_owned();
        self.offline_busy = true;
        self.export_format = format;
        if session.download_offline_log(metadata).is_err() {
            self.offline_busy = false;
            return FilesUpdate::offline_status("The device session has stopped", false);
        }
        FilesUpdate::offline_status(format!("Downloading {name}…"), true)
    }

    pub fn downloaded(&mut self, log: OfflineLog, device: Option<&DeviceState>) -> FilesUpdate {
        let Some(device) = device else {
            self.offline_busy = false;
            return FilesUpdate::offline_status("The meter disconnected during the download", false);
        };
        let Some(format) = self.export_format else {
            self.offline_busy = false;
            let view = OfflineRecordingView::new(log);
            let name = view.log.metadata.filename_lossy().into_owned();
            return FilesUpdate {
                open_stored: Some((format!("{name} · stored on the meter"), view)),
                ..FilesUpdate::offline_status(format!("Opened {name}"), false)
            };
        };
        let view = Arc::new(OfflineRecordingView::new(log));
        let stem = view.log.metadata.export_stem();
        if let Err(error) = std::fs::create_dir_all(&self.dirs.recordings) {
            self.offline_busy = false;
            return FilesUpdate::offline_status(
                format!("Cannot create {}: {error}", self.dirs.recordings.display()),
                false,
            );
        }
        let path = self.dirs.recordings.join(file_name(&stem, format));
        match OfflineExport::start(path, format, RecordingMetadata::from(device), view) {
            Ok(export) => {
                let status = format!("Writing {}…", display_name(export.path()));
                self.export = Some(export);
                FilesUpdate::offline_status(status, true)
            }
            Err(error) => {
                self.offline_busy = false;
                FilesUpdate::offline_status(format!("Could not export: {error}"), false)
            }
        }
    }

    pub fn offline_failed(&mut self, error: String) -> FilesUpdate {
        self.offline_busy = false;
        FilesUpdate::offline_status(error, false)
    }

    /// The meter went away: stop recording and forget its catalog.
    pub fn device_disconnected(&mut self) -> FilesUpdate {
        let mut update = self.stop_recording();
        if self.offline_busy && self.export.is_none() {
            self.offline_busy = false;
            update.offline_busy = Some(false);
            update.offline_status = Some("The meter disconnected".to_string());
        }
        self.catalog.clear();
        update.offline_rows = Some(Vec::new());
        update
    }

    /// Report progress and finished files.
    pub fn poll(&mut self) -> FilesUpdate {
        let mut update = FilesUpdate::default();
        if let Some(capture) = &self.capture {
            let elapsed = capture.started.elapsed();
            update.elapsed_seconds = Some(elapsed.as_secs().min(i32::MAX as u64) as i32);
            update.progress = Some(format!(
                "{} responses · {:.1} s",
                capture.responses,
                elapsed.as_secs_f64()
            ));
        }
        if let Some(recorder) = &mut self.recorder {
            match recorder.poll_event() {
                None => {
                    if !recorder.is_finishing() {
                        let summary = recorder.summary();
                        update.elapsed_seconds = Some((summary.elapsed_us / 1_000_000).min(i32::MAX as u64) as i32);
                        update.progress = Some(format!(
                            "{} samples · {:.1} s · {:.3}% complete",
                            summary.rows,
                            summary.elapsed_us as f64 / 1e6,
                            summary.completeness_percent()
                        ));
                    }
                }
                Some(event) => {
                    self.recorder = None;
                    update.recording = Some(false);
                    update.progress = Some(String::new());
                    update.status = Some(match event {
                        RecordingEvent::Finished(summary) => format!(
                            "Saved {} samples to {} ({:.3}% complete)",
                            summary.rows,
                            display_name(&summary.path),
                            summary.completeness_percent()
                        ),
                        RecordingEvent::Interrupted(summary, reason) => format!(
                            "{reason}; saved {} samples to {}",
                            summary.rows,
                            display_name(&summary.path)
                        ),
                        RecordingEvent::Failed {
                            error,
                            journal: Some(_),
                        } => format!("{error}; the samples are kept and recovered on the next start"),
                        RecordingEvent::Failed { error, journal: None } => error.to_string(),
                        event => format!("Recording ended: {event:?}"),
                    });
                }
            }
        }
        if let Some(event) = self.export.as_mut().and_then(OfflineExport::poll_event) {
            self.export = None;
            self.offline_busy = false;
            update.offline_busy = Some(false);
            update.offline_status = Some(match event {
                OfflineExportEvent::Finished { path, rows } => {
                    format!("Saved {rows} samples to {}", display_name(&path))
                }
                OfflineExportEvent::Failed(error) => format!("Could not export: {error}"),
                event => format!("Export ended: {event:?}"),
            });
        }
        update
    }
}

/// One line about the journals an earlier run left behind.
pub fn recovery_message(outcomes: &[RecoveryOutcome]) -> Option<String> {
    let recovered = outcomes
        .iter()
        .filter_map(|outcome| outcome.result.as_ref().ok())
        .map(|summary| format!("{} ({} samples)", display_name(&summary.path), summary.rows))
        .collect::<Vec<_>>();
    let failed = outcomes.iter().filter(|outcome| outcome.result.is_err()).count();
    let mut parts = Vec::new();
    if !recovered.is_empty() {
        parts.push(format!("Recovered an interrupted recording: {}", recovered.join(", ")));
    }
    if failed > 0 {
        parts.push(format!("{failed} interrupted recording(s) could not be recovered"));
    }
    (!parts.is_empty()).then(|| parts.join(". "))
}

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

fn file_name(stem: &str, format: RecordingFormat) -> String {
    format!("{stem}-{}.{}", unix_seconds(), format.extension())
}

/// A new capture's file name, unique to the second.
pub fn capture_file_name(stem: &str) -> String {
    format!("{stem}-{}.{CAPTURE_EXTENSION}", unix_seconds())
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// Write `capture` to a new file at `path`.
pub fn write_capture(path: &Path, capture: &Capture) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    }
    let file = File::create(path).map_err(|error| error.to_string())?;
    let mut writer =
        CaptureWriter::new(BufWriter::new(file), &capture.metadata, false).map_err(|error| error.to_string())?;
    writer.write_capture(capture).map_err(|error| error.to_string())?;
    writer
        .finish()
        .map_err(|error| error.to_string())?
        .into_inner()
        .map_err(|error| error.into_error().to_string())?
        .sync_all()
        .map_err(|error| error.to_string())
}

/// A capture in the recordings folder.
pub struct CaptureFile {
    pub path: PathBuf,
    pub row: OfflineRow,
}

/// The captures in `dir`, newest first.
pub fn captures(dir: &Path) -> Vec<CaptureFile> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries
        .flatten()
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == CAPTURE_EXTENSION))
        .filter_map(|entry| {
            let metadata = entry.metadata().ok()?;
            Some((metadata.modified().unwrap_or(UNIX_EPOCH), metadata.len(), entry.path()))
        })
        .collect();
    files.sort_by_key(|file| std::cmp::Reverse(file.0));
    files
        .into_iter()
        .map(|(modified, size, path)| {
            let ago = SystemTime::now().duration_since(modified).unwrap_or_default().as_secs();
            let age = match ago {
                0..60 => "just now".to_string(),
                60..3600 => format!("{} min ago", ago / 60),
                3600..86_400 => format!("{} h ago", ago / 3600),
                _ => format!("{} days ago", ago / 86_400),
            };
            CaptureFile {
                row: OfflineRow {
                    name: display_name(&path).into(),
                    detail: format!("{:.1} KB · {age}", size as f64 / 1024.).into(),
                },
                path,
            }
        })
        .collect()
}

fn display_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_catalog_needs_a_connected_meter() {
        let (session, mut commands) = Session::detached();
        let mut files = Files::new(Arc::new(Dirs {
            preferences: PathBuf::new(),
            journal: PathBuf::new(),
            recordings: PathBuf::new(),
        }));

        let update = files.request_catalog(&session, false);

        assert_eq!(update.offline_busy, Some(false));
        assert!(commands.try_recv().is_err(), "nothing would answer the request");
        assert_eq!(files.request_catalog(&session, true).offline_busy, Some(true));
        assert!(commands.try_recv().is_ok());
    }

    #[test]
    fn saved_captures_are_listed_newest_first() {
        let dir = std::env::temp_dir().join(format!("km003c-slint-captures-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let capture = Capture::read(include_bytes!("../../km003c-egui/tests/fixtures/negotiation.km003c")).unwrap();
        write_capture(&dir.join("older.km003c"), &capture).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        write_capture(&dir.join("newer.km003c"), &capture).unwrap();
        std::fs::write(dir.join("notes.txt"), "not a capture").unwrap();

        let listed = captures(&dir);

        let names: Vec<_> = listed.iter().map(|file| file.row.name.to_string()).collect();
        assert_eq!(names, ["newer.km003c", "older.km003c"]);
        assert!(listed[0].row.detail.ends_with("just now"));
        assert_eq!(
            Capture::read(&std::fs::read(&listed[0].path).unwrap())
                .unwrap()
                .adc_sample_count(),
            capture.adc_sample_count()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn recording_needs_a_connected_meter() {
        let dir = std::env::temp_dir().join(format!("km003c-slint-files-{}", std::process::id()));
        let mut files = Files::new(Arc::new(Dirs {
            preferences: dir.join("preferences.json"),
            journal: dir.join("journal"),
            recordings: dir.join("recordings"),
        }));

        let update = files.start_recording(RecordAs::Table(RecordingFormat::Parquet), false, None, None);

        assert!(files.recorder.is_none());
        assert_eq!(update.recording, None);
        assert_eq!(update.status.as_deref(), Some("Connect the KM003C before recording"));
    }
}
