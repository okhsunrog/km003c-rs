//! The Files tab: live recording, the captures in the recordings folder,
//! recovery of interrupted recordings, and export of the recordings stored on
//! the meter.

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::JoinHandle;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use km003c_lib::SampleRate;
use km003c_lib::bytes::Bytes;
use km003c_lib::capture::{CAPTURE_EXTENSION, Capture, CaptureMetadata, CaptureWriter};

use km003c_lib::export::{CaptureExport, pd_table_path, recording_metadata};
use km003c_lib::{
    DeviceState, LogMetadata, OfflineExport, OfflineExportEvent, OfflineLog, OfflineRecordingView, RecordingFormat,
    RecordingMetadata, RecoveryOutcome, Session, write_atomically, write_measurement_recording,
};
use tracing::{info, warn};

use crate::OfflineRow;
use crate::live::{FilesUpdate, RecordAs, offline_row, open_on_chart};

/// Where the app keeps its files.
#[derive(Debug, Clone)]
pub struct Dirs {
    pub preferences: PathBuf,
    /// Journals of running captures; see [`km003c_lib::Recorder`].
    pub journal: PathBuf,
    /// Recordings and exports.
    pub recordings: PathBuf,
}

/// A capture being recorded from the session's responses; for a table
/// recording, exported to the table when it stops.
struct CaptureRecording {
    writer: CaptureWriter<BufWriter<File>>,
    path: PathBuf,
    responses: u64,
    started: Instant,
    table: Option<RecordingFormat>,
}

impl CaptureRecording {
    /// Close the file; whether it was saved, and what to say.
    fn finish(self) -> (bool, String) {
        let name = display_name(&self.path);
        let finished = self
            .writer
            .finish()
            .map_err(|error| error.to_string())
            .and_then(|sink| sink.into_inner().map_err(|error| error.into_error().to_string()))
            .and_then(|file| file.sync_all().map_err(|error| error.to_string()));
        match finished {
            Ok(()) => (true, format!("Saved {} responses to {name}", self.responses)),
            Err(error) => (false, format!("Saving {name} failed: {error}")),
        }
    }
}

/// A table being written from a capture just recorded, on its own thread.
struct TableExport {
    result: Receiver<String>,
    thread: JoinHandle<()>,
}

/// Export the measurements of the capture at `capture`, and its PD messages
/// in a table beside them, to `table`; what to say when done.
fn export_table(capture: &Path, table: &Path, format: RecordingFormat) -> String {
    let name = display_name(table);
    let exported = (|| -> Result<String, String> {
        let bytes = std::fs::read(capture).map_err(|error| error.to_string())?;
        let capture = Capture::read(&bytes).map_err(|error| error.to_string())?;
        let samples = capture.measurements();
        write_measurement_recording(table, format, &recording_metadata(&capture.metadata), "live", &samples)
            .map_err(|error| error.to_string())?;
        let export = CaptureExport::new(&capture).map_err(|error| error.to_string())?;
        let pd = if export.has_pd() {
            let pd_table = pd_table_path(table);
            write_atomically(&pd_table, |partial| {
                export.write_pd_table(File::create(partial)?, format)?;
                Ok(())
            })
            .map_err(|error| error.to_string())?;
            format!(" and its PD messages to {}", display_name(&pd_table))
        } else {
            String::new()
        };
        Ok(format!("Saved {} samples to {name}{pd}", samples.len()))
    })();
    exported.unwrap_or_else(|error| format!("Could not write {name}: {error}; the capture is kept"))
}

pub struct Files {
    dirs: Arc<Dirs>,
    capture: Option<CaptureRecording>,
    /// Tables still being written: a recording may start and stop again
    /// before the table of the last one is done.
    table_exports: Vec<TableExport>,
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
            capture: None,
            table_exports: Vec::new(),
            catalog: Vec::new(),
            export: None,
            export_format: None,
            offline_busy: false,
        }
    }

    fn recording(&self) -> bool {
        self.capture.is_some()
    }

    /// Start recording; a capture includes the meter's serial number and
    /// UUID when `identify` is set.
    pub fn start_recording(
        &mut self,
        record_as: RecordAs,
        identify: bool,
        device: Option<&DeviceState>,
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
        // A table is recorded as a capture and exported when it stops: the
        // capture is what survives a crash, and the table gets the PD
        // messages too.
        let table = match record_as {
            RecordAs::Capture => None,
            RecordAs::Table(format) => Some(format),
        };
        self.start_capture(device, identify, table)
    }

    fn start_capture(&mut self, device: &DeviceState, identify: bool, table: Option<RecordingFormat>) -> FilesUpdate {
        let started = create_capture_file(&self.dirs.recordings, "km003c-live").and_then(|(path, file)| {
            CaptureWriter::new(
                BufWriter::new(file),
                &CaptureMetadata::from_device(device, identify),
                false,
            )
            .map(|writer| (path, writer))
            .map_err(|error| error.to_string())
        });
        match started {
            Ok((path, writer)) => {
                let status = match table {
                    None => format!("Recording to {}", display_name(&path)),
                    Some(format) => format!(
                        "Recording to {}; {} follows when it stops",
                        display_name(&path),
                        display_name(&path.with_extension(format.extension()))
                    ),
                };
                self.capture = Some(CaptureRecording {
                    writer,
                    path,
                    responses: 0,
                    started: Instant::now(),
                    table,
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
                let saved = self.finish_capture().unwrap_or_default();
                FilesUpdate {
                    recording: Some(false),
                    progress: Some(String::new()),
                    status: Some(format!("Recording stopped: {error}. {saved}")),
                    ..FilesUpdate::default()
                }
            }
        }
    }

    /// Close the capture being recorded and, for a table recording, start
    /// writing the table; what to say.
    fn finish_capture(&mut self) -> Option<String> {
        let capture = self.capture.take()?;
        let (path, table) = (capture.path.clone(), capture.table);
        let (saved, status) = capture.finish();
        let Some(format) = table.filter(|_| saved) else {
            return Some(status);
        };
        let output = path.with_extension(format.extension());
        let (sender, result) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("km003c-table-export".to_string())
            .spawn(move || {
                let _ = sender.send(export_table(&path, &output, format));
            });
        Some(match spawned {
            Ok(thread) => {
                self.table_exports.push(TableExport { result, thread });
                format!("{status}; writing the table…")
            }
            Err(error) => format!("{status}; could not write the table: {error}"),
        })
    }

    pub fn stop_recording(&mut self) -> FilesUpdate {
        match self.finish_capture() {
            Some(status) => FilesUpdate {
                recording: Some(false),
                progress: Some(String::new()),
                status: Some(status),
                ..FilesUpdate::default()
            },
            None => FilesUpdate::default(),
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
            return open_on_chart(log);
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
        self.table_exports.retain(|export| match export.result.try_recv() {
            Ok(status) => {
                update.status = Some(status);
                false
            }
            Err(TryRecvError::Empty) => true,
            Err(TryRecvError::Disconnected) => {
                update.status = Some("The table could not be written; the capture is kept".to_string());
                false
            }
        });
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

impl Drop for Files {
    /// The app closes: finish the capture being recorded, whose last seconds
    /// are still in memory, and wait for the tables being written.
    fn drop(&mut self) {
        if let Some(status) = self.finish_capture() {
            info!("{status}");
        }
        for export in self.table_exports.drain(..) {
            if export.thread.join().is_err() {
                warn!("The table could not be written; the capture is kept");
            } else if let Ok(status) = export.result.try_recv() {
                info!("{status}");
            }
        }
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

fn file_name(stem: &str, format: RecordingFormat) -> String {
    format!("{stem}-{}.{}", unix_seconds(), format.extension())
}

/// A name to offer in the save dialog, unique to the second.
#[cfg(not(target_os = "android"))]
pub fn capture_file_name(stem: &str) -> String {
    format!("{stem}-{}.{CAPTURE_EXTENSION}", unix_seconds())
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

/// A new capture file in `dir`, named after `stem` and the time. A second
/// file within the same second gets a numbered name rather than replacing
/// the first.
pub fn create_capture_file(dir: &Path, stem: &str) -> Result<(PathBuf, File), String> {
    std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    let seconds = unix_seconds();
    for n in 1..1000 {
        let name = if n == 1 {
            format!("{stem}-{seconds}.{CAPTURE_EXTENSION}")
        } else {
            format!("{stem}-{seconds}-{n}.{CAPTURE_EXTENSION}")
        };
        let path = dir.join(name);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Err(format!("too many captures named {stem}-{seconds}"))
}

/// Write `capture` to the file the user chose, replacing it: the save
/// dialog asked before.
#[cfg_attr(target_os = "android", allow(dead_code))]
pub fn write_capture(path: &Path, capture: &Capture) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    }
    write_capture_file(File::create(path).map_err(|error| error.to_string())?, capture)
}

/// Write `capture` to an open file and flush it to disk.
pub fn write_capture_file(file: File, capture: &Capture) -> Result<(), String> {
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
        let dir = std::env::temp_dir().join(format!("km003c-slint-listing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let capture = Capture::read(include_bytes!("../tests/fixtures/negotiation.km003c")).unwrap();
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
    fn a_table_recording_exports_its_capture_beside_it() {
        let dir = std::env::temp_dir().join(format!("km003c-slint-table-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let capture = dir.join("km003c-live-1.km003c");
        std::fs::copy(
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/negotiation.km003c"),
            &capture,
        )
        .unwrap();

        let status = export_table(&capture, &capture.with_extension("parquet"), RecordingFormat::Parquet);

        assert!(status.starts_with("Saved "), "{status}");
        assert!(status.contains("km003c-live-1.pd.parquet"), "{status}");
        let table = km003c_lib::read_recording(&dir.join("km003c-live-1.parquet")).unwrap();
        assert_eq!(
            table.columns.len(),
            Capture::read(&std::fs::read(&capture).unwrap())
                .unwrap()
                .measurements()
                .len()
        );
        assert!(capture.exists(), "the capture is kept");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Closing the app drops its files: what was recorded until then is
    /// saved, the open block of the capture and the table included.
    #[tokio::test]
    async fn closing_the_app_finishes_the_recording_and_its_table() {
        use km003c_lib::SessionEvent;
        use km003c_lib::session::ReplayOptions;

        let directory = std::env::temp_dir().join(format!("km003c-slint-closing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let mut files = Files::new(Arc::new(Dirs {
            preferences: PathBuf::new(),
            journal: PathBuf::new(),
            recordings: directory.clone(),
        }));
        let (session, mut events) = Session::replay(
            Capture::read(include_bytes!("../tests/fixtures/negotiation.km003c")).unwrap(),
            ReplayOptions {
                speed: 1000.0,
                looped: false,
            },
        );
        session.set_frame_forwarding(true).unwrap();
        let mut frames = 0;
        while let Some(event) = events.recv().await {
            match event {
                SessionEvent::Connected(device) => {
                    let update = files.start_recording(RecordAs::Table(RecordingFormat::Csv), false, Some(&device));
                    assert_eq!(update.recording, Some(true), "{:?}", update.status);
                }
                SessionEvent::Frame { frame, rate } => {
                    files.record_frame(&frame, rate);
                    frames += 1;
                }
                SessionEvent::Disconnected { .. } => break,
                _ => {}
            }
            // Less than a block of ten seconds: nothing is on disk yet.
            if frames == 100 {
                break;
            }
        }
        assert_eq!(frames, 100);

        drop(files);

        let path = captures(&directory).pop().unwrap().path;
        let capture = Capture::read(&std::fs::read(&path).unwrap()).unwrap();
        assert!(!capture.truncated);
        assert!(capture.adc_sample_count() > 1000, "{}", capture.adc_sample_count());
        let table = km003c_lib::read_recording(&path.with_extension("csv")).unwrap();
        assert_eq!(table.columns.len(), capture.measurements().len());
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recording_needs_a_connected_meter() {
        let dir = std::env::temp_dir().join(format!("km003c-slint-files-{}", std::process::id()));
        let mut files = Files::new(Arc::new(Dirs {
            preferences: dir.join("preferences.json"),
            journal: dir.join("journal"),
            recordings: dir.join("recordings"),
        }));

        let update = files.start_recording(RecordAs::Table(RecordingFormat::Parquet), false, None);

        assert!(files.capture.is_none());
        assert_eq!(update.recording, None);
        assert_eq!(update.status.as_deref(), Some("Connect the KM003C before recording"));
    }

    #[test]
    fn captures_within_one_second_get_their_own_files() {
        let dir = std::env::temp_dir().join(format!("km003c-slint-captures-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (first, _) = create_capture_file(&dir, "km003c-part").unwrap();
        let (second, _) = create_capture_file(&dir, "km003c-part").unwrap();
        assert_ne!(first, second);
        assert!(first.exists() && second.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
