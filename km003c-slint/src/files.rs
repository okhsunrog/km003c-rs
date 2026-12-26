//! Recordings as files, on the desktop and Android: captures in the
//! recordings folder with their tables beside them, and the list of that
//! folder.

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{SystemTime, UNIX_EPOCH};

use km003c_lib::capture::{CAPTURE_EXTENSION, Capture, CaptureWriter};
use km003c_lib::export::{CaptureExport, pd_table_path, recording_metadata};
use km003c_lib::{RecordingFormat, SampleRate, Session, write_atomically, write_measurement_recording};

use crate::OfflineRow;
use crate::native::{RECONNECT_DELAY, USB_RESET};
use crate::recordings::{Host, Recorded, Saved, unix_seconds};

/// Where the app keeps its files.
#[derive(Debug, Clone)]
pub struct Dirs {
    pub preferences: PathBuf,
    /// Recordings and exports.
    pub recordings: PathBuf,
}

/// Recordings as files in a folder, and a meter found again by discovery.
pub struct FileHost {
    pub folder: PathBuf,
}

impl Host for FileHost {
    type Sink = BufWriter<File>;

    fn create(&mut self) -> Result<(String, Self::Sink), String> {
        create_capture_file(&self.folder, "km003c-live")
            .map(|(path, file)| (display_name(&path), BufWriter::new(file)))
            .map_err(|error| format!("{}: {error}", self.folder.display()))
    }

    fn describe(&self, name: &str, table: Option<RecordingFormat>) -> String {
        match table {
            None => format!("Recording to {name}"),
            Some(format) => format!(
                "Recording to {name}; {} follows when it stops",
                display_name(&Path::new(name).with_extension(format.extension()))
            ),
        }
    }

    fn save(&mut self, recorded: Recorded<Self::Sink>) -> Saved {
        let Recorded {
            name,
            sink,
            responses,
            table,
        } = recorded;
        let written = sink
            .into_inner()
            .map_err(std::io::IntoInnerError::into_error)
            .and_then(|file| file.sync_all());
        if let Err(error) = written {
            return Saved {
                status: format!("Saving {name} failed: {error}"),
                rest: None,
            };
        }
        let status = self.written(&format!("{responses} responses"), &name);
        let Some(format) = table else {
            return Saved { status, rest: None };
        };
        let capture = self.folder.join(name);
        let output = capture.with_extension(format.extension());
        let (sender, rest) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("km003c-table-export".to_string())
            .spawn(move || {
                let _ = sender.send(export_table(&capture, &output, format));
            });
        match spawned {
            Ok(_) => Saved {
                status: format!("{status}; writing the table…"),
                rest: Some(rest),
            },
            Err(error) => Saved {
                status: format!("{status}; could not write the table: {error}"),
                rest: None,
            },
        }
    }

    fn export_path(&mut self, name: &str) -> Result<PathBuf, String> {
        std::fs::create_dir_all(&self.folder)
            .map_err(|error| format!("cannot create {}: {error}", self.folder.display()))?;
        Ok(self.folder.join(name))
    }

    fn written(&self, what: &str, name: &str) -> String {
        format!("Saved {what} to {name}")
    }

    fn reconnect(&mut self, session: &Session, rate: SampleRate) {
        let session = session.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RECONNECT_DELAY).await;
            let _ = session.connect(rate, USB_RESET);
        });
    }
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

/// A name to offer in the save dialog, unique to the second.
#[cfg(not(target_os = "android"))]
pub fn capture_file_name(stem: &str) -> String {
    format!("{stem}-{}.{CAPTURE_EXTENSION}", unix_seconds())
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

    /// Closing the app drops the recordings: what was recorded until then is
    /// saved, the open block of the capture and the table included.
    #[tokio::test]
    async fn closing_the_app_finishes_the_recording_and_its_table() {
        use crate::recordings::{RecordAs, Recordings};
        use km003c_lib::SessionEvent;
        use km003c_lib::session::ReplayOptions;

        let directory = std::env::temp_dir().join(format!("km003c-slint-closing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let mut recordings = Recordings::new(FileHost {
            folder: directory.clone(),
        });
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
                    let update = recordings.start(RecordAs::Table(RecordingFormat::Csv), false, Some(&device));
                    assert_eq!(update.recording, Some(true), "{:?}", update.status);
                }
                SessionEvent::Frame { frame, rate } => {
                    recordings.record(&frame, rate);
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

        drop(recordings);

        let path = captures(&directory).pop().unwrap().path;
        let capture = Capture::read(&std::fs::read(&path).unwrap()).unwrap();
        assert!(!capture.truncated);
        assert!(capture.adc_sample_count() > 1000, "{}", capture.adc_sample_count());
        let table = km003c_lib::read_recording(&path.with_extension("csv")).unwrap();
        assert_eq!(table.columns.len(), capture.measurements().len());
        std::fs::remove_dir_all(directory).unwrap();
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
