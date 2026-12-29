//! Recordings as files, on the desktop and Android: captures in the
//! recordings folder, and the list of that folder.

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use km003c_lib::capture::{CAPTURE_EXTENSION, CaptureMetadata, CapturedMarker, replace_markers};
use km003c_lib::{SampleRate, Session};

use crate::OfflineRow;
use crate::native::{RECONNECT_DELAY, USB_RESET};
use crate::recordings::{Host, name_now};

/// Where the app keeps its files.
#[derive(Debug, Clone)]
pub struct Dirs {
    pub preferences: PathBuf,
    /// The captures recorded.
    pub recordings: PathBuf,
}

/// Recordings as files in a folder, and a meter found again by discovery.
pub struct FileHost {
    pub folder: PathBuf,
}

impl Host for FileHost {
    type Sink = BufWriter<File>;

    fn create(&mut self) -> Result<(String, Self::Sink), String> {
        create_capture_file(&self.folder, &name_now())
            .map(|(path, file)| (display_name(&path), BufWriter::new(file)))
            .map_err(|error| format!("{}: {error}", self.folder.display()))
    }

    fn keep(&mut self, name: &str, sink: Self::Sink, responses: u64) -> Result<String, String> {
        sink.into_inner()
            .map_err(std::io::IntoInnerError::into_error)
            .and_then(|file| file.sync_all())
            .map_err(|error| error.to_string())?;
        Ok(format!("Saved {responses} responses to {name}"))
    }

    fn mark_again(&mut self, name: &str, marks: &[CapturedMarker]) -> Result<(), String> {
        replace_marks(&self.folder.join(name), None, marks).map(drop)
    }

    fn reconnect(&mut self, session: &Session, rate: SampleRate) {
        let session = session.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RECONNECT_DELAY).await;
            let _ = session.connect(rate, USB_RESET);
        });
    }
}

/// Give the recording at `path` these marks instead of its own, and return
/// its new bytes. The new file is written beside it and takes its place at
/// once, so a failure leaves the old one. With `opened`, the bytes it had,
/// one that changed since is left alone.
pub fn replace_marks(path: &Path, opened: Option<&[u8]>, marks: &[CapturedMarker]) -> Result<Vec<u8>, String> {
    let text = |error: std::io::Error| error.to_string();
    // A link's target is replaced, not the link.
    let path = path.canonicalize().map_err(text)?;
    let permissions = std::fs::metadata(&path).map_err(text)?.permissions();
    if permissions.readonly() {
        return Err("the file is read-only".into());
    }
    let bytes = std::fs::read(&path).map_err(text)?;
    if opened.is_some_and(|opened| opened != bytes) {
        return Err("the file changed after it was opened".into());
    }
    let marked = replace_markers(&bytes, marks).map_err(|error| error.to_string())?;
    km003c_lib::write_atomically(&path, |partial| {
        std::fs::write(partial, &marked)?;
        Ok(std::fs::set_permissions(partial, permissions)?)
    })
    .map_err(|error| error.to_string())?;
    Ok(marked)
}

/// `name` in `dir`, with a number after its stem if there is such a file.
pub fn unused_path(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    if !path.exists() {
        return path;
    }
    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
    let extension = path.extension().unwrap_or_default().to_string_lossy();
    (2..)
        .map(|n| dir.join(format!("{stem}-{n}.{extension}")))
        .find(|numbered| !numbered.exists())
        .expect("a number is free")
}

/// A new capture file called `stem` in `dir`. A second one of the same name,
/// as within the same second, gets a number rather than replacing the first.
pub fn create_capture_file(dir: &Path, stem: &str) -> Result<(PathBuf, File), String> {
    std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    for n in 1..1000 {
        let name = if n == 1 {
            format!("{stem}.{CAPTURE_EXTENSION}")
        } else {
            format!("{stem}-{n}.{CAPTURE_EXTENSION}")
        };
        let path = dir.join(name);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Err(format!("too many recordings named {stem}"))
}

/// A capture in the recordings folder.
pub struct CaptureFile {
    pub path: PathBuf,
    pub row: OfflineRow,
}

/// When a recording was made, from its file: a mark added to it later does
/// not make it new. The file's own time when it does not tell.
fn recorded_at(path: &Path, modified: SystemTime) -> SystemTime {
    use std::io::Read;
    // The metadata come first, after a few kilobytes of schema.
    let mut start = Vec::new();
    let _ = File::open(path).and_then(|file| file.take(16 * 1024).read_to_end(&mut start));
    CaptureMetadata::read_start(&start)
        .map(|metadata| metadata.started_unix_ms)
        .filter(|&started| started > 0)
        .map_or(modified, |started| UNIX_EPOCH + Duration::from_millis(started))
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
            let path = entry.path();
            let recorded = recorded_at(&path, metadata.modified().unwrap_or(UNIX_EPOCH));
            Some((recorded, metadata.len(), path))
        })
        .collect();
    files.sort_by_key(|file| std::cmp::Reverse(file.0));
    files
        .into_iter()
        .map(|(recorded, size, path)| {
            let ago = SystemTime::now().duration_since(recorded).unwrap_or_default().as_secs();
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
    use km003c_lib::capture::Capture;

    const FIXTURE: &[u8] = include_bytes!("../tests/fixtures/negotiation.km003c");

    #[test]
    fn saved_captures_are_listed_newest_first() {
        let dir = std::env::temp_dir().join(format!("km003c-slint-listing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let record = |name: &str, minutes_ago: u64| {
            let mut metadata = CaptureMetadata::new("KM003C", "2.0.7", "2.1");
            let started = SystemTime::now() - Duration::from_secs(minutes_ago * 60);
            metadata.started_unix_ms = started.duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
            let file = File::create_new(dir.join(name)).unwrap();
            let mut writer = km003c_lib::capture::CaptureWriter::new(file, &metadata, false).unwrap();
            writer.write_capture(&Capture::read(FIXTURE).unwrap()).unwrap();
            writer.finish().unwrap();
        };
        record("newer.km003c", 0);
        record("older.km003c", 5);
        std::fs::write(dir.join("notes.txt"), "not a recording").unwrap();
        // A file that says nothing goes by its own time.
        std::fs::write(dir.join("broken.km003c"), "not a recording").unwrap();
        let old = SystemTime::now() - Duration::from_secs(3 * 86_400);
        let broken = std::fs::OpenOptions::new().write(true).open(dir.join("broken.km003c"));
        broken.unwrap().set_modified(old).unwrap();

        // Marked last, yet recorded first.
        replace_marks(&dir.join("older.km003c"), None, &[mark(1_500, "look here")]).unwrap();
        let listed = captures(&dir);

        let names: Vec<_> = listed.iter().map(|file| file.row.name.to_string()).collect();
        assert_eq!(names, ["newer.km003c", "older.km003c", "broken.km003c"]);
        assert!(listed[0].row.detail.ends_with("just now"));
        assert!(listed[1].row.detail.ends_with("5 min ago"), "{}", listed[1].row.detail);
        assert!(listed[2].row.detail.ends_with("3 days ago"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn mark(time_ms: u64, text: &str) -> CapturedMarker {
        CapturedMarker {
            time_ms,
            marker: km003c_lib::Marker::now(km003c_lib::MarkerKind::Note, text),
        }
    }

    #[test]
    fn marks_replace_those_of_the_file_opened_and_of_no_other() {
        let dir = std::env::temp_dir().join(format!("km003c-slint-marks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("run.km003c");
        std::fs::write(&path, FIXTURE).unwrap();
        let marks = [mark(1_500, "look here")];

        let marked = replace_marks(&path, Some(FIXTURE), &marks).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), marked);
        assert_eq!(Capture::read(&marked).unwrap().markers, marks);

        // Another program wrote to it meanwhile.
        let refused = replace_marks(&path, Some(FIXTURE), &[]).unwrap_err();
        assert!(refused.contains("changed after it was opened"), "{refused}");
        assert_eq!(std::fs::read(&path).unwrap(), marked, "left alone");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
            let link = dir.join("link.km003c");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            replace_marks(&link, Some(&marked), &[]).unwrap();
            assert_eq!(mode(&path), 0o640, "as it was");
            assert!(link.is_symlink());
            assert!(
                Capture::read(&std::fs::read(&path).unwrap())
                    .unwrap()
                    .markers
                    .is_empty()
            );
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o440)).unwrap();
            assert!(replace_marks(&path, None, &marks).unwrap_err().contains("read-only"));
        }
        assert!(std::fs::read_dir(&dir).unwrap().count() <= 2, "nothing left behind");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Closing the app drops the recordings: what was recorded until then is
    /// saved, the open block of the capture included.
    #[tokio::test]
    async fn closing_the_app_finishes_the_recording() {
        use crate::recordings::Recordings;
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
                    let update = recordings.start(false, Some(&device));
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

    #[test]
    fn a_saved_file_never_replaces_another() {
        let dir = std::env::temp_dir().join(format!("km003c-slint-unused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for expected in ["run.csv", "run-2.csv", "run-3.csv"] {
            let path = unused_path(&dir, "run.csv");
            assert_eq!(path.file_name().unwrap(), expected);
            std::fs::write(path, "").unwrap();
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
