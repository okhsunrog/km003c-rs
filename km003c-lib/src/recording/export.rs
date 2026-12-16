//! Recordings and exports as files on the desktop and Android, through the
//! shared [table](super::table) encoder.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};

use bytes::Bytes;
use uom::si::time::microsecond;

use super::row::{COLUMN_COUNT, COLUMNS, Cell, MeasurementRow, RecordingOrigin};
use super::table::{
    ROW_GROUP_ROWS, RecordingFile, TableWriter, columns_with_unix_time, parquet_metadata, read_recording_bytes,
};
use super::{OfflineExportEvent, RecordingError, RecordingFormat, RecordingMetadata};
use crate::measurement::MeasurementSample;
use crate::offline_view::{OfflineRecordingView, OfflineViewSample};

/// Read a Parquet or CSV recording, choosing the format by extension.
pub fn read_recording(path: &Path) -> Result<RecordingFile, RecordingError> {
    let format = RecordingFormat::from_path(path).ok_or_else(|| RecordingError::UnknownFormat(path.to_path_buf()))?;
    read_recording_bytes(Bytes::from(std::fs::read(path)?), format)
}

/// The row of a measurement on its own timeline: times and totals are the
/// accumulator's, not relative to the first sample.
fn own_row(sample: MeasurementSample) -> MeasurementRow {
    MeasurementRow::from_sample(sample, RecordingOrigin::default(), sample.sample_index)
}

/// Write measurements, such as those of a capture, in one go, on their own
/// timeline. `source` names where they came from in the Parquet metadata,
/// such as `capture`.
pub fn write_measurement_recording(
    path: &Path,
    format: RecordingFormat,
    metadata: &RecordingMetadata,
    source: &str,
    samples: &[MeasurementSample],
) -> Result<(), RecordingError> {
    let entries = parquet_metadata(metadata, source, "host_trapezoidal");
    write_atomically(path, |partial| {
        let mut table = TableWriter::new(File::create(partial)?, format, COLUMNS.to_vec(), entries)?;
        for chunk in samples.chunks(ROW_GROUP_ROWS) {
            let rows: Vec<_> = chunk.iter().map(|&sample| own_row(sample).cells()).collect();
            table.write(&rows)?;
        }
        table.finish()?;
        Ok(())
    })
}

/// Like [`write_measurement_recording`], with one more column after the
/// schema's, `unix_time_ms`: the host's Unix time of each sample, in
/// milliseconds, `started_unix_ms` at the first sample and on by the meter's
/// clock. A capture's start time places it within a few tens of
/// milliseconds. Parquet files also get `km003c.started_unix_ms`.
pub fn write_measurement_recording_with_unix_time(
    path: &Path,
    format: RecordingFormat,
    metadata: &RecordingMetadata,
    source: &str,
    samples: &[MeasurementSample],
    started_unix_ms: u64,
) -> Result<(), RecordingError> {
    let mut entries = parquet_metadata(metadata, source, "host_trapezoidal");
    entries.push(("km003c.started_unix_ms".to_string(), started_unix_ms.to_string()));
    let first_us = samples.first().map_or(0, |sample| sample.elapsed_us);
    write_atomically(path, |partial| {
        let mut table = TableWriter::new(File::create(partial)?, format, columns_with_unix_time(), entries)?;
        for chunk in samples.chunks(ROW_GROUP_ROWS) {
            let rows: Vec<[Option<Cell>; COLUMN_COUNT + 1]> = chunk
                .iter()
                .map(|&sample| {
                    let cells = own_row(sample).cells();
                    let unix_ms = started_unix_ms + (sample.elapsed_us.saturating_sub(first_us) + 500) / 1_000;
                    std::array::from_fn(|index| cells.get(index).copied().unwrap_or(Some(Cell::U64(unix_ms))))
                })
                .collect();
            table.write(&rows)?;
        }
        table.finish()?;
        Ok(())
    })
}

/// Write a downloaded offline recording in one go. The columns the meter
/// does not store are left empty.
pub fn write_offline_recording(
    path: &Path,
    format: RecordingFormat,
    metadata: &RecordingMetadata,
    view: &OfflineRecordingView,
) -> Result<(), RecordingError> {
    let mut entries = parquet_metadata(metadata, "offline", "device");
    entries.extend([
        (
            "km003c.offline.filename".to_string(),
            view.log.metadata.filename_lossy().into_owned(),
        ),
        (
            "km003c.offline.interval_us".to_string(),
            view.log.metadata.interval.get::<microsecond>().round().to_string(),
        ),
        (
            "km003c.offline.max_samples".to_string(),
            view.log.metadata.max_samples.to_string(),
        ),
        (
            "km003c.offline.finished".to_string(),
            view.log.metadata.is_finished().to_string(),
        ),
    ]);
    write_atomically(path, |partial| {
        let mut table = TableWriter::new(File::create(partial)?, format, COLUMNS.to_vec(), entries)?;
        for chunk in view.samples.chunks(ROW_GROUP_ROWS) {
            let rows: Vec<_> = chunk.iter().map(OfflineViewSample::cells).collect();
            table.write(&rows)?;
        }
        table.finish()?;
        Ok(())
    })
}

/// Write through a unique temporary file in the destination directory, then
/// atomically replace `path`. Concurrent exports never share temporary files.
pub(crate) fn write_atomically(
    path: &Path,
    write: impl FnOnce(&Path) -> Result<(), RecordingError>,
) -> Result<(), RecordingError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(RecordingError::MissingDirectory(parent.to_path_buf()));
    }
    let mut builder = tempfile::Builder::new();
    builder.prefix(".km003c-").suffix(".partial");
    // The file stays once renamed: give it the mode of an ordinarily
    // created file, the umask applied, not a temporary file's 0600.
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666));
    let partial = builder.tempfile_in(parent)?;
    write(partial.path())?;
    partial.as_file().sync_all()?;
    partial.persist(path).map_err(|error| error.error)?;
    Ok(())
}

/// A downloaded offline recording written on a background thread.
pub struct OfflineExport {
    event_rx: Receiver<OfflineExportEvent>,
    handle: Option<JoinHandle<()>>,
    path: PathBuf,
}

impl OfflineExport {
    pub fn start(
        path: PathBuf,
        format: RecordingFormat,
        metadata: RecordingMetadata,
        view: Arc<OfflineRecordingView>,
    ) -> Result<Self, RecordingError> {
        let (event_tx, event_rx) = mpsc::channel();
        let output = path.clone();
        let handle = thread::Builder::new()
            .name("km003c-offline-export".to_string())
            .spawn(move || {
                let event = match write_offline_recording(&output, format, &metadata, &view) {
                    Ok(()) => OfflineExportEvent::Finished {
                        path: output,
                        rows: view.samples.len(),
                    },
                    Err(error) => OfflineExportEvent::Failed(error),
                };
                let _ = event_tx.send(event);
            })?;
        Ok(Self {
            event_rx,
            handle: Some(handle),
            path,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The result, once the export has ended.
    pub fn poll_event(&mut self) -> Option<OfflineExportEvent> {
        match self.event_rx.try_recv() {
            Ok(event) => {
                if let Some(handle) = self.handle.take() {
                    let _ = handle.join();
                }
                Some(event)
            }
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(OfflineExportEvent::Failed(RecordingError::WriterStopped)),
        }
    }
}

impl Drop for OfflineExport {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::offline_view::captured_test_view;
    use crate::recording::row::test_sample;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEST_FILE: AtomicU64 = AtomicU64::new(0);

    pub(crate) fn test_path(extension: &str) -> PathBuf {
        let sequence = NEXT_TEST_FILE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "km003c-export-test-{}-{sequence}.{extension}",
            std::process::id()
        ))
    }

    #[test]
    fn the_schema_has_the_documented_columns() {
        assert_eq!(COLUMNS.len(), 22);
        assert_eq!(COLUMNS[0].name, "elapsed_us");
        assert_eq!(COLUMNS[21].name, "dm_uv");
    }

    #[test]
    fn measurements_keep_their_own_timeline() {
        let path = test_path("parquet");
        let metadata = RecordingMetadata::new("KM003C", "2.0.7", "");
        write_measurement_recording(
            &path,
            RecordingFormat::Parquet,
            &metadata,
            "capture",
            &[test_sample(1_000, 0, 0)],
        )
        .unwrap();
        let file = read_recording(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        assert_eq!(file.columns.len(), 1);
        assert_eq!(file.columns.elapsed_us, [1_000]);
        assert_eq!(file.columns.sample_index, [100]);
        assert_eq!(file.columns.vbus_uv, [5_000_000]);
        assert!(file.metadata.contains(&("km003c.source".into(), "capture".into())));
    }

    #[test]
    fn offline_exports_read_back_in_both_formats() {
        let view = captured_test_view();
        let metadata = RecordingMetadata::new("KM003C", "1.9.9", "");
        for format in RecordingFormat::ALL {
            let path = test_path(format.extension());
            write_offline_recording(&path, format, &metadata, &view).unwrap();
            let file = read_recording(&path).unwrap();
            std::fs::remove_file(&path).unwrap();

            assert_eq!(file.columns.len(), 3, "{format:?}");
            // The columns the meter does not store stay empty, not zero.
            assert_eq!(file.columns.device_time_ms, None);
            assert_eq!(file.columns.cc1_uv, None);
            assert_eq!(file.columns.vbus_uv[0], 4_999_553);
            assert_eq!(file.columns.energy_throughput_uwh[2], 5_747_232.0);
            assert_eq!(file.columns, crate::recording::MeasurementColumns::from_offline(&view));
        }
    }

    #[test]
    fn a_unix_time_column_follows_the_schema() {
        let samples = [
            test_sample(1_000_000, 0, 0),
            test_sample(1_020_000, 0, 0),
            test_sample(3_500_400, 0, 0),
        ];
        let metadata = RecordingMetadata::new("KM003C", "2.0.7", "");
        for format in RecordingFormat::ALL {
            let path = test_path(format.extension());
            write_measurement_recording_with_unix_time(
                &path,
                format,
                &metadata,
                "capture",
                &samples,
                1_796_837_130_474,
            )
            .unwrap();
            if format == RecordingFormat::Csv {
                let header = std::fs::read_to_string(&path).unwrap();
                let names: Vec<_> = header.lines().next().unwrap().split(',').collect();
                assert_eq!(names.len(), 23);
                assert_eq!(names[..22], COLUMNS.map(|column| column.name)[..]);
            }
            let file = read_recording(&path).unwrap();
            std::fs::remove_file(&path).unwrap();
            assert_eq!(file.columns.len(), 3);
            assert_eq!(
                file.unix_time_ms.unwrap(),
                [1_796_837_130_474, 1_796_837_130_494, 1_796_837_132_974]
            );
        }
    }

    #[test]
    fn a_failed_write_leaves_the_existing_file() {
        let path = test_path("csv");
        std::fs::write(&path, "previous").unwrap();

        let result = write_atomically(&path, |_| Err(RecordingError::WriterStopped));

        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "previous");
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn exports_get_the_mode_of_an_ordinary_file() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let ordinary = directory.path().join("ordinary");
        std::fs::write(&ordinary, b"").unwrap();
        let export = directory.path().join("recording.csv");
        write_atomically(&export, |partial| {
            std::fs::write(partial, b"rows")?;
            Ok(())
        })
        .unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&export), mode(&ordinary));
    }

    #[test]
    fn concurrent_exports_keep_independent_temporary_files_and_a_complete_result() {
        use std::sync::Barrier;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("recording.csv");
        std::fs::write(&path, b"original").unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let first_path = path.clone();
        let first_barrier = Arc::clone(&barrier);
        let first = std::thread::spawn(move || {
            write_atomically(&first_path, |partial| {
                std::fs::write(partial, b"first complete recording")?;
                first_barrier.wait();
                first_barrier.wait();
                Ok(())
            })
        });
        barrier.wait();
        write_atomically(&path, |partial| {
            std::fs::write(partial, b"second complete recording")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second complete recording");
        barrier.wait();
        first.join().unwrap().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first complete recording");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_replacement_keeps_the_destination_and_cleans_the_temporary_file() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("existing-directory");
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("keep"), b"original").unwrap();
        assert!(
            write_atomically(&destination, |partial| {
                std::fs::write(partial, b"replacement")?;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(std::fs::read(destination.join("keep")).unwrap(), b"original");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
