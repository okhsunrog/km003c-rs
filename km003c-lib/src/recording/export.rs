//! DataFrames in the recording schema, and the files written from them.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread::{self, JoinHandle};

use polars::prelude::{
    CsvReadOptions, CsvWriter, DataFrame, KeyValueMetadata, ParquetReader, ParquetWriter, PolarsResult, Schema,
    SerReader, SerWriter,
};
use uom::si::time::microsecond;

use super::row::{COLUMNS, Cell, Cells, ColumnKind, MeasurementRow, RecordingOrigin};
use super::{OfflineExportEvent, RECORDING_SCHEMA_VERSION, RecordingError, RecordingFormat, RecordingMetadata};
use crate::measurement::MeasurementSample;
use crate::offline_view::{OfflineRecordingView, OfflineViewSample};

const ROW_GROUP_SIZE: usize = 8_192;

/// The columns every recording and export has, with their types.
pub fn recording_schema() -> Schema {
    rows_to_dataframe(&[])
        .expect("an empty frame")
        .schema()
        .as_ref()
        .clone()
}

/// Measurements as a frame in the recording schema, on their own timeline:
/// times and totals are the accumulator's, not relative to the first sample.
pub fn measurements_to_dataframe(samples: &[MeasurementSample]) -> PolarsResult<DataFrame> {
    let rows = samples
        .iter()
        .map(|&sample| MeasurementRow::from_sample(sample, RecordingOrigin::default(), sample.sample_index))
        .collect::<Vec<_>>();
    rows_to_dataframe(&rows)
}

impl OfflineRecordingView {
    /// The recording as a frame in the recording schema. Columns the device
    /// does not store (device time, gap quality, CC1/CC2 and D+/D-) are null
    /// rather than zero.
    pub fn to_dataframe(&self) -> PolarsResult<DataFrame> {
        cells_to_dataframe(self.samples.iter().map(OfflineViewSample::cells))
    }
}

/// Read a Parquet or CSV recording, choosing the format by extension. CSV
/// columns get the recording schema's types.
pub fn read_recording(path: &Path) -> Result<DataFrame, RecordingError> {
    match RecordingFormat::from_path(path) {
        Some(RecordingFormat::Parquet) => Ok(ParquetReader::new(File::open(path)?).finish()?),
        Some(RecordingFormat::Csv) => Ok(CsvReadOptions::default()
            .with_has_header(true)
            .with_schema(Some(Arc::new(recording_schema())))
            .try_into_reader_with_file_path(Some(path.to_path_buf()))?
            .finish()?),
        None => Err(RecordingError::UnknownFormat(path.to_path_buf())),
    }
}

/// Write measurements, such as those of a capture, in one go, on their own
/// timeline as [`measurements_to_dataframe`] lays them out. `source` names
/// where they came from in the Parquet metadata, such as `capture`.
pub fn write_measurement_recording(
    path: &Path,
    format: RecordingFormat,
    metadata: &RecordingMetadata,
    source: &str,
    samples: &[MeasurementSample],
) -> Result<(), RecordingError> {
    let entries = parquet_metadata(metadata, source, "host_trapezoidal");
    write_atomically(path, |partial| {
        let mut output = OutputFile::create(partial, format, entries)?;
        output.write(&measurements_to_dataframe(samples)?)?;
        output.finish()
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
    let mut frame = measurements_to_dataframe(samples)?;
    let first_us = samples.first().map_or(0, |sample| sample.elapsed_us);
    let unix_ms: Vec<u64> = samples
        .iter()
        .map(|sample| started_unix_ms + (sample.elapsed_us.saturating_sub(first_us) + 500) / 1_000)
        .collect();
    frame.with_column(polars::prelude::Column::new(UNIX_TIME_COLUMN.into(), unix_ms))?;
    let schema = frame.schema().as_ref().clone();
    write_atomically(path, |partial| {
        let mut output = OutputFile::create_with_schema(partial, format, entries, &schema)?;
        output.write(&frame)?;
        output.finish()
    })
}

/// The column [`write_measurement_recording_with_unix_time`] adds.
pub const UNIX_TIME_COLUMN: &str = "unix_time_ms";

/// Write a downloaded offline recording in one go.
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
        let mut output = OutputFile::create(partial, format, entries)?;
        output.write(&view.to_dataframe()?)?;
        output.finish()
    })
}

pub(crate) fn rows_to_dataframe(rows: &[MeasurementRow]) -> PolarsResult<DataFrame> {
    cells_to_dataframe(rows.iter().map(MeasurementRow::cells))
}

/// A frame with one typed column per schema column, null where a cell is
/// empty.
fn cells_to_dataframe(rows: impl Iterator<Item = Cells>) -> PolarsResult<DataFrame> {
    let rows = rows.collect::<Vec<_>>();
    let columns = COLUMNS
        .iter()
        .enumerate()
        .map(|(index, column)| {
            macro_rules! values {
                ($variant:ident) => {
                    rows.iter()
                        .map(|row| match row[index] {
                            Some(Cell::$variant(value)) => Some(value),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                };
            }
            let name = column.name.into();
            match column.kind {
                ColumnKind::U32 => polars::prelude::Column::new(name, values!(U32)),
                ColumnKind::U64 => polars::prelude::Column::new(name, values!(U64)),
                ColumnKind::I64 => polars::prelude::Column::new(name, values!(I64)),
                ColumnKind::F64 => polars::prelude::Column::new(name, values!(F64)),
                ColumnKind::Bool => polars::prelude::Column::new(name, values!(Bool)),
            }
        })
        .collect();
    DataFrame::new(rows.len(), columns)
}

/// Parquet key-value metadata shared by live and offline files.
pub(crate) fn parquet_metadata(
    metadata: &RecordingMetadata,
    source: &str,
    accumulator_source: &str,
) -> Vec<(String, String)> {
    vec![
        (
            "km003c.schema_version".to_string(),
            RECORDING_SCHEMA_VERSION.to_string(),
        ),
        ("km003c.source".to_string(), source.to_string()),
        ("km003c.accumulator_source".to_string(), accumulator_source.to_string()),
        ("km003c.model".to_string(), metadata.model.clone()),
        ("km003c.firmware".to_string(), metadata.firmware.clone()),
        ("km003c.serial".to_string(), metadata.serial.clone()),
    ]
}

/// A Parquet or CSV file written batch by batch.
pub(crate) enum OutputFile {
    Parquet(Box<polars::io::parquet::write::BatchedWriter<File>>),
    Csv(polars::io::csv::write::BatchedWriter<File>),
}

impl OutputFile {
    pub(crate) fn create(
        path: &Path,
        format: RecordingFormat,
        parquet_metadata: Vec<(String, String)>,
    ) -> Result<Self, RecordingError> {
        Self::create_with_schema(path, format, parquet_metadata, &recording_schema())
    }

    /// A file of `schema`'s columns rather than the recording schema's.
    pub(crate) fn create_with_schema(
        path: &Path,
        format: RecordingFormat,
        parquet_metadata: Vec<(String, String)>,
        schema: &Schema,
    ) -> Result<Self, RecordingError> {
        // No BufWriter: the writers buffer internally, and a BufWriter's last
        // flush would happen on drop, where an error is lost while the file
        // is then synced and renamed as complete.
        let file = File::create(path)?;
        Ok(match format {
            RecordingFormat::Parquet => Self::Parquet(Box::new(
                ParquetWriter::new(file)
                    .with_key_value_metadata(Some(KeyValueMetadata::from_static(parquet_metadata)))
                    .with_row_group_size(Some(ROW_GROUP_SIZE))
                    .batched(schema)?,
            )),
            RecordingFormat::Csv => Self::Csv(CsvWriter::new(file).batched(schema)?),
        })
    }

    pub(crate) fn write(&mut self, frame: &DataFrame) -> Result<(), RecordingError> {
        match self {
            Self::Parquet(writer) => writer.write_batch(frame)?,
            Self::Csv(writer) => writer.write_batch(frame)?,
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<(), RecordingError> {
        match self {
            Self::Parquet(writer) => {
                writer.finish()?;
            }
            Self::Csv(mut writer) => writer.finish()?,
        }
        Ok(())
    }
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
        let schema = recording_schema();
        assert_eq!(schema.len(), 22);
        assert_eq!(schema.get_at_index(0).unwrap().0.as_str(), "elapsed_us");
        assert_eq!(schema.get_at_index(21).unwrap().0.as_str(), "dm_uv");
    }

    #[test]
    fn measurements_keep_their_own_timeline() {
        let frame = measurements_to_dataframe(&[test_sample(1_000, 0, 0)]).unwrap();

        assert_eq!(frame.shape(), (1, 22));
        assert_eq!(frame.column("elapsed_us").unwrap().u64().unwrap().get(0), Some(1_000));
        assert_eq!(frame.column("sample_index").unwrap().u64().unwrap().get(0), Some(100));
        assert_eq!(frame.column("vbus_uv").unwrap().i64().unwrap().get(0), Some(5_000_000));
    }

    #[test]
    fn offline_frames_mark_unavailable_channels_null() {
        let frame = captured_test_view().to_dataframe().unwrap();

        assert_eq!(frame.shape(), (3, 22));
        assert_eq!(frame.column("device_time_ms").unwrap().null_count(), 3);
        assert_eq!(frame.column("cc1_uv").unwrap().null_count(), 3);
        assert_eq!(frame.column("vbus_uv").unwrap().i64().unwrap().get(0), Some(4_999_553));
        assert_eq!(
            frame.column("energy_throughput_uwh").unwrap().f64().unwrap().get(2),
            Some(5_747_232.0)
        );
    }

    #[test]
    fn offline_exports_read_back_in_both_formats() {
        let view = captured_test_view();
        let metadata = RecordingMetadata::new("KM003C", "1.9.9", "test");

        for format in RecordingFormat::ALL {
            let path = test_path(format.extension());
            std::fs::write(&path, b"previous recording").unwrap();
            write_offline_recording(&path, format, &metadata, &view).unwrap();
            let frame = read_recording(&path).unwrap();

            assert_eq!(frame.shape(), (3, 22));
            assert_eq!(frame.column("device_time_ms").unwrap().null_count(), 3);
            assert_eq!(
                frame.column("charge_uah").unwrap().f64().unwrap().get(2),
                Some(-810_335.0)
            );
            assert_eq!(frame.schema().as_ref(), &recording_schema());
            std::fs::remove_file(path).unwrap();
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
            let frame = match format {
                RecordingFormat::Parquet => read_recording(&path).unwrap(),
                RecordingFormat::Csv => CsvReadOptions::default()
                    .with_has_header(true)
                    .try_into_reader_with_file_path(Some(path.clone()))
                    .unwrap()
                    .finish()
                    .unwrap(),
            };
            assert_eq!(frame.shape(), (3, 23));
            assert_eq!(
                frame.get_column_names()[..22],
                recording_schema().iter_names().collect::<Vec<_>>()[..]
            );
            let unix = frame
                .column(UNIX_TIME_COLUMN)
                .unwrap()
                .cast(&polars::prelude::DataType::UInt64)
                .unwrap();
            let unix: Vec<_> = unix.u64().unwrap().into_no_null_iter().collect();
            assert_eq!(unix, [1_796_837_130_474, 1_796_837_130_494, 1_796_837_132_974]);
            std::fs::remove_file(path).unwrap();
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
