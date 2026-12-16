//! Cooperative single-thread browser export through the shared table
//! encoder: a chunk at a time, yielding to the page between them.
use super::row::Cells;
#[cfg(target_arch = "wasm32")]
use super::row::MeasurementRow;
use super::table::{ROW_GROUP_ROWS, TableWriter, measurement_columns, parquet_metadata};
use super::{RecordingFormat, RecordingMetadata};
#[cfg(target_arch = "wasm32")]
use crate::offline_view::OfflineRecordingView;
#[cfg(target_arch = "wasm32")]
use std::path::Path;
use std::time::Duration;

fn metadata(device: &RecordingMetadata, source: &str) -> Vec<(String, String)> {
    parquet_metadata(
        device,
        source,
        if source == "live" { "host_trapezoidal" } else { "device" },
    )
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn save_live(
    path: &Path,
    format: RecordingFormat,
    device: RecordingMetadata,
    rows: &[MeasurementRow],
) -> Result<(), String> {
    let bytes = encode(format, metadata(&device, "live"), rows.len(), |i| rows[i].cells()).await?;
    crate::runtime::download(&path.to_string_lossy(), &bytes).await
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn save_offline(
    path: &Path,
    format: RecordingFormat,
    device: RecordingMetadata,
    view: &OfflineRecordingView,
) -> Result<(), String> {
    let mut metadata = metadata(&device, "offline");
    metadata.extend([
        (
            "km003c.offline.filename".into(),
            view.log.metadata.filename_lossy().into_owned(),
        ),
        (
            "km003c.offline.interval_us".into(),
            view.log
                .metadata
                .interval
                .get::<crate::uom::si::time::microsecond>()
                .round()
                .to_string(),
        ),
        (
            "km003c.offline.max_samples".into(),
            view.log.metadata.max_samples.to_string(),
        ),
        (
            "km003c.offline.finished".into(),
            view.log.metadata.is_finished().to_string(),
        ),
    ]);
    let bytes = encode(format, metadata, view.samples.len(), |i| view.samples[i].cells()).await?;
    crate::runtime::download(&path.to_string_lossy(), &bytes).await
}

async fn encode(
    format: RecordingFormat,
    metadata: Vec<(String, String)>,
    len: usize,
    row: impl Fn(usize) -> Cells,
) -> Result<Vec<u8>, String> {
    let mut table = TableWriter::new(Vec::new(), format, measurement_columns(), metadata).map_err(|e| e.to_string())?;
    for start in (0..len).step_by(ROW_GROUP_ROWS) {
        let rows: Vec<_> = (start..(start + ROW_GROUP_ROWS).min(len)).map(&row).collect();
        table.write(&rows).map_err(|e| e.to_string())?;
        crate::runtime::sleep(Duration::ZERO).await;
    }
    table.finish().map_err(|e| e.to_string())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::super::row::{COLUMN_COUNT, Cell};
    use super::*;
    use parquet::{
        file::reader::{FileReader, SerializedFileReader},
        record::RowAccessor,
    };

    #[test]
    fn live_and_offline_export_use_the_shared_schema() {
        let live = super::super::row::MeasurementRow {
            device_time_ms: u32::MAX,
            interpolated: true,
            ..Default::default()
        }
        .cells();
        assert!(matches!(live[2], Some(Cell::U32(u32::MAX))));
        assert!(matches!(live[6], Some(Cell::Bool(true))));
        let view = crate::offline_view::captured_test_view();
        let offline = view.samples[0].cells();
        assert!(offline[2].is_none());
        assert!(matches!(offline[11], Some(Cell::I64(4_999_553))));
        let metadata = metadata(
            &RecordingMetadata {
                model: "KM003C".into(),
                firmware: "test".into(),
                serial: "1".into(),
            },
            "live",
        );
        assert_eq!(metadata.len(), 6);
        assert_eq!(metadata[2].1, "host_trapezoidal");
    }

    fn test_row() -> Cells {
        let mut row = [None; COLUMN_COUNT];
        row[0] = Some(Cell::U64(20_000));
        row[1] = Some(Cell::U64(1));
        row[11] = Some(Cell::I64(5_000_000));
        row[12] = Some(Cell::I64(-1_000_000));
        row[14] = Some(Cell::F64(-100.25));
        row
    }

    #[tokio::test]
    async fn browser_parquet_preserves_types_nulls_and_metadata_across_row_groups() {
        let data = encode(
            RecordingFormat::Parquet,
            vec![("km003c.source".into(), "offline".to_string())],
            8193,
            |_| test_row(),
        )
        .await
        .unwrap();
        let reader = SerializedFileReader::new(bytes::Bytes::from(data)).unwrap();
        assert_eq!(reader.num_row_groups(), 2);
        assert_eq!(reader.metadata().file_metadata().num_rows(), 8193);
        assert_eq!(reader.metadata().file_metadata().schema_descr().num_columns(), 22);
        let row = reader.get_row_iter(None).unwrap().last().unwrap().unwrap();
        assert_eq!(row.get_ulong(0).unwrap(), 20_000);
        assert_eq!(row.get_long(12).unwrap(), -1_000_000);
        assert_eq!(row.get_double(14).unwrap(), -100.25);
        assert!(matches!(
            row.get_column_iter().nth(2).unwrap().1,
            parquet::record::Field::Null
        ));
        assert_eq!(
            reader.metadata().file_metadata().key_value_metadata().unwrap()[0]
                .value
                .as_deref(),
            Some("offline")
        );
    }

    #[tokio::test]
    async fn browser_csv_keeps_all_columns_and_empty_unavailable_values() {
        let data = encode(RecordingFormat::Csv, vec![], 1, |_| test_row()).await.unwrap();
        let text = String::from_utf8(data).unwrap();
        let mut lines = text.lines();
        assert_eq!(lines.next().unwrap().split(',').count(), 22);
        let values: Vec<_> = lines.next().unwrap().split(',').collect();
        assert_eq!(values.len(), 22);
        assert_eq!(values[2], "");
        assert_eq!(values[12], "-1000000");
        assert_eq!(values[14], "-100.25");
    }
}
