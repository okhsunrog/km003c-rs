//! Cooperative single-thread browser export in the desktop recording schema.
#[cfg(target_arch = "wasm32")]
use super::row::RecordingRow;
use super::row::{COLUMNS, Cell, Cells, ColumnKind};
use super::{RECORDING_SCHEMA_VERSION, RecordingFormat, RecordingMetadata};
#[cfg(target_arch = "wasm32")]
use crate::offline_view::OfflineRecordingView;
use parquet::file::metadata::KeyValue;
use parquet::{
    data_type::{BoolType, DoubleType, Int32Type, Int64Type},
    file::{properties::WriterProperties, writer::SerializedFileWriter},
    schema::parser::parse_message_type,
};
#[cfg(target_arch = "wasm32")]
use std::path::Path;
use std::{sync::Arc, time::Duration};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::JsCast;

/// The Parquet schema of the recording columns; every column is optional, so
/// an offline export can leave the ones the device does not store empty.
fn parquet_schema() -> String {
    let mut schema = String::from("message km003c {\n");
    for column in &COLUMNS {
        let (physical, logical) = match column.kind {
            ColumnKind::U32 => ("INT32", " (INTEGER(32,false))"),
            ColumnKind::U64 => ("INT64", " (INTEGER(64,false))"),
            ColumnKind::I64 => ("INT64", ""),
            ColumnKind::F64 => ("DOUBLE", ""),
            ColumnKind::Bool => ("BOOLEAN", ""),
        };
        schema.push_str(&format!("OPTIONAL {physical} {}{logical};\n", column.name));
    }
    schema.push('}');
    schema
}

fn metadata(device: RecordingMetadata, source: &str) -> Vec<KeyValue> {
    [
        ("schema_version", RECORDING_SCHEMA_VERSION.to_string()),
        ("source", source.into()),
        (
            "accumulator_source",
            if source == "live" { "host_trapezoidal" } else { "device" }.into(),
        ),
        ("model", device.model),
        ("firmware", device.firmware),
        ("serial", device.serial),
    ]
    .into_iter()
    .map(|(key, value)| KeyValue::new(format!("km003c.{key}"), value))
    .collect()
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn save_live(
    path: &Path,
    format: RecordingFormat,
    device: RecordingMetadata,
    rows: &[RecordingRow],
) -> Result<(), String> {
    let bytes = encode(format, metadata(device, "live"), rows.len(), |i| rows[i].cells()).await?;
    download(path, &bytes).await
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn save_offline(
    path: &Path,
    format: RecordingFormat,
    device: RecordingMetadata,
    view: &OfflineRecordingView,
) -> Result<(), String> {
    let mut metadata = metadata(device, "offline");
    metadata.extend([
        KeyValue::new(
            "km003c.offline.filename".into(),
            view.log.metadata.filename_lossy().into_owned(),
        ),
        KeyValue::new(
            "km003c.offline.interval_us".into(),
            view.log
                .metadata
                .interval
                .get::<crate::uom::si::time::microsecond>()
                .round()
                .to_string(),
        ),
        KeyValue::new(
            "km003c.offline.max_samples".into(),
            view.log.metadata.max_samples.to_string(),
        ),
        KeyValue::new(
            "km003c.offline.finished".into(),
            view.log.metadata.is_finished().to_string(),
        ),
    ]);
    let bytes = encode(format, metadata, view.samples.len(), |i| view.samples[i].cells()).await?;
    download(path, &bytes).await
}

async fn encode(
    format: RecordingFormat,
    metadata: Vec<KeyValue>,
    len: usize,
    row: impl Fn(usize) -> Cells,
) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    match format {
        RecordingFormat::Csv => {
            use std::io::Write;
            let headers = COLUMNS.map(|column| column.name);
            writeln!(bytes, "{}", headers.join(",")).map_err(|e| e.to_string())?;
            for start in (0..len).step_by(8192) {
                for i in start..(start + 8192).min(len) {
                    for (column, cell) in row(i).iter().enumerate() {
                        if column > 0 {
                            bytes.push(b',');
                        }
                        if let Some(cell) = cell {
                            write!(bytes, "{cell}").map_err(|e| e.to_string())?;
                        }
                    }
                    bytes.push(b'\n');
                }
                crate::runtime::sleep(Duration::ZERO).await;
            }
        }
        RecordingFormat::Parquet => {
            let schema = Arc::new(parse_message_type(&parquet_schema()).map_err(|e| e.to_string())?);
            let properties = Arc::new(
                WriterProperties::builder()
                    .set_key_value_metadata(Some(metadata))
                    .build(),
            );
            let mut writer = SerializedFileWriter::new(&mut bytes, schema, properties).map_err(|e| e.to_string())?;
            for start in (0..len).step_by(8192) {
                let rows: Vec<_> = (start..(start + 8192).min(len)).map(&row).collect();
                let mut group = writer.next_row_group().map_err(|e| e.to_string())?;
                for (index, spec) in COLUMNS.iter().enumerate() {
                    let mut column = group
                        .next_column()
                        .map_err(|e| e.to_string())?
                        .ok_or("Missing Parquet column")?;
                    let levels: Vec<i16> = rows.iter().map(|r| i16::from(r[index].is_some())).collect();
                    macro_rules! write_column {
                        ($variant:ident, $kind:ty, $convert:expr) => {{
                            let values: Vec<_> = rows
                                .iter()
                                .filter_map(|r| match r[index] {
                                    Some(Cell::$variant(value)) => Some(($convert)(value)),
                                    _ => None,
                                })
                                .collect();
                            column
                                .typed::<$kind>()
                                .write_batch(&values, Some(&levels), None)
                                .map_err(|e| e.to_string())?;
                        }};
                    }
                    // Parquet stores unsigned integers in the signed physical
                    // type; the INTEGER(_, false) annotation reads them back.
                    match spec.kind {
                        ColumnKind::U32 => write_column!(U32, Int32Type, |value: u32| value.cast_signed()),
                        ColumnKind::U64 => write_column!(U64, Int64Type, |value: u64| value.cast_signed()),
                        ColumnKind::I64 => write_column!(I64, Int64Type, std::convert::identity),
                        ColumnKind::F64 => write_column!(F64, DoubleType, std::convert::identity),
                        ColumnKind::Bool => write_column!(Bool, BoolType, std::convert::identity),
                    }
                    column.close().map_err(|e| e.to_string())?;
                }
                group.close().map_err(|e| e.to_string())?;
                crate::runtime::sleep(Duration::ZERO).await;
            }
            writer.close().map_err(|e| e.to_string())?;
        }
    }
    Ok(bytes)
}

#[cfg(target_arch = "wasm32")]
async fn download(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let result = (|| -> Result<_, wasm_bindgen::JsValue> {
        let array = js_sys::Uint8Array::from(bytes);
        let parts = js_sys::Array::new();
        parts.push(&array);
        let blob = web_sys::Blob::new_with_u8_array_sequence(&parts)?;
        let url = web_sys::Url::create_object_url_with_blob(&blob)?;
        let document = web_sys::window()
            .ok_or("No browser window")?
            .document()
            .ok_or("No document")?;
        let anchor = document.create_element("a")?.dyn_into::<web_sys::HtmlAnchorElement>()?;
        anchor.set_href(&url);
        anchor.set_download(&path.to_string_lossy());
        document.body().ok_or("No document body")?.append_child(&anchor)?;
        anchor.click();
        anchor.remove();
        Ok(url)
    })();
    let url = result.map_err(|e| format!("Download failed: {e:?}"))?;
    // Give the browser time to consume the object URL before releasing it.
    wasm_bindgen_futures::spawn_local(async move {
        crate::runtime::sleep(Duration::from_secs(30)).await;
        let _ = web_sys::Url::revoke_object_url(&url);
    });
    Ok(())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::super::row::COLUMN_COUNT;
    use super::*;
    use parquet::{
        file::reader::{FileReader, SerializedFileReader},
        record::RowAccessor,
    };

    #[test]
    fn live_and_offline_export_use_the_shared_schema() {
        let live = super::super::row::RecordingRow {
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
            RecordingMetadata {
                model: "KM003C".into(),
                firmware: "test".into(),
                serial: "1".into(),
            },
            "live",
        );
        assert_eq!(metadata.len(), 6);
        assert_eq!(metadata[2].value.as_deref(), Some("host_trapezoidal"));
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
            vec![KeyValue::new("km003c.source".into(), "offline".to_string())],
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
