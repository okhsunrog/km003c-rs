//! Parquet and CSV tables: the one encoder of recordings and exports, on the
//! desktop, on Android and in the browser, and the reader of what it wrote.
//!
//! Everything goes through [`std::io::Write`], so a table goes to a file or
//! to memory alike. Parquet columns are compressed, with zstd or in the
//! browser Snappy, and written in row groups of [`ROW_GROUP_ROWS`]; every
//! column is optional, so a recording stored on the meter can leave the ones
//! it lacks empty. CSV has a header line, an empty field for a missing value
//! and no metadata.

use std::collections::HashMap;
use std::io::{self, BufWriter, Write};
use std::sync::Arc;

use bytes::Bytes;
use parquet::basic::Compression;
#[cfg(not(target_arch = "wasm32"))]
use parquet::basic::ZstdLevel;
use parquet::column::reader::{ColumnReader, ColumnReaderImpl};
use parquet::data_type::{BoolType, ByteArray, ByteArrayType, DataType, DoubleType, Int32Type, Int64Type};
use parquet::file::metadata::KeyValue;
use parquet::file::properties::{EnabledStatistics, WriterProperties};
use parquet::file::reader::{FileReader, SerializedFileReader};
use parquet::file::writer::SerializedFileWriter;
use parquet::schema::parser::parse_message_type;

use super::row::{
    COLUMN_COUNT, COLUMNS, Cell, Column, ColumnKind, ColumnValues, MeasurementColumns, MeasurementRow, RecordingOrigin,
};
use super::{RECORDING_SCHEMA_VERSION, RecordingError, RecordingFormat, RecordingMetadata};
use crate::measurement::MeasurementSample;

/// Rows per Parquet row group, and per step of a chunked export.
pub(crate) const ROW_GROUP_ROWS: usize = 8_192;

/// The column after the schema's with the host's Unix time of each sample,
/// in captures exported with their start time.
pub const UNIX_TIME_COLUMN: &str = "unix_time_ms";

/// zstd at level 3 on the desktop and Android, as polars wrote before:
/// about a third smaller than Snappy. zstd is C, so the browser build uses
/// Snappy, pure Rust; every Parquet reader takes both.
#[cfg(not(target_arch = "wasm32"))]
fn compression() -> Result<Compression, RecordingError> {
    Ok(Compression::ZSTD(ZstdLevel::try_new(3)?))
}

#[cfg(target_arch = "wasm32")]
#[allow(clippy::unnecessary_wraps)]
fn compression() -> Result<Compression, RecordingError> {
    Ok(Compression::SNAPPY)
}

/// A column of a table file: the measurement columns, and the text ones of
/// the PD table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TableColumn {
    pub(crate) name: &'static str,
    pub(crate) kind: TableKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TableKind {
    U32,
    U64,
    I64,
    F64,
    Bool,
    /// UTF-8 text.
    #[cfg_attr(not(feature = "export"), allow(dead_code))]
    Str,
}

impl From<Column> for TableColumn {
    fn from(column: Column) -> Self {
        Self {
            name: column.name,
            kind: match column.kind {
                ColumnKind::U32 => TableKind::U32,
                ColumnKind::U64 => TableKind::U64,
                ColumnKind::I64 => TableKind::I64,
                ColumnKind::F64 => TableKind::F64,
                ColumnKind::Bool => TableKind::Bool,
            },
        }
    }
}

/// One value of a table, borrowed for text.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Value<'a> {
    U32(u32),
    U64(u64),
    I64(i64),
    F64(f64),
    Bool(bool),
    #[cfg_attr(not(feature = "export"), allow(dead_code))]
    Str(&'a str),
}

/// A cell a table writer takes: a measurement [`Cell`] or a [`Value`].
pub(crate) trait TableCell {
    fn value(&self) -> Value<'_>;
}

impl TableCell for Cell {
    fn value(&self) -> Value<'_> {
        match *self {
            Self::U32(value) => Value::U32(value),
            Self::U64(value) => Value::U64(value),
            Self::I64(value) => Value::I64(value),
            Self::F64(value) => Value::F64(value),
            Self::Bool(value) => Value::Bool(value),
        }
    }
}

impl TableCell for Value<'_> {
    fn value(&self) -> Value<'_> {
        *self
    }
}

/// The measurement columns of the recording schema.
pub(crate) fn measurement_columns() -> Vec<TableColumn> {
    COLUMNS.iter().copied().map(TableColumn::from).collect()
}

/// The schema's columns and the Unix time column after them.
#[cfg_attr(all(target_arch = "wasm32", not(feature = "export")), allow(dead_code))]
pub(crate) fn columns_with_unix_time() -> Vec<TableColumn> {
    let mut columns = measurement_columns();
    columns.push(TableColumn {
        name: UNIX_TIME_COLUMN,
        kind: TableKind::U64,
    });
    columns
}

/// Write measurements on their own timeline (times and totals are the
/// accumulator's, not relative to the first sample) as a table, with the
/// host's Unix time of each sample after the schema's columns when
/// `started_unix_ms` is given. `metadata` goes into a Parquet footer.
#[cfg_attr(all(target_arch = "wasm32", not(feature = "export")), allow(dead_code))]
pub(crate) fn write_measurements<W: Write + Send>(
    out: W,
    format: RecordingFormat,
    metadata: Vec<(String, String)>,
    samples: &[MeasurementSample],
    started_unix_ms: Option<u64>,
) -> Result<W, RecordingError> {
    let own = |sample: MeasurementSample| {
        MeasurementRow::from_sample(sample, RecordingOrigin::default(), sample.sample_index).cells()
    };
    let Some(started_unix_ms) = started_unix_ms else {
        let mut table = TableWriter::new(out, format, measurement_columns(), metadata)?;
        for chunk in samples.chunks(ROW_GROUP_ROWS) {
            let rows: Vec<_> = chunk.iter().map(|&sample| own(sample)).collect();
            table.write(&rows)?;
        }
        return table.finish();
    };
    let first_us = samples.first().map_or(0, |sample| sample.elapsed_us);
    let mut table = TableWriter::new(out, format, columns_with_unix_time(), metadata)?;
    for chunk in samples.chunks(ROW_GROUP_ROWS) {
        let rows: Vec<[Option<Cell>; COLUMN_COUNT + 1]> = chunk
            .iter()
            .map(|&sample| {
                let cells = own(sample);
                let unix_ms = started_unix_ms + (sample.elapsed_us.saturating_sub(first_us) + 500) / 1_000;
                std::array::from_fn(|index| cells.get(index).copied().unwrap_or(Some(Cell::U64(unix_ms))))
            })
            .collect();
        table.write(&rows)?;
    }
    table.finish()
}

/// Parquet key-value metadata shared by every recording and export.
#[cfg_attr(all(target_arch = "wasm32", not(feature = "browser")), allow(dead_code))]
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

/// A Parquet or CSV table written a batch of rows at a time.
pub(crate) struct TableWriter<W: Write + Send> {
    columns: Vec<TableColumn>,
    inner: Inner<W>,
}

enum Inner<W: Write + Send> {
    Parquet(SerializedFileWriter<W>),
    Csv(BufWriter<W>),
}

impl<W: Write + Send> TableWriter<W> {
    /// A table of `columns`; `metadata` goes into a Parquet file's footer.
    pub(crate) fn new(
        out: W,
        format: RecordingFormat,
        columns: Vec<TableColumn>,
        metadata: Vec<(String, String)>,
    ) -> Result<Self, RecordingError> {
        let inner = match format {
            RecordingFormat::Csv => {
                let mut out = BufWriter::new(out);
                let names: Vec<_> = columns.iter().map(|column| column.name).collect();
                writeln!(out, "{}", names.join(","))?;
                Inner::Csv(out)
            }
            RecordingFormat::Parquet => {
                let schema = parse_message_type(&parquet_schema(&columns))?;
                let properties = WriterProperties::builder()
                    .set_compression(compression()?)
                    // Dictionaries hardly repeat in measurements and keep
                    // zstd from seeing the runs: a fifth larger with them.
                    .set_dictionary_enabled(false)
                    // Min and max per row group are enough to skip groups;
                    // per page they cost more than they save.
                    .set_statistics_enabled(EnabledStatistics::Chunk)
                    .set_created_by(format!("km003c-rs {}", env!("CARGO_PKG_VERSION")))
                    .set_key_value_metadata(Some(
                        metadata
                            .into_iter()
                            .map(|(key, value)| KeyValue::new(key, value))
                            .collect(),
                    ))
                    .build();
                Inner::Parquet(SerializedFileWriter::new(out, Arc::new(schema), Arc::new(properties))?)
            }
        };
        Ok(Self { columns, inner })
    }

    /// Write rows, each with a cell per column, `None` where a value is
    /// missing. A Parquet file gets a row group per [`ROW_GROUP_ROWS`].
    pub(crate) fn write<C: TableCell, R: AsRef<[Option<C>]>>(&mut self, rows: &[R]) -> Result<(), RecordingError> {
        for chunk in rows.chunks(ROW_GROUP_ROWS) {
            match &mut self.inner {
                Inner::Csv(out) => write_csv(out, chunk)?,
                Inner::Parquet(writer) => write_row_group(writer, &self.columns, chunk)?,
            }
        }
        Ok(())
    }

    /// Finish the table and hand back where it went. Errors of the last
    /// write surface here rather than being lost on drop.
    pub(crate) fn finish(self) -> Result<W, RecordingError> {
        match self.inner {
            Inner::Csv(out) => out.into_inner().map_err(|error| error.into_error().into()),
            Inner::Parquet(writer) => Ok(writer.into_inner()?),
        }
    }
}

/// The Parquet schema of `columns`, all optional. Unsigned integers are
/// stored in the signed physical type with an unsigned annotation.
fn parquet_schema(columns: &[TableColumn]) -> String {
    let mut schema = String::from("message km003c {\n");
    for column in columns {
        let (physical, logical) = match column.kind {
            TableKind::U32 => ("INT32", " (INTEGER(32,false))"),
            TableKind::U64 => ("INT64", " (INTEGER(64,false))"),
            TableKind::I64 => ("INT64", ""),
            TableKind::F64 => ("DOUBLE", ""),
            TableKind::Bool => ("BOOLEAN", ""),
            TableKind::Str => ("BYTE_ARRAY", " (UTF8)"),
        };
        schema.push_str(&format!("OPTIONAL {physical} {}{logical};\n", column.name));
    }
    schema.push('}');
    schema
}

fn write_csv<C: TableCell, R: AsRef<[Option<C>]>>(out: &mut impl Write, rows: &[R]) -> io::Result<()> {
    for row in rows {
        for (index, cell) in row.as_ref().iter().enumerate() {
            if index > 0 {
                out.write_all(b",")?;
            }
            match cell.as_ref().map(TableCell::value) {
                None => {}
                Some(Value::U32(value)) => write!(out, "{value}")?,
                Some(Value::U64(value)) => write!(out, "{value}")?,
                Some(Value::I64(value)) => write!(out, "{value}")?,
                Some(Value::F64(value)) => write!(out, "{value}")?,
                Some(Value::Bool(value)) => write!(out, "{value}")?,
                Some(Value::Str(text)) => write_csv_text(out, text)?,
            }
        }
        out.write_all(b"\n")?;
    }
    Ok(())
}

/// Text as a CSV field: quoted, with quotes doubled, when it holds a comma,
/// a quote or a line break (RFC 4180).
fn write_csv_text(out: &mut impl Write, text: &str) -> io::Result<()> {
    if text.contains([',', '"', '\n', '\r']) {
        write!(out, "\"{}\"", text.replace('"', "\"\""))
    } else {
        out.write_all(text.as_bytes())
    }
}

fn write_row_group<W: Write + Send, C: TableCell, R: AsRef<[Option<C>]>>(
    writer: &mut SerializedFileWriter<W>,
    columns: &[TableColumn],
    rows: &[R],
) -> Result<(), RecordingError> {
    let mut group = writer.next_row_group()?;
    for (index, spec) in columns.iter().enumerate() {
        let mut column = group
            .next_column()?
            .ok_or_else(|| io::Error::other("the Parquet schema has fewer columns than the table"))?;
        let levels: Vec<i16> = rows
            .iter()
            .map(|row| i16::from(cell_value(row, index).is_some()))
            .collect();
        macro_rules! write_column {
            ($variant:ident, $kind:ty, $convert:expr) => {{
                let values: Vec<_> = rows
                    .iter()
                    .filter_map(|row| match cell_value(row, index) {
                        Some(Value::$variant(value)) => Some(($convert)(value)),
                        _ => None,
                    })
                    .collect();
                column
                    .typed::<$kind>()
                    .write_batch(&values, Some(&levels), None)?;
            }};
        }
        match spec.kind {
            TableKind::U32 => write_column!(U32, Int32Type, |value: u32| value.cast_signed()),
            TableKind::U64 => write_column!(U64, Int64Type, |value: u64| value.cast_signed()),
            TableKind::I64 => write_column!(I64, Int64Type, std::convert::identity),
            TableKind::F64 => write_column!(F64, DoubleType, std::convert::identity),
            TableKind::Bool => write_column!(Bool, BoolType, std::convert::identity),
            TableKind::Str => write_column!(Str, ByteArrayType, |text: &str| ByteArray::from(text)),
        }
        column.close()?;
    }
    group.close()?;
    Ok(())
}

/// The value of a row's cell in column `index`, if it has one.
fn cell_value<'r, C: TableCell + 'r, R: AsRef<[Option<C>]>>(row: &'r R, index: usize) -> Option<Value<'r>> {
    row.as_ref().get(index)?.as_ref().map(TableCell::value)
}

/// What a recording file holds.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct RecordingFile {
    pub columns: MeasurementColumns,
    /// The host's Unix time of each sample, in files exported with it.
    pub unix_time_ms: Option<Vec<u64>>,
    /// Parquet's key-value metadata, such as `km003c.model`; CSV has none.
    pub metadata: Vec<(String, String)>,
}

/// Read a recording written by this crate, or by polars before it, from
/// its bytes.
pub fn read_recording_bytes(bytes: Bytes, format: RecordingFormat) -> Result<RecordingFile, RecordingError> {
    match format {
        RecordingFormat::Parquet => read_parquet(bytes),
        RecordingFormat::Csv => {
            read_csv(std::str::from_utf8(&bytes).map_err(|error| invalid(format!("the CSV is not UTF-8: {error}")))?)
        }
    }
}

fn invalid(reason: impl Into<String>) -> RecordingError {
    RecordingError::InvalidRecording(reason.into())
}

/// The type a column of a recording file has, by its name.
fn known_kind(name: &str) -> Option<ColumnKind> {
    if name == UNIX_TIME_COLUMN {
        return Some(ColumnKind::U64);
    }
    COLUMNS
        .iter()
        .find(|column| column.name == name)
        .map(|column| column.kind)
}

/// A column being read: its values and how many cells were empty.
struct Collected {
    values: ColumnValues,
    nulls: usize,
}

/// Columns by name: whole, or `None` when every cell is empty. A column
/// with only some cells empty is not one this crate writes.
fn assemble(
    mut collected: HashMap<String, Collected>,
    rows: usize,
    metadata: Vec<(String, String)>,
) -> Result<RecordingFile, RecordingError> {
    let mut whole = HashMap::new();
    for (name, column) in collected.drain() {
        if column.nulls == rows {
            continue;
        }
        if column.nulls > 0 {
            return Err(invalid(format!("column {name} has {} empty cells", column.nulls)));
        }
        whole.insert(name, column.values);
    }
    let unix_time_ms = match whole.remove(UNIX_TIME_COLUMN) {
        Some(values) => Some(
            values
                .into_vec()
                .ok_or_else(|| invalid("unix_time_ms has the wrong type"))?,
        ),
        None => None,
    };
    let columns = MeasurementColumns::from_named(|name| whole.remove(name)).map_err(invalid)?;
    Ok(RecordingFile {
        columns,
        unix_time_ms,
        metadata,
    })
}

fn read_parquet(bytes: Bytes) -> Result<RecordingFile, RecordingError> {
    let reader = SerializedFileReader::new(bytes)?;
    let file = reader.metadata().file_metadata();
    let rows = usize::try_from(file.num_rows()).map_err(|_| invalid("negative row count"))?;
    let metadata = file
        .key_value_metadata()
        .map(|entries| {
            entries
                .iter()
                .map(|entry| (entry.key.clone(), entry.value.clone().unwrap_or_default()))
                .collect()
        })
        .unwrap_or_default();
    let schema = file.schema_descr();
    // Columns this crate does not know are left out.
    let wanted: Vec<(usize, String, ColumnKind)> = (0..schema.num_columns())
        .filter_map(|index| {
            let name = schema.column(index).name().to_string();
            known_kind(&name).map(|kind| (index, name, kind))
        })
        .collect();
    let mut collected: HashMap<String, Collected> = wanted
        .iter()
        .map(|(_, name, kind)| {
            (
                name.clone(),
                Collected {
                    values: ColumnValues::new(*kind),
                    nulls: 0,
                },
            )
        })
        .collect();
    for group in 0..reader.num_row_groups() {
        let group = reader.get_row_group(group)?;
        let group_rows = usize::try_from(group.metadata().num_rows()).map_err(|_| invalid("negative row count"))?;
        for (index, name, _) in &wanted {
            let column = collected.get_mut(name).expect("every wanted column is collected");
            let nulls = match (group.get_column_reader(*index)?, &mut column.values) {
                (ColumnReader::Int32ColumnReader(mut reader), ColumnValues::U32(values)) => {
                    read_values(&mut reader, group_rows, values, i32::cast_unsigned)?
                }
                (ColumnReader::Int64ColumnReader(mut reader), ColumnValues::U64(values)) => {
                    read_values(&mut reader, group_rows, values, i64::cast_unsigned)?
                }
                (ColumnReader::Int64ColumnReader(mut reader), ColumnValues::I64(values)) => {
                    read_values(&mut reader, group_rows, values, std::convert::identity)?
                }
                (ColumnReader::DoubleColumnReader(mut reader), ColumnValues::F64(values)) => {
                    read_values(&mut reader, group_rows, values, std::convert::identity)?
                }
                (ColumnReader::BoolColumnReader(mut reader), ColumnValues::Bool(values)) => {
                    read_values(&mut reader, group_rows, values, std::convert::identity)?
                }
                _ => return Err(invalid(format!("column {name} has the wrong type"))),
            };
            column.nulls += nulls;
        }
    }
    assemble(collected, rows, metadata)
}

/// Read `rows` records of a column into `out`; returns how many were empty.
fn read_values<T: DataType, V>(
    reader: &mut ColumnReaderImpl<T>,
    rows: usize,
    out: &mut Vec<V>,
    convert: impl Fn(T::T) -> V,
) -> Result<usize, RecordingError> {
    let mut levels = Vec::with_capacity(rows);
    let mut values = Vec::with_capacity(rows);
    let mut read = 0;
    while read < rows {
        let (records, _, _) = reader.read_records(rows - read, Some(&mut levels), None, &mut values)?;
        if records == 0 {
            return Err(invalid("a column ends before its row group"));
        }
        read += records;
    }
    out.extend(values.into_iter().map(convert));
    Ok(levels.iter().filter(|&&level| level == 0).count())
}

fn read_csv(text: &str) -> Result<RecordingFile, RecordingError> {
    let mut lines = text.lines();
    let header = lines.next().ok_or_else(|| invalid("the CSV is empty"))?;
    let columns: Vec<(String, Option<ColumnKind>)> = header
        .split(',')
        .map(|name| (name.to_string(), known_kind(name)))
        .collect();
    let mut collected: HashMap<String, Collected> = columns
        .iter()
        .filter_map(|(name, kind)| {
            kind.map(|kind| {
                (
                    name.clone(),
                    Collected {
                        values: ColumnValues::new(kind),
                        nulls: 0,
                    },
                )
            })
        })
        .collect();
    let mut rows = 0;
    for (number, line) in lines.enumerate() {
        if line.is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split(',').collect();
        if fields.len() != columns.len() {
            return Err(invalid(format!("line {} has {} fields", number + 2, fields.len())));
        }
        for ((name, kind), field) in columns.iter().zip(fields) {
            if kind.is_none() {
                continue;
            }
            let column = collected.get_mut(name).expect("every known column is collected");
            if field.is_empty() {
                column.nulls += 1;
                continue;
            }
            let bad = || invalid(format!("line {}: {name} is not a number: {field}", number + 2));
            match &mut column.values {
                ColumnValues::U32(values) => values.push(field.parse().map_err(|_| bad())?),
                ColumnValues::U64(values) => values.push(field.parse().map_err(|_| bad())?),
                ColumnValues::I64(values) => values.push(field.parse().map_err(|_| bad())?),
                ColumnValues::F64(values) => values.push(field.parse().map_err(|_| bad())?),
                ColumnValues::Bool(values) => values.push(field.parse().map_err(|_| bad())?),
            }
        }
        rows += 1;
    }
    assemble(collected, rows, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::super::row::{COLUMN_COUNT, MeasurementRow};
    use super::*;

    fn encode(format: RecordingFormat, rows: &[[Option<Cell>; COLUMN_COUNT]]) -> Bytes {
        let mut writer = TableWriter::new(
            Vec::new(),
            format,
            measurement_columns(),
            vec![("k".into(), "v".into())],
        )
        .unwrap();
        writer.write(rows).unwrap();
        Bytes::from(writer.finish().unwrap())
    }

    fn rows(count: u64) -> Vec<[Option<Cell>; COLUMN_COUNT]> {
        (0..count)
            .map(|index| {
                MeasurementRow {
                    elapsed_us: index * 1_000,
                    sample_index: index,
                    device_time_ms: u32::MAX,
                    vbus_uv: 5_000_000,
                    ibus_ua: -1_000_000,
                    charge_uah: -0.25,
                    interpolated: index % 2 == 1,
                    ..MeasurementRow::default()
                }
                .cells()
            })
            .collect()
    }

    // Under wasm too, with the browser's codec.
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn both_formats_read_back_what_was_written() {
        for format in RecordingFormat::ALL {
            let file = read_recording_bytes(encode(format, &rows(ROW_GROUP_ROWS as u64 + 1)), format).unwrap();
            let columns = &file.columns;
            assert_eq!(columns.len(), ROW_GROUP_ROWS + 1, "{format:?}");
            assert_eq!(columns.elapsed_us[2], 2_000);
            assert_eq!(columns.ibus_ua[0], -1_000_000);
            assert_eq!(columns.charge_uah[5], -0.25);
            assert_eq!(columns.device_time_ms.as_ref().unwrap()[0], u32::MAX);
            assert_eq!(columns.interpolated.as_ref().unwrap()[..2], [false, true]);
            assert_eq!(file.unix_time_ms, None);
            let metadata = if format == RecordingFormat::Parquet {
                vec![("k".to_string(), "v".to_string())]
            } else {
                Vec::new()
            };
            assert_eq!(file.metadata, metadata);
        }
    }

    // Under wasm too, with the browser's codec.
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn parquet_is_compressed_in_row_groups() {
        let bytes = encode(RecordingFormat::Parquet, &rows(ROW_GROUP_ROWS as u64 + 1));
        let reader = SerializedFileReader::new(bytes).unwrap();
        assert_eq!(reader.num_row_groups(), 2);
        let column = reader.metadata().row_group(0).column(0).compression();
        if cfg!(target_arch = "wasm32") {
            assert_eq!(column, Compression::SNAPPY);
        } else {
            assert!(matches!(column, Compression::ZSTD(_)));
        }
    }

    // Under wasm too, with the browser's codec.
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn columns_an_offline_recording_lacks_read_as_none() {
        let view = crate::offline_view::captured_test_view();
        let rows: Vec<_> = view
            .samples
            .iter()
            .map(crate::offline_view::OfflineViewSample::cells)
            .collect();
        for format in RecordingFormat::ALL {
            let file = read_recording_bytes(encode(format, &rows), format).unwrap();
            assert_eq!(file.columns, MeasurementColumns::from_offline(&view), "{format:?}");
            assert_eq!(file.columns.cc1_uv, None);
            assert_eq!(file.columns.vbus_uv[0], 4_999_553);
        }
    }

    #[test]
    fn a_column_with_some_cells_empty_is_refused() {
        let mut rows = rows(2);
        rows[1][2] = None;
        for format in RecordingFormat::ALL {
            assert!(read_recording_bytes(encode(format, &rows), format).is_err());
        }
    }

    #[test]
    fn named_columns_skip_the_missing_and_keep_the_order() {
        let view = crate::offline_view::captured_test_view();
        let named: Vec<_> = MeasurementColumns::from_offline(&view)
            .into_named()
            .map(|(name, values)| (name, values.len()))
            .collect();
        assert_eq!(named.len(), COLUMNS.iter().filter(|column| column.offline).count());
        assert_eq!(named[0], ("elapsed_us", view.samples.len()));
        assert!(named.iter().all(|(name, _)| *name != "cc1_uv"));
        assert_eq!(
            MeasurementColumns::from_rows([MeasurementRow::default()])
                .into_named()
                .count(),
            COLUMN_COUNT
        );
    }
}
