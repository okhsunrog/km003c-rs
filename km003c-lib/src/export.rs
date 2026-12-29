//! Tables made of a recording, for a spreadsheet or Python: its
//! measurements, its PD messages or its markers, as CSV or Parquet.
//!
//! `km003c export` and the app's "Save as" both write them with
//! [`write_table`], to a file or, in the browser, to memory. The tables
//! join on `elapsed_us`, zero at the first measurement, or on the meter's
//! own `device_time_ms`.

use std::io::Write;
use std::ops::RangeInclusive;

use crate::capture::CaptureMetadata;
use crate::pd_tracks::{EntryFilter, PdLinks};
use crate::table::encode::{Start, TableWriter, parquet_metadata, write_measurements};
use crate::table::row::{Cell, Column, ColumnKind};
use crate::table::{TableError, TableFormat, TableMetadata};
use crate::{MeasurementSample, PD_RECORD_SCHEMA, PdRecord, Timeline};

/// What a table has a row for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    /// Every measurement.
    Measurements,
    /// Every PD message and event.
    Pd,
    /// Every marker.
    Markers,
    /// Every reading of the battery being charged.
    Battery,
}

/// Which table to write, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableOptions {
    pub table: Table,
    pub format: TableFormat,
    /// Only the rows between these times on the timeline's axis. They stay
    /// as in the whole table: times count from its start, and a PD message
    /// is still read with what came before the range.
    pub range: Option<RangeInclusive<u64>>,
    /// Add `unix_time_ms` to the measurements, the host's time of each.
    pub unix_time: bool,
}

impl TableOptions {
    /// A whole table.
    pub const fn new(table: Table, format: TableFormat) -> Self {
        Self {
            table,
            format,
            range: None,
            unix_time: false,
        }
    }
}

const fn column(name: &'static str, kind: ColumnKind) -> Column {
    Column { name, kind }
}

/// The columns of the PD table, in file order: the fields of [`PdRecord`],
/// with its detail lines joined by line breaks.
const PD_COLUMNS: [Column; 23] = {
    use ColumnKind::{Bool, I64, Str, U32, U64};
    [
        column("index", U64),
        column("elapsed_us", I64),
        column("device_time_ms", U32),
        column("kind", Str),
        column("sop", Str),
        column("sender", Str),
        column("sent_by_meter", Bool),
        column("cc", Str),
        column("message_type", Str),
        column("message_id", U32),
        column("power_role", Str),
        column("data_role", Str),
        column("label", Str),
        column("details", Str),
        column("raw_hex", Str),
        column("exchange", U64),
        column("exchange_place", Str),
        column("reply_to", U64),
        column("reply_delay_ms", U64),
        column("reply_or", U64),
        column("missing", Str),
        column("vbus_uv", I64),
        column("ibus_ua", I64),
    ]
};

const MARKER_COLUMNS: [Column; 5] = {
    use ColumnKind::{I64, Str, U32, U64};
    [
        column("elapsed_us", I64),
        column("device_time_ms", U32),
        column("unix_time_ms", U64),
        column("kind", Str),
        column("text", Str),
    ]
};

/// With the meter's measurement nearest each reading, as the PD table has.
const BATTERY_COLUMNS: [Column; 13] = {
    use ColumnKind::{F64, I64, Str, U32, U64};
    [
        column("elapsed_us", I64),
        column("device_time_ms", U32),
        column("unix_time_ms", U64),
        column("level_percent", U32),
        column("voltage_uv", I64),
        column("current_ua", I64),
        column("power_uw", I64),
        column("charge_uah", I64),
        column("temperature_c", F64),
        column("skin_temperature_c", F64),
        column("status", Str),
        column("vbus_uv", I64),
        column("ibus_ua", I64),
    ]
};

/// Write a table of what `timeline` holds to `out`; hands `out` back with
/// the number of rows. A table without rows is
/// [`TableError::NoRows`], found before anything is written.
pub fn write_table<W: Write + Send>(
    out: W,
    timeline: &Timeline,
    metadata: &CaptureMetadata,
    options: &TableOptions,
) -> Result<(W, usize), TableError> {
    match options.table {
        Table::Measurements => {
            let samples = timeline.samples();
            let range = options
                .range
                .as_ref()
                .map_or(0..samples.len(), |range| timeline.samples_in(range));
            // The start time is that of the first sample, in the range or not.
            let start = samples.front().filter(|_| options.unix_time).map(|first| Start {
                unix_ms: metadata.started_unix_ms,
                elapsed_us: first.value.elapsed_us,
            });
            let rows = samples.range(range).map(|sample| sample.value);
            write_samples(out, options.format, metadata, "capture", rows, start)
        }
        Table::Pd => write_pd(out, timeline, metadata, options),
        Table::Markers => write_markers(out, timeline, metadata, options),
        Table::Battery => write_battery(out, timeline, metadata, options),
    }
}

/// Write measurements worked out from a recording, such as one per second,
/// in the columns of its own; `source` tells in Parquet metadata what they
/// are.
pub fn write_samples<W: Write + Send>(
    out: W,
    format: TableFormat,
    metadata: &CaptureMetadata,
    source: &str,
    samples: impl ExactSizeIterator<Item = MeasurementSample>,
    start: Option<Start>,
) -> Result<(W, usize), TableError> {
    let count = samples.len();
    if count == 0 {
        return Err(TableError::NoRows);
    }
    let mut entries = parquet_metadata(&recording_metadata(metadata), source, "host_trapezoidal");
    entries.push((
        "km003c.started_unix_time_ms".to_string(),
        metadata.started_unix_ms.to_string(),
    ));
    let out = write_measurements(out, format, entries, samples, start)?;
    Ok((out, count))
}

/// The meter in a capture, as table metadata names it; the serial only when
/// the capture stored it.
fn recording_metadata(metadata: &CaptureMetadata) -> TableMetadata {
    TableMetadata::new(
        &metadata.model,
        &metadata.firmware,
        metadata.serial.as_deref().unwrap_or_default(),
    )
}

/// What the Parquet file of a table other than the measurements tells.
fn table_metadata(name: &str, metadata: &CaptureMetadata) -> Vec<(String, String)> {
    let mut entries = vec![
        ("km003c.table".to_string(), name.to_string()),
        ("km003c.source".to_string(), "capture".to_string()),
        ("km003c.model".to_string(), metadata.model.clone()),
        ("km003c.firmware".to_string(), metadata.firmware.clone()),
        (
            "km003c.started_unix_time_ms".to_string(),
            metadata.started_unix_ms.to_string(),
        ),
    ];
    entries.extend(
        metadata
            .serial
            .iter()
            .map(|serial| ("km003c.serial".to_string(), serial.clone())),
    );
    entries
}

fn write_pd<W: Write + Send>(
    out: W,
    timeline: &Timeline,
    metadata: &CaptureMetadata,
    options: &TableOptions,
) -> Result<(W, usize), TableError> {
    let entries = timeline.pd_entries();
    let range = options
        .range
        .as_ref()
        .map_or(0..entries.len(), |range| timeline.pd_entries_in(range));
    if range.is_empty() {
        return Err(TableError::NoRows);
    }
    let links = PdLinks::new(
        timeline,
        EntryFilter {
            good_crc: false,
            diagnostics: false,
        },
    );
    let records: Vec<PdRecord> = range
        .filter_map(|position| PdRecord::new(timeline, position, Some(&links)))
        .collect();
    let details: Vec<String> = records.iter().map(|record| record.details.join("\n")).collect();
    let rows: Vec<_> = records
        .iter()
        .zip(&details)
        .map(|(record, details)| pd_row(record, details))
        .collect();
    let metadata = table_metadata(PD_RECORD_SCHEMA, metadata);
    let mut table = TableWriter::new(out, options.format, PD_COLUMNS.to_vec(), metadata)?;
    table.write(&rows)?;
    Ok((table.finish()?, rows.len()))
}

/// A PD record as a row of [`PD_COLUMNS`].
fn pd_row<'r>(record: &'r PdRecord, details: &'r str) -> [Option<Cell<'r>>; PD_COLUMNS.len()] {
    let text = |value: Option<&'r str>| value.map(Cell::Str);
    let count = |value: Option<u64>| value.map(Cell::U64);
    [
        Some(Cell::U64(record.index)),
        Some(Cell::I64(record.elapsed_us)),
        Some(Cell::U32(record.device_time_ms)),
        Some(Cell::Str(record.kind)),
        text(record.sop.as_deref()),
        text(record.sender),
        Some(Cell::Bool(record.sent_by_meter)),
        text(record.cc.as_deref()),
        text(record.message_type),
        record.message_id.map(|id| Cell::U32(u32::from(id))),
        text(record.power_role),
        text(record.data_role),
        Some(Cell::Str(&record.label)),
        Some(Cell::Str(details)),
        Some(Cell::Str(&record.raw_hex)),
        count(record.exchange.map(|exchange| exchange as u64)),
        text(record.exchange_place),
        count(record.reply_to),
        count(record.reply_delay_ms),
        count(record.reply_or),
        text(record.missing),
        record.vbus_uv.map(Cell::I64),
        record.ibus_ua.map(Cell::I64),
    ]
}

fn write_markers<W: Write + Send>(
    out: W,
    timeline: &Timeline,
    metadata: &CaptureMetadata,
    options: &TableOptions,
) -> Result<(W, usize), TableError> {
    let rows: Vec<[Option<Cell<'_>>; MARKER_COLUMNS.len()]> = timeline
        .markers()
        .iter()
        .filter(|marker| {
            options
                .range
                .as_ref()
                .is_none_or(|range| range.contains(&marker.time_ms))
        })
        .map(|marker| {
            let device_ms = timeline.device_ms(marker.time_ms);
            [
                Some(Cell::I64((timeline.seconds(marker.time_ms) * 1e6).round() as i64)),
                device_ms.map(|ms| Cell::U32(ms as u32)),
                Some(Cell::U64(marker.value.unix_ms)),
                Some(Cell::Str(marker.value.kind.name())),
                Some(Cell::Str(&marker.value.text)),
            ]
        })
        .collect();
    if rows.is_empty() {
        return Err(TableError::NoRows);
    }
    let metadata = table_metadata("markers/1", metadata);
    let mut table = TableWriter::new(out, options.format, MARKER_COLUMNS.to_vec(), metadata)?;
    table.write(&rows)?;
    Ok((table.finish()?, rows.len()))
}

fn write_battery<W: Write + Send>(
    out: W,
    timeline: &Timeline,
    metadata: &CaptureMetadata,
    options: &TableOptions,
) -> Result<(W, usize), TableError> {
    let degrees = |millis: Option<i32>| millis.map(|millis| Cell::F64(f64::from(millis) / 1000.0));
    let rows: Vec<[Option<Cell<'_>>; BATTERY_COLUMNS.len()]> = timeline
        .battery()
        .iter()
        .filter(|timed| {
            options
                .range
                .as_ref()
                .is_none_or(|range| range.contains(&timed.time_ms))
        })
        .map(|timed| {
            let reading = &timed.value;
            let meter = timeline
                .sample_near(timed.time_ms)
                .filter(|sample| sample.time_ms.abs_diff(timed.time_ms) <= 1000)
                .map(|sample| sample.value);
            [
                Some(Cell::I64((timeline.seconds(timed.time_ms) * 1e6).round() as i64)),
                timeline.device_ms(timed.time_ms).map(|ms| Cell::U32(ms as u32)),
                Some(Cell::U64(reading.unix_ms)),
                reading.level_percent.map(|level| Cell::U32(u32::from(level))),
                reading.voltage_uv.map(Cell::I64),
                reading.current_ua.map(Cell::I64),
                reading.power_uw().map(Cell::I64),
                reading.charge_uah.map(Cell::I64),
                degrees(reading.temperature_mc),
                degrees(reading.skin_temperature_mc),
                Some(Cell::Str(reading.status.name())),
                meter.map(|sample| Cell::I64(sample.vbus_uv)),
                meter.map(|sample| Cell::I64(sample.ibus_ua)),
            ]
        })
        .collect();
    if rows.is_empty() {
        return Err(TableError::NoRows);
    }
    let metadata = table_metadata("battery/1", metadata);
    let mut table = TableWriter::new(out, options.format, BATTERY_COLUMNS.to_vec(), metadata)?;
    table.write(&rows)?;
    Ok((table.finish()?, rows.len()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::Capture;
    use crate::table::read_table_bytes;
    use parquet::file::reader::{FileReader, SerializedFileReader};

    fn capture() -> (Timeline, CaptureMetadata) {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../km003c-slint/tests/fixtures/negotiation.km003c"
        ))
        .unwrap();
        let capture = Capture::read(&bytes).unwrap();
        (Timeline::from_capture(&capture).unwrap(), capture.metadata)
    }

    fn write(options: &TableOptions) -> Result<(Vec<u8>, usize), TableError> {
        let (timeline, metadata) = capture();
        write_table(Vec::new(), &timeline, &metadata, options)
    }

    fn csv(options: &TableOptions) -> Vec<String> {
        let (bytes, rows) = write(options).unwrap();
        let mut reader = String::from_utf8(bytes).unwrap();
        // A quoted field may hold line breaks: rows start with a number.
        reader.retain(|c| c != '\r');
        let lines: Vec<String> = reader.lines().map(str::to_owned).collect();
        assert!(lines.len() > rows, "{} lines for {rows} rows", lines.len());
        lines
    }

    #[test]
    fn the_pd_table_has_the_fields_of_its_records() {
        let (timeline, _) = capture();
        let options = TableOptions::new(Table::Pd, TableFormat::Csv);
        let lines = csv(&options);
        let header: Vec<_> = lines[0].split(',').collect();
        assert_eq!(header, PD_COLUMNS.map(|column| column.name));
        // Detail lines are joined by line breaks, so the field is quoted.
        assert!(lines.iter().any(|line| line.contains(",\"[SPR Source Capabilities]")));

        // The JSON of a record names the same fields, less those it lacks.
        #[cfg(feature = "serde")]
        {
            let record = serde_json::to_value(PdRecord::new(&timeline, 1, None).unwrap()).unwrap();
            for name in record.as_object().unwrap().keys() {
                assert!(header.contains(&name.as_str()), "{name} is not a column");
            }
        }

        let (parquet, rows) = write(&TableOptions::new(Table::Pd, TableFormat::Parquet)).unwrap();
        let reader = SerializedFileReader::new(bytes::Bytes::from(parquet)).unwrap();
        let file = reader.metadata().file_metadata();
        assert_eq!(file.num_rows() as usize, rows);
        assert_eq!(rows, timeline.pd_entries().len());
        let table = file
            .key_value_metadata()
            .unwrap()
            .iter()
            .find(|entry| entry.key == "km003c.table")
            .and_then(|entry| entry.value.clone());
        assert_eq!(table.as_deref(), Some(PD_RECORD_SCHEMA));
    }

    #[test]
    fn a_range_keeps_its_rows_as_they_are_in_the_whole() {
        let (timeline, metadata) = capture();
        let whole = TableOptions {
            unix_time: true,
            ..TableOptions::new(Table::Measurements, TableFormat::Csv)
        };
        let part = TableOptions {
            range: Some(timeline.time_ms_at(10.0)..=timeline.time_ms_at(12.0)),
            ..whole.clone()
        };
        let read = |options: &TableOptions| {
            let bytes = write(options).unwrap().0;
            read_table_bytes(bytes.into(), TableFormat::Csv).unwrap()
        };
        let (whole, part) = (read(&whole), read(&part));
        assert_eq!(part.columns.len(), 2_001);
        let at = whole
            .columns
            .elapsed_us
            .iter()
            .position(|&us| us == 10_000_000)
            .unwrap();
        assert_eq!(part.columns.elapsed_us[0], 10_000_000);
        assert_eq!(part.columns.charge_uah[..], whole.columns.charge_uah[at..at + 2_001]);
        assert_eq!(part.unix_time_ms.unwrap()[0], metadata.started_unix_ms + 10_000);

        // The Request at 9.8 s is before the range, its answer read with it.
        let options = TableOptions {
            range: Some(timeline.time_ms_at(9.808)..=timeline.time_ms_at(9.9)),
            ..TableOptions::new(Table::Pd, TableFormat::Csv)
        };
        let accept = csv(&options)
            .into_iter()
            .find(|line| line.contains(",Accept,"))
            .unwrap();
        assert!(accept.contains(",middle,"), "still linked: {accept}");
    }

    #[test]
    fn a_table_without_rows_is_refused() {
        for (table, range) in [
            (Table::Markers, None),
            (Table::Pd, Some(0..=1)),
            (Table::Measurements, Some(0..=1)),
        ] {
            let options = TableOptions {
                range,
                ..TableOptions::new(table, TableFormat::Csv)
            };
            assert!(matches!(write(&options), Err(TableError::NoRows)), "{table:?}");
        }
    }

    #[test]
    fn markers_are_a_table_too() {
        let (mut timeline, metadata) = capture();
        let last = timeline.samples().back().unwrap().value.timestamp;
        timeline.push_marker(
            last,
            crate::Marker {
                kind: crate::MarkerKind::Note,
                text: "phone \"A\", plugged".into(),
                unix_ms: 1_797_000_000_000,
            },
        );
        let options = TableOptions::new(Table::Markers, TableFormat::Csv);
        let (bytes, rows) = write_table(Vec::new(), &timeline, &metadata, &options).unwrap();
        assert_eq!(rows, 1);
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            "elapsed_us,device_time_ms,unix_time_ms,kind,text\n\
             29999000,30999,1797000000000,note,\"phone \"\"A\"\", plugged\"\n"
        );
    }
}
