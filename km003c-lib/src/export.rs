//! What a capture exports to besides its measurements: the PD messages as a
//! table (`pd/1`, Parquet or CSV), as text and as JSON, and everything in one
//! zip for attaching to a bug report or downloading in the browser.
//!
//! The PD table sits beside the measurement table under the same stem,
//! `run.parquet` and `run.pd.parquet` ([`pd_table_path`]); the two join on
//! `elapsed_us`, zero at the first measurement in both, or on the meter's
//! `device_time_ms`. Everything writes to [`std::io::Write`], so it goes to a
//! file or to memory alike.

use std::io::{Seek, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value as Json, json};
use zip::CompressionMethod;
use zip::write::{SimpleFileOptions, ZipWriter};

use crate::capture::{Capture, CaptureMetadata};
use crate::error::KMError;
use crate::pd_tracks::{EntryFilter, PdLinks, entry_text};
use crate::recording::table::{TableColumn, TableKind, TableWriter, Value, parquet_metadata, write_measurements};
use crate::recording::{RecordingError, RecordingFormat, RecordingMetadata};
use crate::{MeasurementSample, PD_RECORD_SCHEMA, PdRecord, Timeline};

/// The columns of the PD table, in file order: the fields of [`PdRecord`],
/// with its detail lines joined by line breaks.
const PD_COLUMNS: [TableColumn; 23] = {
    use TableKind::{Bool, I64, Str, U32, U64};
    const fn column(name: &'static str, kind: TableKind) -> TableColumn {
        TableColumn { name, kind }
    }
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

/// Where the PD table of the measurement table at `measurements` goes:
/// `run.parquet` → `run.pd.parquet`.
pub fn pd_table_path(measurements: &Path) -> PathBuf {
    let stem = measurements.file_stem().unwrap_or_default().to_string_lossy();
    let name = match measurements.extension() {
        Some(extension) => format!("{stem}.pd.{}", extension.to_string_lossy()),
        None => format!("{stem}.pd"),
    };
    measurements.with_file_name(name)
}

/// The meter in a capture, as table metadata names it; the serial only when
/// the capture stored it.
pub fn recording_metadata(metadata: &CaptureMetadata) -> RecordingMetadata {
    RecordingMetadata::new(
        &metadata.model,
        &metadata.firmware,
        metadata.serial.as_deref().unwrap_or_default(),
    )
}

/// What goes into a [bundle](CaptureExport::write_bundle).
#[derive(Debug, Clone, Copy)]
pub struct Bundle<'a> {
    /// The capture file itself, put in as `capture.km003c` when given.
    pub capture_file: Option<&'a [u8]>,
    /// The measurements to put in, normally [`Capture::measurements`].
    pub samples: &'a [MeasurementSample],
    /// What they are, for the metadata, such as `capture`.
    pub source: &'a str,
    /// The format of the measurement and PD tables: CSV for reading by eye
    /// and in a spreadsheet, Parquet for analysis.
    pub tables: RecordingFormat,
}

/// A capture decoded once for its exports.
pub struct CaptureExport<'a> {
    capture: &'a Capture,
    timeline: Timeline,
    links: PdLinks,
}

impl<'a> CaptureExport<'a> {
    pub fn new(capture: &'a Capture) -> Result<Self, KMError> {
        let timeline = Timeline::from_capture(capture)?;
        let links = PdLinks::new(
            &timeline,
            EntryFilter {
                good_crc: false,
                diagnostics: false,
            },
        );
        Ok(Self {
            capture,
            timeline,
            links,
        })
    }

    pub const fn capture(&self) -> &Capture {
        self.capture
    }

    pub const fn timeline(&self) -> &Timeline {
        &self.timeline
    }

    /// Whether the capture has PD messages or events to export.
    pub fn has_pd(&self) -> bool {
        !self.timeline.pd_entries().is_empty()
    }

    /// Every PD entry, GoodCRC included, linked to its exchange.
    pub fn pd_records(&self) -> Vec<PdRecord> {
        (0..self.timeline.pd_entries().len())
            .filter_map(|position| PdRecord::new(&self.timeline, position, Some(&self.links)))
            .collect()
    }

    /// The PD table, every entry a row; Parquet gets the capture's meter in
    /// its metadata.
    pub fn write_pd_table<W: Write + Send>(&self, out: W, format: RecordingFormat) -> Result<W, RecordingError> {
        let mut metadata = vec![
            ("km003c.table".to_string(), PD_RECORD_SCHEMA.to_string()),
            ("km003c.source".to_string(), "capture".to_string()),
        ];
        metadata.extend(
            parquet_metadata(&recording_metadata(&self.capture.metadata), "capture", "")
                .into_iter()
                .filter(|(key, _)| matches!(key.as_str(), "km003c.model" | "km003c.firmware" | "km003c.serial")),
        );
        let records = self.pd_records();
        let details: Vec<String> = records.iter().map(|record| record.details.join("\n")).collect();
        let rows: Vec<Vec<Option<Value<'_>>>> = records
            .iter()
            .zip(&details)
            .map(|(record, details)| pd_row(record, details))
            .collect();
        let mut table = TableWriter::new(out, format, PD_COLUMNS.to_vec(), metadata)?;
        table.write(&rows)?;
        table.finish()
    }

    /// The PD messages as text, as the app copies them: each with its time
    /// in seconds from the first measurement, its details, its bytes and
    /// what it answers. GoodCRC acknowledgements only if asked for.
    pub fn pd_text(&self, good_crc: bool) -> String {
        let metadata = &self.capture.metadata;
        let mut text = format!(
            "# {} · firmware {} · hardware {}\n",
            metadata.model, metadata.firmware, metadata.hardware
        );
        for (label, value) in [("Title", &metadata.title), ("Note", &metadata.note)] {
            if let Some(value) = value {
                text.push_str(&format!("# {label}: {value}\n"));
            }
        }
        text.push_str(&format!(
            "# Started at Unix time {:.3} s; times are seconds from the first measurement.\n",
            metadata.started_unix_ms as f64 / 1000.0
        ));
        let entries = self.timeline.pd_entries();
        for (position, entry) in entries.iter().enumerate() {
            if entry.value.is_good_crc() && !good_crc {
                continue;
            }
            let Some(entry_text) = entry_text(&self.timeline, position) else {
                continue;
            };
            text.push('\n');
            text.push_str(&entry_text);
            if let Some(note) = self.links.note(&self.timeline, position) {
                text.push_str(&format!("    {note}\n"));
            }
        }
        text
    }

    /// The PD messages as one JSON document: `format` (`km003c-pd/1`), the
    /// capture's `metadata`, and `messages`, each a [`PdRecord`].
    pub fn pd_json(&self) -> Json {
        json!({
            "format": "km003c-pd/1",
            "metadata": metadata_json(&self.capture.metadata),
            "messages": self.pd_records(),
        })
    }

    /// Everything in one zip: `capture.km003c` when given, `measurements.csv`
    /// (or `.parquet`) with each sample's Unix time, and with PD `pd.csv` (or
    /// `.parquet`), `pd.txt` and `pd.json`; `manifest.json` lists them with
    /// the capture's metadata.
    pub fn write_bundle<W: Write + Seek>(&self, out: W, bundle: Bundle<'_>) -> Result<W, RecordingError> {
        let zip_error = |error: zip::result::ZipError| RecordingError::Io(std::io::Error::other(error));
        let mut zip = ZipWriter::new(out);
        let deflated = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        let mut files = Vec::new();
        let mut add = |zip: &mut ZipWriter<W>,
                       name: &'static str,
                       contents: &'static str,
                       options: SimpleFileOptions,
                       bytes: &[u8]|
         -> Result<(), RecordingError> {
            zip.start_file(name, options).map_err(zip_error)?;
            zip.write_all(bytes)?;
            files.push(json!({"name": name, "contents": contents}));
            Ok(())
        };

        if let Some(capture) = bundle.capture_file {
            // Already compressed inside.
            let stored = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            add(&mut zip, "capture.km003c", "the capture, for the app", stored, capture)?;
        }
        let metadata = &self.capture.metadata;
        let mut entries = parquet_metadata(&recording_metadata(metadata), bundle.source, "host_trapezoidal");
        entries.push((
            "km003c.started_unix_ms".to_string(),
            metadata.started_unix_ms.to_string(),
        ));
        let measurements = write_measurements(
            Vec::new(),
            bundle.tables,
            entries,
            bundle.samples,
            Some(metadata.started_unix_ms),
        )?;
        let (measurements_name, pd_name) = match bundle.tables {
            RecordingFormat::Parquet => ("measurements.parquet", "pd.parquet"),
            _ => ("measurements.csv", "pd.csv"),
        };
        add(
            &mut zip,
            measurements_name,
            "measurements, one row per sample",
            deflated,
            &measurements,
        )?;
        if self.has_pd() {
            let table = self.write_pd_table(Vec::new(), bundle.tables)?;
            add(&mut zip, pd_name, "PD messages, one row each", deflated, &table)?;
            add(
                &mut zip,
                "pd.txt",
                "PD messages as text",
                deflated,
                self.pd_text(false).as_bytes(),
            )?;
            let document = serde_json::to_vec_pretty(&self.pd_json()).map_err(std::io::Error::other)?;
            add(&mut zip, "pd.json", "PD messages as JSON", deflated, &document)?;
        }
        let manifest = json!({
            "format": "km003c-bundle/1",
            "exported_by": format!("km003c-rs {}", env!("CARGO_PKG_VERSION")),
            "metadata": metadata_json(metadata),
            "measurements": bundle.samples.len(),
            "pd_entries": self.timeline.pd_entries().len(),
            "files": files,
        });
        zip.start_file("manifest.json", deflated).map_err(zip_error)?;
        zip.write_all(&serde_json::to_vec_pretty(&manifest).map_err(std::io::Error::other)?)?;
        zip.finish().map_err(zip_error)
    }
}

fn metadata_json(metadata: &CaptureMetadata) -> Json {
    json!({
        "model": metadata.model,
        "firmware": metadata.firmware,
        "hardware": metadata.hardware,
        "software": metadata.software,
        "started_unix_ms": metadata.started_unix_ms,
        "title": metadata.title,
        "note": metadata.note,
        "serial": metadata.serial,
        "uuid": metadata.uuid,
    })
}

/// A PD record as a row of [`PD_COLUMNS`].
fn pd_row<'r>(record: &'r PdRecord, details: &'r str) -> Vec<Option<Value<'r>>> {
    let text = |value: Option<&'r str>| value.map(Value::Str);
    let count = |value: Option<u64>| value.map(Value::U64);
    vec![
        Some(Value::U64(record.index)),
        Some(Value::I64(record.elapsed_us)),
        Some(Value::U32(record.device_time_ms)),
        Some(Value::Str(record.kind)),
        text(record.sop.as_deref()),
        text(record.sender),
        Some(Value::Bool(record.sent_by_meter)),
        text(record.cc.as_deref()),
        text(record.message_type),
        record.message_id.map(|id| Value::U32(u32::from(id))),
        text(record.power_role),
        text(record.data_role),
        Some(Value::Str(&record.label)),
        Some(Value::Str(details)),
        Some(Value::Str(&record.raw_hex)),
        count(record.exchange.map(|exchange| exchange as u64)),
        text(record.exchange_place),
        count(record.reply_to),
        count(record.reply_delay_ms),
        count(record.reply_or),
        text(record.missing),
        record.vbus_uv.map(Value::I64),
        record.ibus_ua.map(Value::I64),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use parquet::file::reader::{FileReader, SerializedFileReader};
    use std::io::{Cursor, Read};

    fn capture() -> (Vec<u8>, Capture) {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../km003c-slint/tests/fixtures/negotiation.km003c"
        ))
        .unwrap();
        let capture = Capture::read(&bytes).unwrap();
        (bytes, capture)
    }

    #[test]
    fn the_pd_table_sits_beside_the_measurements() {
        assert_eq!(
            pd_table_path(Path::new("out/run.parquet")),
            PathBuf::from("out/run.pd.parquet")
        );
        assert_eq!(pd_table_path(Path::new("run.csv")), PathBuf::from("run.pd.csv"));
    }

    #[test]
    fn the_pd_table_has_a_row_per_entry_in_both_formats() {
        let (_, capture) = capture();
        let export = CaptureExport::new(&capture).unwrap();
        let records = export.pd_records();
        assert!(records.len() > 3);

        let csv = String::from_utf8(export.write_pd_table(Vec::new(), RecordingFormat::Csv).unwrap()).unwrap();
        let header: Vec<_> = csv.lines().next().unwrap().split(',').collect();
        assert_eq!(header, PD_COLUMNS.map(|column| column.name));
        // Detail lines are joined by line breaks, so the field is quoted.
        assert!(
            csv.contains(",\"[SPR Source Capabilities]\nPDO[1]"),
            "a multi-line field is quoted"
        );

        let parquet = export.write_pd_table(Vec::new(), RecordingFormat::Parquet).unwrap();
        let reader = SerializedFileReader::new(bytes::Bytes::from(parquet)).unwrap();
        let file = reader.metadata().file_metadata();
        assert_eq!(file.num_rows() as usize, records.len());
        assert_eq!(file.schema_descr().num_columns(), PD_COLUMNS.len());
        let table = file
            .key_value_metadata()
            .unwrap()
            .iter()
            .find(|entry| entry.key == "km003c.table")
            .and_then(|entry| entry.value.clone());
        assert_eq!(table.as_deref(), Some(PD_RECORD_SCHEMA));
    }

    #[test]
    fn text_and_json_describe_the_same_messages() {
        let (_, capture) = capture();
        let export = CaptureExport::new(&capture).unwrap();
        let text = export.pd_text(false);
        assert!(text.starts_with("# KM003C"));
        assert!(text.contains("Source_Capabilities"));
        assert!(text.contains(" ms after "), "replies say what they answer");
        assert!(!text.contains("GoodCRC"));
        if export
            .pd_records()
            .iter()
            .any(|record| record.message_type == Some("GoodCRC"))
        {
            assert!(export.pd_text(true).contains("GoodCRC"));
        }

        let json = export.pd_json();
        assert_eq!(json["format"], "km003c-pd/1");
        assert_eq!(json["messages"].as_array().unwrap().len(), export.pd_records().len());
    }

    #[test]
    fn a_bundle_holds_every_part_and_a_manifest() {
        let (bytes, capture) = capture();
        let export = CaptureExport::new(&capture).unwrap();
        let samples = capture.measurements();
        let zip = export
            .write_bundle(
                Cursor::new(Vec::new()),
                Bundle {
                    capture_file: Some(&bytes),
                    samples: &samples,
                    source: "capture",
                    tables: RecordingFormat::Csv,
                },
            )
            .unwrap()
            .into_inner();
        let mut archive = zip::ZipArchive::new(Cursor::new(zip)).unwrap();
        let names: Vec<String> = archive.file_names().map(|name| name.unwrap().into_owned()).collect();
        for name in [
            "capture.km003c",
            "measurements.csv",
            "pd.csv",
            "pd.txt",
            "pd.json",
            "manifest.json",
        ] {
            assert!(names.iter().any(|n| n == name), "{name} is missing from {names:?}");
        }
        let mut stored = Vec::new();
        archive
            .by_name("capture.km003c")
            .unwrap()
            .read_to_end(&mut stored)
            .unwrap();
        assert_eq!(stored, bytes);
        let mut manifest = String::new();
        archive
            .by_name("manifest.json")
            .unwrap()
            .read_to_string(&mut manifest)
            .unwrap();
        let manifest: Json = serde_json::from_str(&manifest).unwrap();
        assert_eq!(manifest["format"], "km003c-bundle/1");
        assert_eq!(manifest["measurements"], samples.len());
        let mut measurements = String::new();
        archive
            .by_name("measurements.csv")
            .unwrap()
            .read_to_string(&mut measurements)
            .unwrap();
        assert!(measurements.lines().next().unwrap().ends_with(",unix_time_ms"));
    }
}
