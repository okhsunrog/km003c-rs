//! Reading `.km003c` captures: `km003c inspect` and `km003c export`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use km003c_lib::capture::Capture;
use km003c_lib::pd_log::format_hex;
use km003c_lib::pd_tracks::{EntryFilter, PdLinks};
use km003c_lib::recording::{RecordingFormat, RecordingMetadata, write_measurement_recording};
use km003c_lib::{PdLogger, PdRecord, Timeline};
use serde_json::json;

use crate::Result;

#[derive(Debug, Args)]
pub struct InfoArgs {
    /// The capture to read.
    pub file: PathBuf,
    /// Print every PD message, decoded.
    #[arg(long)]
    pub pd: bool,
    /// Print the summary and every PD message as one JSON document, the
    /// messages with the fields of the PD table.
    #[arg(long, conflicts_with = "pd")]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// The capture to read.
    pub file: PathBuf,
    /// Output file, .parquet or .csv; never overwritten.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Output format; inferred from --output.
    #[arg(short, long, value_enum)]
    pub format: Option<ExportFormat>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    Parquet,
    Csv,
}

fn read(path: &Path) -> Result<Capture> {
    let bytes = std::fs::read(path)?;
    Ok(Capture::read(&bytes)?)
}

pub fn inspect(args: &InfoArgs) -> Result {
    let capture = read(&args.file)?;
    if args.json {
        return inspect_json(&capture);
    }
    let metadata = &capture.metadata;
    println!(
        "Meter:        {} (firmware {}, hardware {})",
        metadata.model, metadata.firmware, metadata.hardware
    );
    for (label, value) in [
        ("Title:", &metadata.title),
        ("Note:", &metadata.note),
        ("Serial:", &metadata.serial),
        ("UUID:", &metadata.uuid),
    ] {
        if let Some(value) = value {
            println!("{label:<13} {value}");
        }
    }
    println!("Written by:   {}", metadata.software);
    println!(
        "Started:      Unix time {:.3} s",
        metadata.started_unix_ms as f64 / 1000.0
    );
    if let Some((first, last)) = capture.time_range_ms() {
        println!(
            "Meter time:   {:.3}..{:.3} s ({:.3} s)",
            first as f64 / 1000.0,
            last as f64 / 1000.0,
            (last - first) as f64 / 1000.0
        );
    }
    let mut rates = BTreeMap::new();
    for block in &capture.adc_blocks {
        *rates.entry(block.rate.hz()).or_insert(0) += block.samples.len();
    }
    let rates: Vec<_> = rates.iter().map(|(hz, count)| format!("{count} at {hz} SPS")).collect();
    println!(
        "AdcQueue:     {} samples ({})",
        capture.adc_sample_count(),
        if rates.is_empty() {
            "none".into()
        } else {
            rates.join(", ")
        }
    );
    let events = capture.pd_events()?;
    println!(
        "PD:           {} packets, {} events",
        capture.pd_packets.len(),
        events.len()
    );
    if !capture.pd_traces.is_empty() {
        println!("PD trace:     {} reads", capture.pd_traces.len());
    }
    if !capture.adc_snapshots.is_empty() {
        println!("ADC snapshot: {}", capture.adc_snapshots.len());
    }
    for raw in &capture.raw_responses {
        if let Some(reason) = &raw.reason {
            println!("Unparsed:     {reason}: {}", format_hex(&raw.frame));
        }
    }
    let kept = capture.raw_responses.iter().filter(|raw| raw.reason.is_none()).count();
    if kept > 0 {
        println!("Raw:          {kept} responses kept whole");
    }
    if capture.truncated {
        println!("The file ends early: it was read up to its last complete block.");
    }
    if args.pd {
        println!();
        let mut logger = PdLogger::new();
        for event in &events {
            let entry = logger.log_event(event);
            println!("{}", entry.summary());
            for detail in &entry.details {
                println!("             {detail}");
            }
        }
    }
    Ok(())
}

pub fn export(args: &ExportArgs) -> Result {
    let explicit = args.format.map(|format| match format {
        ExportFormat::Parquet => RecordingFormat::Parquet,
        ExportFormat::Csv => RecordingFormat::Csv,
    });
    let format = match (explicit, RecordingFormat::from_path(&args.output)) {
        // CSV in a file named .parquet would mislead whatever opens it.
        (Some(explicit), Some(extension)) if explicit != extension => {
            return Err("--format does not match the output filename extension".into());
        }
        (Some(format), _) | (None, Some(format)) => format,
        (None, None) => return Err("cannot tell the format from --output; use --format".into()),
    };
    if args.output.exists() {
        return Err(format!("{} exists; not overwriting it", args.output.display()).into());
    }
    let rows = export_measurements(&args.file, &args.output, format)?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "Wrote {rows} measurements to {}", args.output.display())?;
    Ok(())
}

/// Write the measurements of the capture at `path` to `output`; returns how
/// many.
pub fn export_measurements(path: &Path, output: &Path, format: RecordingFormat) -> Result<usize> {
    let capture = read(path)?;
    let samples = capture.measurements();
    let metadata = RecordingMetadata::new(
        &capture.metadata.model,
        &capture.metadata.firmware,
        capture.metadata.serial.as_deref().unwrap_or_default(),
    );
    write_measurement_recording(output, format, &metadata, "capture", &samples)?;
    Ok(samples.len())
}

/// The summary and the PD messages as one JSON document.
fn inspect_json(capture: &Capture) -> Result {
    let timeline = Timeline::from_capture(capture)?;
    let links = PdLinks::new(
        &timeline,
        EntryFilter {
            good_crc: false,
            diagnostics: false,
        },
    );
    let messages: Vec<_> = (0..timeline.pd_entries().len())
        .filter_map(|position| PdRecord::new(&timeline, position, Some(&links)))
        .collect();
    let metadata = &capture.metadata;
    let mut rates = BTreeMap::new();
    for block in &capture.adc_blocks {
        *rates.entry(block.rate.hz()).or_insert(0usize) += block.samples.len();
    }
    let document = json!({
        "format": "km003c-pd/1",
        "metadata": {
            "model": metadata.model,
            "firmware": metadata.firmware,
            "hardware": metadata.hardware,
            "software": metadata.software,
            "started_unix_ms": metadata.started_unix_ms,
            "title": metadata.title,
            "note": metadata.note,
            "serial": metadata.serial,
            "uuid": metadata.uuid,
        },
        "summary": {
            "device_time_ms": capture.time_range_ms().map(|(first, last)| [first, last]),
            "samples": capture.adc_sample_count(),
            "samples_by_rate": rates.iter().map(|(hz, count)| json!({"rate_hz": hz, "samples": count})).collect::<Vec<_>>(),
            "pd_packets": capture.pd_packets.len(),
            "pd_messages": messages.len(),
            "trace_reads": capture.pd_traces.len(),
            "truncated": capture.truncated,
        },
        "messages": messages,
    });
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &document)?;
    writeln!(stdout)?;
    Ok(())
}
