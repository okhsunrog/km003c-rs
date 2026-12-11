//! Reading `.km003c` captures: `km003c inspect` and `km003c export`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use km003c_lib::capture::Capture;
use km003c_lib::pd_log::format_hex;
use km003c_lib::pd_tracks::{EntryFilter, PdLinks};
use km003c_lib::recording::{
    RecordingFormat, RecordingMetadata, write_measurement_recording, write_measurement_recording_with_unix_time,
};
use km003c_lib::{PdLogEntry, PdRecord, Timed, Timeline};
use serde_json::{Value, json};

use crate::Result;
use crate::live::pd_line;
use crate::pd_filter::{Collapser, Shown, Signature, parse_type, type_matches};
use crate::summary::{Contract, End, Stats, contracts};
use crate::time::{Clock, TimeBase, TimeSpec, local_date_time, wall_clock};

#[derive(Debug, Args)]
pub struct InfoArgs {
    /// The capture to read.
    pub file: PathBuf,
    /// Print every PD message, decoded, with what it answers.
    #[arg(long)]
    pub pd: bool,
    /// Print the summary, the contracts and the PD messages as one JSON
    /// document, the messages with the fields of the PD table and their
    /// `unix_time_ms`. --type, --from and --to select the messages.
    #[arg(long, conflicts_with = "pd")]
    pub json: bool,
    /// How to show times: on the meter's clock, as seconds since the
    /// recording started (`watch` and `export` count from there), or as the
    /// host's wall-clock time when it was recorded.
    #[arg(long, value_enum, default_value = "meter")]
    pub time: TimeBase,
    /// Only PD messages of these types, as the USB PD specification names
    /// them (Request, Source_Capabilities,Request, PS_RDY, GoodCRC…), or
    /// events: connect, disconnect, hard_reset… Implies --pd.
    #[arg(long = "type", value_name = "TYPE", value_delimiter = ',', value_parser = parse_type)]
    pub types: Vec<String>,
    /// Only PD messages from TIME on: seconds in the --time base (since the
    /// start for local and utc), a time of day (20:25:30.5) or a date and
    /// time (2026-12-09 20:25:30, or ISO 8601 with Z or an offset), local
    /// unless --time utc. Implies --pd.
    #[arg(long, value_name = "TIME")]
    pub from: Option<TimeSpec>,
    /// Only PD messages up to TIME, given as for --from. Implies --pd.
    #[arg(long, value_name = "TIME")]
    pub to: Option<TimeSpec>,
    /// Show a run of identical exchanges once, such as a PPS sink's Request
    /// repeated every few seconds with its Accept and PS_RDY, and then one
    /// line with how many more came and until when. Implies --pd.
    #[arg(long, conflicts_with = "json")]
    pub collapse: bool,
}

impl InfoArgs {
    /// Whether text lists the PD messages.
    fn lists_pd(&self) -> bool {
        self.pd || !self.types.is_empty() || self.from.is_some() || self.to.is_some() || self.collapse
    }
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// The capture to read.
    pub file: PathBuf,
    /// Output file, .parquet or .csv; an existing one is kept unless
    /// --force.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Replace the output file if it exists. The new file is written beside
    /// it and renamed over it, so a failed export leaves the old one.
    #[arg(long)]
    pub force: bool,
    /// Output format; inferred from --output.
    #[arg(short, long, value_enum)]
    pub format: Option<ExportFormat>,
    /// Add a `unix_time_ms` column after the 22 of the recording schema:
    /// the host's wall-clock time of each sample, in Unix milliseconds, from
    /// the capture's start time.
    #[arg(long)]
    pub unix_time: bool,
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
    let timeline = Timeline::from_capture(&capture)?;
    let clock = Clock::of(args.time, capture.metadata.started_unix_ms, &timeline);
    let window = Window::new(args, &clock, &timeline)?;
    let contracts = contracts(&capture, &timeline)?;
    let stats = Stats::over(timeline.samples(), 0..timeline.samples().len());
    if args.json {
        return inspect_json(&capture, &timeline, &clock, &window, stats.as_ref(), &contracts);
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
    let started = metadata.started_unix_ms as i64;
    println!(
        "Started:      Unix time {:.3} s ({})",
        metadata.started_unix_ms as f64 / 1000.0,
        if args.time == TimeBase::Utc {
            wall_clock(TimeBase::Utc, started)
        } else {
            local_date_time(started)
        }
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
    if let Some(stats) = &stats {
        print_stats(stats);
    }
    if capture.truncated {
        println!("The file ends early: it was read up to its last complete block.");
    }
    if !contracts.is_empty() {
        print_contracts(&contracts, &timeline, &clock);
    }
    if args.lists_pd() {
        println!();
        print_pd(args, &timeline, &clock, &window);
    }
    Ok(())
}

/// VBUS, current and power over the capture, and what flowed.
fn print_stats(stats: &Stats) {
    println!("VBUS:         {}", stats.vbus_uv.text("V"));
    println!("IBUS:         {}", stats.ibus_ua.text("A"));
    println!("Power:        {}", stats.power_uw.text("W"));
    let both_ways = stats.both_ways();
    let throughput = |amount: f64, unit: &str| {
        if both_ways {
            format!(" ({amount:.3} {unit} through, both ways)")
        } else {
            String::new()
        }
    };
    println!(
        "Charge:       {:.3} mAh{}",
        stats.charge_uah / 1e3,
        throughput(stats.charge_throughput_uah / 1e3, "mAh")
    );
    println!(
        "Energy:       {:.4} Wh{}",
        stats.energy_uwh / 1e6,
        throughput(stats.energy_throughput_uwh / 1e6, "Wh")
    );
}

/// The contracts in turn, two lines each: when, for how long and what was
/// requested, then the means and what flowed.
fn print_contracts(contracts: &[Contract], timeline: &Timeline, clock: &Clock) {
    println!();
    println!("Contracts:");
    let rows: Vec<_> = contracts
        .iter()
        .map(|contract| {
            (
                clock.bracketed(timeline, contract.start_ms),
                duration(contract.end_ms - contract.start_ms),
            )
        })
        .collect();
    let stamp_width = rows.iter().map(|(stamp, _)| stamp.chars().count()).max().unwrap_or(0);
    let duration_width = rows.iter().map(|(_, duration)| duration.len()).max().unwrap_or(0);
    for (contract, (stamp, duration)) in contracts.iter().zip(rows) {
        let until = match contract.ended_by {
            End::Request | End::Capture => String::new(),
            ended_by => format!("; until {}", ended_by.name().replace('_', " ")),
        };
        println!(
            "  {stamp:<stamp_width$}  {duration:>duration_width$}  {}{until}",
            contract.requested_text()
        );
        if let Some(stats) = &contract.stats {
            println!("  {:stamp_width$}  {:duration_width$}  {}", "", "", stats.line());
        }
    }
}

/// A duration for reading: `26.3 s`, `12 min 3 s`, `1 h 02 min`.
fn duration(ms: u64) -> String {
    let seconds = ms as f64 / 1000.0;
    match ms {
        0..60_000 => format!("{seconds:.1} s"),
        60_000..3_600_000 => format!("{} min {:02} s", ms / 60_000, (ms % 60_000) / 1000),
        _ => format!("{} h {:02} min", ms / 3_600_000, (ms % 3_600_000) / 60_000),
    }
}

/// The PD messages `--type`, `--from` and `--to` select.
struct Window {
    types: Vec<String>,
    from_ms: Option<i64>,
    to_ms: Option<i64>,
}

impl Window {
    fn new(args: &InfoArgs, clock: &Clock, timeline: &Timeline) -> Result<Self> {
        let place = |spec: Option<TimeSpec>, flag: &str| -> Result<Option<i64>> {
            spec.map(|spec| {
                spec.resolve(clock, timeline)
                    .ok_or_else(|| format!("cannot place {flag} on this capture's time axis").into())
            })
            .transpose()
        };
        Ok(Self {
            types: args.types.clone(),
            from_ms: place(args.from, "--from")?,
            to_ms: place(args.to, "--to")?,
        })
    }

    fn keeps(&self, timed: &Timed<PdLogEntry>) -> bool {
        let time_ms = timed.time_ms as i64;
        type_matches(&self.types, &timed.value)
            && self.from_ms.is_none_or(|from| time_ms >= from)
            && self.to_ms.is_none_or(|to| time_ms <= to)
    }
}

/// The PD messages as text, as `PdLogEntry::summary` lays them out, with
/// the time in the chosen base.
fn print_pd(args: &InfoArgs, timeline: &Timeline, clock: &Clock, window: &Window) {
    let entries = timeline.pd_entries();
    let stamp = |timed: &Timed<PdLogEntry>| match clock.base {
        // The meter's clock as the entry has it, as before the time bases.
        TimeBase::Meter => format!("[{:.3}s]", timed.value.timestamp.as_seconds()),
        _ => clock.bracketed(timeline, timed.time_ms),
    };
    let indent = |stamp: &str| {
        if clock.base.is_wall_clock() {
            stamp.chars().count() + 3
        } else {
            13
        }
    };
    let links = PdLinks::new(
        timeline,
        EntryFilter {
            good_crc: false,
            diagnostics: false,
        },
    );
    let print = |position: usize| {
        let timed = &entries[position];
        let stamp = stamp(timed);
        let reply = links
            .reply_text(timeline, position)
            .map(|reply| format!("  · {reply}"))
            .unwrap_or_default();
        println!("{stamp} {}{reply}", pd_line(&timed.value));
        let indent = indent(&stamp);
        for detail in &timed.value.details {
            println!("{:indent$}{detail}", "");
        }
    };
    let print_shown = |shown: Shown<usize>| match shown {
        Shown::Item(position) => print(position),
        Shown::Repeats {
            count,
            first_ms,
            last_ms,
            title,
            exchange,
        } => println!(
            "{} {}",
            clock.bracketed(timeline, first_ms),
            Shown::<usize>::repeats_text(count, &title, exchange, &clock.bracketed(timeline, last_ms))
        ),
    };
    let mut collapser = Collapser::default();
    let mut shown = Vec::new();
    for (position, timed) in entries.iter().enumerate() {
        if !window.keeps(timed) {
            continue;
        }
        if !args.collapse {
            print(position);
            continue;
        }
        let starts = !timed.value.is_good_crc() && links.link(position).and_then(|link| link.reply_to).is_none();
        collapser.push(
            position,
            timed.time_ms,
            Signature::new(&timed.value),
            starts,
            &mut shown,
        );
        shown.drain(..).for_each(print_shown);
    }
    collapser.finish(&mut shown);
    shown.into_iter().for_each(print_shown);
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
        if !args.force {
            return Err(format!(
                "{} exists; not overwriting it (--force replaces it)",
                args.output.display()
            )
            .into());
        }
        if same_file(&args.output, &args.file) {
            return Err(format!("{} is the capture being exported", args.output.display()).into());
        }
    }
    let rows = export_measurements(&args.file, &args.output, format, args.unix_time)?;
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "Wrote {rows} measurements to {}", args.output.display())?;
    Ok(())
}

/// Whether two paths name the same existing file.
fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Write the measurements of the capture at `path` to `output`, with a
/// `unix_time_ms` column if asked; returns how many.
pub fn export_measurements(path: &Path, output: &Path, format: RecordingFormat, unix_time: bool) -> Result<usize> {
    let capture = read(path)?;
    let samples = capture.measurements();
    let metadata = RecordingMetadata::new(
        &capture.metadata.model,
        &capture.metadata.firmware,
        capture.metadata.serial.as_deref().unwrap_or_default(),
    );
    if unix_time {
        write_measurement_recording_with_unix_time(
            output,
            format,
            &metadata,
            "capture",
            &samples,
            capture.metadata.started_unix_ms,
        )?;
    } else {
        write_measurement_recording(output, format, &metadata, "capture", &samples)?;
    }
    Ok(samples.len())
}

/// A serialized record with `unix_time_ms` added.
pub fn with_unix_time(record: Value, unix_ms: i64) -> Value {
    match record {
        Value::Object(mut fields) => {
            fields.insert("unix_time_ms".to_owned(), unix_ms.into());
            Value::Object(fields)
        }
        other => other,
    }
}

/// The summary, the contracts and the PD messages as one JSON document.
fn inspect_json(
    capture: &Capture,
    timeline: &Timeline,
    clock: &Clock,
    window: &Window,
    stats: Option<&Stats>,
    contracts: &[Contract],
) -> Result {
    let links = PdLinks::new(
        timeline,
        EntryFilter {
            good_crc: false,
            diagnostics: false,
        },
    );
    let entries = timeline.pd_entries();
    let messages = (0..entries.len())
        .filter(|&position| window.keeps(&entries[position]))
        .filter_map(|position| PdRecord::new(timeline, position, Some(&links)).map(|record| (position, record)))
        .map(|(position, record)| -> Result<Value> {
            Ok(with_unix_time(
                serde_json::to_value(record)?,
                clock.unix_ms(timeline, entries[position].time_ms),
            ))
        })
        .collect::<Result<Vec<_>>>()?;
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
            "pd_messages": entries.len(),
            "trace_reads": capture.pd_traces.len(),
            "truncated": capture.truncated,
            "measurements": stats.map(Stats::json),
            "contracts": contracts.iter().map(|contract| contract.json(timeline, clock)).collect::<Vec<_>>(),
        },
        "messages": messages,
    });
    let mut stdout = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut stdout, &document)?;
    writeln!(stdout)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use km003c_lib::capture::{CaptureMetadata, CaptureWriter, CapturedAdcBlock};
    use km003c_lib::{AdcQueueSampleRaw, DeviceTime, SampleRate};

    /// A directory of its own under the system's temporary one, removed
    /// when dropped.
    pub struct Scratch(pub PathBuf);

    impl Scratch {
        pub fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("km003c-cli-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A capture of `seconds` at 10 SPS, 9 V and -1 A, written to `path`.
    pub fn write_capture(path: &Path, seconds: u32) {
        let mut capture = Capture::default();
        capture.adc_blocks.push(CapturedAdcBlock {
            rate: SampleRate::Sps10,
            samples: (0..seconds * 10)
                .map(|n| AdcQueueSampleRaw {
                    timestamp: DeviceTime::from_millis(10_000 + n * 100),
                    vbus_uv: 9_000_000,
                    ibus_ua: -1_000_000,
                    cc1_raw: 0,
                    cc2_raw: 0,
                    vdp_raw: 0,
                    vdm_raw: 0,
                })
                .collect(),
        });
        let file = std::fs::File::create_new(path).unwrap();
        let mut writer = CaptureWriter::new(file, &CaptureMetadata::new("KM003C", "2.0.7", "2.1"), false).unwrap();
        writer.write_capture(&capture).unwrap();
        writer.finish().unwrap();
    }

    #[test]
    fn export_replaces_an_existing_file_only_with_force() {
        let scratch = Scratch::new("force");
        let capture = scratch.0.join("run.km003c");
        write_capture(&capture, 2);
        let output = scratch.0.join("run.csv");
        std::fs::write(&output, "old").unwrap();
        let args = |output: &Path, force| ExportArgs {
            file: capture.clone(),
            output: output.to_path_buf(),
            format: Some(ExportFormat::Csv),
            force,
            unix_time: false,
        };
        let refused = export(&args(&output, false)).unwrap_err().to_string();
        assert!(refused.contains("--force"), "{refused}");
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "old");
        export(&args(&output, true)).unwrap();
        let written = std::fs::read_to_string(&output).unwrap();
        assert!(written.starts_with("elapsed_us,"), "{written}");
        assert_eq!(written.lines().count(), 21);
        // Not even --force writes a table over the capture it reads.
        assert!(export(&args(&capture, true)).is_err());
        assert!(Capture::read(&std::fs::read(&capture).unwrap()).is_ok());
    }
}
