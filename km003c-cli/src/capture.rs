//! Reading `.km003c` captures: `km003c inspect` and `km003c export`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use km003c_lib::capture::Capture;
use km003c_lib::export::{Bundle, CaptureExport, pd_table_path};
use km003c_lib::pd_log::format_hex;
use km003c_lib::pd_tracks::{EntryFilter, PdLinks};
use km003c_lib::recording::{
    RecordingFormat, RecordingMetadata, write_atomically, write_measurement_recording,
    write_measurement_recording_with_unix_time,
};
use km003c_lib::summary::{Contract, ContractEnd, Spread, Stats, contracts};
use km003c_lib::{DeviceTime, Marker, MeasurementSample, PdLogEntry, PdRecord, Timed, Timeline};
use serde_json::{Value, json};

use crate::Result;
use crate::live::{marker_text, pd_line};
use crate::pd_filter::{Collapser, Shown, Signature, parse_type, type_matches};
use crate::summary::{contract_json, stats_json};
use crate::time::{Clock, TimeBase, TimeSpec, local_date_time, parse_duration, wall_clock};

#[derive(Debug, Args)]
pub struct InfoArgs {
    /// The capture to read.
    pub file: PathBuf,
    /// Print every PD message, decoded, with what it answers.
    #[arg(long)]
    pub pd: bool,
    /// Print the summary, the contracts, the windows of --every and the PD
    /// messages as one JSON document, the messages with the fields of the
    /// PD table and their `unix_time_ms`. --type selects the messages,
    /// --from and --to everything.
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
    /// Only what happened from TIME on: the measurements, the contracts,
    /// cut to the interval, the windows of --every and the PD messages.
    /// TIME is seconds in the --time base (since the start for local and
    /// utc), a time of day (20:25:30.5) or a date and time (2026-12-09
    /// 20:25:30, or ISO 8601 with Z or an offset), local unless --time utc.
    #[arg(long, value_name = "TIME")]
    pub from: Option<TimeSpec>,
    /// Only what happened up to TIME, given as for --from.
    #[arg(long, value_name = "TIME")]
    pub to: Option<TimeSpec>,
    /// Add a table of VBUS, current and power (mean over time, minimum and
    /// maximum), charge and energy for each window of this length: 500ms,
    /// 1s, 5m, 1h. Windows start at --from, or at the first sample.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub every: Option<std::time::Duration>,
    /// Show a run of identical exchanges once, such as a PPS sink's Request
    /// repeated every few seconds with its Accept and PS_RDY, and then one
    /// line with how many more came and until when. Implies --pd.
    #[arg(long, conflicts_with = "json")]
    pub collapse: bool,
}

impl InfoArgs {
    /// Whether text lists the PD messages.
    fn lists_pd(&self) -> bool {
        self.pd || !self.types.is_empty() || self.collapse
    }
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// The capture to read.
    pub file: PathBuf,
    /// Output file; its extension picks what goes in: .parquet or .csv the
    /// measurements, with the PD messages in a table beside them
    /// (NAME.pd.parquet); .txt the PD messages as text; .json as JSON; .zip
    /// everything in one bundle. An existing file is kept unless --force.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Replace the output file if it exists. The new file is written beside
    /// it and renamed over it, so a failed export leaves the old one.
    #[arg(long)]
    pub force: bool,
    /// Output format; inferred from --output.
    #[arg(short, long, value_enum)]
    pub format: Option<ExportFormat>,
    /// Write the measurement table only, without the PD table beside it.
    #[arg(long)]
    pub no_pd: bool,
    /// Keep GoodCRC acknowledgements in the PD text; tables and JSON always
    /// have them.
    #[arg(long)]
    pub good_crc: bool,
    /// Add a `unix_time_ms` column after the 22 of the recording schema:
    /// the host's wall-clock time of each sample, in Unix milliseconds, from
    /// the capture's start time. A bundle's measurements always have it.
    #[arg(long)]
    pub unix_time: bool,
    /// One row per window of this length (500ms, 1s, 5m) instead of one
    /// per sample: VBUS, IBUS, power and the CC and D± lines are their
    /// means over time in the window, the cumulative columns their values
    /// at its end, the gap columns sums over it; windows without samples
    /// are left out.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub resample: Option<std::time::Duration>,
    /// Also write the capture's markers to this CSV file: elapsed_us,
    /// device_time_ms, unix_time_ms, kind and text, one row each.
    #[arg(long, value_name = "FILE")]
    pub markers: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    Parquet,
    Csv,
    /// The PD messages as text.
    Txt,
    /// The PD messages as JSON.
    Json,
    /// Everything in one zip.
    Zip,
}

impl ExportFormat {
    fn from_path(path: &Path) -> Option<Self> {
        let extension = path.extension()?.to_str()?.to_ascii_lowercase();
        Self::value_variants().iter().copied().find(|format| {
            format
                .to_possible_value()
                .is_some_and(|value| value.get_name() == extension)
        })
    }

    const fn table(self) -> Option<RecordingFormat> {
        match self {
            Self::Parquet => Some(RecordingFormat::Parquet),
            Self::Csv => Some(RecordingFormat::Csv),
            Self::Txt | Self::Json | Self::Zip => None,
        }
    }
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
    let samples = window.samples(&timeline);
    let contracts: Vec<_> = contracts(&capture, &timeline)?
        .into_iter()
        .filter_map(|contract| contract.within(window.from_ms, window.to_ms, &timeline))
        .collect();
    let stats = timeline.stats(samples.clone());
    let windows = args
        .every
        .map(|every| windows(&timeline, samples, &window, every))
        .unwrap_or_default();
    if args.json {
        return inspect_json(
            &capture,
            &timeline,
            &clock,
            &window,
            stats.as_ref(),
            &contracts,
            &windows,
        );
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
    if window.from_ms.is_some() || window.to_ms.is_some() {
        let stamp = |time_ms: Option<i64>, or: &str| {
            time_ms.map_or_else(
                || or.to_owned(),
                |time_ms| clock.bracketed(&timeline, time_ms.max(0) as u64),
            )
        };
        println!(
            "Interval:     {} to {}",
            stamp(window.from_ms, "the start"),
            stamp(window.to_ms, "the end")
        );
    }
    match &stats {
        Some(stats) => print_stats(stats),
        None if !timeline.samples().is_empty() => println!("Measurements: none in the interval"),
        None => {}
    }
    if capture.truncated {
        println!("The file ends early: it was read up to its last complete block.");
    }
    if !contracts.is_empty() {
        print_contracts(&contracts, &timeline, &clock);
    }
    let markers: Vec<_> = timeline
        .markers()
        .iter()
        .filter(|marker| window.contains(marker.time_ms))
        .collect();
    if !markers.is_empty() {
        println!();
        println!("Markers:");
        for marker in markers {
            println!(
                "  {}  {}",
                clock.bracketed(&timeline, marker.time_ms),
                marker_text(&marker.value)
            );
        }
    }
    if let Some(every) = args.every {
        print_windows(&windows, every, &timeline, &clock);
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
            ContractEnd::Request | ContractEnd::Capture | ContractEnd::Interval => String::new(),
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

/// What `--from` and `--to` select, and the PD messages `--type` does.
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

    /// The samples inside the interval, by index: from `--from` on, before
    /// `--to`.
    fn samples(&self, timeline: &Timeline) -> std::ops::Range<usize> {
        let samples = timeline.samples();
        let start = self.from_ms.map_or(0, |from| {
            samples.partition_point(|sample| (sample.time_ms as i64) < from)
        });
        let end = self.to_ms.map_or(samples.len(), |to| {
            samples.partition_point(|sample| (sample.time_ms as i64) < to)
        });
        start..end.max(start)
    }

    fn keeps(&self, timed: &Timed<PdLogEntry>) -> bool {
        type_matches(&self.types, &timed.value) && self.contains(timed.time_ms)
    }

    /// Whether a time on the axis lies in the interval.
    fn contains(&self, time_ms: u64) -> bool {
        let time_ms = time_ms as i64;
        self.from_ms.is_none_or(|from| time_ms >= from) && self.to_ms.is_none_or(|to| time_ms <= to)
    }
}

/// One window of `--every`: where it starts on the axis, and what it held.
struct Slice {
    start_ms: u64,
    /// Its samples, by index.
    samples: std::ops::Range<usize>,
    stats: Option<Stats>,
}

/// The samples at `range` in windows of `every`, from the interval's start
/// or the first sample to its end or the last sample.
fn windows(
    timeline: &Timeline,
    range: std::ops::Range<usize>,
    window: &Window,
    every: std::time::Duration,
) -> Vec<Slice> {
    let samples = timeline.samples();
    let (Some(first), Some(last)) = (
        samples.get(range.start),
        range.end.checked_sub(1).and_then(|end| samples.get(end)),
    ) else {
        return Vec::new();
    };
    let every_ms = u64::try_from(every.as_millis()).unwrap_or(u64::MAX).max(1);
    let mut start_ms = window.from_ms.map_or(first.time_ms, |from| from.max(0) as u64);
    let end_ms = window
        .to_ms
        .map_or(last.time_ms + 1, |to| (to.max(0) as u64).max(start_ms));
    let mut slices = Vec::new();
    let mut index = range.start;
    while start_ms < end_ms {
        let stop_ms = start_ms.saturating_add(every_ms).min(end_ms);
        let begin = index;
        while index < range.end && samples[index].time_ms < stop_ms {
            index += 1;
        }
        slices.push(Slice {
            start_ms,
            samples: begin..index,
            stats: timeline.stats(begin..index),
        });
        start_ms = stop_ms;
    }
    slices
}

/// A capture's measurements as one row per window of `every` that has
/// samples, in the recording schema: means over time, the cumulative
/// columns at the window's end (its last interval closed by the next
/// window's first sample) and the gap columns summed over the window.
fn resampled(timeline: &Timeline, every: std::time::Duration) -> Vec<MeasurementSample> {
    let samples = timeline.samples();
    let all = Window {
        types: Vec::new(),
        from_ms: None,
        to_ms: None,
    };
    let rows = windows(timeline, 0..samples.len(), &all, every);
    rows.iter()
        .filter_map(|slice| Some((slice, slice.stats.as_ref()?)))
        .enumerate()
        .map(|(row, (slice, stats))| {
            let first = &samples[slice.samples.start];
            let last = &samples[slice.samples.end - 1].value;
            let closing = &samples[slice.samples.end.min(samples.len() - 1)].value;
            let lead_ms = first.time_ms - slice.start_ms;
            let lines_uv = stats.lines_uv.unwrap_or_default();
            let window = || samples.range(slice.samples.clone()).map(|sample| &sample.value);
            MeasurementSample {
                elapsed_us: first.value.elapsed_us.saturating_sub(lead_ms * 1000),
                sample_index: row as u64,
                timestamp: DeviceTime::from_millis(
                    first
                        .value
                        .timestamp
                        .as_millis()
                        .wrapping_sub(u32::try_from(lead_ms).unwrap_or(u32::MAX)),
                ),
                sample_rate_hz: first.value.sample_rate_hz,
                missing_samples: window()
                    .map(|sample| sample.missing_samples)
                    .fold(0u16, u16::saturating_add),
                gap_duration_us: window().map(|sample| sample.gap_duration_us).sum(),
                interpolated: window().any(|sample| sample.interpolated),
                cumulative_missing_samples: last.cumulative_missing_samples,
                cumulative_interpolated_duration_us: last.cumulative_interpolated_duration_us,
                discarded_repeats: window().map(|sample| sample.discarded_repeats).sum(),
                cumulative_discarded_repeats: last.cumulative_discarded_repeats,
                vbus_uv: stats.vbus_uv.mean.round() as i64,
                ibus_ua: stats.ibus_ua.mean.round() as i64,
                power_uw: stats.power_uw.mean.round() as i64,
                charge_uah: closing.charge_uah,
                energy_uwh: closing.energy_uwh,
                charge_throughput_uah: closing.charge_throughput_uah,
                energy_throughput_uwh: closing.energy_throughput_uwh,
                cc1_uv: lines_uv[0].round() as i64,
                cc2_uv: lines_uv[1].round() as i64,
                dp_uv: lines_uv[2].round() as i64,
                dm_uv: lines_uv[3].round() as i64,
            }
        })
        .collect()
}

/// The windows of `--every` as a table.
fn print_windows(slices: &[Slice], every: std::time::Duration, timeline: &Timeline, clock: &Clock) {
    println!();
    println!(
        "Every {}:",
        duration(u64::try_from(every.as_millis()).unwrap_or(u64::MAX))
    );
    let width = clock.width();
    println!(
        "  {:>width$}  {:>7}  {:>26}  {:>26}  {:>26}  {:>10}  {:>10}",
        clock.heading(),
        "samples",
        "VBUS [V] mean / min / max",
        "IBUS [A] mean / min / max",
        "P [W] mean / min / max",
        "Q [mAh]",
        "E [Wh]"
    );
    for slice in slices {
        let stamp = clock.stamp(timeline, slice.start_ms);
        let Some(stats) = &slice.stats else {
            println!("  {stamp:>width$}  {:>7}  no samples", 0);
            continue;
        };
        let spread = |spread: Spread| {
            format!(
                "{:>8.3} {:>8.3} {:>8.3}",
                spread.mean / 1e6,
                spread.min as f64 / 1e6,
                spread.max as f64 / 1e6
            )
        };
        println!(
            "  {stamp:>width$}  {:>7}  {}  {}  {}  {:>10.3}  {:>10.4}",
            stats.samples,
            spread(stats.vbus_uv),
            spread(stats.ibus_ua),
            spread(stats.power_uw),
            stats.charge_uah / 1e3,
            stats.energy_uwh / 1e6
        );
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
    let mut markers = timeline
        .markers()
        .iter()
        .filter(|marker| window.contains(marker.time_ms))
        .peekable();
    let print_marker = |marker: &Timed<Marker>| {
        println!(
            "{} ** MARK ** {}",
            clock.bracketed(timeline, marker.time_ms),
            marker_text(&marker.value)
        );
    };
    let mut collapser = Collapser::default();
    let mut shown = Vec::new();
    for (position, timed) in entries.iter().enumerate() {
        if !window.keeps(timed) {
            continue;
        }
        while let Some(marker) = markers.next_if(|marker| marker.time_ms < timed.time_ms) {
            print_marker(marker);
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
    markers.for_each(print_marker);
}

pub fn export(args: &ExportArgs) -> Result {
    let format = match (args.format, ExportFormat::from_path(&args.output)) {
        // CSV in a file named .parquet would mislead whatever opens it.
        (Some(explicit), Some(extension)) if explicit != extension => {
            return Err("--format does not match the output filename extension".into());
        }
        (Some(format), _) | (None, Some(format)) => format,
        (None, None) => {
            return Err(
                "cannot tell the format from --output; use .parquet, .csv, .txt, .json or .zip, or --format".into(),
            );
        }
    };
    let table = format.table();
    if table.is_none() && args.no_pd {
        return Err("--no-pd applies to measurement tables, .parquet and .csv".into());
    }
    if !matches!(format, ExportFormat::Parquet | ExportFormat::Csv | ExportFormat::Zip)
        && (args.unix_time || args.resample.is_some())
    {
        return Err("--unix-time and --resample apply to measurements: .parquet, .csv or .zip".into());
    }
    let capture = read(&args.file)?;
    let export = CaptureExport::new(&capture)?;
    let pd_table = (table.is_some() && !args.no_pd && export.has_pd()).then(|| pd_table_path(&args.output));
    // Every output is checked before any is written.
    let outputs: Vec<&PathBuf> = std::iter::once(&args.output)
        .chain(pd_table.as_ref())
        .chain(args.markers.as_ref())
        .collect();
    for (index, path) in outputs.iter().enumerate() {
        if outputs[..index].iter().any(|other| same_target(other, path)) {
            return Err(format!("two outputs would go to {}", path.display()).into());
        }
        writable(path, &args.file, args.force)?;
    }

    let mut stdout = std::io::stdout().lock();
    match format {
        ExportFormat::Parquet | ExportFormat::Csv => {
            let format = table.expect("a table format");
            let rows = export_measurements(&args.file, &args.output, format, args.unix_time, args.resample)?;
            writeln!(stdout, "Wrote {rows} measurements to {}", args.output.display())?;
            if let Some(path) = &pd_table {
                write_atomically(path, |partial| {
                    export.write_pd_table(std::fs::File::create(partial)?, format)?;
                    Ok(())
                })?;
                writeln!(
                    stdout,
                    "Wrote {} PD entries to {}",
                    export.timeline().pd_entries().len(),
                    path.display()
                )?;
            }
        }
        ExportFormat::Txt => {
            let text = export.pd_text(args.good_crc);
            save(&args.output, text.as_bytes())?;
            writeln!(stdout, "Wrote the PD messages to {}", args.output.display())?;
        }
        ExportFormat::Json => {
            let mut document = serde_json::to_vec_pretty(&export.pd_json())?;
            document.push(b'\n');
            save(&args.output, &document)?;
            writeln!(stdout, "Wrote the PD messages to {}", args.output.display())?;
        }
        ExportFormat::Zip => {
            let (samples, source) = measurements(&capture, args.resample)?;
            let bytes = std::fs::read(&args.file)?;
            write_atomically(&args.output, |partial| {
                export.write_bundle(
                    std::fs::File::create(partial)?,
                    Bundle {
                        capture_file: Some(&bytes),
                        samples: &samples,
                        source: &source,
                        tables: RecordingFormat::Csv,
                    },
                )?;
                Ok(())
            })?;
            writeln!(stdout, "Wrote everything to {}", args.output.display())?;
        }
    }
    if let Some(path) = &args.markers {
        let count = write_markers(path, export.timeline())?;
        writeln!(stdout, "Wrote {count} markers to {}", path.display())?;
    }
    Ok(())
}

/// Refuse to write over `path` unless `force`, and never over the capture.
fn writable(path: &Path, capture: &Path, force: bool) -> Result {
    if !path.exists() {
        return Ok(());
    }
    if !force {
        return Err(format!("{} exists; not overwriting it (--force replaces it)", path.display()).into());
    }
    if same_file(path, capture) {
        return Err(format!("{} is the capture being exported", path.display()).into());
    }
    Ok(())
}

/// Write `bytes` to `path` through a temporary file beside it.
fn save(path: &Path, bytes: &[u8]) -> Result {
    write_atomically(path, |partial| Ok(std::fs::write(partial, bytes)?))?;
    Ok(())
}

/// The measurements to export: every sample, or one per window.
fn measurements(capture: &Capture, resample: Option<std::time::Duration>) -> Result<(Vec<MeasurementSample>, String)> {
    Ok(match resample {
        None => (capture.measurements(), "capture".to_owned()),
        Some(every) => (
            resampled(&Timeline::from_capture(capture)?, every),
            format!("capture, mean per {} ms", every.as_millis()),
        ),
    })
}

/// Write the PD table of the capture at `path` beside the measurement table
/// `output`, if the capture has PD; returns where and how many entries.
pub fn export_pd_table(path: &Path, output: &Path, format: RecordingFormat) -> Result<Option<(PathBuf, usize)>> {
    let capture = read(path)?;
    let export = CaptureExport::new(&capture)?;
    if !export.has_pd() {
        return Ok(None);
    }
    let table = pd_table_path(output);
    write_atomically(&table, |partial| {
        export.write_pd_table(std::fs::File::create(partial)?, format)?;
        Ok(())
    })?;
    Ok(Some((table, export.timeline().pd_entries().len())))
}

/// Whether two paths name the same existing file.
fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Whether two output paths, which may not exist yet, lead to one file.
fn same_target(a: &Path, b: &Path) -> bool {
    let place = |path: &Path| {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        Some((parent.canonicalize().ok()?, path.file_name()?.to_owned()))
    };
    a == b || same_file(a, b) || place(a).is_some_and(|a| place(b) == Some(a))
}

/// Write the measurements of the capture at `path` to `output`, with a
/// `unix_time_ms` column if asked; returns how many.
pub fn export_measurements(
    path: &Path,
    output: &Path,
    format: RecordingFormat,
    unix_time: bool,
    resample: Option<std::time::Duration>,
) -> Result<usize> {
    let capture = read(path)?;
    let (samples, source) = measurements(&capture, resample)?;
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
            &source,
            &samples,
            capture.metadata.started_unix_ms,
        )?;
    } else {
        write_measurement_recording(output, format, &metadata, &source, &samples)?;
    }
    Ok(samples.len())
}

/// A marker as JSON: where it lies on the capture's time axis, the host's
/// time when it was added, its kind and text.
fn marker_json(timeline: &Timeline, marker: &Timed<Marker>) -> Value {
    json!({
        "elapsed_us": (timeline.seconds(marker.time_ms) * 1e6).round() as i64,
        "device_time_ms": timeline.device_ms(marker.time_ms),
        "unix_time_ms": marker.value.unix_ms,
        "kind": marker.value.kind.name(),
        "text": marker.value.text,
    })
}

/// Write a capture's markers as CSV: `elapsed_us`, `device_time_ms`,
/// `unix_time_ms` (the host's time when each was added), `kind` and `text`.
fn write_markers(path: &Path, timeline: &Timeline) -> Result<usize> {
    let mut text = String::from("elapsed_us,device_time_ms,unix_time_ms,kind,text\n");
    for marker in timeline.markers() {
        let json = marker_json(timeline, marker);
        let field = |value: &Value| match value {
            Value::Null => String::new(),
            Value::String(text) => format!("\"{}\"", text.replace('"', "\"\"")),
            other => other.to_string(),
        };
        let row: Vec<_> = ["elapsed_us", "device_time_ms", "unix_time_ms", "kind", "text"]
            .iter()
            .map(|key| field(&json[*key]))
            .collect();
        text.push_str(&row.join(","));
        text.push('\n');
    }
    save(path, text.as_bytes())?;
    Ok(timeline.markers().len())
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
    windows: &[Slice],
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
            "interval": (window.from_ms.is_some() || window.to_ms.is_some()).then(|| {
                let place = |time_ms: Option<i64>| time_ms.map(|time_ms| json!({
                    "elapsed_us": (timeline.seconds(time_ms.max(0) as u64) * 1e6).round() as i64,
                    "unix_ms": clock.unix_ms(timeline, time_ms.max(0) as u64),
                }));
                json!({"from": place(window.from_ms), "to": place(window.to_ms)})
            }),
            "measurements": stats.map(stats_json),
            "contracts": contracts.iter().map(|contract| contract_json(contract, timeline, clock)).collect::<Vec<_>>(),
            "windows": windows.iter().map(|slice| json!({
                "start_elapsed_us": (timeline.seconds(slice.start_ms) * 1e6).round() as i64,
                "start_device_time_ms": timeline.device_ms(slice.start_ms),
                "start_unix_ms": clock.unix_ms(timeline, slice.start_ms),
                "measurements": slice.stats.as_ref().map(stats_json),
            })).collect::<Vec<_>>(),
        },
        "markers": timeline
            .markers()
            .iter()
            .filter(|marker| window.contains(marker.time_ms))
            .map(|marker| marker_json(timeline, marker))
            .collect::<Vec<_>>(),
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
        write_marked_capture(path, seconds, &[]);
    }

    /// The same with these markers at its end.
    pub fn write_marked_capture(path: &Path, seconds: u32, markers: &[Marker]) {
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
        for marker in markers {
            writer.mark(marker).unwrap();
        }
        writer.finish().unwrap();
    }

    #[test]
    fn markers_are_listed_and_exported() {
        let scratch = Scratch::new("markers");
        let path = scratch.0.join("run.km003c");
        let note = Marker {
            kind: km003c_lib::MarkerKind::Note,
            text: "phone \"A\", plugged".into(),
            unix_ms: 1_797_000_000_000,
        };
        write_marked_capture(&path, 2, std::slice::from_ref(&note));
        let timeline = Timeline::from_capture(&read(&path).unwrap()).unwrap();
        assert_eq!(timeline.markers().len(), 1);
        let marker = &timeline.markers()[0];
        // At the last sample, 1.9 s in.
        assert_eq!(marker.time_ms, 11_900);
        assert_eq!(marker.value, note);
        let csv = scratch.0.join("markers.csv");
        assert_eq!(write_markers(&csv, &timeline).unwrap(), 1);
        assert_eq!(
            std::fs::read_to_string(&csv).unwrap(),
            "elapsed_us,device_time_ms,unix_time_ms,kind,text\n1900000,11900,1797000000000,\"note\",\"phone \"\"A\"\", plugged\"\n"
        );

        // An existing file is kept without --force, and with it no output
        // replaces another of the same export.
        let args = |output: &str, markers: &str, force| ExportArgs {
            file: path.clone(),
            output: scratch.0.join(output),
            format: None,
            force,
            no_pd: false,
            good_crc: false,
            unix_time: false,
            resample: None,
            markers: Some(scratch.0.join(markers)),
        };
        assert!(export(&args("run.csv", "markers.csv", false)).is_err());
        assert!(!scratch.0.join("run.csv").exists());
        export(&args("run.csv", "markers.csv", true)).unwrap();
        for (markers, force) in [("run.csv", true), ("./run.csv", true), ("new.csv", false)] {
            let output = if force { "run.csv" } else { "new.csv" };
            let refused = export(&args(output, markers, force)).unwrap_err().to_string();
            assert!(refused.contains("two outputs"), "{refused}");
        }
        assert!(!scratch.0.join("new.csv").exists());
        let kept = std::fs::read_to_string(scratch.0.join("run.csv")).unwrap();
        assert!(kept.starts_with("elapsed_us,sample_index,"), "{kept}");
    }

    #[test]
    fn an_interval_and_its_windows_sum_up_what_happened_in_them() {
        let scratch = Scratch::new("windows");
        let path = scratch.0.join("run.km003c");
        write_capture(&path, 10);
        let capture = read(&path).unwrap();
        let timeline = Timeline::from_capture(&capture).unwrap();
        // Meter time 12.0 s to 14.95 s: 30 samples.
        let window = Window {
            types: Vec::new(),
            from_ms: Some(12_000),
            to_ms: Some(14_950),
        };
        let range = window.samples(&timeline);
        assert_eq!(range.len(), 30);
        let stats = timeline.stats(range.clone()).unwrap();
        assert_eq!(stats.vbus_uv.mean, 9e6);
        // Three seconds at -1 A, the sample after the interval closing it.
        assert!(
            (stats.charge_uah + 1e6 * 3.0 / 3600.0).abs() < 1e-6,
            "{}",
            stats.charge_uah
        );

        let slices = windows(&timeline, range, &window, std::time::Duration::from_secs(1));
        assert_eq!(
            slices.iter().map(|slice| slice.start_ms).collect::<Vec<_>>(),
            [12_000, 13_000, 14_000]
        );
        for slice in &slices {
            let stats = slice.stats.unwrap();
            assert_eq!(stats.samples, 10);
            assert!((stats.charge_uah + 1e6 / 3600.0).abs() < 1e-6);
            assert_eq!((stats.ibus_ua.min, stats.ibus_ua.max), (-1_000_000, -1_000_000));
        }

        // Without an interval, from the first sample; a window past the
        // samples says it had none.
        let all = Window {
            types: Vec::new(),
            from_ms: None,
            to_ms: Some(21_000),
        };
        let slices = windows(
            &timeline,
            all.samples(&timeline),
            &all,
            std::time::Duration::from_millis(2_500),
        );
        assert_eq!(slices.len(), 5);
        assert_eq!(slices[0].start_ms, 10_000);
        assert_eq!(slices[3].stats.unwrap().samples, 25);
        assert!(slices[4].stats.is_none());
    }

    #[test]
    fn a_resampled_export_has_a_row_per_window() {
        let scratch = Scratch::new("resample");
        let capture = scratch.0.join("run.km003c");
        write_capture(&capture, 10);
        let output = scratch.0.join("run.csv");
        let rows = export_measurements(
            &capture,
            &output,
            RecordingFormat::Csv,
            true,
            Some(std::time::Duration::from_millis(2_500)),
        )
        .unwrap();
        assert_eq!(rows, 4);
        let timeline = Timeline::from_capture(&read(&capture).unwrap()).unwrap();
        let rows = resampled(&timeline, std::time::Duration::from_millis(2_500));
        assert_eq!(
            rows.iter().map(|row| row.elapsed_us).collect::<Vec<_>>(),
            [0, 2_500_000, 5_000_000, 7_500_000]
        );
        assert!(
            rows.iter()
                .all(|row| row.vbus_uv == 9_000_000 && row.ibus_ua == -1_000_000)
        );
        // The cumulative charge at each window's end: 2.5 s at -1 A each,
        // the last ending at the last sample, 9.9 s in.
        let expected = [2.5, 5.0, 7.5, 9.9].map(|seconds| -1e6 * seconds / 3600.0);
        for (row, expected) in rows.iter().zip(expected) {
            assert!(
                (row.charge_uah - expected).abs() < 1e-6,
                "{} {expected}",
                row.charge_uah
            );
        }
        let csv = std::fs::read_to_string(&output).unwrap();
        assert!(csv.lines().next().unwrap().ends_with(",unix_time_ms"));
        assert_eq!(csv.lines().count(), 5);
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
            no_pd: false,
            good_crc: false,
            unix_time: false,
            resample: None,
            markers: None,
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

    #[test]
    fn export_writes_the_pd_messages_beside_as_text_as_json_and_in_a_bundle() {
        let scratch = Scratch::new("pd");
        let capture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../km003c-slint/tests/fixtures/negotiation.km003c");
        let args = |output: &str, no_pd| ExportArgs {
            file: capture.clone(),
            output: scratch.0.join(output),
            format: None,
            force: false,
            no_pd,
            good_crc: false,
            unix_time: false,
            resample: None,
            markers: None,
        };
        export(&args("run.csv", false)).unwrap();
        let pd = std::fs::read_to_string(scratch.0.join("run.pd.csv")).unwrap();
        assert!(pd.starts_with("index,elapsed_us,device_time_ms,kind,"), "{pd}");
        assert!(pd.contains("Source_Capabilities"));
        // A second export refuses to write over the PD table too.
        assert!(export(&args("other.csv", false)).is_ok());
        std::fs::remove_file(scratch.0.join("other.csv")).unwrap();
        assert!(
            export(&args("other.csv", false))
                .unwrap_err()
                .to_string()
                .contains("other.pd.csv")
        );

        export(&args("only.parquet", true)).unwrap();
        assert!(!scratch.0.join("only.pd.parquet").exists());

        export(&args("run.txt", false)).unwrap();
        let text = std::fs::read_to_string(scratch.0.join("run.txt")).unwrap();
        assert!(text.contains("Source_Capabilities") && text.contains(" ms after "));
        export(&args("run.json", false)).unwrap();
        let json: Value = serde_json::from_str(&std::fs::read_to_string(scratch.0.join("run.json")).unwrap()).unwrap();
        assert_eq!(json["format"], "km003c-pd/1");
        export(&args("run.zip", false)).unwrap();
        let zip = std::fs::read(scratch.0.join("run.zip")).unwrap();
        assert_eq!(&zip[..2], b"PK");
        assert!(export(&args("run.txt", true)).is_err(), "--no-pd is for tables");
    }
}
