//! Reading `.km003c` recordings: `km003c inspect` and `km003c export`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};
use km003c_lib::capture::Capture;
use km003c_lib::export::{Table, TableOptions, write_samples, write_table};
use km003c_lib::pd_log::format_hex;
use km003c_lib::pd_tracks::{EntryFilter, PdLinks};
use km003c_lib::summary::{
    BatterySummary, Contract, ContractEnd, Problem, Spread, Stats, battery, contracts, problems,
};
use km003c_lib::table::{Start, TableError, TableFormat, write_atomically};
use km003c_lib::{DeviceTime, Marker, MeasurementSample, PdLogEntry, PdRecord, Timed, Timeline};
use serde_json::{Value, json};

use crate::Result;
use crate::live::{marker_text, pd_line};
use crate::pd_filter::{Collapser, Shown, Signature, parse_type, type_matches};
use crate::summary::{battery_json, contract_json, problem_json, stats_json};
use crate::time::{Clock, TimeBase, TimeSpec, local_date_time, parse_duration, wall_clock};

/// Which part of a recording, the same for every command that reads one.
#[derive(Debug, Args)]
pub struct IntervalArgs {
    /// How times are shown and given: as seconds since the recording
    /// started, on the meter's clock, or as the host's wall-clock time when
    /// it was recorded.
    #[arg(long, value_enum, default_value = "elapsed")]
    pub time: TimeBase,
    /// Only what happened from TIME on. TIME is seconds since the recording
    /// started (90, or on the meter's clock with --time meter), a time of
    /// day (20:25:30.5) or a date and time (2026-12-09 20:25:30, or ISO 8601
    /// with Z or an offset), local unless --time utc.
    #[arg(long, value_name = "TIME")]
    pub from: Option<TimeSpec>,
    /// Only what happened up to TIME, given as for --from.
    #[arg(long, value_name = "TIME")]
    pub to: Option<TimeSpec>,
}

#[derive(Debug, Args)]
pub struct InfoArgs {
    /// The recording to read, a .km003c file.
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
    #[command(flatten)]
    pub interval: IntervalArgs,
    /// Only PD messages of these types, as the USB PD specification names
    /// them (Request, Source_Capabilities,Request, PS_RDY, GoodCRC…), or
    /// events: connect, disconnect, hard_reset… Implies --pd.
    #[arg(long = "type", value_name = "TYPE", value_delimiter = ',', value_parser = parse_type)]
    pub types: Vec<String>,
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
    /// The recording to read, a .km003c file.
    pub file: PathBuf,
    /// The table to write; .csv and .parquet tell the format. An existing
    /// file is kept unless --force.
    #[arg(short, long)]
    pub output: PathBuf,
    /// Replace the output file if it exists. The new file is written beside
    /// it and renamed over it, so a failed export leaves the old one.
    #[arg(long)]
    pub force: bool,
    /// Output format; inferred from --output.
    #[arg(short, long, value_enum)]
    pub format: Option<ExportFormat>,
    /// The PD messages, a row each, instead of the measurements.
    #[arg(long)]
    pub pd: bool,
    /// The marks, a row each, instead of the measurements.
    #[arg(long, conflicts_with = "pd")]
    pub marks: bool,
    /// The readings of the battery being charged, a row each, instead of
    /// the measurements.
    #[arg(long, conflicts_with_all = ["pd", "marks"])]
    pub battery: bool,
    #[command(flatten)]
    pub interval: IntervalArgs,
    /// One row per window of this length (500ms, 1s, 5m) instead of one
    /// per measurement, as `inspect --every` sums them up: VBUS, IBUS,
    /// power and the CC and D± lines are their means over time in the
    /// window, the cumulative columns their values at its end, the gap
    /// columns sums over it; windows without samples are left out.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration, conflicts_with_all = ["pd", "marks", "battery"])]
    pub every: Option<std::time::Duration>,
    /// Add a `unix_time_ms` column to the measurements: the host's
    /// wall-clock time of each, in Unix milliseconds, from the recording's
    /// start time.
    #[arg(long, conflicts_with_all = ["pd", "marks", "battery"])]
    pub unix_time: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    Parquet,
    Csv,
}

impl From<ExportFormat> for TableFormat {
    fn from(format: ExportFormat) -> Self {
        match format {
            ExportFormat::Parquet => Self::Parquet,
            ExportFormat::Csv => Self::Csv,
        }
    }
}

fn read(path: &Path) -> Result<Capture> {
    let bytes = std::fs::read(path)?;
    Ok(Capture::read(&bytes)?)
}

/// What `inspect` sums up of the interval.
struct Findings {
    stats: Option<Stats>,
    contracts: Vec<Contract>,
    problems: Vec<Problem>,
    battery: Option<BatterySummary>,
    /// Those of `--every`, in turn.
    windows: Vec<Slice>,
}

pub fn inspect(args: &InfoArgs) -> Result {
    let capture = read(&args.file)?;
    let timeline = Timeline::from_capture(&capture)?;
    let clock = Clock::of(args.interval.time, capture.metadata.started_unix_ms, &timeline);
    let window = Window::new(&args.interval, &args.types, &clock, &timeline)?;
    let samples = window.samples(&timeline);
    let findings = Findings {
        stats: timeline.stats(samples.clone()),
        contracts: contracts(&capture, &timeline)?
            .into_iter()
            .filter_map(|contract| contract.within(window.from_ms, window.to_ms, &timeline))
            .collect(),
        problems: problems(&capture, &timeline, &window.range(Table::Pd).unwrap_or(0..=u64::MAX))?,
        battery: battery(&timeline, &window.range(Table::Battery).unwrap_or(0..=u64::MAX)),
        windows: args
            .every
            .map(|every| windows(&timeline, samples, &window, every))
            .unwrap_or_default(),
    };
    if args.json {
        return inspect_json(&capture, &timeline, &clock, &window, &findings);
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
        if args.interval.time == TimeBase::Utc {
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
    match &findings.stats {
        Some(stats) => print_stats(stats),
        None if !timeline.samples().is_empty() => println!("Measurements: none in the interval"),
        None => {}
    }
    if let Some(battery) = &findings.battery {
        let device = capture.battery_source.as_ref().map_or("", |source| &source.device);
        print_battery(device, battery);
    }
    if capture.truncated {
        println!("The file ends early: it was read up to its last complete block.");
    }
    if !findings.contracts.is_empty() {
        print_contracts(&findings.contracts, &timeline, &clock);
    }
    if !findings.problems.is_empty() {
        print_problems(&findings.problems, &timeline, &clock);
    }
    let markers: Vec<_> = timeline
        .markers()
        .iter()
        .filter(|marker| window.contains(marker.time_ms))
        .collect();
    if !markers.is_empty() {
        println!();
        println!("Marks:");
        for marker in markers {
            println!(
                "  {}  {}",
                clock.bracketed(&timeline, marker.time_ms),
                marker_text(&marker.value)
            );
        }
    }
    if let Some(every) = args.every {
        print_windows(&findings.windows, every, &timeline, &clock);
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

/// The battery being charged: how far it came, how warm it got, and what
/// reached it.
fn print_battery(device: &str, battery: &BatterySummary) {
    let mut told = Vec::new();
    if !device.is_empty() {
        told.push(device.to_owned());
    }
    if let (Some(first), Some(last)) = (battery.first.level_percent, battery.last.level_percent) {
        told.push(format!("{first} to {last}%"));
    }
    let degrees = |millis: i32| f64::from(millis) / 1000.0;
    if let Some([low, high]) = battery.temperature_mc {
        let skin = battery
            .skin_temperature_mc
            .map(|[_, high]| format!(" (its surface up to {:.1} °C)", degrees(high)))
            .unwrap_or_default();
        told.push(format!("{:.1} to {:.1} °C{skin}", degrees(low), degrees(high)));
    }
    println!("Battery:      {}", told.join(", "));
    let charging = battery.charging.as_ref();
    if let Some(energy) = charging.map_or(battery.energy_uwh, |charging| charging.energy_uwh) {
        let of = charging
            .and_then(|charging| Some((charging.from_charger_uwh?, charging.efficiency()?)))
            .map(|(taken, efficiency)| {
                format!(
                    " of {:.3} Wh from the charger while it charged, {:.0}%",
                    taken / 1e6,
                    efficiency * 100.0
                )
            })
            .unwrap_or_default();
        let way = if energy < 0.0 { "out of it" } else { "into it" };
        println!("              {:.3} Wh {way}{of}", energy.abs() / 1e6);
    }
    let reached: Vec<_> = charging
        .into_iter()
        .flat_map(|charging| &charging.reached)
        .filter(|(level, _)| [50, 80, 100].contains(level))
        .map(|&(level, after)| format!("{level}% after {}", duration(after)))
        .collect();
    if !reached.is_empty() {
        println!("              {}", reached.join(", "));
    }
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

/// What went wrong in the negotiations, a line each: when first, what, and
/// how often.
fn print_problems(problems: &[Problem], timeline: &Timeline, clock: &Clock) {
    println!();
    println!("Problems:");
    let stamps: Vec<_> = problems
        .iter()
        .map(|problem| clock.bracketed(timeline, problem.first_ms))
        .collect();
    let width = stamps.iter().map(|stamp| stamp.chars().count()).max().unwrap_or(0);
    for (problem, stamp) in problems.iter().zip(stamps) {
        let times = match problem.count {
            1 => String::new(),
            count => format!(
                "; {count} times, the last at {}",
                clock.bracketed(timeline, problem.last_ms)
            ),
        };
        println!("  {stamp:<width$}  {}{times}", problem.text());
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
    fn new(args: &IntervalArgs, types: &[String], clock: &Clock, timeline: &Timeline) -> Result<Self> {
        let place = |spec: Option<TimeSpec>, flag: &str| -> Result<Option<i64>> {
            spec.map(|spec| {
                spec.resolve(clock, timeline)
                    .ok_or_else(|| format!("cannot place {flag} in this recording's time").into())
            })
            .transpose()
        };
        Ok(Self {
            types: types.to_vec(),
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

    /// The interval for a table of `export`, with the same rows as
    /// [`Self::samples`] and [`Self::contains`] select.
    fn range(&self, table: Table) -> Option<std::ops::RangeInclusive<u64>> {
        if self.from_ms.is_none() && self.to_ms.is_none() {
            return None;
        }
        let from = self.from_ms.unwrap_or(0).max(0) as u64;
        // Measurements end before `--to`, so that intervals add up.
        let to = self.to_ms.map_or(u64::MAX, |to| {
            to.saturating_sub(i64::from(table == Table::Measurements)).max(0) as u64
        });
        Some(from..=to)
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
    battery: Option<BatterySummary>,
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
            battery: battery(timeline, &(start_ms..=stop_ms - 1)),
        });
        start_ms = stop_ms;
    }
    slices
}

/// The measurements in `window` as one row per `every` that has samples:
/// means over time, the cumulative columns at the window's end (its last
/// interval closed by the next window's first sample) and the gap columns
/// summed over the window.
fn resampled(timeline: &Timeline, window: &Window, every: std::time::Duration) -> Vec<MeasurementSample> {
    let samples = timeline.samples();
    let rows = windows(timeline, window.samples(timeline), window, every);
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
    // What the battery came to in each, where there is one.
    let any_battery = slices.iter().any(|slice| slice.battery.is_some());
    let battery_headings = if any_battery {
        format!("  {:>7}  {:>8}  {:>8}", "bat [%]", "bat [°C]", "bat [W]")
    } else {
        String::new()
    };
    println!(
        "  {:>width$}  {:>7}  {:>26}  {:>26}  {:>26}  {:>10}  {:>10}{battery_headings}",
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
        let battery = slice.battery.as_ref().map_or_else(String::new, |battery| {
            let or_none = |value: Option<String>| value.unwrap_or_else(|| "-".to_owned());
            let last = battery.last;
            format!(
                "  {:>7}  {:>8}  {:>8}",
                or_none(last.level_percent.map(|level| level.to_string())),
                or_none(
                    last.temperature_mc
                        .map(|degrees| format!("{:.1}", f64::from(degrees) / 1e3))
                ),
                or_none(battery.mean_power_uw().map(|power| format!("{:.3}", power / 1e6))),
            )
        });
        println!(
            "  {stamp:>width$}  {:>7}  {}  {}  {}  {:>10.3}  {:>10.4}{battery}",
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
    let format = match (args.format.map(TableFormat::from), TableFormat::from_path(&args.output)) {
        // CSV in a file named .parquet would mislead whatever opens it.
        (Some(explicit), Some(extension)) if explicit != extension => {
            return Err("--format does not match the output filename extension".into());
        }
        (Some(format), _) | (None, Some(format)) => format,
        (None, None) => {
            return Err("cannot tell the format from --output; use .csv or .parquet, or --format".into());
        }
    };
    let (table, rows_are) = match (args.pd, args.marks, args.battery) {
        (true, ..) => (Table::Pd, "PD messages"),
        (_, true, _) => (Table::Markers, "marks"),
        (.., true) => (Table::Battery, "battery readings"),
        _ => (Table::Measurements, "measurements"),
    };
    writable(&args.output, &args.file, args.force)?;
    let capture = read(&args.file)?;
    let timeline = Timeline::from_capture(&capture)?;
    let metadata = &capture.metadata;
    let clock = Clock::of(args.interval.time, metadata.started_unix_ms, &timeline);
    let window = Window::new(&args.interval, &[], &clock, &timeline)?;
    let mut count = 0;
    let written = write_atomically(&args.output, |partial| {
        let file = std::fs::File::create(partial)?;
        count = if let Some(every) = args.every {
            let rows = resampled(&timeline, &window, every);
            let start = timeline
                .samples()
                .front()
                .filter(|_| args.unix_time)
                .map(|first| Start {
                    unix_ms: metadata.started_unix_ms,
                    elapsed_us: first.value.elapsed_us,
                });
            let source = format!("capture, mean per {} ms", every.as_millis());
            write_samples(file, format, metadata, &source, rows.into_iter(), start)?.1
        } else {
            let options = TableOptions {
                range: window.range(table),
                unix_time: args.unix_time,
                ..TableOptions::new(table, format)
            };
            write_table(file, &timeline, metadata, &options)?.1
        };
        Ok(())
    });
    match written {
        Err(TableError::NoRows) if window.range(table).is_some() => {
            return Err(format!("no {rows_are} between --from and --to").into());
        }
        Err(TableError::NoRows) => return Err(format!("the recording has no {rows_are}").into()),
        written => written?,
    }
    writeln!(
        std::io::stdout(),
        "Wrote {count} {rows_are} to {}",
        args.output.display()
    )?;
    Ok(())
}

/// Refuse to write over `path` unless `force`, and never over the recording.
fn writable(path: &Path, capture: &Path, force: bool) -> Result {
    if !path.exists() {
        return Ok(());
    }
    if !force {
        return Err(format!("{} exists; not overwriting it (--force replaces it)", path.display()).into());
    }
    if matches!((path.canonicalize(), capture.canonicalize()), (Ok(a), Ok(b)) if a == b) {
        return Err(format!("{} is the recording itself", path.display()).into());
    }
    Ok(())
}

/// A marker as JSON: where it lies on the capture's time axis, the host's
/// time of that moment, its kind and text.
fn marker_json(timeline: &Timeline, marker: &Timed<Marker>) -> Value {
    json!({
        "elapsed_us": (timeline.seconds(marker.time_ms) * 1e6).round() as i64,
        "device_time_ms": timeline.device_ms(marker.time_ms),
        "unix_time_ms": marker.value.unix_ms,
        "kind": marker.value.kind.name(),
        "text": marker.value.text,
    })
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
fn inspect_json(capture: &Capture, timeline: &Timeline, clock: &Clock, window: &Window, findings: &Findings) -> Result {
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
        "format": "km003c-inspect/1",
        "metadata": {
            "model": metadata.model,
            "firmware": metadata.firmware,
            "hardware": metadata.hardware,
            "software": metadata.software,
            "started_unix_time_ms": metadata.started_unix_ms,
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
                    "unix_time_ms": clock.unix_ms(timeline, time_ms.max(0) as u64),
                }));
                json!({"from": place(window.from_ms), "to": place(window.to_ms)})
            }),
            "measurements": findings.stats.as_ref().map(stats_json),
            "contracts": findings.contracts.iter().map(|contract| contract_json(contract, timeline, clock)).collect::<Vec<_>>(),
            "battery": findings.battery.as_ref().map(|summary| battery_json(summary, timeline, capture.battery_source.as_ref())),
            "problems": findings.problems.iter().map(|problem| problem_json(problem, timeline, clock)).collect::<Vec<_>>(),
            "windows": findings.windows.iter().map(|slice| json!({
                "start_elapsed_us": (timeline.seconds(slice.start_ms) * 1e6).round() as i64,
                "start_device_time_ms": timeline.device_ms(slice.start_ms),
                "start_unix_time_ms": clock.unix_ms(timeline, slice.start_ms),
                "measurements": slice.stats.as_ref().map(stats_json),
                "battery": slice.battery.as_ref().map(|summary| battery_json(summary, timeline, None)),
            })).collect::<Vec<_>>(),
        },
        "marks": timeline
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
        let csv = scratch.0.join("marks.csv");
        export(&ExportArgs {
            marks: true,
            ..export_args(&path, &csv)
        })
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(&csv).unwrap(),
            "elapsed_us,device_time_ms,unix_time_ms,kind,text\n1900000,11900,1797000000000,note,\"phone \"\"A\"\", plugged\"\n"
        );
    }

    /// `km003c export FILE -o OUTPUT`.
    fn export_args(file: &Path, output: &Path) -> ExportArgs {
        ExportArgs {
            file: file.to_path_buf(),
            output: output.to_path_buf(),
            force: false,
            format: None,
            pd: false,
            marks: false,
            battery: false,
            interval: IntervalArgs {
                time: TimeBase::Elapsed,
                from: None,
                to: None,
            },
            every: None,
            unix_time: false,
        }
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
        let every = std::time::Duration::from_millis(2_500);
        export(&ExportArgs {
            every: Some(every),
            unix_time: true,
            ..export_args(&capture, &output)
        })
        .unwrap();
        let timeline = Timeline::from_capture(&read(&capture).unwrap()).unwrap();
        let all = Window {
            types: Vec::new(),
            from_ms: None,
            to_ms: None,
        };
        let rows = resampled(&timeline, &all, every);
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
        let refused = export(&export_args(&capture, &output)).unwrap_err().to_string();
        assert!(refused.contains("--force"), "{refused}");
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "old");
        let forced = |output: &Path| ExportArgs {
            force: true,
            format: Some(ExportFormat::Csv),
            ..export_args(&capture, output)
        };
        // An export that fails leaves it too.
        let none = export(&ExportArgs {
            pd: true,
            ..forced(&output)
        });
        assert_eq!(none.unwrap_err().to_string(), "the recording has no PD messages");
        assert_eq!(std::fs::read_to_string(&output).unwrap(), "old");
        export(&forced(&output)).unwrap();
        let written = std::fs::read_to_string(&output).unwrap();
        assert!(written.starts_with("elapsed_us,"), "{written}");
        assert_eq!(written.lines().count(), 21);
        // Not even --force writes a table over the capture it reads.
        assert!(export(&forced(&capture)).is_err());
        assert!(Capture::read(&std::fs::read(&capture).unwrap()).is_ok());
    }

    #[test]
    fn export_writes_one_table_of_the_interval_inspect_shows() {
        let scratch = Scratch::new("tables");
        let capture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../km003c-slint/tests/fixtures/negotiation.km003c");
        let table = |name: &str, pd, from: &str, to: &str| {
            let output = scratch.0.join(name);
            let mut args = export_args(&capture, &output);
            args.pd = pd;
            args.interval.from = Some(from.parse().unwrap());
            args.interval.to = Some(to.parse().unwrap());
            export(&args).map(|()| std::fs::read_to_string(output).unwrap())
        };
        let measurements = table("run.csv", false, "9", "11").unwrap();
        // From 9 s to the last sample before 11 s, with the recording's times.
        assert_eq!(measurements.lines().count(), 2_001);
        assert!(measurements.lines().nth(1).unwrap().starts_with("9000000,"));
        let timeline = Timeline::from_capture(&read(&capture).unwrap()).unwrap();
        let clock = Clock::of(TimeBase::Elapsed, 0, &timeline);
        let interval = IntervalArgs {
            time: TimeBase::Elapsed,
            from: Some("9".parse().unwrap()),
            to: Some("11".parse().unwrap()),
        };
        let window = Window::new(&interval, &[], &clock, &timeline).unwrap();
        assert_eq!(window.samples(&timeline).len(), 2_000, "as inspect counts them");

        let pd = table("pd.csv", true, "9", "11").unwrap();
        assert!(pd.starts_with("index,elapsed_us,") && pd.contains(",Request,"));
        assert!(!pd.contains(",Reject,"), "that comes at 20 s");
        assert_eq!(std::fs::read_dir(&scratch.0).unwrap().count(), 2, "one file each");
        let refused = table("none.csv", true, "1", "2").unwrap_err().to_string();
        assert_eq!(refused, "no PD messages between --from and --to");
        assert!(!scratch.0.join("none.csv").exists());
    }
}
