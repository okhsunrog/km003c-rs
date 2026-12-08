//! `km003c watch` and `km003c record`: one stream from the meter, shown as
//! text or JSON Lines, and for `record` also written to a `.km003c` capture.
//!
//! Data goes to stdout, everything about it (what streams, warnings, the
//! totals) to stderr. A closed stdout, as `watch | head` leaves, stops the
//! stream like Ctrl+C does.

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::Args;
use km003c_lib::capture::{CAPTURE_EXTENSION, CaptureMetadata, CaptureWriter};
use km003c_lib::pd_log::format_hex;
use km003c_lib::pd_tracks::{EntryFilter, PdLinks, direction, short_label};
use km003c_lib::recording::RecordingFormat;
use km003c_lib::stream::{LiveStream, StreamPlan};
use km003c_lib::uom::si::electric_current::milliampere;
use km003c_lib::uom::si::electric_potential::millivolt;
use km003c_lib::{
    KM003C, MeasurementRow, PdLogEntry, PdLogKind, PdRecord, Pushed, SampleRate, Timeline, TimelineCapacity,
};
use serde_json::json;

use crate::Result;
use crate::adc::RateArg;
use crate::stop::Stop;

/// A line on stderr that cannot panic: `watch 2>&1 | head` closes it too,
/// and the stream must still stop on the meter.
macro_rules! note {
    ($($arg:tt)*) => {{
        let _ = writeln!(io::stderr(), $($arg)*);
    }};
}

/// What to stream; the same for `watch` and `record`.
#[derive(Debug, Clone, Args)]
pub struct StreamArgs {
    /// AdcQueue samples per second.
    #[arg(long, value_enum, default_value = "1000", conflicts_with = "no_adc")]
    pub rate: RateArg,
    /// Leave out AdcQueue samples.
    #[arg(long)]
    pub no_adc: bool,
    /// Leave out PD messages.
    #[arg(long)]
    pub no_pd: bool,
    /// Also stream the firmware's Type-C and protocol trace.
    #[arg(long)]
    pub trace: bool,
    /// Stop after this many seconds; Ctrl+C stops earlier.
    #[arg(short, long, value_parser = clap::value_parser!(u64).range(1..))]
    pub duration: Option<u64>,
}

impl StreamArgs {
    pub fn plan(&self) -> StreamPlan {
        StreamPlan {
            adc: (!self.no_adc).then(|| self.rate.into()),
            pd: !self.no_pd,
            trace: self.trace,
        }
    }

    /// Checks that need no meter, made before touching USB.
    pub fn check(&self) -> Result {
        if self.plan().is_empty() {
            return Err("nothing to stream: --no-adc and --no-pd leave only --trace, which was not given".into());
        }
        Ok(())
    }
}

/// How the stream is shown.
#[derive(Debug, Clone, Args)]
pub struct ShowArgs {
    /// Show every N-th sample. Text shows about ten a second by default
    /// (`record` none), JSON every one.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub every: Option<u64>,
    /// Print JSON Lines: a `header`, then `sample`, `pd`, `status` and
    /// `trace` records, and a `summary` at the end. Samples have the
    /// columns of Parquet and CSV recordings, PD messages those of the PD
    /// table.
    #[arg(long)]
    pub json: bool,
    /// Show GoodCRC acknowledgements in text; JSON always has them.
    #[arg(long)]
    pub good_crc: bool,
    /// Show each PD message's bytes in text.
    #[arg(long)]
    pub hex: bool,
}

#[derive(Debug, Args)]
pub struct WatchArgs {
    #[command(flatten)]
    pub stream: StreamArgs,
    #[command(flatten)]
    pub show: ShowArgs,
}

#[derive(Debug, Args)]
pub struct RecordArgs {
    /// Where to record: a .km003c capture, or a .parquet or .csv table,
    /// which records NAME.km003c beside it and exports its measurements
    /// when the recording stops. Defaults to `km003c-<unix time>.km003c`.
    /// Nothing is overwritten.
    pub file: Option<PathBuf>,
    #[command(flatten)]
    pub stream: StreamArgs,
    #[command(flatten)]
    pub show: ShowArgs,
    /// Show nothing while recording.
    #[arg(short, long, conflicts_with = "json")]
    pub quiet: bool,
    /// A title for the capture.
    #[arg(long)]
    pub title: Option<String>,
    /// A note for the capture.
    #[arg(long)]
    pub note: Option<String>,
    /// Store the meter's serial number and UUID in the file.
    #[arg(long)]
    pub identify: bool,
    /// Keep every response whole as well, for protocol research.
    #[arg(long)]
    pub raw: bool,
}

/// The files a recording writes.
struct Targets {
    capture: PathBuf,
    table: Option<(PathBuf, RecordingFormat)>,
}

impl RecordArgs {
    /// Checks that need no meter, made before touching USB.
    pub fn check(&self) -> Result {
        self.stream.check()?;
        if self.file.is_some() {
            self.targets(0)?;
        }
        Ok(())
    }

    fn targets(&self, started_unix_s: u64) -> Result<Targets> {
        let targets = match &self.file {
            None => Targets {
                capture: PathBuf::from(format!("km003c-{started_unix_s}.{CAPTURE_EXTENSION}")),
                table: None,
            },
            Some(path) if path.extension().is_some_and(|extension| extension == CAPTURE_EXTENSION) => Targets {
                capture: path.clone(),
                table: None,
            },
            Some(path) => match RecordingFormat::from_path(path) {
                Some(format) => Targets {
                    capture: path.with_extension(CAPTURE_EXTENSION),
                    table: Some((path.clone(), format)),
                },
                None => {
                    return Err(format!(
                        "cannot tell what to record from {}: use .{CAPTURE_EXTENSION}, .parquet or .csv",
                        path.display()
                    )
                    .into());
                }
            },
        };
        for path in std::iter::once(&targets.capture).chain(targets.table.as_ref().map(|(path, _)| path)) {
            if path.exists() {
                return Err(format!("{} exists; not overwriting it", path.display()).into());
            }
        }
        Ok(targets)
    }
}

pub async fn watch(device: &mut KM003C, args: WatchArgs, stop: Stop) -> Result {
    args.stream.check()?;
    if stop.requested() {
        return Ok(());
    }
    let plan = args.stream.plan();
    let state = device.state().ok_or("streaming needs the vendor interface")?;
    let metadata = CaptureMetadata::from_device(state, false);
    let mode = if args.show.json { Mode::Json } else { Mode::Text };
    let every = args.show.every.or_else(|| match mode {
        Mode::Json => Some(1),
        _ => plan.adc.map(text_every),
    });
    let mut printer = Printer::new(mode, every, &args.show, plan);
    let ended = run(
        device,
        plan,
        args.stream.duration,
        stop,
        &mut printer,
        &metadata,
        None,
        false,
    )
    .await?;
    printer.finish(&ended, None)
}

pub async fn record(device: &mut KM003C, args: RecordArgs, stop: Stop) -> Result {
    args.stream.check()?;
    if stop.requested() {
        note!("Stopped before recording.");
        return Ok(());
    }
    let plan = args.stream.plan();
    let state = device.state().ok_or("recording needs the vendor interface")?;
    let mut metadata = CaptureMetadata::from_device(state, args.identify);
    if let Some(title) = &args.title {
        metadata = metadata.with_title(title);
    }
    if let Some(note) = &args.note {
        metadata = metadata.with_note(note);
    }
    let targets = args.targets(metadata.started_unix_ms / 1000)?;
    let mode = if args.quiet {
        Mode::Quiet
    } else if args.show.json {
        Mode::Json
    } else {
        Mode::Text
    };
    let every = args.show.every.or_else(|| (mode == Mode::Json).then_some(1));
    let mut printer = Printer::new(mode, every, &args.show, plan);
    let capture = Recording {
        path: &targets.capture,
        metadata: &metadata,
        raw: args.raw,
    };
    let ended = run(
        device,
        plan,
        args.stream.duration,
        stop,
        &mut printer,
        &metadata,
        Some(capture),
        mode == Mode::Text,
    )
    .await?;
    let size = std::fs::metadata(&targets.capture).map_or(0, |metadata| metadata.len());
    note!("Saved {} ({:.1} KiB)", targets.capture.display(), size as f64 / 1024.0);
    if let Some((table, format)) = &targets.table {
        let rows = crate::capture::export_measurements(&targets.capture, table, *format)?;
        note!("Exported {rows} measurements to {}", table.display());
    }
    printer.finish(&ended, Some(&targets.capture))
}

/// Text shows about ten samples a second.
const fn text_every(rate: SampleRate) -> u64 {
    match rate {
        SampleRate::Sps2 | SampleRate::Sps10 => 1,
        SampleRate::Sps50 => 5,
        SampleRate::Sps1000 => 100,
    }
}

/// Where `record` writes its capture.
struct Recording<'a> {
    path: &'a Path,
    metadata: &'a CaptureMetadata,
    raw: bool,
}

/// Why a stream ended without an error.
enum Ended {
    Stopped,
    Elapsed,
    /// Whatever read the output went away.
    OutputClosed,
}

/// Run the stream until Ctrl+C, the time limit, a closed stdout or an
/// error, and stop it on the meter in every case.
#[allow(clippy::too_many_arguments)]
async fn run(
    device: &mut KM003C,
    plan: StreamPlan,
    duration: Option<u64>,
    mut stop: Stop,
    printer: &mut Printer,
    metadata: &CaptureMetadata,
    recording: Option<Recording<'_>>,
    progress: bool,
) -> Result<Ended> {
    let rate = plan.adc.unwrap_or(SampleRate::Sps1000);
    let mut stream = LiveStream::start(device, plan).await?;
    // The file exists only once the streams run: a failed start leaves no
    // empty capture behind to block the next attempt under the same name.
    let mut writer = match recording
        .as_ref()
        .map(|recording| -> Result<_> {
            let file = File::create_new(recording.path)?;
            Ok(CaptureWriter::new(
                BufWriter::new(file),
                recording.metadata,
                recording.raw,
            )?)
        })
        .transpose()
    {
        Ok(writer) => writer,
        Err(error) => {
            let _ = stream.stop().await;
            return Err(error);
        }
    };

    describe(plan, metadata, recording.as_ref().map(|recording| recording.path));
    let limit = duration.map(Duration::from_secs);
    let started = Instant::now();
    let mut timeline = Timeline::live(TimelineCapacity {
        samples: 1 << 14,
        statuses: 1 << 10,
        pd_entries: 1 << 14,
        trace_entries: 1 << 12,
    });
    let mut last_report = Duration::ZERO;
    let outcome: Result<Ended> = async {
        printer.header(metadata, plan)?;
        loop {
            if stop.requested() {
                return Ok(Ended::Stopped);
            }
            if limit.is_some_and(|limit| started.elapsed() >= limit) {
                return Ok(Ended::Elapsed);
            }
            tokio::select! {
                biased;
                () = stop.wait() => return Ok(Ended::Stopped),
                () = stream.wait() => {}
            }
            let Some(frame) = stream.poll().await? else { continue };
            if let Some(writer) = writer.as_mut() {
                writer.record(&frame.frame, rate)?;
            }
            match frame.packet {
                Ok(packet) => {
                    let pushed = timeline.push_packet(packet, km003c_lib::runtime::Instant::now());
                    if let Err(error) = printer.show(&timeline, pushed) {
                        if error.kind() == io::ErrorKind::BrokenPipe {
                            return Ok(Ended::OutputClosed);
                        }
                        return Err(error.into());
                    }
                }
                Err(error) => note!("A response did not decode ({error}); the capture keeps it whole."),
            }
            if progress && started.elapsed().saturating_sub(last_report) >= Duration::from_secs(5) {
                last_report = started.elapsed();
                note!(
                    "[{:>7.1} s] {} samples, {} PD messages",
                    last_report.as_secs_f64(),
                    printer.totals.samples,
                    printer.totals.pd_messages
                );
            }
        }
    }
    .await;

    // Stop the streams and close the file after an error or Ctrl+C too.
    let stopped = stream.stop().await;
    let finished = writer.map(|writer| -> Result {
        let file = writer.finish()?.into_inner().map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        Ok(())
    });
    if let (Err(error), Some(Err(_))) = (&outcome, &finished) {
        note!("Recording failed: {error}");
    }
    if let Some(finished) = finished {
        finished.map_err(|error| format!("could not finish the capture: {error}"))?;
    }
    let ended = outcome?;
    stopped?;
    Ok(ended)
}

/// Tell what streams, on stderr.
fn describe(plan: StreamPlan, metadata: &CaptureMetadata, file: Option<&Path>) {
    let mut what = Vec::new();
    if let Some(rate) = plan.adc {
        what.push(format!("AdcQueue at {} SPS", rate.hz()));
    }
    if plan.pd {
        what.push("PD".to_owned());
    }
    if plan.trace {
        what.push("firmware trace".to_owned());
    }
    let into = file.map(|file| format!(" into {}", file.display())).unwrap_or_default();
    note!(
        "{} (firmware {}): {}{into}. Ctrl+C stops.",
        metadata.model,
        metadata.firmware,
        what.join(", ")
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Text,
    Json,
    Quiet,
}

/// What came through, for the summary.
#[derive(Debug, Default)]
struct Totals {
    samples: u64,
    missing: u64,
    repeats: u64,
    pd_messages: u64,
    first_us: Option<u64>,
    last_us: u64,
    vbus_uv: Option<(i64, i64)>,
}

impl Totals {
    fn observe(&mut self, timeline: &Timeline, pushed: Pushed) {
        let samples = timeline.samples();
        for sample in samples.iter().skip(samples.len().saturating_sub(pushed.samples)) {
            let sample = &sample.value;
            self.samples += 1;
            self.missing += u64::from(sample.missing_samples);
            self.repeats += u64::from(sample.discarded_repeats);
            self.first_us.get_or_insert(sample.elapsed_us);
            self.last_us = sample.elapsed_us;
            let (low, high) = self.vbus_uv.unwrap_or((sample.vbus_uv, sample.vbus_uv));
            self.vbus_uv = Some((low.min(sample.vbus_uv), high.max(sample.vbus_uv)));
        }
        let entries = timeline.pd_entries();
        self.pd_messages += entries
            .iter()
            .skip(entries.len().saturating_sub(pushed.pd_entries))
            .filter(|entry| matches!(entry.value.kind, PdLogKind::Message(_)) && !entry.value.is_good_crc())
            .count() as u64;
    }

    /// Samples per second on the meter's clock.
    fn delivered_rate(&self) -> Option<f64> {
        let span = self.last_us.checked_sub(self.first_us?)?;
        (span > 0).then(|| (self.samples - 1) as f64 * 1e6 / span as f64)
    }
}

struct Printer {
    out: BufWriter<io::Stdout>,
    mode: Mode,
    every: Option<u64>,
    good_crc: bool,
    hex: bool,
    plan: StreamPlan,
    totals: Totals,
    table_header: bool,
}

/// One thing to print, by its place in the timeline.
enum Item {
    Sample(usize),
    Status(usize),
    Pd(usize),
    Trace(usize),
}

impl Printer {
    fn new(mode: Mode, every: Option<u64>, show: &ShowArgs, plan: StreamPlan) -> Self {
        Self {
            out: BufWriter::new(io::stdout()),
            mode,
            every,
            good_crc: show.good_crc,
            hex: show.hex,
            plan,
            totals: Totals::default(),
            table_header: false,
        }
    }

    fn header(&mut self, metadata: &CaptureMetadata, plan: StreamPlan) -> io::Result<()> {
        if self.mode != Mode::Json {
            return Ok(());
        }
        let header = json!({
            "format": "km003c-stream/1",
            "started_unix_ms": metadata.started_unix_ms,
            "meter": {
                "model": metadata.model,
                "firmware": metadata.firmware,
                "hardware": metadata.hardware,
                "serial": metadata.serial,
                "uuid": metadata.uuid,
            },
            "adc_rate_hz": plan.adc.map(SampleRate::hz),
            "pd": plan.pd,
            "trace": plan.trace,
        });
        record_line(&mut self.out, "header", &header.to_string())?;
        self.out.flush()
    }

    /// Show what a poll added, in time order.
    fn show(&mut self, timeline: &Timeline, pushed: Pushed) -> io::Result<()> {
        let first_sample = self.totals.samples;
        self.totals.observe(timeline, pushed);
        if self.mode == Mode::Quiet {
            return Ok(());
        }
        let mut items: Vec<(u64, Item)> = Vec::new();
        let tail = |len: usize, count: usize| len.saturating_sub(count)..len;
        let samples = timeline.samples();
        for (offset, position) in tail(samples.len(), pushed.samples).enumerate() {
            let number = first_sample + offset as u64;
            if self.every.is_some_and(|every| number.is_multiple_of(every)) {
                items.push((samples[position].time_ms, Item::Sample(position)));
            }
        }
        // Status blocks stand in for samples only without AdcQueue.
        if self.mode == Mode::Json && self.plan.adc.is_none() {
            let statuses = timeline.statuses();
            for position in tail(statuses.len(), pushed.statuses) {
                items.push((statuses[position].time_ms, Item::Status(position)));
            }
        }
        let entries = timeline.pd_entries();
        for position in tail(entries.len(), pushed.pd_entries) {
            items.push((entries[position].time_ms, Item::Pd(position)));
        }
        let traces = timeline.trace_entries();
        for position in tail(traces.len(), pushed.trace_entries) {
            items.push((traces[position].time_ms, Item::Trace(position)));
        }
        items.sort_by_key(|(time_ms, _)| *time_ms);

        let links = (pushed.pd_entries > 0).then(|| {
            PdLinks::new(
                timeline,
                EntryFilter {
                    good_crc: false,
                    diagnostics: false,
                },
            )
        });
        for (_, item) in items {
            match self.mode {
                Mode::Json => self.json(timeline, &item, links.as_ref())?,
                Mode::Text => self.text(timeline, &item, links.as_ref())?,
                Mode::Quiet => {}
            }
        }
        self.out.flush()
    }

    fn json(&mut self, timeline: &Timeline, item: &Item, links: Option<&PdLinks>) -> io::Result<()> {
        let elapsed_us = |time_ms| (timeline.seconds(time_ms) * 1e6).round() as i64;
        match *item {
            Item::Sample(position) => {
                let row = MeasurementRow::new(timeline.samples()[position].value);
                record_line(&mut self.out, "sample", &serde_json::to_string(&row)?)
            }
            Item::Pd(position) => match PdRecord::new(timeline, position, links) {
                Some(record) => record_line(&mut self.out, "pd", &serde_json::to_string(&record.live())?),
                None => Ok(()),
            },
            Item::Status(position) => {
                let status = &timeline.statuses()[position];
                let line = json!({
                    "elapsed_us": elapsed_us(status.time_ms),
                    "device_time_ms": status.value.timestamp.as_millis(),
                    "vbus_mv": status.value.vbus.get::<millivolt>().round() as i64,
                    "ibus_ma": status.value.ibus.get::<milliampere>().round() as i64,
                    "cc1_mv": status.value.cc1.get::<millivolt>().round() as i64,
                    "cc2_mv": status.value.cc2.get::<millivolt>().round() as i64,
                });
                record_line(&mut self.out, "status", &line.to_string())
            }
            Item::Trace(position) => {
                let trace = &timeline.trace_entries()[position];
                let line = json!({
                    "elapsed_us": elapsed_us(trace.time_ms),
                    "device_time_ms": trace.value.timestamp.as_millis(),
                    "source": trace.value.source,
                    "label": trace.value.label,
                });
                record_line(&mut self.out, "trace", &line.to_string())
            }
        }
    }

    fn text(&mut self, timeline: &Timeline, item: &Item, links: Option<&PdLinks>) -> io::Result<()> {
        match *item {
            Item::Sample(position) => {
                let timed = &timeline.samples()[position];
                let sample = &timed.value;
                if !self.table_header {
                    self.table_header = true;
                    writeln!(
                        self.out,
                        "{:>9}  {:>8} {:>8} {:>8} {:>7} {:>7} {:>7} {:>7}",
                        "s", "VBUS V", "IBUS A", "P W", "CC1 V", "CC2 V", "D+ V", "D- V"
                    )?;
                }
                if sample.missing_samples > 0 {
                    note!(
                        "{} samples missing before {:.3} s",
                        sample.missing_samples,
                        timeline.seconds(timed.time_ms)
                    );
                }
                let unit = |micro: i64| micro as f64 / 1e6;
                writeln!(
                    self.out,
                    "{:>9.3}  {:>8.3} {:>8.3} {:>8.3} {:>7.3} {:>7.3} {:>7.3} {:>7.3}",
                    timeline.seconds(timed.time_ms),
                    unit(sample.vbus_uv),
                    unit(sample.ibus_ua),
                    unit(sample.power_uw),
                    unit(sample.cc1_uv),
                    unit(sample.cc2_uv),
                    unit(sample.dp_uv),
                    unit(sample.dm_uv),
                )
            }
            Item::Pd(position) => {
                let timed = &timeline.pd_entries()[position];
                let entry = &timed.value;
                if entry.is_good_crc() && !self.good_crc {
                    return Ok(());
                }
                let reply = links
                    .and_then(|links| links.link(position))
                    .and_then(|link| link.reply_to)
                    .map(|(to, ms)| format!("  · +{ms} ms after {}", short_label(&timeline.pd_entries()[to].value)))
                    .unwrap_or_default();
                writeln!(
                    self.out,
                    "{:>9.3}  {:<7}  {}{reply}",
                    timeline.seconds(timed.time_ms),
                    direction(entry),
                    pd_line(entry)
                )?;
                for detail in &entry.details {
                    writeln!(self.out, "{:20}{detail}", "")?;
                }
                if self.hex && !entry.raw.is_empty() {
                    writeln!(self.out, "{:20}{}", "", format_hex(&entry.raw))?;
                }
                Ok(())
            }
            Item::Trace(position) => {
                let timed = &timeline.trace_entries()[position];
                writeln!(
                    self.out,
                    "{:>9.3}  {:<7}  {}: {}",
                    timeline.seconds(timed.time_ms),
                    "trace",
                    timed.value.source,
                    timed.value.label
                )
            }
            Item::Status(_) => Ok(()),
        }
    }

    /// The totals: on stderr for text, as the last record for JSON.
    fn finish(mut self, ended: &Ended, file: Option<&Path>) -> Result {
        let totals = &self.totals;
        let reason = match ended {
            Ended::Stopped => "stopped",
            Ended::Elapsed => "time limit",
            Ended::OutputClosed => "output closed",
        };
        if self.mode == Mode::Json {
            let summary = json!({
                "ended": reason,
                "samples": totals.samples,
                "missing_samples": totals.missing,
                "discarded_repeats": totals.repeats,
                "delivered_sps": totals.delivered_rate(),
                "pd_messages": totals.pd_messages,
                "file": file.map(|file| file.display().to_string()),
            });
            // A reader that left gets no summary.
            let _ = record_line(&mut self.out, "summary", &summary.to_string()).and_then(|()| self.out.flush());
            return Ok(());
        }
        let _ = self.out.flush();
        let mut parts = Vec::new();
        if self.plan.adc.is_some() {
            let mut samples = format!("{} samples", totals.samples);
            if let Some(rate) = totals.delivered_rate() {
                samples.push_str(&format!(" at {rate:.1} SPS"));
            }
            if totals.missing > 0 || totals.repeats > 0 {
                samples.push_str(&format!(
                    " ({} missing, {} repeats dropped)",
                    totals.missing, totals.repeats
                ));
            }
            parts.push(samples);
            if let Some((low, high)) = totals.vbus_uv {
                parts.push(format!("VBUS {:.3}–{:.3} V", low as f64 / 1e6, high as f64 / 1e6));
            }
        }
        if self.plan.pd {
            parts.push(format!("{} PD messages", totals.pd_messages));
        }
        note!("Ended ({reason}): {}.", parts.join(", "));
        Ok(())
    }
}

/// A PD entry as text after its time and direction: `SOP: Accept (ID=2,
/// Source/Dfp)`, or `** CONNECT **` for an event.
fn pd_line(entry: &PdLogEntry) -> String {
    let origin = if entry.sent_by_meter { " (sent by meter)" } else { "" };
    match (entry.sop, &entry.header) {
        (None, _) => format!("** {} **{origin}", entry.title.to_uppercase()),
        (Some(sop), None) => format!("{sop}{origin}: {}", entry.title),
        (Some(sop), Some(header)) => format!("{sop}{origin}: {} ({header})", entry.title),
    }
}

/// A serialized record with its `type` first.
fn record_line(out: &mut impl Write, kind: &str, record: &str) -> io::Result<()> {
    let fields = record.strip_prefix('{').unwrap_or(record);
    writeln!(out, "{{\"type\":\"{kind}\",{fields}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_carry_their_type_first() {
        let mut out = Vec::new();
        record_line(&mut out, "sample", r#"{"elapsed_us":0}"#).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"type\":\"sample\",\"elapsed_us\":0}\n"
        );
    }

    #[test]
    fn a_table_records_a_capture_beside_it() {
        let args = RecordArgs {
            file: Some(PathBuf::from("/nonexistent/run.parquet")),
            stream: StreamArgs {
                rate: RateArg::Sps1000,
                no_adc: false,
                no_pd: false,
                trace: false,
                duration: None,
            },
            show: ShowArgs {
                every: None,
                json: false,
                good_crc: false,
                hex: false,
            },
            quiet: false,
            title: None,
            note: None,
            identify: false,
            raw: false,
        };
        let targets = args.targets(0).unwrap();
        assert_eq!(targets.capture, PathBuf::from("/nonexistent/run.km003c"));
        assert_eq!(targets.table.unwrap().1, RecordingFormat::Parquet);

        let unknown = RecordArgs {
            file: Some(PathBuf::from("run.txt")),
            ..args
        };
        assert!(unknown.targets(0).is_err());
    }
}
