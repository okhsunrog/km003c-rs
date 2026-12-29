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
use km003c_lib::battery::adb::{self, BatteryEvent, Phone};
use km003c_lib::capture::{CAPTURE_EXTENSION, CaptureMetadata, CaptureWriter};
use km003c_lib::error::KMError;
use km003c_lib::pd_log::format_hex;
use km003c_lib::pd_tracks::{EntryFilter, PdLinks, direction};
use km003c_lib::stream::{LiveStream, StreamPlan};
use km003c_lib::uom::si::electric_current::milliampere;
use km003c_lib::uom::si::electric_potential::millivolt;
use km003c_lib::{
    BatteryReading, BatterySource, DeviceConfig, KM003C, Marker, MarkerKind, MeasurementRow, PdLogEntry, PdLogKind,
    PdRecord, Pushed, SampleRate, Timeline, TimelineCapacity,
};
use serde_json::json;
use tokio::sync::mpsc;

use crate::Result;
use crate::adc::RateArg;
use crate::capture::with_unix_time;
use crate::marks::Marks;
use crate::pd_filter::{Collapser, Shown, Signature, parse_type, type_matches};
use crate::prompt::{self, Above};
use crate::stop::Stop;
use crate::time::{Clock, TimeBase, file_stamp, parse_duration};

/// What recordings say made them.
const SOFTWARE: &str = concat!("km003c-rs ", env!("CARGO_PKG_VERSION"));

/// A line on stderr, above the one marks are typed on.
macro_rules! note {
    ($($arg:tt)*) => {
        prompt::note(format_args!($($arg)*))
    };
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
    /// Stop after this many seconds. Without it the stream runs until
    /// Ctrl+C, SIGTERM or SIGHUP, which stop it as cleanly, a recording
    /// included.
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
    /// columns of the table of measurements `export` makes, PD messages
    /// those of the PD table.
    #[arg(long)]
    pub json: bool,
    /// Show GoodCRC acknowledgements in text; JSON always has them.
    #[arg(long)]
    pub good_crc: bool,
    /// Show each PD message's bytes in text.
    #[arg(long)]
    pub hex: bool,
    /// How text shows times: as seconds since the recording started, on
    /// the meter's clock, or as the host's wall-clock time. JSON records
    /// have `elapsed_us`, `device_time_ms` and `unix_time_ms`.
    #[arg(long, value_enum, default_value = "elapsed")]
    pub time: TimeBase,
    /// Repeat the column headings, with their units, every N lines of
    /// text; 0 shows them once, at the top.
    #[arg(long, value_name = "N", default_value_t = 50)]
    pub header_every: u64,
    /// Show only PD messages of these types in text, as the USB PD
    /// specification names them (Request, Source_Capabilities,Request,
    /// PS_RDY…), or events: connect, disconnect, hard_reset…
    #[arg(long = "type", value_name = "TYPE", value_delimiter = ',', value_parser = parse_type)]
    pub types: Vec<String>,
    /// In text, show a run of identical exchanges once, such as a PPS
    /// sink's Request repeated every few seconds with its Accept and
    /// PS_RDY, and when the run ends one line with how many more came and
    /// until when.
    #[arg(long)]
    pub collapse: bool,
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
    /// The .km003c file to record to, by default named after the date and
    /// time, such as `km003c-2026-12-27-150834.km003c`; `km003c export` makes
    /// tables of it. Nothing is overwritten.
    pub file: Option<PathBuf>,
    #[command(flatten)]
    pub stream: StreamArgs,
    #[command(flatten)]
    pub show: ShowArgs,
    /// Show nothing while recording.
    #[arg(short, long, conflicts_with = "json")]
    pub quiet: bool,
    /// A title for the recording.
    #[arg(long)]
    pub title: Option<String>,
    /// A note for the recording.
    #[arg(long)]
    pub note: Option<String>,
    /// Store the meter's serial number and UUID in the file.
    #[arg(long)]
    pub identify: bool,
    /// Keep every response whole as well, for protocol research.
    #[arg(long)]
    pub raw: bool,
    /// How long to keep trying to reach the meter when the recording
    /// starts, as while it is being plugged in: 30s, 2m.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration, default_value = "30s")]
    pub connect_timeout: Duration,
    /// How long to wait for the meter when it goes away or stops answering
    /// while recording. The recording is kept, marked where the meter went
    /// and came back, and goes on when it is back; past this the command
    /// ends with an error, the file complete up to there.
    #[arg(long, value_name = "DURATION", value_parser = parse_duration, default_value = "5m")]
    pub reconnect_timeout: Duration,
    /// Record the battery of the phone being charged too: its level, voltage,
    /// current and temperature, every five seconds. `adb` takes the only
    /// phone adb is connected to, or the only one on Wi-Fi; `adb:PHONE` the
    /// one with this adb serial or model, as adb:pixel_11.
    #[arg(long, value_name = "adb[:PHONE]", value_parser = parse_battery)]
    pub battery: Option<BatteryArg>,
}

/// Where `--battery` reads from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatteryArg {
    /// The phone, unless there is only one.
    pub phone: Option<String>,
}

fn parse_battery(text: &str) -> std::result::Result<BatteryArg, String> {
    match text.split_once(':') {
        None if text == "adb" => Ok(BatteryArg { phone: None }),
        Some(("adb", phone)) if !phone.is_empty() => Ok(BatteryArg {
            phone: Some(phone.to_owned()),
        }),
        _ => Err("give adb, or adb:PHONE with its adb serial or model".to_owned()),
    }
}

impl RecordArgs {
    /// Checks that need no meter, made before touching USB.
    pub fn check(&self) -> Result {
        self.stream.check()?;
        if self.file.is_some() {
            self.capture_path(0)?;
        }
        Ok(())
    }

    /// The phone whose battery to record, found before touching the meter.
    pub async fn find_phone(&self) -> Result<Option<Phone>> {
        match &self.battery {
            Some(battery) => Ok(Some(adb::find(battery.phone.as_deref()).await?)),
            None => Ok(None),
        }
    }

    fn capture_path(&self, started_unix_ms: u64) -> Result<PathBuf> {
        let path = self
            .file
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("km003c-{}.{CAPTURE_EXTENSION}", file_stamp(started_unix_ms))));
        if path.extension().is_none_or(|extension| extension != CAPTURE_EXTENSION) {
            return Err(format!(
                "a recording is a .{CAPTURE_EXTENSION} file, not {}; `km003c export` makes a table of it",
                path.display()
            )
            .into());
        }
        if path.exists() {
            return Err(format!("{} exists; not overwriting it", path.display()).into());
        }
        Ok(path)
    }
}

pub async fn watch(device: &mut KM003C, args: WatchArgs, stop: Stop) -> Result {
    args.stream.check()?;
    if stop.requested() {
        return Ok(());
    }
    let plan = args.stream.plan();
    let state = device.state().ok_or("streaming needs the vendor interface")?;
    let metadata = CaptureMetadata::from_device(state, false).with_software(SOFTWARE);
    let mode = if args.show.json { Mode::Json } else { Mode::Text };
    let every = args.show.every.or_else(|| match mode {
        Mode::Json => Some(1),
        _ => plan.adc.map(text_every),
    });
    let mut printer = Printer::new(mode, every, &args.show, plan, metadata.started_unix_ms);
    let ended = run(
        device,
        plan,
        args.stream.duration,
        stop,
        &mut printer,
        &metadata,
        None,
        false,
        None,
    )
    .await?;
    printer.finish(&ended, None)
}

pub async fn record(
    device: &mut KM003C,
    args: RecordArgs,
    stop: Stop,
    mut marks: Marks,
    phone: Option<Phone>,
    config: DeviceConfig,
) -> Result {
    args.stream.check()?;
    if stop.requested() {
        note!("Stopped before recording.");
        return Ok(());
    }
    let plan = args.stream.plan();
    let state = device.state().ok_or("recording needs the vendor interface")?;
    let mut metadata = CaptureMetadata::from_device(state, args.identify).with_software(SOFTWARE);
    if let Some(title) = &args.title {
        metadata = metadata.with_title(title);
    }
    if let Some(note) = &args.note {
        metadata = metadata.with_note(note);
    }
    let path = args.capture_path(metadata.started_unix_ms)?;
    let mode = if args.quiet {
        Mode::Quiet
    } else if args.show.json {
        Mode::Json
    } else {
        Mode::Text
    };
    let every = args.show.every.or_else(|| (mode == Mode::Json).then_some(1));
    let mut printer = Printer::new(mode, every, &args.show, plan, metadata.started_unix_ms);
    let mut battery = phone.map(|phone| adb::follow(phone, BATTERY_INTERVAL));
    let capture = Recording {
        path: &path,
        raw: args.raw,
        marks: &mut marks,
        battery: battery.as_mut(),
    };
    // However it ends, the terminal is given back.
    let closing = prompt::Closing;
    let ended = run(
        device,
        plan,
        args.stream.duration,
        stop,
        &mut printer,
        &metadata,
        Some(capture),
        mode == Mode::Text,
        Some(Reconnect {
            config,
            timeout: args.reconnect_timeout,
        }),
    )
    .await?;
    drop(closing);
    let size = std::fs::metadata(&path).map_or(0, |metadata| metadata.len());
    note!("Saved {} ({:.1} KiB)", path.display(), size as f64 / 1024.0);
    printer.finish(&ended, Some(&path))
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
    raw: bool,
    /// Where markers come from.
    marks: &'a mut Marks,
    /// What the phone being charged tells.
    battery: Option<&'a mut mpsc::Receiver<BatteryEvent>>,
}

/// How often the battery is read: its level changes every half a minute at
/// most, its current in steps some seconds apart.
const BATTERY_INTERVAL: Duration = Duration::from_secs(5);

/// How `record` rides out losing the meter: it connects again with
/// `config` for up to `timeout`.
pub struct Reconnect {
    pub config: DeviceConfig,
    pub timeout: Duration,
}

/// Why a stream ended without an error.
enum Ended {
    Stopped,
    Elapsed,
    /// Whatever read the output went away.
    OutputClosed,
}

/// How one run of the streams on one connection ended.
enum Outcome {
    Ended(Ended),
    /// The meter went away or stopped answering.
    Lost(String),
}

/// A connection attempt longer than this has failed.
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);

/// Connect to the meter, trying again every second for up to `timeout`
/// while it cannot be reached, as while it is being plugged in. `None`
/// when stopped meanwhile.
pub async fn connect(config: &DeviceConfig, timeout: Duration, stop: &mut Stop) -> Result<Option<KM003C>> {
    let started = Instant::now();
    let mut waiting = false;
    loop {
        let error = match attempt(config).await {
            Ok(device) => {
                if waiting {
                    note!("Connected after {:.1} s.", started.elapsed().as_secs_f64());
                }
                return Ok(Some(device));
            }
            Err(error) => error?,
        };
        if started.elapsed() >= timeout {
            return Err(format!("cannot reach the meter within {}: {error}", seconds(timeout)).into());
        }
        if !waiting {
            note!(
                "Cannot reach the meter ({error}); trying again for up to {} (--connect-timeout)…",
                seconds(timeout)
            );
            waiting = true;
        }
        tokio::select! {
            () = stop.wait() => return Ok(None),
            () = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
}

/// One connection attempt: the meter, or why it cannot be reached yet;
/// an error that waiting cannot cure, such as several meters attached,
/// ends the attempts.
async fn attempt(config: &DeviceConfig) -> std::result::Result<KM003C, Result<String>> {
    match tokio::time::timeout(ATTEMPT_TIMEOUT, KM003C::new(config.clone())).await {
        Ok(Ok(device)) => Ok(device),
        Ok(Err(error @ (KMError::SeveralDevices(_) | KMError::InBootloader))) => Err(Err(error.into())),
        Ok(Err(error)) => Err(Ok(error.to_string())),
        Err(_) => Err(Ok(format!("no answer within {}", seconds(ATTEMPT_TIMEOUT)))),
    }
}

/// A duration for messages: `30 s`, `5 min`, `1 min 30 s`.
fn seconds(duration: Duration) -> String {
    let total = duration.as_secs();
    match (total / 60, total % 60) {
        (0, 0) => format!("{} ms", duration.as_millis()),
        (0, _) => format!("{:.0} s", duration.as_secs_f64()),
        (minutes, 0) => format!("{minutes} min"),
        (minutes, seconds) => format!("{minutes} min {seconds} s"),
    }
}

/// Everything one stream keeps across reconnections.
struct Session<'a> {
    plan: StreamPlan,
    rate: SampleRate,
    stop: Stop,
    printer: &'a mut Printer,
    metadata: &'a CaptureMetadata,
    recording: Option<(&'a Path, bool)>,
    marks: Option<&'a mut Marks>,
    battery: Option<&'a mut mpsc::Receiver<BatteryEvent>>,
    battery_source: Option<BatterySource>,
    last_battery: Option<BatteryReading>,
    writer: Option<CaptureWriter<BufWriter<File>>>,
    timeline: Timeline,
    limit: Option<Duration>,
    started: Instant,
    progress: bool,
    last_report: Duration,
    /// When the meter last answered with data.
    last_response: Option<Instant>,
    /// The meter came back after this long; said with the first response.
    back_after: Option<Duration>,
    /// Whether the streams ran once: the capture and the headings exist.
    began: bool,
}

/// Run the stream until Ctrl+C, SIGTERM, SIGHUP, the time limit, a closed
/// stdout or an error, and stop it on the meter in every case. With
/// `reconnect`, a meter that goes away or stops answering is waited for and
/// the stream goes on into the same capture, with markers where it went
/// and came back.
#[allow(clippy::too_many_arguments)]
async fn run(
    device: &mut KM003C,
    plan: StreamPlan,
    duration: Option<u64>,
    stop: Stop,
    printer: &mut Printer,
    metadata: &CaptureMetadata,
    recording: Option<Recording<'_>>,
    progress: bool,
    reconnect: Option<Reconnect>,
) -> Result<Ended> {
    let (recording, marks, battery) = match recording {
        Some(Recording {
            path,
            raw,
            marks,
            battery,
        }) => (Some((path, raw)), Some(marks), battery),
        None => (None, None, None),
    };
    let mut session = Session {
        plan,
        rate: plan.adc.unwrap_or(SampleRate::Sps1000),
        stop,
        printer,
        metadata,
        recording,
        marks,
        battery,
        battery_source: None,
        last_battery: None,
        writer: None,
        timeline: Timeline::live(TimelineCapacity {
            samples: 1 << 14,
            statuses: 1 << 10,
            pd_entries: 1 << 14,
            trace_entries: 1 << 12,
        }),
        limit: duration.map(Duration::from_secs),
        started: Instant::now(),
        progress,
        last_report: Duration::ZERO,
        last_response: None,
        back_after: None,
        began: false,
    };
    let outcome = loop {
        let lost = match session.stream(device).await {
            Ok(Outcome::Ended(ended)) => break Ok(ended),
            Ok(Outcome::Lost(error)) => error,
            Err(error) => break Err(error),
        };
        let Some(reconnect) = reconnect.as_ref().filter(|_| session.began) else {
            break Err(lost.into());
        };
        match session.wait_for(device, reconnect, &lost).await {
            Ok(Some(ended)) => break Ok(ended),
            Ok(None) => {}
            Err(error) => break Err(error),
        }
    };
    session.finish(outcome)
}

impl Session<'_> {
    /// Stream on the meter as it is connected now, until the stream ends
    /// or the meter is lost; the streams are stopped either way.
    async fn stream(&mut self, device: &mut KM003C) -> Result<Outcome> {
        let mut stream = match LiveStream::start(device, self.plan).await {
            Ok(stream) => stream,
            Err(error) if self.began => return Ok(Outcome::Lost(error.to_string())),
            Err(error) => return Err(error.into()),
        };
        if !self.began {
            // The file exists only once the streams run: a failed start
            // leaves no empty capture behind to block the next attempt.
            if let Some((path, raw)) = self.recording {
                let writer = File::create_new(path)
                    .map_err(Into::into)
                    .and_then(|file| CaptureWriter::new(BufWriter::new(file), self.metadata, raw).map_err(Into::into));
                match writer {
                    Ok(writer) => self.writer = Some(writer),
                    Err(error) => {
                        let _ = stream.stop().await;
                        return Err::<_, Box<dyn std::error::Error>>(error);
                    }
                }
            }
            describe(self.plan, self.metadata, self.recording.map(|(path, _)| path));
            self.began = true;
            if let Err(error) = self.printer.header(self.metadata, self.plan) {
                let _ = stream.stop().await;
                return Err(error.into());
            }
        }
        let outcome = self.poll(&mut stream).await;
        let stopped = match &outcome {
            // A meter that went away cannot be told to stop; one that stopped
            // answering gets a moment.
            Ok(Outcome::Lost(_)) => {
                let _ = tokio::time::timeout(Duration::from_secs(2), stream.stop()).await;
                Ok(())
            }
            _ => stream.stop().await,
        };
        let outcome = outcome?;
        stopped?;
        Ok(outcome)
    }

    async fn poll(&mut self, stream: &mut LiveStream<'_>) -> Result<Outcome> {
        loop {
            if self.stop.requested() {
                return Ok(Outcome::Ended(Ended::Stopped));
            }
            if self.limit.is_some_and(|limit| self.started.elapsed() >= limit) {
                return Ok(Outcome::Ended(Ended::Elapsed));
            }
            // Markers wait for the first response, which gives them a time.
            let recorded = self.last_response.is_some();
            tokio::select! {
                biased;
                () = self.stop.wait() => return Ok(Outcome::Ended(Ended::Stopped)),
                marker = next_mark(&mut self.marks), if recorded => {
                    if self.mark(marker)? {
                        return Ok(Outcome::Ended(Ended::OutputClosed));
                    }
                    continue;
                }
                event = next_battery(&mut self.battery), if recorded => {
                    if self.battery_event(event)? {
                        return Ok(Outcome::Ended(Ended::OutputClosed));
                    }
                    continue;
                }
                () = stream.wait() => {}
            }
            let frame = match stream.poll().await {
                Ok(Some(frame)) => frame,
                Ok(None) => continue,
                Err(error) => return Ok(Outcome::Lost(error.to_string())),
            };
            if let Some(writer) = self.writer.as_mut() {
                writer.record(&frame.frame, self.rate)?;
            }
            self.last_response = Some(Instant::now());
            let epoch = self.timeline.epoch();
            match frame.packet {
                Ok(packet) => {
                    let pushed = self.timeline.push_packet(packet, km003c_lib::runtime::Instant::now());
                    if let Err(error) = self.printer.show(&self.timeline, pushed) {
                        if error.kind() == io::ErrorKind::BrokenPipe {
                            return Ok(Outcome::Ended(Ended::OutputClosed));
                        }
                        return Err(error.into());
                    }
                }
                Err(error) => note!("A response did not decode ({error}); the recording keeps it whole."),
            }
            if let Some(away) = self.back_after.take() {
                let restarted = if self.timeline.epoch() > epoch {
                    "; its clock started over"
                } else {
                    ""
                };
                let text = format!("back after {:.1} s{restarted}", away.as_secs_f64());
                note!(
                    "The meter is back after {:.1} s{restarted}; recording goes on.",
                    away.as_secs_f64()
                );
                if self.mark(Marker::now(MarkerKind::Reconnected, text))? {
                    return Ok(Outcome::Ended(Ended::OutputClosed));
                }
            }
            if self.progress && self.started.elapsed().saturating_sub(self.last_report) >= Duration::from_secs(5) {
                self.last_report = self.started.elapsed();
                note!(
                    "[{:>7.1} s] {} samples, {} PD messages{}",
                    self.last_report.as_secs_f64(),
                    self.printer.totals.samples,
                    self.printer.totals.pd_messages,
                    self.last_battery.as_ref().map(battery_text).unwrap_or_default()
                );
            }
        }
    }

    /// Store and show what the phone tells of its battery; `true` when the
    /// output went away.
    fn battery_event(&mut self, event: BatteryEvent) -> Result<bool> {
        let Some(writer) = self.writer.as_mut() else {
            return Ok(false);
        };
        match event {
            BatteryEvent::Connected(source) => {
                note!(
                    "Reading the battery of the {} over {}{}.",
                    source.device,
                    source.method,
                    source
                        .full_charge_uah
                        .map(|charge| format!(", {} mAh when full", charge / 1000))
                        .unwrap_or_default()
                );
                if self.battery_source.as_ref() != Some(&source) {
                    writer.battery_source(&source)?;
                    self.battery_source = Some(source);
                }
            }
            BatteryEvent::Reading(reading) => {
                writer.battery(&reading)?;
                self.timeline.push_battery(reading);
                self.last_battery = Some(reading);
                if let Err(error) = self.printer.battery(&self.timeline) {
                    if error.kind() == io::ErrorKind::BrokenPipe {
                        return Ok(true);
                    }
                    return Err(error.into());
                }
            }
            BatteryEvent::Lost(error) => {
                self.last_battery = None;
                note!("Lost the phone: {error}. Looking for it; the recording goes on without its battery.");
            }
        }
        Ok(false)
    }

    /// Store and show a marker; `true` when the output went away.
    fn mark(&mut self, marker: Marker) -> Result<bool> {
        let Some(writer) = self.writer.as_mut() else {
            return Ok(false);
        };
        let time_ms = writer.mark(&marker)?;
        // At the meter's latest time, as the writer places it; its times
        // go on across a restart of the meter's clock, the timeline's
        // epochs tell it apart.
        let sample = self
            .timeline
            .samples()
            .back()
            .map(|sample| (sample.time_ms, sample.value.timestamp));
        let status = self
            .timeline
            .statuses()
            .back()
            .map(|status| (status.time_ms, status.value.timestamp));
        let timestamp = [sample, status]
            .into_iter()
            .flatten()
            .max_by_key(|(time_ms, _)| *time_ms)
            .map_or(km003c_lib::DeviceTime::from_millis(time_ms as u32), |(_, timestamp)| {
                timestamp
            });
        self.timeline.push_marker(timestamp, marker);
        match self.printer.marker(&self.timeline) {
            Ok(()) => Ok(false),
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => Ok(true),
            Err(error) => Err(error.into()),
        }
    }

    /// The meter went away or stopped answering: mark it, and connect again
    /// until it is back (`None`), the recording is stopped or ends, or the
    /// time to wait runs out.
    async fn wait_for(&mut self, device: &mut KM003C, reconnect: &Reconnect, error: &str) -> Result<Option<Ended>> {
        let lost = Instant::now();
        let since = self.last_response.unwrap_or(lost);
        self.printer.totals.lost += 1;
        note!(
            "Lost the meter: {error}. The recording is kept; waiting up to {} for the meter to come back \
             (--reconnect-timeout, Ctrl+C stops).",
            seconds(reconnect.timeout)
        );
        if self.mark(Marker::now(MarkerKind::Disconnected, error))? {
            return Ok(Some(Ended::OutputClosed));
        }
        self.timeline.device_disconnected();
        let mut reported = lost;
        loop {
            if self.stop.requested() {
                return Ok(Some(Ended::Stopped));
            }
            if self.limit.is_some_and(|limit| self.started.elapsed() >= limit) {
                return Ok(Some(Ended::Elapsed));
            }
            if lost.elapsed() >= reconnect.timeout {
                let file = self
                    .recording
                    .map(|(path, _)| format!("; {} keeps what was recorded", path.display()))
                    .unwrap_or_default();
                return Err(format!(
                    "the meter did not come back within {}{file}",
                    seconds(reconnect.timeout)
                )
                .into());
            }
            tokio::select! {
                () = self.stop.wait() => return Ok(Some(Ended::Stopped)),
                () = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
            match attempt(&reconnect.config).await {
                Ok(connected) => {
                    *device = connected;
                    break;
                }
                Err(Err(error)) => return Err(error),
                Err(Ok(error)) if reported.elapsed() >= Duration::from_secs(30) => {
                    reported = Instant::now();
                    note!(
                        "Still waiting for the meter ({:.0} s): {error}",
                        lost.elapsed().as_secs_f64()
                    );
                }
                Err(Ok(_)) => {}
            }
        }
        let away = since.elapsed();
        self.printer.totals.away += away;
        if let Some(writer) = self.writer.as_mut() {
            writer.reconnected(away)?;
        }
        self.timeline.device_reconnected_after(away);
        self.back_after = Some(away);
        Ok(None)
    }

    /// Show what the text held back and finish the capture, after an error
    /// or a signal too.
    fn finish(self, outcome: Result<Ended>) -> Result<Ended> {
        // What the text held back, such as a run of repeated exchanges.
        if let Err(error) = self.printer.flush(&self.timeline)
            && error.kind() != io::ErrorKind::BrokenPipe
        {
            note!("Could not show the end of the stream: {error}");
        }
        let finished = self.writer.map(|writer| -> Result {
            let file = writer.finish()?.into_inner().map_err(io::IntoInnerError::into_error)?;
            file.sync_all()?;
            Ok(())
        });
        if let (Err(error), Some(Err(_))) = (&outcome, &finished) {
            note!("Recording failed: {error}");
        }
        if let Some(finished) = finished {
            finished.map_err(|error| format!("could not finish the recording: {error}"))?;
        }
        outcome
    }
}

/// The next marker, or never without a source of them.
async fn next_mark(marks: &mut Option<&mut Marks>) -> Marker {
    match marks {
        Some(marks) => marks.next().await,
        None => std::future::pending().await,
    }
}

/// What the phone tells next, or never without one.
async fn next_battery(battery: &mut Option<&mut mpsc::Receiver<BatteryEvent>>) -> BatteryEvent {
    let event = match battery {
        Some(battery) => battery.recv().await,
        None => None,
    };
    match event {
        Some(event) => event,
        None => std::future::pending().await,
    }
}

/// `; battery 21%, 5.12 W in, 29.8 °C`
fn battery_text(reading: &BatteryReading) -> String {
    let mut told = Vec::new();
    if let Some(level) = reading.level_percent {
        told.push(format!("{level}%"));
    }
    if let Some(power) = reading.power_uw() {
        let way = if power < 0 { "out" } else { "in" };
        told.push(format!("{:.2} W {way}", power.unsigned_abs() as f64 / 1e6));
    }
    if let Some(degrees) = reading.temperature_mc {
        told.push(format!("{:.1} °C", f64::from(degrees) / 1e3));
    }
    format!("; battery {}", told.join(", "))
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
        "{} (firmware {}): {}{into}. Ctrl+C or SIGTERM stops.",
        metadata.model,
        metadata.firmware,
        what.join(", ")
    );
    if file.is_some() {
        prompt::open();
    }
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
    /// How many times the meter went away, and for how long in all.
    lost: u32,
    away: Duration,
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
    out: BufWriter<Above<io::Stdout>>,
    mode: Mode,
    every: Option<u64>,
    good_crc: bool,
    hex: bool,
    plan: StreamPlan,
    totals: Totals,
    clock: Clock,
    types: Vec<String>,
    /// Folds repeated exchanges, by PD entry number; `None` without
    /// `--collapse`.
    collapser: Option<Collapser<u64>>,
    /// Repeat the column headings after this many lines; 0 never.
    header_every: u64,
    /// Lines of text since the headings, `None` before the first.
    since_header: Option<u64>,
}

/// One thing to print, by its place in the timeline.
enum Item {
    Sample(usize),
    Status(usize),
    Pd(usize),
    Trace(usize),
}

impl Printer {
    fn new(mode: Mode, every: Option<u64>, show: &ShowArgs, plan: StreamPlan, started_unix_ms: u64) -> Self {
        Self {
            out: BufWriter::new(Above(io::stdout())),
            mode,
            every,
            good_crc: show.good_crc,
            hex: show.hex,
            plan,
            totals: Totals::default(),
            clock: Clock::new(show.time, started_unix_ms, plan.adc.is_some()),
            types: show.types.clone(),
            collapser: show.collapse.then(Collapser::default),
            header_every: show.header_every,
            since_header: None,
        }
    }

    /// A line of text, counted for the column headings.
    fn line(&mut self, text: std::fmt::Arguments<'_>) -> io::Result<()> {
        if let Some(lines) = self.since_header.as_mut() {
            *lines += 1;
        }
        self.out.write_fmt(text)?;
        self.out.write_all(b"\n")
    }

    /// The column headings, with their units, before the first sample and
    /// then every `header_every` lines.
    fn headings(&mut self) -> io::Result<()> {
        let due = match self.since_header {
            None => true,
            Some(lines) => self.header_every > 0 && lines >= self.header_every,
        };
        if !due {
            return Ok(());
        }
        self.since_header = Some(0);
        let width = self.clock.width();
        writeln!(
            self.out,
            "{:>width$}  {:>8} {:>8} {:>8} {:>7} {:>7} {:>7} {:>7}",
            self.clock.heading(),
            "VBUS [V]",
            "IBUS [A]",
            "P [W]",
            "CC1 [V]",
            "CC2 [V]",
            "D+ [V]",
            "D- [V]"
        )
    }

    fn header(&mut self, metadata: &CaptureMetadata, plan: StreamPlan) -> io::Result<()> {
        if self.mode != Mode::Json {
            return Ok(());
        }
        let header = json!({
            "format": "km003c-stream/1",
            "started_unix_time_ms": metadata.started_unix_ms,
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

    /// Show the marker just added: in the text with the rest, as a
    /// `mark` record in JSON, and on stderr when the stream shows nothing
    /// else there.
    fn marker(&mut self, timeline: &Timeline) -> io::Result<()> {
        let Some(timed) = timeline.markers().back() else {
            return Ok(());
        };
        let marker = &timed.value;
        let stamp = self.clock.stamp(timeline, timed.time_ms);
        match self.mode {
            Mode::Text => {
                let width = self.clock.width();
                self.line(format_args!("{stamp:>width$}  {:<7}  {}", "mark", marker_text(marker)))?;
            }
            Mode::Json => {
                let line = json!({
                    "elapsed_us": (timeline.seconds(timed.time_ms) * 1e6).round() as i64,
                    "device_time_ms": timeline.device_ms(timed.time_ms),
                    "unix_time_ms": marker.unix_ms,
                    "kind": marker.kind.name(),
                    "text": marker.text,
                });
                record_line(&mut self.out, "mark", &line.to_string())?;
                note!("Marked at {stamp}: {}", marker_text(marker));
            }
            Mode::Quiet => note!("Marked at {stamp}: {}", marker_text(marker)),
        }
        self.out.flush()
    }

    /// A `battery` record in JSON; the text tells of it now and then.
    fn battery(&mut self, timeline: &Timeline) -> io::Result<()> {
        let Some(timed) = timeline.battery().back().filter(|_| self.mode == Mode::Json) else {
            return Ok(());
        };
        let reading = &timed.value;
        let degrees = |millis: Option<i32>| millis.map(|millis| f64::from(millis) / 1e3);
        let line = json!({
            "elapsed_us": (timeline.seconds(timed.time_ms) * 1e6).round() as i64,
            "device_time_ms": timeline.device_ms(timed.time_ms),
            "unix_time_ms": reading.unix_ms,
            "level_percent": reading.level_percent,
            "voltage_uv": reading.voltage_uv,
            "current_ua": reading.current_ua,
            "power_uw": reading.power_uw(),
            "charge_uah": reading.charge_uah,
            "temperature_c": degrees(reading.temperature_mc),
            "skin_temperature_c": degrees(reading.skin_temperature_mc),
            "status": reading.status.name(),
        });
        record_line(&mut self.out, "battery", &line.to_string())?;
        self.out.flush()
    }

    /// Show what a poll added, in time order.
    fn show(&mut self, timeline: &Timeline, pushed: Pushed) -> io::Result<()> {
        let first_sample = self.totals.samples;
        self.totals.observe(timeline, pushed);
        self.clock.observe(timeline);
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
        let unix_ms = |time_ms| self.clock.unix_ms(timeline, time_ms);
        match *item {
            Item::Sample(position) => {
                let sample = &timeline.samples()[position];
                let row = serde_json::to_value(MeasurementRow::new(sample.value))?;
                let row = with_unix_time(row, unix_ms(sample.time_ms));
                record_line(&mut self.out, "sample", &row.to_string())
            }
            Item::Pd(position) => match PdRecord::new(timeline, position, links) {
                Some(record) => {
                    let record = serde_json::to_value(record.live())?;
                    let record = with_unix_time(record, unix_ms(timeline.pd_entries()[position].time_ms));
                    record_line(&mut self.out, "pd", &record.to_string())
                }
                None => Ok(()),
            },
            Item::Status(position) => {
                let status = &timeline.statuses()[position];
                let line = json!({
                    "elapsed_us": elapsed_us(status.time_ms),
                    "device_time_ms": status.value.timestamp.as_millis(),
                    "unix_time_ms": unix_ms(status.time_ms),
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
                    "unix_time_ms": unix_ms(trace.time_ms),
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
                self.headings()?;
                if sample.missing_samples > 0 {
                    note!(
                        "{} samples missing before {:.3} s",
                        sample.missing_samples,
                        timeline.seconds(timed.time_ms)
                    );
                }
                let unit = |micro: i64| micro as f64 / 1e6;
                let width = self.clock.width();
                let stamp = self.clock.stamp(timeline, timed.time_ms);
                self.line(format_args!(
                    "{stamp:>width$}  {:>8.3} {:>8.3} {:>8.3} {:>7.3} {:>7.3} {:>7.3} {:>7.3}",
                    unit(sample.vbus_uv),
                    unit(sample.ibus_ua),
                    unit(sample.power_uw),
                    unit(sample.cc1_uv),
                    unit(sample.cc2_uv),
                    unit(sample.dp_uv),
                    unit(sample.dm_uv),
                ))
            }
            Item::Pd(position) => {
                let timed = &timeline.pd_entries()[position];
                let entry = &timed.value;
                if (entry.is_good_crc() && !self.good_crc) || !type_matches(&self.types, entry) {
                    return Ok(());
                }
                let reply_to = links
                    .and_then(|links| links.link(position))
                    .and_then(|link| link.reply_to);
                let Some(collapser) = self.collapser.as_mut() else {
                    return self.pd_text(timeline, position, links);
                };
                let number = timeline.first_pd_number() + position as u64;
                let starts = !entry.is_good_crc() && reply_to.is_none();
                let mut shown = Vec::new();
                collapser.push(number, timed.time_ms, Signature::new(entry), starts, &mut shown);
                self.show_collapsed(timeline, shown, links)
            }
            Item::Trace(position) => {
                let timed = &timeline.trace_entries()[position];
                let width = self.clock.width();
                let stamp = self.clock.stamp(timeline, timed.time_ms);
                self.line(format_args!(
                    "{stamp:>width$}  {:<7}  {}: {}",
                    "trace", timed.value.source, timed.value.label
                ))
            }
            Item::Status(_) => Ok(()),
        }
    }

    /// One PD entry as text: time, direction, the message and what it
    /// answers, then its details and bytes indented.
    fn pd_text(&mut self, timeline: &Timeline, position: usize, links: Option<&PdLinks>) -> io::Result<()> {
        let timed = &timeline.pd_entries()[position];
        let entry = &timed.value;
        let reply = links
            .and_then(|links| links.reply_text(timeline, position))
            .map(|reply| format!("  · {reply}"))
            .unwrap_or_default();
        let width = self.clock.width();
        let stamp = self.clock.stamp(timeline, timed.time_ms);
        self.line(format_args!(
            "{stamp:>width$}  {:<7}  {}{reply}",
            direction(entry),
            pd_line(entry)
        ))?;
        let indent = width + 11;
        for detail in &entry.details {
            self.line(format_args!("{:indent$}{detail}", ""))?;
        }
        if self.hex && !entry.raw.is_empty() {
            self.line(format_args!("{:indent$}{}", "", format_hex(&entry.raw)))?;
        }
        Ok(())
    }

    /// What the collapser let through: PD entries by number, and runs of
    /// repeats as one line.
    fn show_collapsed(
        &mut self,
        timeline: &Timeline,
        shown: Vec<Shown<u64>>,
        links: Option<&PdLinks>,
    ) -> io::Result<()> {
        for shown in shown {
            match shown {
                Shown::Item(number) => {
                    // An entry held back may have left a live timeline since.
                    if let Some(position) = timeline.pd_index(number) {
                        self.pd_text(timeline, position, links)?;
                    }
                }
                Shown::Repeats {
                    count,
                    first_ms,
                    last_ms,
                    title,
                    exchange,
                } => {
                    let width = self.clock.width();
                    let until = self.clock.stamp(timeline, last_ms);
                    let stamp = self.clock.stamp(timeline, first_ms);
                    self.line(format_args!(
                        "{stamp:>width$}  {:<7}  {}",
                        "",
                        Shown::<u64>::repeats_text(count, &title, exchange, &until)
                    ))?;
                }
            }
        }
        Ok(())
    }

    /// Show what text held back: an exchange that may have repeated, and
    /// the run of repeats.
    fn flush(&mut self, timeline: &Timeline) -> io::Result<()> {
        let Some(collapser) = self.collapser.as_mut() else {
            return Ok(());
        };
        let mut shown = Vec::new();
        collapser.finish(&mut shown);
        if shown.is_empty() {
            return Ok(());
        }
        let links = PdLinks::new(
            timeline,
            EntryFilter {
                good_crc: false,
                diagnostics: false,
            },
        );
        self.show_collapsed(timeline, shown, Some(&links))?;
        self.out.flush()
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
                "meter_lost": totals.lost,
                "meter_away_ms": u64::try_from(totals.away.as_millis()).unwrap_or(u64::MAX),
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
        if totals.lost > 0 {
            parts.push(format!(
                "the meter away {} time{} ({:.1} s)",
                totals.lost,
                if totals.lost == 1 { "" } else { "s" },
                totals.away.as_secs_f64()
            ));
        }
        note!("Ended ({reason}): {}.", parts.join(", "));
        Ok(())
    }
}

/// A PD entry as text after its time and direction: `SOP: Accept (ID=2,
/// Source/Dfp)`, or `** CONNECT **` for an event.
pub fn pd_line(entry: &PdLogEntry) -> String {
    let origin = if entry.sent_by_meter { " (sent by meter)" } else { "" };
    match (entry.sop, &entry.header) {
        (None, _) => format!("** {} **{origin}", entry.title.to_uppercase()),
        (Some(sop), None) => format!("{sop}{origin}: {}", entry.title),
        (Some(sop), Some(header)) => format!("{sop}{origin}: {} ({header})", entry.title),
    }
}

/// A marker as text: its text, with what kind it is unless a note.
pub fn marker_text(marker: &Marker) -> String {
    match marker.kind {
        MarkerKind::Note => marker.text.clone(),
        MarkerKind::Disconnected => format!("meter disconnected: {}", marker.text),
        MarkerKind::Reconnected => format!("meter reconnected: {}", marker.text),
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
    fn a_recording_is_a_capture() {
        let args = RecordArgs {
            file: Some(PathBuf::from("/nonexistent/run.km003c")),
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
                time: TimeBase::Elapsed,
                header_every: 50,
                types: Vec::new(),
                collapse: false,
            },
            quiet: false,
            title: None,
            note: None,
            identify: false,
            raw: false,
            connect_timeout: Duration::from_secs(30),
            reconnect_timeout: Duration::from_secs(300),
            battery: None,
        };
        assert_eq!(args.capture_path(0).unwrap(), PathBuf::from("/nonexistent/run.km003c"));
        let unnamed = RecordArgs { file: None, ..args };
        let named = unnamed.capture_path(crate::time::tests::STARTED_UNIX_MS).unwrap();
        let named = named.to_str().unwrap();
        // The local time, whatever the zone here.
        assert_eq!(named.len(), "km003c-2026-12-09-202530.km003c".len(), "{named}");
        assert!(
            named.starts_with("km003c-2026-12-") && named.ends_with("30.km003c"),
            "{named}"
        );
        let table = RecordArgs {
            file: Some(PathBuf::from("run.csv")),
            ..unnamed
        };
        assert!(table.capture_path(0).unwrap_err().to_string().contains("km003c export"));
    }
}
