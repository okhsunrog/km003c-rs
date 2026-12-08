//! `km003c capture`: record what the meter sends to a `.km003c` file, and
//! read such files back.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use clap::{Args, Subcommand, ValueEnum};
use km003c_lib::bytes::Bytes;
use km003c_lib::capture::{CAPTURE_EXTENSION, Capture, CaptureMetadata, CaptureWriter};
use km003c_lib::pd_log::format_hex;
use km003c_lib::recording::{RecordingFormat, RecordingMetadata, write_measurement_recording};
use km003c_lib::{Attribute, AttributeSet, KM003C, Packet, PdLogKind, PdLogger, RawPacket, SampleRate};

use crate::Result;
use crate::adc::RateArg;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Record PD traffic and AdcQueue samples to a .km003c file.
    Record(RecordArgs),
    /// Summarize a capture, optionally with its PD log.
    Info(InfoArgs),
    /// Export a capture's measurements as Parquet or CSV.
    Export(ExportArgs),
}

impl Command {
    /// Whether the command needs a connected meter.
    pub const fn needs_device(&self) -> bool {
        matches!(self, Self::Record(_))
    }
}

#[derive(Debug, Args)]
pub struct RecordArgs {
    /// Output file; defaults to `km003c-<unix time>.km003c`. Never overwrites.
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Recording length in seconds; Ctrl+C stops early.
    #[arg(short, long, value_parser = clap::value_parser!(u64).range(1..))]
    pub duration: Option<u64>,
    /// AdcQueue samples per second.
    #[arg(long, value_enum, default_value = "1000", conflicts_with = "no_adc")]
    pub rate: RateArg,
    /// Leave out AdcQueue samples.
    #[arg(long)]
    pub no_adc: bool,
    /// Leave out PD packets.
    #[arg(long)]
    pub no_pd: bool,
    /// Also record the firmware's PD trace queues.
    #[arg(long)]
    pub trace: bool,
    /// Keep every response whole as well, for protocol research.
    #[arg(long)]
    pub raw: bool,
    /// A title for the capture.
    #[arg(long)]
    pub title: Option<String>,
    /// A note for the capture.
    #[arg(long)]
    pub note: Option<String>,
    /// Store the meter's serial number and UUID in the file.
    #[arg(long)]
    pub identify: bool,
}

#[derive(Debug, Args)]
pub struct InfoArgs {
    /// The capture to read.
    pub file: PathBuf,
    /// Print every PD message, decoded.
    #[arg(long)]
    pub pd: bool,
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

/// Run a command that reads a file and needs no meter.
pub fn run_offline(command: Command) -> Result {
    match command {
        Command::Record(_) => unreachable!("recording needs a meter"),
        Command::Info(args) => info(&args),
        Command::Export(args) => export(&args),
    }
}

impl RecordArgs {
    /// Checks that need no meter, made before touching USB.
    pub fn check(&self) -> Result<()> {
        if self.no_adc && self.no_pd && !self.trace {
            return Err("nothing to record: --no-adc and --no-pd leave only --trace, which was not given".into());
        }
        if let Some(path) = &self.output
            && path.exists()
        {
            return Err(format!("{} exists; not overwriting it", path.display()).into());
        }
        Ok(())
    }
}

pub async fn record(device: &mut KM003C, args: RecordArgs) -> Result {
    args.check()?;
    let state = device.state().ok_or("recording needs the vendor interface")?.clone();
    if !args.no_adc && !device.adcqueue_enabled() {
        return Err("AdcQueue is not enabled; authentication failed".into());
    }
    let rate = SampleRate::from(args.rate);
    let mut metadata = CaptureMetadata::from_device(&state, args.identify);
    if let Some(title) = &args.title {
        metadata = metadata.with_title(title);
    }
    if let Some(note) = &args.note {
        metadata = metadata.with_note(note);
    }
    let path = args.output.clone().unwrap_or_else(|| {
        PathBuf::from(format!(
            "km003c-{}.{CAPTURE_EXTENSION}",
            metadata.started_unix_ms / 1000
        ))
    });
    if path.exists() {
        return Err(format!("{} exists; not overwriting it", path.display()).into());
    }

    let mut mask = AttributeSet::empty();
    if !args.no_pd {
        mask = mask.with(Attribute::PdPacket);
        device.enable_pd_monitor().await?;
    }
    if !args.no_adc {
        mask = mask.with(Attribute::AdcQueue);
        if let Err(error) = device.start_graph_mode(rate).await {
            if !args.no_pd {
                let _ = device.disable_pd_monitor().await;
            }
            return Err(error.into());
        }
    }
    if args.trace {
        mask = mask.with(Attribute::PdTrace);
    }
    // The file exists only once the streams run: a failed start leaves no
    // empty capture behind to block the next attempt under the same name.
    let opened = File::create_new(&path)
        .map_err(Box::<dyn std::error::Error>::from)
        .and_then(|file| Ok(CaptureWriter::new(BufWriter::new(file), &metadata, args.raw)?));
    let mut writer = match opened {
        Ok(writer) => writer,
        Err(error) => {
            if !args.no_adc {
                let _ = device.stop_graph_mode().await;
            }
            if !args.no_pd {
                let _ = device.disable_pd_monitor().await;
            }
            return Err(error);
        }
    };

    println!("Recording to {} (Ctrl+C stops)", path.display());
    let mut progress = Progress::new(device.parse_context());
    let limit = args.duration.map(Duration::from_secs);
    let started = Instant::now();
    let recorded = {
        let poll = async {
            let mut failures = 0;
            while limit.is_none_or(|limit| started.elapsed() < limit) {
                match device.request_frame(mask).await {
                    Ok(frame) => {
                        failures = 0;
                        writer.record(&frame, rate)?;
                        progress.observe(&frame, started.elapsed());
                    }
                    Err(error) if km003c_lib::session::is_device_disconnect(&error) => return Err(error.into()),
                    Err(error) => {
                        failures += 1;
                        eprintln!("request failed: {error}");
                        if failures >= 10 {
                            return Err(format!("stopped after {failures} failed requests").into());
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<(), Box<dyn std::error::Error>>(())
        };
        tokio::select! {
            result = poll => result,
            signal = tokio::signal::ctrl_c() => signal.map_err(Into::into),
        }
    };

    // Stop the streams and close the file even after an error or Ctrl+C.
    let graph = if args.no_adc {
        Ok(())
    } else {
        device.stop_graph_mode().await
    };
    let monitor = if args.no_pd {
        Ok(())
    } else {
        device.disable_pd_monitor().await
    };
    let finished = writer
        .finish()
        .map_err(Box::<dyn std::error::Error>::from)
        .and_then(|file| {
            let file = file.into_inner().map_err(std::io::IntoInnerError::into_error)?;
            file.sync_all()?;
            Ok(())
        });
    println!();
    // "Saved" only for a file that was finished; a recording error after
    // which the file still closed keeps what came before it.
    match &finished {
        Ok(()) => progress.print_totals(&path),
        Err(error) => eprintln!("Could not finish {}: {error}", path.display()),
    }
    if let (Err(error), Err(_)) = (&recorded, &finished) {
        eprintln!("Recording failed: {error}");
    }
    finished?;
    recorded?;
    graph?;
    monitor?;
    Ok(())
}

/// What the console shows while recording.
struct Progress {
    context: km003c_lib::ParseContext,
    logger: PdLogger,
    samples: u64,
    pd_messages: u64,
    last_report: Duration,
}

impl Progress {
    fn new(context: km003c_lib::ParseContext) -> Self {
        Self {
            context,
            logger: PdLogger::new(),
            samples: 0,
            pd_messages: 0,
            last_report: Duration::ZERO,
        }
    }

    fn observe(&mut self, frame: &Bytes, elapsed: Duration) {
        let Ok(raw) = RawPacket::try_from(frame.clone()) else {
            println!("[{:>7.3}s] response did not parse; kept whole", elapsed.as_secs_f64());
            return;
        };
        let Ok(packet) = Packet::from_raw_with_context(raw, self.context) else {
            println!("[{:>7.3}s] response did not decode; kept whole", elapsed.as_secs_f64());
            return;
        };
        if let Some(queue) = packet.get_adc_queue() {
            self.samples += queue.samples.len() as u64;
        }
        if let Some(stream) = packet.get_pd_events() {
            for event in &stream.events {
                let entry = self.logger.log_event(event);
                if matches!(entry.kind, PdLogKind::Message(_) | PdLogKind::Chunk(_)) {
                    self.pd_messages += 1;
                }
                if !entry.is_good_crc() {
                    println!("{}", entry.summary());
                }
            }
        }
        if elapsed.saturating_sub(self.last_report) >= Duration::from_secs(5) {
            self.last_report = elapsed;
            println!(
                "[{:>7.3}s] {} samples, {} PD messages",
                elapsed.as_secs_f64(),
                self.samples,
                self.pd_messages
            );
        }
    }

    fn print_totals(&self, path: &Path) {
        let size = std::fs::metadata(path).map_or(0, |metadata| metadata.len());
        println!(
            "Saved {}: {} samples, {} PD messages, {:.1} KiB",
            path.display(),
            self.samples,
            self.pd_messages,
            size as f64 / 1024.0
        );
    }
}

fn read(path: &Path) -> Result<Capture> {
    let bytes = std::fs::read(path)?;
    Ok(Capture::read(&bytes)?)
}

fn info(args: &InfoArgs) -> Result {
    let capture = read(&args.file)?;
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

fn export(args: &ExportArgs) -> Result {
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
    let capture = read(&args.file)?;
    let samples = capture.measurements();
    let metadata = RecordingMetadata::new(
        &capture.metadata.model,
        &capture.metadata.firmware,
        capture.metadata.serial.as_deref().unwrap_or_default(),
    );
    write_measurement_recording(&args.output, format, &metadata, "capture", &samples)?;
    let mut stdout = std::io::stdout().lock();
    writeln!(
        stdout,
        "Wrote {} measurements to {}",
        samples.len(),
        args.output.display()
    )?;
    Ok(())
}
