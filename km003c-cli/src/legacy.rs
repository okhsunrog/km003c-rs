//! The command names before 0.5, kept for one release as hidden commands:
//! each becomes the new command with a note on stderr, so scripts keep
//! working while they move.

use std::path::PathBuf;

use clap::{Args, Subcommand};

use crate::adc::RateArg;
use crate::capture::{ExportArgs, InfoArgs};
use crate::cli::{Command, DebugCommand};
use crate::live::{RecordArgs, ShowArgs, StreamArgs, WatchArgs};
use crate::pd::TraceArgs;
use crate::time::TimeBase;

#[derive(Debug, Subcommand)]
pub enum AdcCommand {
    /// Now `km003c measure`.
    Read,
    /// Now `km003c watch --no-pd`.
    Stream(AdcStreamArgs),
}

#[derive(Debug, Args)]
pub struct AdcStreamArgs {
    #[arg(short, long, value_enum, default_value = "50")]
    pub rate: RateArg,
    #[arg(short, long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    pub duration: u64,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub every: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum PdCommand {
    /// Now `km003c watch --no-adc`, or `km003c watch` with --adc.
    Capture(PdCaptureArgs),
    /// Now `km003c debug trace`.
    Trace(TraceArgs),
}

#[derive(Debug, Args)]
pub struct PdCaptureArgs {
    #[arg(short, long, default_value_t = 20, value_parser = clap::value_parser!(u64).range(1..))]
    pub duration: u64,
    #[arg(long)]
    pub raw: bool,
    #[arg(long)]
    pub adc: bool,
    #[arg(long, value_enum, requires = "adc")]
    pub rate: Option<RateArg>,
    #[arg(long, requires = "adc", value_parser = clap::value_parser!(u64).range(1..))]
    pub every: Option<u64>,
}

#[derive(Debug, Subcommand)]
pub enum CaptureCommand {
    /// Now `km003c record`.
    Record(CaptureRecordArgs),
    /// Now `km003c inspect`.
    Info(InfoArgs),
    /// Now `km003c export`.
    Export(ExportArgs),
}

#[derive(Debug, Args)]
pub struct CaptureRecordArgs {
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(short, long, value_parser = clap::value_parser!(u64).range(1..))]
    pub duration: Option<u64>,
    #[arg(long, value_enum, default_value = "1000", conflicts_with = "no_adc")]
    pub rate: RateArg,
    #[arg(long)]
    pub no_adc: bool,
    #[arg(long)]
    pub no_pd: bool,
    #[arg(long)]
    pub trace: bool,
    #[arg(long)]
    pub raw: bool,
    #[arg(long)]
    pub title: Option<String>,
    #[arg(long)]
    pub note: Option<String>,
    #[arg(long)]
    pub identify: bool,
}

fn moved(old: &str, new: &str) {
    eprintln!("note: `km003c {old}` is now `km003c {new}`; the old name goes in a later release.");
}

const fn show(every: Option<u64>, hex: bool) -> ShowArgs {
    ShowArgs {
        every,
        json: false,
        good_crc: false,
        hex,
        time: TimeBase::Elapsed,
        header_every: 50,
        types: Vec::new(),
        collapse: false,
    }
}

impl Command {
    /// The command an old name stands for; new commands stay as they are.
    pub fn upgrade(self) -> Self {
        match self {
            Self::Adc {
                command: AdcCommand::Read,
            } => {
                moved("adc read", "measure");
                Self::Measure
            }
            Self::Adc {
                command: AdcCommand::Stream(args),
            } => {
                moved("adc stream", "watch --no-pd");
                Self::Watch(WatchArgs {
                    stream: StreamArgs {
                        rate: args.rate,
                        no_adc: false,
                        no_pd: true,
                        trace: false,
                        duration: Some(args.duration),
                    },
                    show: show(args.every, false),
                })
            }
            Self::Pd {
                command: PdCommand::Capture(args),
            } => {
                moved("pd capture", if args.adc { "watch" } else { "watch --no-adc" });
                Self::Watch(WatchArgs {
                    stream: StreamArgs {
                        rate: args.rate.unwrap_or(RateArg::Sps50),
                        no_adc: !args.adc,
                        no_pd: false,
                        trace: false,
                        duration: Some(args.duration),
                    },
                    show: show(args.every, args.raw),
                })
            }
            Self::Pd {
                command: PdCommand::Trace(args),
            } => {
                moved("pd trace", "debug trace");
                Self::Debug {
                    command: DebugCommand::Trace(args),
                }
            }
            Self::Capture {
                command: CaptureCommand::Record(args),
            } => {
                moved("capture record -o FILE", "record FILE");
                Self::Record(RecordArgs {
                    file: args.output,
                    stream: StreamArgs {
                        rate: args.rate,
                        no_adc: args.no_adc,
                        no_pd: args.no_pd,
                        trace: args.trace,
                        duration: args.duration,
                    },
                    show: show(None, false),
                    quiet: false,
                    title: args.title,
                    note: args.note,
                    identify: args.identify,
                    raw: args.raw,
                    connect_timeout: std::time::Duration::from_secs(30),
                    reconnect_timeout: std::time::Duration::from_secs(300),
                    stdin_marks: false,
                })
            }
            Self::Capture {
                command: CaptureCommand::Info(args),
            } => {
                moved("capture info", "inspect");
                Self::Inspect(args)
            }
            Self::Capture {
                command: CaptureCommand::Export(args),
            } => {
                moved("capture export", "export");
                Self::Export(args)
            }
            command => command,
        }
    }
}
