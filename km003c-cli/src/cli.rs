use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum, error::ErrorKind};
use km003c_lib::{DeviceConfig, DeviceSelector};

use crate::capture::{ExportArgs, InfoArgs};
use crate::live::{RecordArgs, WatchArgs};
use crate::{cable, firmware, legacy, logs, memory, pd, settings};

/// Watch, record and inspect what a POWER-Z KM003C measures, and manage
/// the meter itself.
#[derive(Debug, Parser)]
#[command(name = "km003c", version, about)]
pub struct Cli {
    #[command(flatten)]
    pub connection: ConnectionOptions,

    /// Show protocol and USB debug logs on stderr.
    #[arg(short, long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Args)]
pub struct ConnectionOptions {
    /// USB interface; HID is supported only for `measure`.
    #[arg(long, global = true, value_enum, default_value = "vendor")]
    pub interface: Interface,

    /// Select a meter by its USB serial number.
    #[arg(long, global = true, value_parser = clap::builder::NonEmptyStringValueParser::new())]
    pub serial: Option<String>,

    /// Skip USB reset (the default on macOS).
    #[arg(long, global = true, conflicts_with = "reset")]
    pub no_reset: bool,

    /// Reset USB before connecting (the default outside macOS).
    #[arg(long, global = true)]
    pub reset: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Interface {
    Vendor,
    Hid,
}

impl ConnectionOptions {
    pub fn config(&self) -> DeviceConfig {
        let config = match self.interface {
            Interface::Vendor => DeviceConfig::vendor(),
            Interface::Hid => DeviceConfig::hid(),
        };
        let config = if self.no_reset || (cfg!(target_os = "macos") && !self.reset) {
            config.skip_reset()
        } else {
            config
        };
        // Without --serial, a command goes to the only meter attached and
        // refuses to guess between several: `settings set` writes.
        config.select(match &self.serial {
            Some(serial) => DeviceSelector::SerialNumber(serial.clone()),
            None => DeviceSelector::Only,
        })
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show measurements and PD messages as they come, as text or JSON Lines.
    Watch(WatchArgs),
    /// Record measurements and PD messages to a .km003c capture, showing them
    /// as `watch` does.
    Record(RecordArgs),
    /// Read the meter's measurements once.
    Measure,
    /// Summarize a .km003c capture, with its PD messages if asked.
    Inspect(InfoArgs),
    /// Export a capture's measurements as Parquet or CSV.
    Export(ExportArgs),
    /// List and download the recordings stored on the meter.
    #[command(alias = "logs")]
    Recordings {
        #[command(subcommand)]
        command: logs::Command,
    },
    /// Display device, firmware, and authentication information.
    Info,
    /// Show or change the meter's settings.
    Settings {
        #[command(subcommand)]
        command: settings::Command,
    },
    /// Read the seated cable's e-marker identity while the meter's USB-C eMarker module runs.
    Cable(cable::CableArgs),
    /// Inspect, download, and install firmware, including older releases.
    Firmware {
        #[command(subcommand)]
        command: firmware::Command,
    },
    /// Protocol research: device memory and the firmware's PD trace.
    Debug {
        #[command(subcommand)]
        command: DebugCommand,
    },
    #[command(hide = true)]
    Adc {
        #[command(subcommand)]
        command: legacy::AdcCommand,
    },
    #[command(hide = true)]
    Pd {
        #[command(subcommand)]
        command: legacy::PdCommand,
    },
    #[command(hide = true)]
    Capture {
        #[command(subcommand)]
        command: legacy::CaptureCommand,
    },
}

impl Command {
    /// Whether the command streams until stopped.
    pub const fn streams(&self) -> bool {
        matches!(self, Self::Watch(_) | Self::Record(_))
    }
}

#[derive(Debug, Subcommand)]
pub enum DebugCommand {
    /// Read or scan device memory.
    Memory {
        #[command(subcommand)]
        command: memory::Command,
    },
    /// Read the firmware's PD trace queues a few times; `watch --trace`
    /// streams them.
    Trace(pd::TraceArgs),
}

impl Cli {
    /// Parse the arguments, with old command names turned into new ones.
    pub fn parse_upgraded() -> Self {
        Self::parse().upgrade()
    }

    #[must_use]
    pub fn upgrade(mut self) -> Self {
        self.command = self.command.upgrade();
        self
    }

    /// Reject unsupported combinations before opening or resetting USB.
    pub fn validate(&self) -> std::result::Result<(), clap::Error> {
        let conflict = |message: String| Self::command().error(ErrorKind::ArgumentConflict, message);
        if matches!(self.command, Command::Firmware { .. }) && self.connection.reset {
            return Err(conflict("firmware commands do not reset USB; omit --reset".into()));
        }
        if self.connection.interface == Interface::Hid && !matches!(self.command, Command::Measure) {
            return Err(conflict(
                "--interface hid is supported only for `measure`; use --interface vendor for this command".into(),
            ));
        }
        match &self.command {
            Command::Watch(args) => args.stream.check().map_err(|error| conflict(error.to_string()))?,
            Command::Record(args) => args.check().map_err(|error| conflict(error.to_string()))?,
            Command::Recordings {
                command: logs::Command::Download(args),
            } => {
                args.output_format()
                    .map_err(|error| Self::command().error(ErrorKind::ValueValidation, error.to_string()))?;
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_tree_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn all_workflows_are_available_under_one_binary() {
        for arguments in [
            vec!["info"],
            vec!["adc", "read", "--interface", "hid"],
            vec!["adc", "stream", "--rate", "1000", "--duration", "1", "--every", "1"],
            vec!["logs", "list", "--json"],
            vec!["logs", "download", "--latest", "-o", "recording.csv"],
            vec!["logs", "download", "--index", "0", "--format", "json"],
            vec!["pd", "capture", "--duration", "1", "--raw"],
            vec!["pd", "capture", "--adc", "--rate", "1000", "--every", "100"],
            vec![
                "capture",
                "record",
                "--rate",
                "50",
                "--duration",
                "5",
                "--no-pd",
                "-o",
                "a.km003c",
            ],
            vec!["capture", "record", "--trace", "--raw", "--identify", "--title", "t"],
            vec!["capture", "info", "a.km003c", "--pd"],
            vec!["capture", "export", "a.km003c", "-o", "a.parquet"],
            vec!["pd", "trace", "--polls", "1", "--interval-ms", "10"],
            vec!["cable"],
            vec!["cable", "--timeout", "5", "--json"],
            vec!["debug", "memory", "read", "0x420", "--size", "64"],
            vec!["debug", "memory", "scan", "--full"],
            vec!["firmware", "inspect", "image.mencrypt"],
            vec!["firmware", "check", "image.mencrypt"],
            vec![
                "firmware",
                "update",
                "image.mencrypt",
                "--yes",
                "--backup",
                "backup.bin",
            ],
            vec!["firmware", "list"],
            vec!["firmware", "download", "1.9.7", "-o", "old.mencrypt"],
            vec!["watch"],
            vec!["watch", "--no-pd", "--rate", "50", "--every", "5", "--duration", "10"],
            vec!["watch", "--no-adc", "--trace", "--json", "--good-crc", "--hex"],
            vec!["record"],
            vec!["record", "run.km003c", "--rate", "50", "--quiet", "--identify", "--raw"],
            vec!["record", "run.parquet", "--json", "--title", "t", "--note", "n"],
            vec![
                "record",
                "run.km003c",
                "--connect-timeout",
                "1m",
                "--reconnect-timeout",
                "90s",
                "--stdin-marks",
            ],
            vec!["--interface", "hid", "measure"],
            vec!["inspect", "a.km003c", "--json"],
            vec!["export", "a.km003c", "-o", "a.csv"],
            vec!["export", "a.km003c", "-o", "a.csv", "--force"],
            vec!["export", "a.km003c", "-o", "a.csv", "--resample", "1s"],
            vec![
                "inspect", "a.km003c", "--every", "500ms", "--from", "19:22:30", "--to", "19:23",
            ],
            vec!["recordings", "list", "--json"],
            vec!["recordings", "download", "--latest", "-o", "recording.csv"],
            vec!["debug", "trace", "--polls", "2"],
        ] {
            let cli = Cli::try_parse_from(std::iter::once("km003c").chain(arguments))
                .unwrap()
                .upgrade();
            cli.validate().unwrap();
        }
    }

    #[test]
    fn old_names_become_the_new_commands() {
        let upgraded = |arguments: &[&str]| {
            Cli::try_parse_from(std::iter::once("km003c").chain(arguments.iter().copied()))
                .unwrap()
                .upgrade()
                .command
        };
        assert!(matches!(upgraded(&["adc", "read"]), Command::Measure));
        let Command::Watch(watch) = upgraded(&["pd", "capture", "--raw"]) else {
            panic!("pd capture is watch")
        };
        assert!(watch.stream.no_adc && !watch.stream.no_pd && watch.show.hex);
        assert_eq!(watch.stream.duration, Some(20));
        let Command::Watch(watch) = upgraded(&["adc", "stream"]) else {
            panic!("adc stream is watch")
        };
        assert!(watch.stream.no_pd && !watch.stream.no_adc);
        let Command::Record(record) = upgraded(&["capture", "record", "-o", "a.km003c", "--no-pd"]) else {
            panic!("capture record is record")
        };
        assert_eq!(record.file.as_deref(), Some(std::path::Path::new("a.km003c")));
        assert!(record.stream.no_pd);
        assert!(matches!(
            upgraded(&["capture", "info", "a.km003c"]),
            Command::Inspect(_)
        ));
        assert!(matches!(
            upgraded(&["pd", "trace"]),
            Command::Debug {
                command: DebugCommand::Trace(_)
            }
        ));
        assert!(matches!(upgraded(&["logs", "list"]), Command::Recordings { .. }));
    }

    #[test]
    fn global_options_work_before_and_after_subcommands() {
        for arguments in [
            vec!["--no-reset", "--verbose", "--serial", "123", "logs", "list"],
            vec!["logs", "list", "--no-reset", "--verbose", "--serial", "123"],
        ] {
            let cli = Cli::try_parse_from(std::iter::once("km003c").chain(arguments)).unwrap();
            assert!(cli.connection.no_reset);
            assert!(cli.verbose);
            assert_eq!(cli.connection.serial.as_deref(), Some("123"));
        }
    }

    #[test]
    fn invalid_arguments_fail_without_usb_access() {
        for arguments in [
            vec!["logs", "download"],
            vec!["logs", "download", "--latest", "--index", "0"],
            vec!["adc", "stream", "--rate", "3"],
            vec!["adc", "stream", "--every", "0"],
            vec!["adc", "stream", "--duration", "0"],
            vec!["pd", "trace", "--polls", "0"],
            vec!["cable", "--timeout", "0"],
            vec!["pd", "capture", "--rate", "1000"],
            vec!["pd", "capture", "--every", "1"],
            vec!["pd", "capture", "--adc-output", "power.csv"],
            vec!["capture", "record", "--duration", "0"],
            vec!["capture", "info"],
            vec!["pd", "capture", "--adc", "--rate", "3"],
            vec!["pd", "capture", "--adc", "--every", "0"],
            vec!["debug", "memory", "read", "0xnope"],
            vec!["debug", "memory", "read", "0x420", "--size", "0"],
            vec!["--reset", "--no-reset", "info"],
            vec!["firmware", "update", "image.mencrypt"],
            vec!["watch", "--rate", "1000", "--no-adc"],
            vec!["watch", "--every", "0"],
            vec!["record", "a.km003c", "--quiet", "--json"],
            vec!["inspect", "a.km003c", "--pd", "--json"],
            vec!["measure", "extra"],
        ] {
            assert!(Cli::try_parse_from(std::iter::once("km003c").chain(arguments)).is_err());
        }
        for arguments in [
            vec!["--interface", "hid", "logs", "list"],
            vec!["--interface", "hid", "pd", "capture"],
            vec!["--interface", "hid", "cable"],
            vec!["--reset", "firmware", "check", "image.mencrypt"],
            vec!["logs", "download", "--latest", "-f", "csv", "-o", "recording.json"],
            vec!["--interface", "hid", "watch"],
            vec!["watch", "--no-adc", "--no-pd"],
            vec!["record", "run.txt"],
        ] {
            let cli = Cli::try_parse_from(std::iter::once("km003c").chain(arguments))
                .unwrap()
                .upgrade();
            assert!(cli.validate().is_err());
        }
    }
}
