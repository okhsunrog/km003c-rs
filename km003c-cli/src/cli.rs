use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum, error::ErrorKind};
use km003c_lib::{DeviceConfig, DeviceSelector};

use crate::capture::{ExportArgs, InfoArgs};
use crate::live::{RecordArgs, WatchArgs};
use crate::{cable, firmware, logs, memory, pd, settings};

/// Watch, record and inspect what a POWER-Z KM003C measures, and manage
/// the meter itself.
#[derive(Debug, Parser)]
#[command(name = "km003c", version, about)]
pub struct Cli {
    #[command(flatten)]
    pub connection: ConnectionOptions,

    /// Show protocol and USB debug messages on stderr.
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
    /// Record measurements and PD messages to a .km003c file, showing them as
    /// `watch` does.
    ///
    /// While it records, type a note and press Enter to mark the moment; a
    /// line written to stdin by a script and SIGUSR1 do too.
    Record(RecordArgs),
    /// Read the meter's measurements once.
    Measure,
    /// Show what is in a recording: a summary, and its PD messages if asked.
    Inspect(InfoArgs),
    /// Make a CSV or Parquet table of a recording: its measurements, PD
    /// messages or marks.
    Export(ExportArgs),
    /// List and download the logs the meter stored itself.
    Logs {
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
            Command::Logs {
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
            vec!["measure", "--interface", "hid"],
            vec!["cable"],
            vec!["cable", "--timeout", "5", "--json"],
            vec!["debug", "memory", "read", "0x420", "--size", "64"],
            vec!["debug", "memory", "scan", "--full"],
            vec!["firmware", "inspect", "image.mencrypt"],
            vec!["firmware", "check", "image.mencrypt"],
            vec![
                "firmware",
                "install",
                "image.mencrypt",
                "--yes",
                "--backup",
                "backup.bin",
            ],
            vec!["firmware", "install", "2.0.7", "--yes"],
            vec!["firmware", "install", "--yes"],
            vec!["firmware", "list"],
            vec!["firmware", "download", "1.9.7", "-o", "old.mencrypt"],
            vec!["watch"],
            vec!["watch", "--no-pd", "--rate", "50", "--every", "5", "--duration", "10"],
            vec!["watch", "--no-adc", "--trace", "--json", "--good-crc", "--hex"],
            vec!["record"],
            vec!["record", "run.km003c", "--rate", "50", "--quiet", "--identify", "--raw"],
            vec!["record", "--trace", "--no-pd", "--duration", "5"],
            vec!["record", "--battery", "adb"],
            vec!["record", "--battery", "adb:10.77.77.222:32917"],
            vec!["export", "a.km003c", "-o", "a.csv", "--battery"],
            vec!["record", "run.km003c", "--json", "--title", "t", "--note", "n"],
            vec![
                "record",
                "run.km003c",
                "--connect-timeout",
                "1m",
                "--reconnect-timeout",
                "90s",
            ],
            vec!["--interface", "hid", "measure"],
            vec!["inspect", "a.km003c", "--json"],
            vec!["inspect", "a.km003c", "--pd"],
            vec!["export", "a.km003c", "-o", "a.csv"],
            vec!["export", "a.km003c", "-o", "a.csv", "--force"],
            vec!["export", "a.km003c", "-o", "a.csv", "--every", "1s", "--unix-time"],
            vec![
                "export", "a.km003c", "-o", "a.csv", "--pd", "--time", "elapsed", "--from", "9", "--to", "11",
            ],
            vec![
                "inspect", "a.km003c", "--every", "500ms", "--from", "19:22:30", "--to", "19:23",
            ],
            vec!["logs", "list", "--json"],
            vec!["logs", "download", "--latest", "-o", "log.csv"],
            vec!["logs", "download", "--index", "0", "--format", "parquet"],
            vec!["debug", "trace", "--polls", "2", "--interval-ms", "10"],
        ] {
            let cli = Cli::try_parse_from(std::iter::once("km003c").chain(arguments)).unwrap();
            cli.validate().unwrap();
        }
    }

    #[test]
    fn every_command_counts_time_from_the_recordings_start() {
        use crate::time::TimeBase;
        for arguments in [
            vec!["watch"],
            vec!["record"],
            vec!["inspect", "a.km003c"],
            vec!["export", "a.km003c", "-o", "a.csv"],
        ] {
            let cli = Cli::try_parse_from(std::iter::once("km003c").chain(arguments)).unwrap();
            let time = match cli.command {
                Command::Watch(args) => args.show.time,
                Command::Record(args) => args.show.time,
                Command::Inspect(args) => args.interval.time,
                Command::Export(args) => args.interval.time,
                other => unreachable!("{other:?}"),
            };
            assert_eq!(time, TimeBase::Elapsed);
        }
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
            vec!["watch", "--rate", "3"],
            vec!["watch", "--duration", "0"],
            vec!["debug", "trace", "--polls", "0"],
            vec!["cable", "--timeout", "0"],
            vec!["record", "--duration", "0"],
            vec!["inspect"],
            vec!["debug", "memory", "read", "0xnope"],
            vec!["debug", "memory", "read", "0x420", "--size", "0"],
            vec!["--reset", "--no-reset", "info"],
            vec!["firmware", "install", "image.mencrypt"],
            vec!["firmware", "update", "image.mencrypt", "--yes"],
            vec!["watch", "--rate", "1000", "--no-adc"],
            vec!["watch", "--every", "0"],
            vec!["record", "--battery", "usb"],
            vec!["record", "--battery", "adb:"],
            vec!["export", "a.km003c", "-o", "a.csv", "--battery", "--marks"],
            vec!["record", "a.km003c", "--quiet", "--json"],
            vec!["inspect", "a.km003c", "--pd", "--json"],
            vec!["export", "a.km003c", "-o", "a.csv", "--pd", "--marks"],
            vec!["export", "a.km003c", "-o", "a.csv", "--pd", "--every", "1s"],
            vec!["measure", "extra"],
        ] {
            assert!(Cli::try_parse_from(std::iter::once("km003c").chain(arguments)).is_err());
        }
        for arguments in [
            vec!["--interface", "hid", "logs", "list"],
            vec!["--interface", "hid", "cable"],
            vec!["--reset", "firmware", "check", "image.mencrypt"],
            vec!["logs", "download", "--latest", "-f", "csv", "-o", "log.parquet"],
            vec!["--interface", "hid", "watch"],
            vec!["watch", "--no-adc", "--no-pd"],
            vec!["record", "run.txt"],
        ] {
            let cli = Cli::try_parse_from(std::iter::once("km003c").chain(arguments)).unwrap();
            assert!(cli.validate().is_err());
        }
    }
}
