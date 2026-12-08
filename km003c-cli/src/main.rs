mod adc;
mod cable;
mod capture;
mod cli;
mod firmware;
mod logs;
mod memory;
mod pd;
mod settings;

use std::process::ExitCode;

use clap::Parser;
use km003c_lib::KM003C;

use cli::{Cli, Command, DebugCommand};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[tokio::main]
async fn main() -> ExitCode {
    let args = Cli::parse();
    if let Err(error) = args.validate() {
        error.exit();
    }
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(if args.verbose {
            tracing::Level::TRACE
        } else {
            tracing::Level::WARN
        })
        .init();

    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Cli) -> Result {
    if let Command::Firmware { command } = args.command {
        return firmware::run(args.connection, command).await;
    }
    if matches!(&args.command, Command::Capture { command } if !command.needs_device()) {
        let Command::Capture { command } = args.command else {
            unreachable!("matched above")
        };
        return capture::run_offline(command);
    }
    let mut device = KM003C::new(args.connection.config()).await?;
    let result = match args.command {
        Command::Info => {
            println!("{}", device.state().ok_or("device information is unavailable")?);
            Ok(())
        }
        Command::Firmware { .. } => unreachable!("firmware uses its own maintenance connection"),
        Command::Adc { command } => match command {
            adc::Command::Read => adc::read(&mut device).await,
            adc::Command::Stream(args) => adc::stream(&mut device, args).await,
        },
        Command::Logs { command } => logs::run(&mut device, command).await,
        Command::Capture { command } => match command {
            capture::Command::Record(args) => capture::record(&mut device, args).await,
            command => capture::run_offline(command),
        },
        Command::Pd { command } => match command {
            pd::Command::Capture(args) => pd::capture(&mut device, args).await,
            pd::Command::Trace(args) => pd::trace(&mut device, args).await,
        },
        Command::Settings { command } => settings::run(&mut device, command).await,
        Command::Cable(args) => cable::identify(&mut device, args).await,
        Command::Debug { command } => match command {
            DebugCommand::Memory { command } => match command {
                memory::Command::Read(args) => memory::read(&mut device, args).await,
                memory::Command::Scan { full } => memory::scan(&mut device, full).await,
            },
        },
    };
    let disconnect = device.send(km003c_lib::Command::Disconnect).await;
    result?;
    disconnect?;
    Ok(())
}
