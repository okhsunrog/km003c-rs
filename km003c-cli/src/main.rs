mod adc;
mod cable;
mod capture;
mod cli;
mod firmware;
mod live;
mod logs;
mod marks;
mod memory;
mod pd;
mod pd_filter;
mod prompt;
mod settings;
mod stop;
mod summary;
mod time;

use std::process::ExitCode;

use clap::Parser;
use km003c_lib::KM003C;

use cli::{Cli, Command, DebugCommand};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[tokio::main]
async fn main() -> ExitCode {
    quiet_on_closed_stdout();
    let args = Cli::parse();
    if let Err(error) = args.validate() {
        error.exit();
    }
    tracing_subscriber::fmt()
        .with_writer(|| prompt::Above(std::io::stderr()))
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

/// `km003c inspect a.km003c --pd | head` closes stdout early, and `println!`
/// panics then; `2>&1 | head` does the same to `eprintln!`. Exit as a tool
/// killed by SIGPIPE would, quietly. The streaming commands notice it
/// themselves and stop the meter first.
fn quiet_on_closed_stdout() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let message = info
            .payload()
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| info.payload().downcast_ref::<&str>().copied())
            .unwrap_or_default();
        if message.starts_with("failed printing to std") && message.contains("Broken pipe") {
            prompt::close();
            std::process::exit(141);
        }
        default(info);
    }));
}

async fn run(args: Cli) -> Result {
    let Cli {
        connection, command, ..
    } = args;
    let command = match command {
        Command::Firmware { command } => return firmware::run(connection, command).await,
        Command::Inspect(args) => return capture::inspect(&args),
        Command::Export(args) => return capture::export(&args),
        command => command,
    };
    // Before connecting, so a Ctrl+C while the meter initializes is not lost.
    let stop = command.streams().then(stop::Stop::install);
    let marks = match &command {
        Command::Record(_) => Some(marks::Marks::install()),
        _ => None,
    };
    let phone = match &command {
        Command::Record(args) => args.find_phone().await?,
        _ => None,
    };
    let mut device = match (&command, stop.clone()) {
        // A recording waits a while for a meter being plugged in.
        (Command::Record(args), Some(mut stop)) => {
            match live::connect(&connection.config(), args.connect_timeout, &mut stop).await? {
                Some(device) => device,
                None => {
                    eprintln!("Stopped before recording.");
                    return Ok(());
                }
            }
        }
        _ => KM003C::new(connection.config()).await?,
    };
    let result = match (command, stop) {
        (Command::Watch(args), Some(stop)) => live::watch(&mut device, args, stop).await,
        (Command::Record(args), Some(stop)) => {
            let config = connection.config();
            live::record(
                &mut device,
                args,
                stop,
                marks.expect("installed for record"),
                phone,
                config,
            )
            .await
        }
        (Command::Measure, _) => adc::read(&mut device).await,
        (Command::Info, _) => {
            println!("{}", device.state().ok_or("device information is unavailable")?);
            Ok(())
        }
        (Command::Logs { command }, _) => logs::run(&mut device, command).await,
        (Command::Settings { command }, _) => settings::run(&mut device, command).await,
        (Command::Cable(args), _) => cable::identify(&mut device, args).await,
        (Command::Debug { command }, _) => match command {
            DebugCommand::Memory { command } => match command {
                memory::Command::Read(args) => memory::read(&mut device, args).await,
                memory::Command::Scan { full } => memory::scan(&mut device, full).await,
            },
            DebugCommand::Trace(args) => pd::trace(&mut device, args).await,
        },
        (command, _) => unreachable!("handled before connecting: {command:?}"),
    };
    let disconnect = device.send(km003c_lib::Command::Disconnect).await;
    result?;
    disconnect?;
    Ok(())
}
