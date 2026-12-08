//! The meter's settings: shown as the GUIs list them, and changed where the
//! meter takes a change over USB.

use clap::{Args, Subcommand, ValueEnum};
use km003c_lib::{KM003C, Language, ScreenOrientation, SettingChange, Settings, ThemeColor};

use crate::Result;

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the meter's settings.
    Show,
    /// Change settings, then show them as the meter stored them.
    Set(SetArgs),
}

#[derive(Debug, Args)]
#[command(arg_required_else_help = true)]
pub struct SetArgs {
    /// Language of the meter's screen.
    #[arg(long, value_enum)]
    language: Option<LanguageArg>,
    /// Screen brightness in percent, 10 to 100.
    #[arg(long, value_parser = clap::value_parser!(u8).range(10..=100))]
    brightness: Option<u8>,
    /// Seconds before the screen dims: 15, 30 or 60, or 0 for never.
    #[arg(long, value_parser = delay_parser(km003c_lib::DIM_DELAYS))]
    dim_after: Option<u16>,
    /// Seconds before the screen saver starts: 30, 60 or 120, or 0 for never.
    #[arg(long, value_parser = delay_parser(km003c_lib::SCREEN_SAVER_DELAYS))]
    screen_saver_after: Option<u16>,
    /// Colour theme of the meter's screen.
    #[arg(long, value_enum)]
    theme: Option<ThemeArg>,
    /// Saved screen orientation in degrees, used while auto-rotate is off.
    #[arg(long, value_parser = ["0", "90", "180", "270"])]
    orientation: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LanguageArg {
    Chinese,
    English,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ThemeArg {
    Blue,
    Green,
    Pink,
    Orange,
    Yellow,
    DarkGreen,
    Cyan,
}

impl SetArgs {
    fn changes(&self) -> Vec<SettingChange> {
        let seconds = |value: u16| (value != 0).then_some(value);
        let mut changes = Vec::new();
        if let Some(language) = self.language {
            changes.push(SettingChange::Language(match language {
                LanguageArg::Chinese => Language::Chinese,
                LanguageArg::English => Language::English,
            }));
        }
        if let Some(brightness) = self.brightness {
            changes.push(SettingChange::Brightness(brightness));
        }
        if let Some(value) = self.dim_after {
            changes.push(SettingChange::DimAfter(seconds(value)));
        }
        if let Some(value) = self.screen_saver_after {
            changes.push(SettingChange::ScreenSaverAfter(seconds(value)));
        }
        if let Some(theme) = self.theme {
            changes.push(SettingChange::Theme(match theme {
                ThemeArg::Blue => ThemeColor::Blue,
                ThemeArg::Green => ThemeColor::Green,
                ThemeArg::Pink => ThemeColor::Pink,
                ThemeArg::Orange => ThemeColor::Orange,
                ThemeArg::Yellow => ThemeColor::Yellow,
                ThemeArg::DarkGreen => ThemeColor::DarkGreen,
                ThemeArg::Cyan => ThemeColor::Cyan,
            }));
        }
        if let Some(degrees) = self.orientation.as_deref() {
            changes.push(SettingChange::ScreenOrientation(match degrees {
                "90" => ScreenOrientation::Right,
                "180" => ScreenOrientation::Down,
                "270" => ScreenOrientation::Left,
                _ => ScreenOrientation::Up,
            }));
        }
        changes
    }
}

fn print(settings: &Settings) {
    for (name, value) in settings.described() {
        println!("{name}: {value}");
    }
}

pub async fn run(device: &mut KM003C, command: Command) -> Result {
    match command {
        Command::Show => print(&device.request_settings().await?),
        Command::Set(args) => print(&device.write_settings(&args.changes()).await?),
    }
    Ok(())
}

/// A parser taking only the delays the meter's menu offers, so a wrong
/// value is refused before connecting; 0 is "never".
fn delay_parser(delays: [Option<u16>; 4]) -> impl Fn(&str) -> std::result::Result<u16, String> + Clone {
    move |text| {
        let seconds: u16 = text.parse().map_err(|_| format!("{text} is not a number of seconds"))?;
        let offered = |value: u16| delays.contains(&(value != 0).then_some(value));
        if offered(seconds) {
            Ok(seconds)
        } else {
            let choices: Vec<String> = delays.iter().map(|d| d.unwrap_or(0).to_string()).collect();
            Err(format!("the meter offers {} seconds", choices.join(", ")))
        }
    }
}
