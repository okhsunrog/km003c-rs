//! Read-only parsing for the two persisted KM003C settings blocks.

use uom::si::electric_current::milliampere;
use uom::si::f64::{ElectricCurrent, Ratio, Time};
use uom::si::ratio::percent;
use uom::si::time::second;

use crate::adcqueue::SampleRate;
use crate::error::KMError;

/// Size of the first independently checksummed settings block.
pub const SETTINGS_A_SIZE: usize = 96;
/// Size of the second independently checksummed settings block.
pub const SETTINGS_B_SIZE: usize = 84;
/// Combined payload size returned by GetData(Settings).
pub const SETTINGS_SIZE: usize = SETTINGS_A_SIZE + SETTINGS_B_SIZE;

const SETTINGS_A_CHECKSUM_OFFSET: usize = 0x5c;
const SETTINGS_B_OFFSET: usize = SETTINGS_A_SIZE;
const SETTINGS_B_CHECKSUM_OFFSET: usize = SETTINGS_B_OFFSET + 0x50;
// Settings-A offsets of the offline recorder's configuration (V1.9.9
// accessors 0x454ce, 0x4548c, 0x454c2, 0x45498 and 0x45488).
const RECORD_START_THRESHOLD_OFFSET: usize = 0x04;
const RECORD_STOP_THRESHOLD_OFFSET: usize = 0x06;
const RECORD_MAX_SAMPLES_OFFSET: usize = 0x08;
const RECORD_FILE_LETTER_OFFSET: usize = 0x0a;
const RECORD_DATA_OFFSET_OFFSET: usize = 0x0c;
const CLOCK_BASE_OFFSET: usize = 0x10;
// Timeout tables at V1.9.9 image offsets 0x6a5cc and 0x6a5dc, in ms.
/// The delays before the screen dims that the meter offers, in seconds, in
/// the order of its menu; `None` is off.
pub const DIM_DELAYS: [Option<u16>; 4] = [None, Some(15), Some(30), Some(60)];
/// The delays before the screen saver starts that the meter offers, in
/// seconds, in the order of its menu; `None` is off.
pub const SCREEN_SAVER_DELAYS: [Option<u16>; 4] = [None, Some(30), Some(60), Some(120)];
const DEVICE_NAME_OFFSET: usize = 0x70;
const DEVICE_NAME_END: usize = 0xb0;

mod fields {
    #![allow(
        dead_code,
        reason = "modular-bitfield generates constructors for these read-only views"
    )]

    use modular_bitfield::prelude::*;

    #[bitfield(bytes = 4)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct SettingsAFields {
        pub language_selection: B1,
        #[skip]
        __: B1,
        pub uncalibrated: bool,
        pub brightness_percent: B7,
        pub auto_dim_timeout: B2,
        pub screen_saver_timeout: B2,
        #[skip]
        __: B2,
        pub theme_color: B3,
        pub record_interval_seconds: B8,
        pub auto_rotate: bool,
        #[skip]
        __: B4,
    }

    #[bitfield(bytes = 4)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct SettingsBFields {
        pub screen_orientation: B2,
        pub saved_sample_rate: B2,
        #[skip]
        __: B2,
        pub selected_main_page: B4,
        #[skip]
        __: B22,
    }
}

use fields::{SettingsAFields, SettingsBFields};

/// A change to one of the meter's settings, among those it takes over USB
/// without authentication (`SET_DATA`, packet 0x48). The operations come
/// from the V1.9.9 firmware handler and match open-powerz's, which writes
/// them over the serial port on firmware 2.0.6 and 2.0.7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingChange {
    Language(Language),
    /// Screen brightness in percent, 10 to 100 as the meter's menu offers.
    Brightness(u8),
    /// Dim the screen after this many seconds: 15, 30 or 60; `None` turns it off.
    DimAfter(Option<u16>),
    /// Start the screen saver after this many seconds: 30, 60 or 120; `None`
    /// turns it off.
    ScreenSaverAfter(Option<u16>),
    /// One of the seven colours the meter's menu offers.
    Theme(ThemeColor),
    /// The saved orientation, used while auto-rotate is off.
    ScreenOrientation(ScreenOrientation),
}

/// A setting a front end offers as a list of choices, in the order of the
/// meter's own menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    /// [`Language::ALL`].
    Language,
    /// Percent, 10 to 100, rather than a position.
    Brightness,
    /// [`DIM_DELAYS`].
    DimAfter,
    /// [`SCREEN_SAVER_DELAYS`].
    ScreenSaverAfter,
    /// [`ThemeColor::CHOOSABLE`].
    Theme,
    /// [`ScreenOrientation::ALL`].
    ScreenOrientation,
}

/// The changeable settings as positions in their lists of choices, for a
/// front end's controls; [`SettingChange::chosen`] turns one back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Choices {
    pub language: usize,
    pub brightness_percent: u8,
    pub dim_after: usize,
    pub screen_saver_after: usize,
    /// `None` for the palette's eighth colour, which the menu does not offer.
    pub theme: Option<usize>,
    pub screen_orientation: usize,
    /// Read only: the meter has no operation that changes it.
    pub auto_rotate: bool,
}

impl SettingChange {
    /// The change a front end's control asks for: choice `index` of
    /// `choice`, or the percent for [`Choice::Brightness`]; `None` when there
    /// is no such choice.
    pub fn chosen(choice: Choice, index: usize) -> Option<Self> {
        Some(match choice {
            Choice::Language => Self::Language(*Language::ALL.get(index)?),
            Choice::Brightness => {
                Self::Brightness(u8::try_from(index).ok().filter(|level| (10..=100).contains(level))?)
            }
            Choice::DimAfter => Self::DimAfter(*DIM_DELAYS.get(index)?),
            Choice::ScreenSaverAfter => Self::ScreenSaverAfter(*SCREEN_SAVER_DELAYS.get(index)?),
            Choice::Theme => Self::Theme(*ThemeColor::CHOOSABLE.get(index)?),
            Choice::ScreenOrientation => Self::ScreenOrientation(*ScreenOrientation::ALL.get(index)?),
        })
    }
}

/// `SET_DATA` operations; each stores one field.
mod operation {
    pub const LANGUAGE: u16 = 0x01;
    pub const BRIGHTNESS: u16 = 0x03;
    pub const DIM_AFTER: u16 = 0x04;
    pub const SCREEN_SAVER_AFTER: u16 = 0x05;
    pub const THEME: u16 = 0x07;
    /// Stores settings-B itself.
    pub const SCREEN_ORIENTATION: u16 = 0x14;
    /// Stores settings-A, with a fresh checksum, changing nothing.
    pub const SAVE_SETTINGS_A: u16 = 0x7FFF;
    pub const SAVE_SETTINGS_A_VALUE: i32 = 0x1234;
}

impl SettingChange {
    /// The operation and value that make the change.
    fn operation(self) -> Result<(u16, i32), KMError> {
        let invalid = |setting: &'static str, value: String| KMError::InvalidSetting { setting, value };
        let delay = |setting, table: [Option<u16>; 4], seconds: Option<u16>| {
            table
                .iter()
                .position(|&entry| entry == seconds)
                .map(|index| index as i32)
                .ok_or_else(|| invalid(setting, format!("{seconds:?} s")))
        };
        Ok(match self {
            Self::Language(language) => (
                operation::LANGUAGE,
                match language {
                    Language::Chinese => 0,
                    Language::English => 1,
                },
            ),
            Self::Brightness(level @ 10..=100) => (operation::BRIGHTNESS, i32::from(level)),
            Self::Brightness(level) => return Err(invalid("brightness", format!("{level} %"))),
            Self::DimAfter(seconds) => (operation::DIM_AFTER, delay("dim delay", DIM_DELAYS, seconds)?),
            Self::ScreenSaverAfter(seconds) => (
                operation::SCREEN_SAVER_AFTER,
                delay("screen saver delay", SCREEN_SAVER_DELAYS, seconds)?,
            ),
            Self::Theme(ThemeColor::Unnamed) => return Err(invalid("theme", "the unnamed palette entry".into())),
            Self::Theme(theme) => (operation::THEME, theme as i32),
            Self::ScreenOrientation(orientation) => (operation::SCREEN_ORIENTATION, orientation as i32),
        })
    }

    /// Whether the change is in settings-A, which a separate operation saves.
    const fn in_settings_a(self) -> bool {
        !matches!(self, Self::ScreenOrientation(_))
    }
}

/// `SET_DATA` operations built only from checked [`SettingChange`]s. Other
/// operations reset the meter's state or overwrite its calibration, so the
/// command takes nothing else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingOperations(Vec<(u16, i32)>);

impl SettingOperations {
    /// Each operation and its value, in the order sent.
    pub fn as_slice(&self) -> &[(u16, i32)] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The `SET_DATA` operations for `changes`, then saving settings-A when any
/// of them is in it. The meter computes the checksum when it saves.
pub fn setting_operations(changes: &[SettingChange]) -> Result<SettingOperations, KMError> {
    let mut operations = changes
        .iter()
        .map(|change| change.operation())
        .collect::<Result<Vec<_>, _>>()?;
    if changes.iter().any(|change| change.in_settings_a()) {
        operations.push((operation::SAVE_SETTINGS_A, operation::SAVE_SETTINGS_A_VALUE));
    }
    Ok(SettingOperations(operations))
}

/// The language of the meter's screen (0 Chinese, 1 English, as checked on a
/// meter by open-powerz).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Chinese,
    English,
}

impl Language {
    /// In the order of the meter's menu.
    pub const ALL: [Self; 2] = [Self::Chinese, Self::English];
}

impl std::fmt::Display for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Chinese => "Chinese",
            Self::English => "English",
        })
    }
}

/// The colour theme of the meter's screen. The firmware's palette has an
/// eighth entry its menu never offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeColor {
    Blue,
    Green,
    Pink,
    Orange,
    Yellow,
    DarkGreen,
    Cyan,
    /// The palette's eighth entry.
    Unnamed,
}

impl ThemeColor {
    /// The seven colours the meter's menu offers, in its order.
    pub const CHOOSABLE: [Self; 7] = [
        Self::Blue,
        Self::Green,
        Self::Pink,
        Self::Orange,
        Self::Yellow,
        Self::DarkGreen,
        Self::Cyan,
    ];

    fn from_index(index: u8) -> Self {
        match index {
            0 => Self::Blue,
            1 => Self::Green,
            2 => Self::Pink,
            3 => Self::Orange,
            4 => Self::Yellow,
            5 => Self::DarkGreen,
            6 => Self::Cyan,
            _ => Self::Unnamed,
        }
    }
}

impl std::fmt::Display for ThemeColor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Blue => "blue",
            Self::Green => "green",
            Self::Pink => "pink",
            Self::Orange => "orange",
            Self::Yellow => "yellow",
            Self::DarkGreen => "dark green",
            Self::Cyan => "cyan",
            Self::Unnamed => "unnamed (palette entry 7)",
        })
    }
}

/// The saved orientation of the meter's screen, turned clockwise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenOrientation {
    Up,
    Right,
    Down,
    Left,
}

impl ScreenOrientation {
    /// In the order of the meter's menu.
    pub const ALL: [Self; 4] = [Self::Up, Self::Right, Self::Down, Self::Left];

    pub const fn degrees(self) -> u16 {
        match self {
            Self::Up => 0,
            Self::Right => 90,
            Self::Down => 180,
            Self::Left => 270,
        }
    }
}

impl std::fmt::Display for ScreenOrientation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}°", self.degrees())
    }
}

/// Lossless, read-only representation of a GetData(Settings) payload.
///
/// Unknown fields remain available through [`Self::settings_a_raw`] and
/// [`Self::settings_b_raw`]. Only fields whose meanings are corroborated by
/// KM003C V1.9.9 firmware consumers have semantic accessors.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Settings {
    #[cfg_attr(feature = "serde", serde(with = "serde_big_array"))]
    bytes: [u8; SETTINGS_SIZE],
}

#[cfg(feature = "serde")]
mod serde_big_array {
    //! `[u8; 180]` predates const-generic serde impls, so it needs a shim.

    use super::SETTINGS_SIZE;
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8; SETTINGS_SIZE], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; SETTINGS_SIZE], D::Error> {
        let bytes = Vec::<u8>::deserialize(deserializer)?;
        bytes.try_into().map_err(|bytes: Vec<u8>| {
            D::Error::custom(format!(
                "settings payload must be exactly {SETTINGS_SIZE} bytes, got {}",
                bytes.len()
            ))
        })
    }
}

impl Settings {
    /// Parse both settings blocks.
    ///
    /// The stored CRCs are not enforced: the reply is the firmware's live
    /// copy, and firmware 2.x changes settings-A offset 0x10 at run time
    /// (StreamingAuth stores the clock base there) without updating the CRC,
    /// which covers the block as last saved. [`Self::settings_a_checksum_matches`]
    /// and [`Self::settings_b_checksum_matches`] report the comparison.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KMError> {
        let bytes: [u8; SETTINGS_SIZE] = bytes.try_into().map_err(|_| KMError::WrongLength {
            what: "Settings payload",
            expected: SETTINGS_SIZE,
            actual: bytes.len(),
        })?;
        Ok(Self { bytes })
    }

    /// Whether settings-A's stored CRC-32 covers its current contents. False
    /// on firmware 2.x after StreamingAuth until the meter saves its settings.
    pub fn settings_a_checksum_matches(&self) -> bool {
        checksum_matches(&self.bytes[..SETTINGS_A_SIZE], SETTINGS_A_CHECKSUM_OFFSET)
    }

    /// Whether settings-B's stored CRC-32 covers its current contents.
    pub fn settings_b_checksum_matches(&self) -> bool {
        checksum_matches(
            &self.bytes[SETTINGS_B_OFFSET..],
            SETTINGS_B_CHECKSUM_OFFSET - SETTINGS_B_OFFSET,
        )
    }

    /// Unix time, in seconds, at which the meter powered on: firmware 2.x
    /// derives it from the host's clock in StreamingAuth (host time − uptime)
    /// and keeps it at settings-A offset 0x10. `None` while unset (all ones).
    pub fn clock_base_unix_seconds(&self) -> Option<u32> {
        let value = read_u32(&self.bytes, CLOCK_BASE_OFFSET);
        (value != u32::MAX).then_some(value)
    }

    /// Serialize the exact captured settings payload, including unknown fields.
    pub fn to_bytes(&self) -> [u8; SETTINGS_SIZE] {
        self.bytes
    }

    /// Return the complete first persisted settings block.
    pub fn settings_a_raw(&self) -> &[u8] {
        &self.bytes[..SETTINGS_A_SIZE]
    }

    /// Return the complete second persisted settings block.
    pub fn settings_b_raw(&self) -> &[u8] {
        &self.bytes[SETTINGS_B_OFFSET..]
    }

    /// Raw settings-A flags, including fields whose meanings remain unknown.
    pub fn settings_a_flags(&self) -> u32 {
        read_u32(&self.bytes, 0)
    }

    /// Raw settings-B flags, including fields whose meanings remain unknown.
    pub fn settings_b_flags(&self) -> u32 {
        read_u32(&self.bytes, SETTINGS_B_OFFSET)
    }

    fn settings_a_fields(&self) -> SettingsAFields {
        SettingsAFields::from_bytes(self.settings_a_flags().to_le_bytes())
    }

    fn settings_b_fields(&self) -> SettingsBFields {
        SettingsBFields::from_bytes(self.settings_b_flags().to_le_bytes())
    }

    /// The language of the meter's screen.
    pub fn language(&self) -> Language {
        match self.settings_a_fields().language_selection() {
            0 => Language::Chinese,
            _ => Language::English,
        }
    }

    /// Whether firmware marks the device as requiring calibration.
    pub fn is_uncalibrated(&self) -> bool {
        self.settings_a_fields().uncalibrated()
    }

    /// Display brightness as applied by firmware, in percent.
    ///
    /// The stored field is seven bits wide; firmware clamps values above 100.
    pub fn brightness(&self) -> Ratio {
        let percent_value = self.settings_a_fields().brightness_percent().min(100);
        Ratio::new::<percent>(f64::from(percent_value))
    }

    /// Delay before the display dims to 10 % ("Reduce brightness"); `None`
    /// when off.
    pub fn auto_dim_timeout(&self) -> Option<Time> {
        delay(DIM_DELAYS, self.settings_a_fields().auto_dim_timeout())
    }

    /// Delay before the screen saver starts; `None` when off.
    pub fn screen_saver_timeout(&self) -> Option<Time> {
        delay(SCREEN_SAVER_DELAYS, self.settings_a_fields().screen_saver_timeout())
    }

    /// The colour theme of the meter's screen.
    pub fn theme(&self) -> ThemeColor {
        ThemeColor::from_index(self.settings_a_fields().theme_color())
    }

    /// Offline recording "Save interval": time between stored samples.
    pub fn record_interval(&self) -> Time {
        Time::new::<second>(f64::from(self.settings_a_fields().record_interval_seconds()))
    }

    /// Offline recording "Start rule": recording starts automatically once
    /// IBUS exceeds this; zero disables automatic start.
    pub fn record_start_threshold(&self) -> ElectricCurrent {
        ElectricCurrent::new::<milliampere>(f64::from(read_u16(&self.bytes, RECORD_START_THRESHOLD_OFFSET)))
    }

    /// Offline recording "End rule": recording stops after IBUS stays below
    /// this for 201 consecutive polls.
    pub fn record_stop_threshold(&self) -> ElectricCurrent {
        ElectricCurrent::new::<milliampere>(f64::from(read_u16(&self.bytes, RECORD_STOP_THRESHOLD_OFFSET)))
    }

    /// Samples after which an offline recording stops (10000 by default).
    pub fn record_max_samples(&self) -> u16 {
        read_u16(&self.bytes, RECORD_MAX_SAMPLES_OFFSET)
    }

    /// Letter of the next recording's file name, `A` to `Z`; the firmware
    /// reads any other stored byte as `A`.
    pub fn record_file_letter(&self) -> char {
        match self.bytes[RECORD_FILE_LETTER_OFFSET] {
            letter @ b'A'..=b'Z' => char::from(letter),
            _ => 'A',
        }
    }

    /// Offset in the recording area where the last recording's data ended,
    /// rounded to 256 bytes when it stopped.
    pub fn record_data_offset(&self) -> u32 {
        read_u32(&self.bytes, RECORD_DATA_OFFSET_OFFSET)
    }

    /// The saved screen orientation; the screen follows the meter's position
    /// instead while [`Self::auto_rotate`] is on.
    pub fn screen_orientation(&self) -> ScreenOrientation {
        match self.settings_b_fields().screen_orientation() {
            0 => ScreenOrientation::Up,
            1 => ScreenOrientation::Right,
            2 => ScreenOrientation::Down,
            _ => ScreenOrientation::Left,
        }
    }

    /// The settings for people to read, each a name and its value, in the
    /// order of the meter's own menu. Every front end lists them alike.
    pub fn described(&self) -> Vec<(&'static str, String)> {
        let mut lines = self.described_changeable();
        lines.extend(self.described_fixed());
        lines
    }

    /// The settings a [`SettingChange`] changes, described.
    pub fn described_changeable(&self) -> Vec<(&'static str, String)> {
        let off_or_seconds = |time: Option<Time>| {
            time.map_or_else(|| "off".to_string(), |time| format!("{:.0} s", time.get::<second>()))
        };
        vec![
            ("Language", self.language().to_string()),
            ("Brightness", format!("{:.0} %", self.brightness().get::<percent>())),
            ("Dim the screen after", off_or_seconds(self.auto_dim_timeout())),
            ("Screen saver after", off_or_seconds(self.screen_saver_timeout())),
            ("Colour theme", self.theme().to_string()),
            (
                "Screen orientation",
                if self.auto_rotate() {
                    format!("follows the meter's position (saved: {})", self.screen_orientation())
                } else {
                    self.screen_orientation().to_string()
                },
            ),
        ]
    }

    /// The settings the meter does not take over USB, described.
    pub fn described_fixed(&self) -> Vec<(&'static str, String)> {
        let mut lines = vec![
            ("Sample rate at start", self.saved_sample_rate().to_string()),
            (
                "Recording on the meter",
                format!(
                    "every {:.0} s, from {:.0} mA to {:.0} mA, up to {} samples",
                    self.record_interval().get::<second>(),
                    self.record_start_threshold().get::<milliampere>(),
                    self.record_stop_threshold().get::<milliampere>(),
                    self.record_max_samples()
                ),
            ),
            ("Next recording file", format!("{}…", self.record_file_letter())),
        ];
        if let Some(name) = self.device_name() {
            lines.push(("Device name", name.to_string()));
        }
        if self.is_uncalibrated() {
            lines.push(("Calibration", "missing".to_string()));
        }
        if !self.settings_a_checksum_matches() || !self.settings_b_checksum_matches() {
            lines.push(("Checksum", "stale; the meter rewrites it when it saves".to_string()));
        }
        lines
    }

    /// The AdcQueue sample rate the meter restores at boot (V1.9.9 passes
    /// these bits to the rate setter at `0x3b6a8`; its menu cycles them).
    pub fn saved_sample_rate(&self) -> SampleRate {
        SampleRate::from_index_bits(self.settings_b_fields().saved_sample_rate())
    }

    /// Whether the screen follows the accelerometer instead of the saved
    /// orientation (settings-A bit 27; V1.9.9 `0x1f5aa`, `0x3b692`). ADC
    /// reply byte 39 on firmware 2.x is updated only while it is on.
    pub fn auto_rotate(&self) -> bool {
        self.settings_a_fields().auto_rotate()
    }

    /// The changeable settings as positions in their lists of choices.
    pub fn choices(&self) -> Choices {
        use uom::si::ratio::percent;
        use uom::si::time::second;
        let seconds = |time: Option<Time>| time.map(|time| time.get::<second>().round() as u16);
        let position = |table: &[Option<u16>], value: Option<Time>| {
            table.iter().position(|&entry| entry == seconds(value)).unwrap_or(0)
        };
        Choices {
            language: Language::ALL.iter().position(|&l| l == self.language()).unwrap_or(0),
            brightness_percent: self.brightness().get::<percent>().round() as u8,
            dim_after: position(&DIM_DELAYS, self.auto_dim_timeout()),
            screen_saver_after: position(&SCREEN_SAVER_DELAYS, self.screen_saver_timeout()),
            theme: ThemeColor::CHOOSABLE.iter().position(|&c| c == self.theme()),
            screen_orientation: ScreenOrientation::ALL
                .iter()
                .position(|&o| o == self.screen_orientation())
                .unwrap_or(0),
            auto_rotate: self.auto_rotate(),
        }
    }

    /// Persisted main-page index, in the range 0..=15.
    pub fn selected_main_page(&self) -> u8 {
        self.settings_b_fields().selected_main_page()
    }

    /// Raw 64-byte device-name field, including trailing zero padding.
    pub fn device_name_raw(&self) -> &[u8] {
        &self.bytes[DEVICE_NAME_OFFSET..DEVICE_NAME_END]
    }

    /// UTF-8 device name when the stored bytes are valid UTF-8.
    pub fn device_name(&self) -> Option<&str> {
        let raw = self.device_name_raw();
        let length = raw.iter().position(|byte| *byte == 0).unwrap_or(raw.len());
        std::str::from_utf8(&raw[..length]).ok()
    }

    /// Stored CRC-32 for the first settings block.
    pub fn settings_a_checksum(&self) -> u32 {
        read_u32(&self.bytes, SETTINGS_A_CHECKSUM_OFFSET)
    }

    /// Stored CRC-32 for the second settings block.
    pub fn settings_b_checksum(&self) -> u32 {
        read_u32(&self.bytes, SETTINGS_B_CHECKSUM_OFFSET)
    }
}

fn checksum_matches(block: &[u8], checksum_offset: usize) -> bool {
    read_u32(block, checksum_offset) == crc32fast::hash(&block[..checksum_offset])
}

fn delay(table: [Option<u16>; 4], index: u8) -> Option<Time> {
    table[usize::from(index)].map(|seconds| Time::new::<second>(f64::from(seconds)))
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().expect("validated settings offset"))
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("validated settings offset"))
}

#[cfg(feature = "python")]
impl<'py> pyo3::IntoPyObject<'py> for Settings {
    type Target = pyo3::types::PyDict;
    type Output = pyo3::Bound<'py, Self::Target>;
    type Error = pyo3::PyErr;

    fn into_pyobject(self, py: pyo3::Python<'py>) -> Result<Self::Output, Self::Error> {
        use pyo3::types::PyDictMethods;
        use uom::si::electric_current::milliampere;
        use uom::si::ratio::percent;
        use uom::si::time::second;

        let dict = pyo3::types::PyDict::new(py);
        dict.set_item("settings_a_flags", self.settings_a_flags())?;
        dict.set_item("settings_b_flags", self.settings_b_flags())?;
        dict.set_item("language", self.language().to_string())?;
        dict.set_item("uncalibrated", self.is_uncalibrated())?;
        dict.set_item("brightness_percent", self.brightness().get::<percent>())?;
        dict.set_item("auto_dim_timeout_s", self.auto_dim_timeout().map(|t| t.get::<second>()))?;
        dict.set_item(
            "screen_saver_timeout_s",
            self.screen_saver_timeout().map(|t| t.get::<second>()),
        )?;
        dict.set_item("theme_color", self.theme().to_string())?;
        dict.set_item("record_interval_s", self.record_interval().get::<second>())?;
        dict.set_item(
            "record_start_threshold_ma",
            self.record_start_threshold().get::<milliampere>(),
        )?;
        dict.set_item(
            "record_stop_threshold_ma",
            self.record_stop_threshold().get::<milliampere>(),
        )?;
        dict.set_item("record_max_samples", self.record_max_samples())?;
        dict.set_item("record_file_letter", self.record_file_letter().to_string())?;
        dict.set_item("record_data_offset", self.record_data_offset())?;
        dict.set_item("screen_orientation_degrees", self.screen_orientation().degrees())?;
        dict.set_item("saved_sample_rate_index", self.saved_sample_rate().index())?;
        dict.set_item("auto_rotate", self.auto_rotate())?;
        dict.set_item("selected_main_page", self.selected_main_page())?;
        dict.set_item("device_name", self.device_name())?;
        dict.set_item("settings_a_checksum", self.settings_a_checksum())?;
        dict.set_item("settings_a_checksum_matches", self.settings_a_checksum_matches())?;
        dict.set_item("settings_b_checksum_matches", self.settings_b_checksum_matches())?;
        dict.set_item("clock_base_unix_seconds", self.clock_base_unix_seconds())?;
        dict.set_item("settings_b_checksum", self.settings_b_checksum())?;
        dict.set_item("raw", hex::encode(self.to_bytes()))?;
        Ok(dict)
    }
}
