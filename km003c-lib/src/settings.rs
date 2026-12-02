//! Read-only parsing for the two persisted KM003C settings blocks.

use uom::si::electric_current::milliampere;
use uom::si::f64::{ElectricCurrent, Ratio, Time};
use uom::si::ratio::percent;
use uom::si::time::{millisecond, second};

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
const AUTO_DIM_TIMEOUTS_MS: [u32; 4] = [0, 15_000, 30_000, 60_000];
const SCREEN_SAVER_TIMEOUTS_MS: [u32; 4] = [0, 30_000, 60_000, 120_000];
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

    /// Firmware language-table selection, encoded as 0 or 1.
    ///
    /// The mapping from these indices to a particular language is not yet
    /// independently confirmed, so this accessor deliberately returns the
    /// stored index rather than guessing an enum variant.
    pub fn language_selection(&self) -> u8 {
        self.settings_a_fields().language_selection()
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
        timeout(AUTO_DIM_TIMEOUTS_MS, self.settings_a_fields().auto_dim_timeout())
    }

    /// Delay before the screen saver starts; `None` when off.
    pub fn screen_saver_timeout(&self) -> Option<Time> {
        timeout(
            SCREEN_SAVER_TIMEOUTS_MS,
            self.settings_a_fields().screen_saver_timeout(),
        )
    }

    /// Index into the firmware's eight-colour theme palette.
    pub fn theme_color(&self) -> u8 {
        self.settings_a_fields().theme_color()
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

    /// Display orientation index stored by firmware, in the range 0..=3.
    pub fn screen_orientation(&self) -> u8 {
        self.settings_b_fields().screen_orientation()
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

fn timeout(table_ms: [u32; 4], index: u8) -> Option<Time> {
    match table_ms[usize::from(index)] {
        0 => None,
        ms => Some(Time::new::<millisecond>(f64::from(ms))),
    }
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
        dict.set_item("language_selection", self.language_selection())?;
        dict.set_item("uncalibrated", self.is_uncalibrated())?;
        dict.set_item("brightness_percent", self.brightness().get::<percent>())?;
        dict.set_item("auto_dim_timeout_s", self.auto_dim_timeout().map(|t| t.get::<second>()))?;
        dict.set_item(
            "screen_saver_timeout_s",
            self.screen_saver_timeout().map(|t| t.get::<second>()),
        )?;
        dict.set_item("theme_color", self.theme_color())?;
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
        dict.set_item("screen_orientation", self.screen_orientation())?;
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
