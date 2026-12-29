//! What the device being charged tells of its battery, to set against what
//! the meter measures on the cable.

#[cfg(all(feature = "adb", not(target_arch = "wasm32")))]
pub mod adb;

use std::fmt;

/// What the battery does, as the device sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum BatteryStatus {
    Charging,
    Discharging,
    /// Plugged in and not charging, as when the device holds it at 80%.
    NotCharging,
    Full,
    #[default]
    Unknown,
}

impl BatteryStatus {
    /// `charging`, `discharging`, `not_charging`, `full` or `unknown`, as
    /// captures store it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Charging => "charging",
            Self::Discharging => "discharging",
            Self::NotCharging => "not_charging",
            Self::Full => "full",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_name(name: &str) -> Self {
        match name {
            "charging" => Self::Charging,
            "discharging" => Self::Discharging,
            "not_charging" => Self::NotCharging,
            "full" => Self::Full,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for BatteryStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The battery at one moment. A device tells what it can; the rest is
/// `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct BatteryReading {
    pub level_percent: Option<u8>,
    pub voltage_uv: Option<i64>,
    /// Into the battery; negative while it drains.
    pub current_ua: Option<i64>,
    /// The charge the device counts in the battery.
    pub charge_uah: Option<i64>,
    /// Of the battery, in thousandths of a degree Celsius.
    pub temperature_mc: Option<i32>,
    /// Of the device's surface, as it estimates it.
    pub skin_temperature_mc: Option<i32>,
    pub status: BatteryStatus,
    /// The host's time when it was read, in Unix milliseconds.
    pub unix_ms: u64,
}

impl BatteryReading {
    /// The power into the battery; negative while it drains.
    pub fn power_uw(&self) -> Option<i64> {
        let power = i128::from(self.voltage_uv?) * i128::from(self.current_ua?) / 1_000_000;
        i64::try_from(power).ok()
    }

    /// Whether it tells anything.
    pub const fn is_empty(&self) -> bool {
        self.level_percent.is_none() && self.voltage_uv.is_none() && self.current_ua.is_none()
    }
}

/// Whose battery it is, and how it is read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct BatterySource {
    /// The device's name, such as `Pixel 11 Pro XL`.
    pub device: String,
    /// `adb`.
    pub method: String,
    /// The charge the battery holds when full, as the device counts it, and
    /// as it was made to.
    pub full_charge_uah: Option<u64>,
    pub design_charge_uah: Option<u64>,
    pub cycles: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn power_has_the_currents_sign() {
        let reading = |voltage_uv, current_ua| BatteryReading {
            voltage_uv,
            current_ua,
            ..BatteryReading::default()
        };
        assert_eq!(reading(Some(4_000_000), Some(5_000_000)).power_uw(), Some(20_000_000));
        assert_eq!(reading(Some(3_700_000), Some(-500_000)).power_uw(), Some(-1_850_000));
        assert_eq!(reading(None, Some(1)).power_uw(), None);
        assert!(BatteryReading::default().is_empty());
    }

    #[test]
    fn a_status_goes_by_its_name() {
        use BatteryStatus::*;
        for status in [Charging, Discharging, NotCharging, Full, Unknown] {
            assert_eq!(BatteryStatus::from_name(status.name()), status);
        }
        assert_eq!(BatteryStatus::from_name("from a newer writer"), Unknown);
    }
}
