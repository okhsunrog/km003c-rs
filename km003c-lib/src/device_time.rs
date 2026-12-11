//! The meter's millisecond clock, shared by every stream it timestamps.

use std::fmt;

use uom::si::f64::Time;
use uom::si::time::millisecond;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// A point on the meter's clock: the low 32 bits of its millisecond uptime
/// counter.
///
/// PD status blocks, PD event records, AdcQueue samples and (on firmware 2.x)
/// PdTrace records all carry this value, so they can be placed on one axis
/// without host timestamps. The counter wraps after 49.7 days of uptime,
/// which is why `DeviceTime` has no ordering: compare two times with
/// [`DeviceTime::since`], which works across the wrap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
pub struct DeviceTime(u32);

impl DeviceTime {
    pub const fn from_millis(milliseconds: u32) -> Self {
        Self(milliseconds)
    }

    /// The counter value in milliseconds.
    pub const fn as_millis(self) -> u32 {
        self.0
    }

    /// Milliseconds from `earlier` forward to `self`, across the counter's
    /// wrap; `None` when `self` lies before `earlier`.
    pub const fn since(self, earlier: Self) -> Option<u32> {
        let elapsed = self.0.wrapping_sub(earlier.0);
        if elapsed <= u32::MAX / 2 { Some(elapsed) } else { None }
    }

    /// Milliseconds from `self` back to `later` when `later` lies before it.
    pub const fn until_earlier(self, later: Self) -> Option<u32> {
        later.since(self)
    }

    /// The time `milliseconds` later, wrapping like the counter.
    pub const fn add_millis(self, milliseconds: u32) -> Self {
        Self(self.0.wrapping_add(milliseconds))
    }

    /// The counter value as a quantity, for display and arithmetic.
    pub fn as_time(self) -> Time {
        Time::new::<millisecond>(f64::from(self.0))
    }

    /// The counter value in seconds.
    pub fn as_seconds(self) -> f64 {
        f64::from(self.0) / 1000.0
    }
}

impl From<u32> for DeviceTime {
    fn from(milliseconds: u32) -> Self {
        Self(milliseconds)
    }
}

impl From<DeviceTime> for u32 {
    fn from(time: DeviceTime) -> Self {
        time.0
    }
}

#[cfg(feature = "python")]
impl<'py> pyo3::IntoPyObject<'py> for DeviceTime {
    type Target = pyo3::types::PyInt;
    type Output = pyo3::Bound<'py, Self::Target>;
    type Error = std::convert::Infallible;

    /// Python sees the counter value in milliseconds.
    fn into_pyobject(self, py: pyo3::Python<'py>) -> Result<Self::Output, Self::Error> {
        self.0.into_pyobject(py)
    }
}

#[cfg(feature = "python")]
impl<'py> pyo3::IntoPyObject<'py> for &DeviceTime {
    type Target = pyo3::types::PyInt;
    type Output = pyo3::Bound<'py, Self::Target>;
    type Error = std::convert::Infallible;

    fn into_pyobject(self, py: pyo3::Python<'py>) -> Result<Self::Output, Self::Error> {
        self.0.into_pyobject(py)
    }
}

impl fmt::Display for DeviceTime {
    /// Seconds with millisecond precision, such as `12.345 s`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:03} s", self.0 / 1000, self.0 % 1000)
    }
}

/// Whether the meter's clock started over while it was away for
/// `away_ms`, from its last time before and its first time after.
///
/// A clock that went on has moved on by about `away_ms` (past its wrap,
/// perhaps); one that started over reads the time since the meter powered
/// up instead, which differs from that by more than the jitter of the
/// host's measurement: two seconds, or a quarter of the time away.
pub fn clock_restarted(last: u32, next: u32, away_ms: u64) -> bool {
    let moved = u64::from(next.wrapping_sub(last));
    let tolerance = (away_ms / 4).max(2_000);
    moved + tolerance < away_ms || moved > away_ms + tolerance
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_works_across_the_wrap_and_refuses_earlier_times() {
        let before = DeviceTime::from_millis(u32::MAX - 9);
        let after = before.add_millis(20);
        assert_eq!(after.as_millis(), 10);
        assert_eq!(after.since(before), Some(20));
        assert_eq!(before.since(after), None);
        assert_eq!(after.until_earlier(before), None);
        assert_eq!(before.until_earlier(after), Some(20));
        assert_eq!(after.since(after), Some(0));
    }

    #[test]
    fn displays_seconds_with_milliseconds() {
        assert_eq!(DeviceTime::from_millis(33_765_560).to_string(), "33765.560 s");
        assert_eq!(DeviceTime::from_millis(5).as_seconds(), 0.005);
    }

    #[test]
    fn a_clock_that_went_on_did_not_restart() {
        // Away 30 s: a clock that went on reads about 30 s later.
        assert!(!clock_restarted(600_000, 630_150, 30_000));
        assert!(!clock_restarted(600_000, 628_500, 30_000));
        // One that started over reads the time since power-up.
        assert!(clock_restarted(600_000, 12_000, 30_000));
        // Even when it ran for less time before than since.
        assert!(clock_restarted(5_000, 20_000, 30_000));
        // A short absence with a step back is a restart too.
        assert!(clock_restarted(600_000, 1_500, 500));
        // A clock that went on past its wrap did not.
        assert!(!clock_restarted(u32::MAX - 1_000, 29_000, 30_000));
    }
}
