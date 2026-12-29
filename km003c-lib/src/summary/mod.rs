//! What measurements and PD traffic sum up to: VBUS, current and power,
//! charge and energy over a stretch of samples ([`Stats`]), the PD
//! contracts of a capture in turn with the same for each ([`contracts`]),
//! and what went wrong in its negotiations ([`problems`]).
//!
//! [`Timeline::stats`](crate::Timeline::stats) and
//! [`OfflineLogView::stats`](crate::OfflineLogView::stats) sum
//! up a range of their samples.

#[cfg(feature = "usbpd")]
mod battery;
#[cfg(all(feature = "usbpd", feature = "capture"))]
mod contracts;
#[cfg(all(feature = "usbpd", feature = "capture"))]
mod problems;
mod stats;

#[cfg(feature = "usbpd")]
pub use battery::{BatteryCharging, BatterySummary, battery};
#[cfg(all(feature = "usbpd", feature = "capture"))]
pub use contracts::{Contract, ContractEnd, Extent, Readings, Requested, contracts};
#[cfg(all(feature = "usbpd", feature = "capture"))]
pub use problems::{Problem, ProblemKind, problems};
pub use stats::{Spread, Stats};

/// A sample for the tests, without CC and D+/D−.
#[cfg(all(test, feature = "usbpd"))]
fn test_sample(time_ms: u32, volts: f64, amps: f64) -> crate::AdcQueueSample {
    use uom::si::electric_current::ampere;
    use uom::si::electric_potential::volt;
    use uom::si::f64::{ElectricCurrent, ElectricPotential};
    let vbus = ElectricPotential::new::<volt>(volts);
    let ibus = ElectricCurrent::new::<ampere>(amps);
    let zero = ElectricPotential::new::<volt>(0.0);
    crate::AdcQueueSample {
        timestamp: crate::DeviceTime::from_millis(time_ms),
        vbus,
        ibus,
        power: vbus * ibus,
        cc1: zero,
        cc2: zero,
        vdp: zero,
        vdm: zero,
    }
}
