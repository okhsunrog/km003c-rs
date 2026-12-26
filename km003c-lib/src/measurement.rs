//! Continuous measurement stream reconstructed from AdcQueue samples.
//!
//! The device timestamps AdcQueue samples with its 32-bit millisecond uptime
//! counter. [`MeasurementAccumulator`] turns those
//! samples into a monotonic device-time series: it drops samples the device
//! sent again, reports gaps, and integrates charge and energy over device time
//! rather than host time.

use uom::si::electric_current::microampere;
use uom::si::electric_potential::microvolt;
use uom::si::frequency::hertz;
use uom::si::power::microwatt;

use crate::{AdcQueueSample, DeviceTime, SampleRate};

const MICROSECONDS_PER_MILLISECOND: u64 = 1_000;
pub(crate) const MICROSECONDS_PER_HOUR: f64 = 3_600_000_000.0;

/// How far back, in sample periods, a sample may lie and still be a repeat.
///
/// The device keeps AdcQueue samples in a 64-slot ring. When a poll drains it
/// in the same millisecond a sample is written, the next poll sends up to 63
/// samples starting from the oldest slot, so repeats of already delivered
/// samples reach back at most 63 periods. A larger backward step means the
/// device clock started over, as after a reboot.
const MAX_REPEAT_SAMPLES: u32 = 64;

/// Longest gap, in milliseconds, bridged by interpolation in the integrals.
///
/// Past it the samples on either side are too far apart for a straight line to
/// stand for what flowed between them, so the integrals restart from the next
/// sample. The timeline still advances by the full gap.
const MAX_INTERPOLATED_GAP_MS: u32 = 32_767;

/// One accepted AdcQueue sample placed on the device timeline.
///
/// Unlike the decoded protocol types, which carry `uom` quantities, this is
/// the row the recordings and plots consume, so it keeps exact integers in the
/// units its field names state (`_uv`, `_ua`, `_uw`) and integrates charge and
/// energy in µAh and µWh.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MeasurementSample {
    /// Device time since the start of the stream.
    pub elapsed_us: u64,
    /// Index among accepted samples.
    pub sample_index: u64,
    /// When the meter took the sample, on the clock of the PD timestamps.
    pub timestamp: DeviceTime,
    pub sample_rate_hz: u16,
    /// Samples the device skipped just before this one.
    pub missing_samples: u16,
    /// Duration of that gap.
    pub gap_duration_us: u64,
    /// The gap was bridged by linear interpolation in the integrals; longer
    /// gaps are left out of them.
    pub interpolated: bool,
    pub cumulative_missing_samples: u64,
    pub cumulative_interpolated_duration_us: u64,
    /// Samples dropped as repeats since the previous one.
    pub discarded_repeats: u32,
    pub cumulative_discarded_repeats: u64,
    pub vbus_uv: i64,
    pub ibus_ua: i64,
    pub power_uw: i64,
    /// Net charge; negative when current flows in reverse.
    pub charge_uah: f64,
    /// Net energy; negative when power flows in reverse.
    pub energy_uwh: f64,
    /// Charge transferred in either direction.
    pub charge_throughput_uah: f64,
    /// Energy transferred in either direction.
    pub energy_throughput_uwh: f64,
    pub cc1_uv: i64,
    pub cc2_uv: i64,
    pub dp_uv: i64,
    pub dm_uv: i64,
}

impl MeasurementSample {
    pub fn elapsed_seconds(self) -> f64 {
        self.elapsed_us as f64 / 1_000_000.0
    }
}

/// Builds a [`MeasurementSample`] stream from AdcQueue samples.
#[derive(Debug, Clone, Default)]
pub struct MeasurementAccumulator {
    elapsed_us: u64,
    sample_index: u64,
    cumulative_missing_samples: u64,
    cumulative_interpolated_duration_us: u64,
    cumulative_discarded_repeats: u64,
    pending_discarded_repeats: u32,
    charge_twice_ua_us: i128,
    energy_twice_uw_us: i128,
    charge_throughput_twice_ua_us: i128,
    energy_throughput_twice_uw_us: i128,
    previous: Option<PreviousSample>,
    /// A gap to count before the next sample, from [`Self::resume_after`].
    pending_gap_us: Option<u64>,
}

#[derive(Debug, Clone, Copy)]
struct PreviousSample {
    timestamp: DeviceTime,
    current_ua: i64,
    power_uw: i64,
}

impl MeasurementAccumulator {
    /// Accept the next sample, or return `None` if the device already sent it.
    ///
    /// A sample at or up to 64 sample periods before the last
    /// accepted one is a repeat from the device's ring buffer and is dropped.
    /// A sample further back means the device clock restarted; it starts a new
    /// continuity run.
    pub fn push(&mut self, sample: AdcQueueSample, rate: SampleRate) -> Option<MeasurementSample> {
        let vbus_uv = sample.vbus.get::<microvolt>().round() as i64;
        let ibus_ua = sample.ibus.get::<microampere>().round() as i64;
        let power_uw = sample.power.get::<microwatt>().round() as i64;
        let timestamp = sample.timestamp;
        let step_ms = rate.step_ms();

        let mut integrate = self.previous;
        // Missing samples counted in full; the column saturates at u16::MAX.
        let (missing, delta_ms) = match self.previous {
            None => match self.pending_gap_us.take() {
                // A measured absence: counted, never integrated.
                Some(gap_us) => {
                    let gap_ms = u32::try_from(gap_us / MICROSECONDS_PER_MILLISECOND).unwrap_or(u32::MAX);
                    (gap_ms / step_ms, gap_ms)
                }
                None => (0u32, 0),
            },
            Some(previous) => match timestamp.since(previous.timestamp) {
                Some(forward_ms) if forward_ms > 0 => {
                    if forward_ms > MAX_INTERPOLATED_GAP_MS {
                        integrate = None;
                    }
                    // Rounded, so a sample a tick off its slot is no gap.
                    let periods = (forward_ms + step_ms / 2) / step_ms;
                    (periods.saturating_sub(1), forward_ms)
                }
                // At or shortly before the last sample: a repeat from the ring.
                _ if previous
                    .timestamp
                    .since(timestamp)
                    .is_some_and(|back_ms| back_ms <= MAX_REPEAT_SAMPLES * step_ms) =>
                {
                    self.cumulative_discarded_repeats = self.cumulative_discarded_repeats.saturating_add(1);
                    self.pending_discarded_repeats = self.pending_discarded_repeats.saturating_add(1);
                    return None;
                }
                // Further back: the device clock restarted, no gap can be measured.
                _ => {
                    integrate = None;
                    (0, 0)
                }
            },
        };
        let delta_us = u64::from(delta_ms) * MICROSECONDS_PER_MILLISECOND;
        let missing_samples = u16::try_from(missing).unwrap_or(u16::MAX);
        // From the full count: a gap of minutes at 1000 SPS misses more
        // samples than the column holds.
        let gap_duration_us = u64::from(missing) * u64::from(step_ms) * MICROSECONDS_PER_MILLISECOND;

        let interpolated = missing_samples > 0 && integrate.is_some();
        if let Some(previous) = integrate {
            self.charge_twice_ua_us += (i128::from(previous.current_ua) + i128::from(ibus_ua)) * i128::from(delta_us);
            self.energy_twice_uw_us += (i128::from(previous.power_uw) + i128::from(power_uw)) * i128::from(delta_us);
            self.charge_throughput_twice_ua_us +=
                (i128::from(previous.current_ua).abs() + i128::from(ibus_ua).abs()) * i128::from(delta_us);
            self.energy_throughput_twice_uw_us +=
                (i128::from(previous.power_uw).abs() + i128::from(power_uw).abs()) * i128::from(delta_us);
        }

        self.elapsed_us += delta_us;
        self.cumulative_missing_samples += u64::from(missing);
        if interpolated {
            self.cumulative_interpolated_duration_us += gap_duration_us;
        }

        let decoded = MeasurementSample {
            elapsed_us: self.elapsed_us,
            sample_index: self.sample_index,
            timestamp,
            sample_rate_hz: rate.frequency().get::<hertz>() as u16,
            missing_samples,
            gap_duration_us,
            interpolated,
            cumulative_missing_samples: self.cumulative_missing_samples,
            cumulative_interpolated_duration_us: self.cumulative_interpolated_duration_us,
            discarded_repeats: self.pending_discarded_repeats,
            cumulative_discarded_repeats: self.cumulative_discarded_repeats,
            vbus_uv,
            ibus_ua,
            power_uw,
            charge_uah: self.charge_twice_ua_us as f64 / (2.0 * MICROSECONDS_PER_HOUR),
            energy_uwh: self.energy_twice_uw_us as f64 / (2.0 * MICROSECONDS_PER_HOUR),
            charge_throughput_uah: self.charge_throughput_twice_ua_us as f64 / (2.0 * MICROSECONDS_PER_HOUR),
            energy_throughput_uwh: self.energy_throughput_twice_uw_us as f64 / (2.0 * MICROSECONDS_PER_HOUR),
            cc1_uv: sample.cc1.get::<microvolt>().round() as i64,
            cc2_uv: sample.cc2.get::<microvolt>().round() as i64,
            dp_uv: sample.vdp.get::<microvolt>().round() as i64,
            dm_uv: sample.vdm.get::<microvolt>().round() as i64,
        };

        self.previous = Some(PreviousSample {
            timestamp,
            current_ua: ibus_ua,
            power_uw,
        });
        self.sample_index += 1;
        self.pending_discarded_repeats = 0;
        Some(decoded)
    }

    /// Start a new continuity run, keeping the elapsed time and the integrals.
    ///
    /// Call this when streaming restarts, for example after a rate change: the
    /// samples of the new stream are spaced differently.
    pub fn reset_continuity(&mut self) {
        self.previous = None;
    }

    /// Start a new continuity run after the samples stopped for `gap_us`,
    /// as when the meter was away and its clock started over, so the gap
    /// cannot be measured from the samples: the next sample comes that much
    /// later and counts the samples missed meanwhile, and the integrals
    /// leave the gap out.
    pub fn resume_after(&mut self, gap_us: u64) {
        self.previous = None;
        self.pending_gap_us = Some(gap_us);
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub const fn cumulative_discarded_repeats(&self) -> u64 {
        self.cumulative_discarded_repeats
    }
}

/// A quantity derived from a [`MeasurementSample`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Metric {
    Voltage,
    Current,
    SignedCurrent,
    Power,
    SignedPower,
    Charge,
    SignedCharge,
    Energy,
    SignedEnergy,
    Cc1,
    Cc2,
    DPlus,
    DMinus,
}

impl Metric {
    pub const ALL: [Self; 13] = [
        Self::Voltage,
        Self::Current,
        Self::SignedCurrent,
        Self::Power,
        Self::SignedPower,
        Self::Charge,
        Self::SignedCharge,
        Self::Energy,
        Self::SignedEnergy,
        Self::Cc1,
        Self::Cc2,
        Self::DPlus,
        Self::DMinus,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Voltage => "Voltage",
            Self::Current => "Current (absolute)",
            Self::SignedCurrent => "Current (signed)",
            Self::Power => "Power (absolute)",
            Self::SignedPower => "Power (signed)",
            Self::Charge => "Charge transferred",
            Self::SignedCharge => "Net charge (signed)",
            Self::Energy => "Energy transferred",
            Self::SignedEnergy => "Net energy (signed)",
            Self::Cc1 => "CC1 voltage",
            Self::Cc2 => "CC2 voltage",
            Self::DPlus => "D+ voltage",
            Self::DMinus => "D- voltage",
        }
    }

    /// Whether offline logs record this quantity. They do not store the CC and
    /// D+/D- lines.
    pub const fn supports_offline(self) -> bool {
        !matches!(self, Self::Cc1 | Self::Cc2 | Self::DPlus | Self::DMinus)
    }

    pub const fn unit(self) -> &'static str {
        match self {
            Self::Voltage | Self::Cc1 | Self::Cc2 | Self::DPlus | Self::DMinus => "V",
            Self::Current | Self::SignedCurrent => "A",
            Self::Power | Self::SignedPower => "W",
            Self::Charge | Self::SignedCharge => "mAh",
            Self::Energy | Self::SignedEnergy => "mWh",
        }
    }

    /// The value in [`Self::unit`].
    pub fn value(self, sample: &MeasurementSample) -> f64 {
        match self {
            Self::Voltage => sample.vbus_uv as f64 / 1_000_000.0,
            Self::Current => (sample.ibus_ua as f64 / 1_000_000.0).abs(),
            Self::SignedCurrent => sample.ibus_ua as f64 / 1_000_000.0,
            Self::Power => (sample.power_uw as f64 / 1_000_000.0).abs(),
            Self::SignedPower => sample.power_uw as f64 / 1_000_000.0,
            Self::Charge => sample.charge_throughput_uah / 1_000.0,
            Self::SignedCharge => sample.charge_uah / 1_000.0,
            Self::Energy => sample.energy_throughput_uwh / 1_000.0,
            Self::SignedEnergy => sample.energy_uwh / 1_000.0,
            Self::Cc1 => sample.cc1_uv as f64 / 1_000_000.0,
            Self::Cc2 => sample.cc2_uv as f64 / 1_000_000.0,
            Self::DPlus => sample.dp_uv as f64 / 1_000_000.0,
            Self::DMinus => sample.dm_uv as f64 / 1_000_000.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uom::si::electric_current::ampere;
    use uom::si::electric_potential::volt;
    use uom::si::f64::{ElectricCurrent, ElectricPotential};

    /// A sample at device time `timestamp_ms`.
    fn sample(timestamp_ms: u32, voltage_v: f64, current_a: f64) -> AdcQueueSample {
        let vbus = ElectricPotential::new::<volt>(voltage_v);
        let ibus = ElectricCurrent::new::<ampere>(current_a);
        AdcQueueSample {
            timestamp: DeviceTime::from_millis(timestamp_ms),
            vbus,
            ibus,
            power: vbus * ibus,
            cc1: ElectricPotential::new::<volt>(1.0),
            cc2: ElectricPotential::new::<volt>(2.0),
            vdp: ElectricPotential::new::<volt>(0.6),
            vdm: ElectricPotential::new::<volt>(0.5),
        }
    }

    #[test]
    fn integrates_charge_and_energy_from_device_time() {
        let mut accumulator = MeasurementAccumulator::default();
        accumulator.push(sample(0, 10.0, 2.0), SampleRate::Sps2).unwrap();
        let second = accumulator.push(sample(500, 10.0, 2.0), SampleRate::Sps2).unwrap();

        assert_eq!(second.elapsed_us, 500_000);
        assert!((second.charge_uah - 277.777_777).abs() < 0.000_001);
        assert!((second.energy_uwh - 2_777.777_777).abs() < 0.000_001);
        assert!((second.charge_throughput_uah - 277.777_777).abs() < 0.000_001);
        assert!((second.energy_throughput_uwh - 2_777.777_777).abs() < 0.000_001);
        assert_eq!(second.missing_samples, 0);
    }

    #[test]
    fn interpolates_across_gaps_and_records_their_quality() {
        let mut accumulator = MeasurementAccumulator::default();
        accumulator.push(sample(0, 10.0, 1.0), SampleRate::Sps50).unwrap();
        let after_gap = accumulator.push(sample(60, 10.0, 3.0), SampleRate::Sps50).unwrap();

        assert_eq!(after_gap.missing_samples, 2);
        assert_eq!(after_gap.gap_duration_us, 40_000);
        assert_eq!(after_gap.cumulative_missing_samples, 2);
        assert_eq!(after_gap.cumulative_interpolated_duration_us, 40_000);
        assert!(after_gap.interpolated);
        assert!((after_gap.charge_uah - 33.333_333).abs() < 0.000_001);
    }

    #[test]
    fn signed_and_absolute_metrics_are_distinct() {
        let mut accumulator = MeasurementAccumulator::default();
        let measurement = accumulator.push(sample(0, 5.0, -2.0), SampleRate::Sps10).unwrap();

        assert_eq!(Metric::Current.value(&measurement), 2.0);
        assert_eq!(Metric::SignedCurrent.value(&measurement), -2.0);
        assert_eq!(Metric::Power.value(&measurement), 10.0);
        assert_eq!(Metric::SignedPower.value(&measurement), -10.0);
    }

    #[test]
    fn discards_repeated_and_out_of_order_samples() {
        let mut accumulator = MeasurementAccumulator::default();
        accumulator.push(sample(1_000, 5.0, 1.0), SampleRate::Sps1000).unwrap();

        assert!(
            accumulator
                .push(sample(1_000, 50.0, 10.0), SampleRate::Sps1000)
                .is_none()
        );
        assert!(accumulator.push(sample(990, 50.0, 10.0), SampleRate::Sps1000).is_none());

        let next = accumulator.push(sample(1_001, 5.0, 1.0), SampleRate::Sps1000).unwrap();
        assert_eq!(next.elapsed_us, 1_000);
        assert_eq!(next.discarded_repeats, 2);
        assert_eq!(next.cumulative_discarded_repeats, 2);
        assert!((next.charge_uah - 0.277_777).abs() < 0.000_001);
    }

    #[test]
    fn follows_the_full_32_bit_time_across_a_16_bit_boundary() {
        let mut accumulator = MeasurementAccumulator::default();
        accumulator
            .push(sample(0x1_FFFF, 5.0, 1.0), SampleRate::Sps1000)
            .unwrap();
        let after_rollover = accumulator
            .push(sample(0x2_0000, 5.0, 1.0), SampleRate::Sps1000)
            .unwrap();

        assert_eq!(after_rollover.elapsed_us, 1_000);
        assert_eq!(after_rollover.timestamp.as_millis(), 0x2_0000);
        assert_eq!(after_rollover.cumulative_discarded_repeats, 0);
    }

    #[test]
    fn follows_the_32_bit_counter_wrap() {
        let mut accumulator = MeasurementAccumulator::default();
        accumulator
            .push(sample(u32::MAX, 5.0, 1.0), SampleRate::Sps1000)
            .unwrap();
        let wrapped = accumulator.push(sample(0, 5.0, 1.0), SampleRate::Sps1000).unwrap();
        assert_eq!(wrapped.elapsed_us, 1_000);
        assert_eq!(wrapped.missing_samples, 0);
    }

    #[test]
    fn a_long_gap_at_the_slowest_rate_is_still_a_gap() {
        // Regression: the accept window used to be a fixed 32767 ticks, so at
        // 2 SPS any stall past ~33 s was misread as an out-of-order sample.
        let mut accumulator = MeasurementAccumulator::default();
        accumulator.push(sample(0, 5.0, 1.0), SampleRate::Sps2).unwrap();

        let after_gap = accumulator.push(sample(32_500, 5.0, 1.0), SampleRate::Sps2).unwrap();

        assert_eq!(after_gap.elapsed_us, 32_500_000);
        assert_eq!(after_gap.missing_samples, 64);
        assert!(after_gap.interpolated);
        assert_eq!(after_gap.cumulative_discarded_repeats, 0);
    }

    #[test]
    fn drops_every_repeat_of_a_ring_buffer_race() {
        // Recorded at 1000 SPS: poll 27630 delivered ...378-...395, then poll
        // 27631 sent ...350-...412, whose first 46 samples were repeats. The
        // old 16-bit check restarted continuity after 8 rejections and took
        // the remaining 38 repeats as new samples.
        let base = 34_233_000;
        let mut accumulator = MeasurementAccumulator::default();
        for time in base + 378..=base + 395 {
            accumulator.push(sample(time, 5.0, 1.0), SampleRate::Sps1000).unwrap();
        }

        let accepted: Vec<u32> = (base + 350..=base + 412)
            .filter_map(|time| accumulator.push(sample(time, 5.0, 1.0), SampleRate::Sps1000))
            .map(|measurement| measurement.timestamp.as_millis())
            .collect();

        assert_eq!(accepted, (base + 396..=base + 412).collect::<Vec<_>>());
        assert_eq!(accumulator.cumulative_discarded_repeats(), 46);
    }

    #[test]
    fn a_device_clock_restart_starts_a_new_run() {
        let mut accumulator = MeasurementAccumulator::default();
        accumulator
            .push(sample(5_000_000, 5.0, 1.0), SampleRate::Sps1000)
            .unwrap();
        let restarted = accumulator.push(sample(1_200, 5.0, 1.0), SampleRate::Sps1000).unwrap();

        assert_eq!(restarted.elapsed_us, 0, "no time is invented across the restart");
        assert_eq!(restarted.missing_samples, 0);
        assert_eq!(restarted.charge_uah, 0.0);
        let next = accumulator.push(sample(1_201, 5.0, 1.0), SampleRate::Sps1000).unwrap();
        assert_eq!(next.elapsed_us, 1_000);
    }

    #[test]
    fn a_stall_past_the_interpolation_limit_is_not_integrated() {
        let mut accumulator = MeasurementAccumulator::default();
        accumulator.push(sample(0, 10.0, 1.0), SampleRate::Sps1000).unwrap();
        let after_stall = accumulator
            .push(sample(60_000, 10.0, 1.0), SampleRate::Sps1000)
            .unwrap();

        assert_eq!(after_stall.elapsed_us, 60_000_000, "the timeline keeps the real gap");
        assert_eq!(after_stall.missing_samples, 59_999);
        assert!(!after_stall.interpolated);
        assert_eq!(after_stall.cumulative_interpolated_duration_us, 0);
        assert_eq!(after_stall.charge_uah, 0.0);
    }

    #[test]
    fn a_gap_of_minutes_keeps_its_duration() {
        // Five minutes without samples at 1000 SPS, as while the meter was
        // away: more missing samples than the column holds.
        let mut accumulator = MeasurementAccumulator::default();
        accumulator.push(sample(0, 5.0, 1.0), SampleRate::Sps1000).unwrap();
        let after = accumulator
            .push(sample(300_000, 5.0, 1.0), SampleRate::Sps1000)
            .unwrap();
        assert_eq!(after.missing_samples, u16::MAX);
        assert_eq!(after.cumulative_missing_samples, 299_999);
        assert_eq!(after.gap_duration_us, 299_999_000);
        assert_eq!(after.elapsed_us, 300_000_000);
    }

    #[test]
    fn a_measured_absence_is_a_gap_left_out_of_the_integrals() {
        let mut accumulator = MeasurementAccumulator::default();
        accumulator
            .push(sample(5_000_000, 5.0, 1.0), SampleRate::Sps1000)
            .unwrap();
        accumulator.resume_after(30_000_000);
        // The clock started over.
        let after = accumulator.push(sample(1_200, 5.0, 1.0), SampleRate::Sps1000).unwrap();
        assert_eq!(after.elapsed_us, 30_000_000);
        assert_eq!(after.gap_duration_us, 30_000_000);
        assert_eq!(after.cumulative_missing_samples, 30_000);
        assert!(!after.interpolated);
        assert_eq!(after.charge_uah, 0.0);
        let next = accumulator.push(sample(1_201, 5.0, 1.0), SampleRate::Sps1000).unwrap();
        assert_eq!(next.elapsed_us, 30_001_000);
        assert_eq!(next.missing_samples, 0);
    }

    #[test]
    fn throughput_stays_positive_when_direction_changes() {
        let mut accumulator = MeasurementAccumulator::default();
        accumulator.push(sample(0, 5.0, -1.0), SampleRate::Sps1000).unwrap();
        let zero_crossing = accumulator.push(sample(1, 5.0, 1.0), SampleRate::Sps1000).unwrap();

        assert_eq!(zero_crossing.charge_uah, 0.0);
        assert_eq!(zero_crossing.energy_uwh, 0.0);
        assert!((zero_crossing.charge_throughput_uah - 0.277_777).abs() < 0.000_001);
        assert!((zero_crossing.energy_throughput_uwh - 1.388_888).abs() < 0.000_001);
    }
}
