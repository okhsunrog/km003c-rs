//! VBUS, current and power over a stretch of samples, and what flowed.

#[cfg(feature = "usbpd")]
use crate::measurement::{MICROSECONDS_PER_HOUR, MeasurementSample};
use crate::offline_view::OfflineViewSample;

/// The lowest, mean and highest value of a quantity, in µ-units.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Spread {
    pub min: i64,
    pub mean: f64,
    pub max: i64,
}

impl Spread {
    /// `min 8.950  mean 8.974  max 9.002 V`, from µ-units.
    pub fn text(self, unit: &str) -> String {
        format!(
            "min {:.3}  mean {:.3}  max {:.3} {unit}",
            self.min as f64 / 1e6,
            self.mean / 1e6,
            self.max as f64 / 1e6
        )
    }
}

/// VBUS, current and power over a stretch of samples, with what flowed.
///
/// Each interval between two samples belongs to the stretch of its first,
/// so the stretches of consecutive ranges add up to the whole: the sample
/// after the range, when there is one, closes its last interval.
///
/// Means are over time: charge, energy and VBUS integrate with the
/// trapezoidal rule over the meter's clock, the way the recordings'
/// cumulative columns do, so the mean power times the duration is the
/// energy. Signs are as measured: net charge and energy are negative when
/// the current is.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct Stats {
    pub samples: usize,
    /// From the first sample to the one closing the stretch.
    pub duration_us: u64,
    pub vbus_uv: Spread,
    pub ibus_ua: Spread,
    pub power_uw: Spread,
    pub charge_uah: f64,
    pub energy_uwh: f64,
    pub charge_throughput_uah: f64,
    pub energy_throughput_uwh: f64,
    /// Means over time of CC1, CC2, D+ and D−, in µV; `None` for a
    /// recording stored on the meter, which lacks them.
    pub lines_uv: Option<[f64; 4]>,
}

/// What is summed up of a sample.
struct Point<const N: usize> {
    elapsed_us: u64,
    /// The time since the point before is integrated.
    continuous: bool,
    /// VBUS, IBUS, power and what else has a mean, in µ-units.
    values: [i64; N],
    charge_throughput_uah: f64,
    energy_throughput_uwh: f64,
}

/// The sums over a stretch of points.
struct Sums<const N: usize> {
    spreads: [Spread; N],
    /// ∫ value dt, in µ-units × µs.
    #[cfg_attr(not(feature = "usbpd"), allow(dead_code))]
    integrals: [f64; N],
    duration_us: u64,
    charge_throughput_uah: f64,
    energy_throughput_uwh: f64,
}

/// Sum up `count` points and the one after them, if `points` has it, which
/// closes the last interval.
fn sum_up<const N: usize>(points: impl Iterator<Item = Point<N>>, count: usize) -> Option<Sums<N>> {
    let mut points = points.peekable();
    let (first_us, first_charge, first_energy) = points.peek().filter(|_| count > 0).map(|first| {
        (
            first.elapsed_us,
            first.charge_throughput_uah,
            first.energy_throughput_uwh,
        )
    })?;
    let mut ranges = [(i64::MAX, i64::MIN); N];
    let mut plain = [0.0f64; N];
    let mut integrals = [0.0f64; N];
    let mut integrated_us = 0u64;
    let mut previous: Option<Point<N>> = None;
    for (index, point) in points.enumerate() {
        if index < count {
            for ((range, sum), value) in ranges.iter_mut().zip(&mut plain).zip(point.values) {
                *range = (range.0.min(value), range.1.max(value));
                *sum += value as f64;
            }
        }
        if let Some(previous) = &previous {
            let dt = point.elapsed_us.saturating_sub(previous.elapsed_us);
            if point.continuous && dt > 0 {
                integrated_us += dt;
                for (integral, (left, right)) in integrals.iter_mut().zip(previous.values.into_iter().zip(point.values))
                {
                    *integral += (left + right) as f64 / 2.0 * dt as f64;
                }
            }
        }
        previous = Some(point);
    }
    let last = previous?;
    Some(Sums {
        spreads: std::array::from_fn(|index| Spread {
            min: ranges[index].0,
            mean: if integrated_us > 0 {
                integrals[index] / integrated_us as f64
            } else {
                plain[index] / count as f64
            },
            max: ranges[index].1,
        }),
        integrals,
        duration_us: last.elapsed_us.saturating_sub(first_us),
        charge_throughput_uah: last.charge_throughput_uah - first_charge,
        energy_throughput_uwh: last.energy_throughput_uwh - first_energy,
    })
}

impl Stats {
    /// `count` measurements, and the one after them if `samples` has it.
    #[cfg(feature = "usbpd")]
    pub(crate) fn of<'a>(samples: impl Iterator<Item = &'a MeasurementSample>, count: usize) -> Option<Self> {
        let sums = sum_up(
            samples.map(|sample| Point {
                elapsed_us: sample.elapsed_us,
                // As the accumulator does, leaving out the gaps it does: the
                // long ones, and the meter's absence.
                continuous: sample.missing_samples == 0 || sample.interpolated,
                values: [
                    sample.vbus_uv,
                    sample.ibus_ua,
                    sample.power_uw,
                    sample.cc1_uv,
                    sample.cc2_uv,
                    sample.dp_uv,
                    sample.dm_uv,
                ],
                charge_throughput_uah: sample.charge_throughput_uah,
                energy_throughput_uwh: sample.energy_throughput_uwh,
            }),
            count,
        )?;
        Some(Self {
            samples: count,
            duration_us: sums.duration_us,
            vbus_uv: sums.spreads[0],
            ibus_ua: sums.spreads[1],
            power_uw: sums.spreads[2],
            charge_uah: sums.integrals[1] / MICROSECONDS_PER_HOUR,
            energy_uwh: sums.integrals[2] / MICROSECONDS_PER_HOUR,
            charge_throughput_uah: sums.charge_throughput_uah,
            energy_throughput_uwh: sums.energy_throughput_uwh,
            lines_uv: Some([3, 4, 5, 6].map(|index| sums.spreads[index].mean)),
        })
    }

    /// Samples of a recording stored on the meter. What flowed is what the
    /// meter counted, between samples too, not what they integrate to.
    pub(crate) fn of_stored(samples: &[OfflineViewSample], count: usize) -> Option<Self> {
        let sums = sum_up(
            samples.iter().map(|sample| Point {
                elapsed_us: sample.elapsed_us,
                continuous: true,
                values: [sample.vbus_uv, sample.ibus_ua, sample.power_uw],
                charge_throughput_uah: sample.charge_throughput_uah,
                energy_throughput_uwh: sample.energy_throughput_uwh,
            }),
            count,
        )?;
        let (first, last) = (samples.first()?, samples.last()?);
        Some(Self {
            samples: count,
            duration_us: sums.duration_us,
            vbus_uv: sums.spreads[0],
            ibus_ua: sums.spreads[1],
            power_uw: sums.spreads[2],
            charge_uah: last.charge_uah - first.charge_uah,
            energy_uwh: last.energy_uwh - first.energy_uwh,
            charge_throughput_uah: sums.charge_throughput_uah,
            energy_throughput_uwh: sums.energy_throughput_uwh,
            lines_uv: None,
        })
    }

    /// Whether current flowed both ways, so that the throughput differs
    /// from the net amount.
    pub fn both_ways(&self) -> bool {
        (self.charge_throughput_uah - self.charge_uah.abs()).abs() > 1e-3 * self.charge_throughput_uah.max(1.0)
    }

    /// The means and what flowed, on one line: `8.974 V, -0.714 A, -6.411 W
    /// on average; -5.230 mAh, -0.0470 Wh`.
    pub fn line(&self) -> String {
        format!(
            "{:.3} V, {:.3} A, {:.3} W on average; {:.3} mAh, {:.4} Wh",
            self.vbus_uv.mean / 1e6,
            self.ibus_ua.mean / 1e6,
            self.power_uw.mean / 1e6,
            self.charge_uah / 1e3,
            self.energy_uwh / 1e6
        )
    }
}

#[cfg(all(test, feature = "usbpd"))]
mod tests {
    use super::super::test_sample as sample;
    use crate::{AdcQueueSample, SampleRate, Timeline};

    fn timeline_of(samples: &[AdcQueueSample]) -> Timeline {
        let mut timeline = Timeline::default();
        timeline.push_samples(samples, SampleRate::Sps10);
        timeline
    }

    #[test]
    fn a_steady_hour_sums_to_its_charge_and_energy() {
        // 5 V at 1 A for an hour at 10 SPS: 1000 mAh, 5 Wh.
        let samples: Vec<_> = (0..=36_000).map(|n| sample(10_000 + n * 100, 5.0, 1.0)).collect();
        let timeline = timeline_of(&samples);
        let stats = timeline.stats(0..timeline.samples().len()).unwrap();
        assert_eq!(stats.samples, 36_001);
        assert_eq!(stats.duration_us, 3_600_000_000);
        assert!((stats.charge_uah - 1_000_000.0).abs() < 1e-6, "{}", stats.charge_uah);
        assert!((stats.energy_uwh - 5_000_000.0).abs() < 1e-3, "{}", stats.energy_uwh);
        assert_eq!(stats.vbus_uv.mean, 5_000_000.0);
        assert!(!stats.both_ways());
    }

    #[test]
    fn means_are_over_time_and_agree_with_the_recordings() {
        // A ramp from 0 to 2 A at 9 V, then a gap of four missing samples.
        let mut samples: Vec<_> = (0..=20)
            .map(|n| sample(1_000 + n * 100, 9.0, -0.1 * f64::from(n)))
            .collect();
        samples.push(sample(3_500, 9.0, -2.0));
        let timeline = timeline_of(&samples);
        let all = timeline.samples();
        let stats = timeline.stats(0..all.len()).unwrap();
        let last = &all.back().unwrap().value;
        // The same integration as the cumulative columns of the recordings.
        assert!((stats.charge_uah - last.charge_uah).abs() < 1e-6);
        assert!((stats.energy_uwh - last.energy_uwh).abs() < 1e-6);
        assert!((stats.charge_throughput_uah + stats.charge_uah).abs() < 1e-6);
        assert_eq!((stats.ibus_ua.min, stats.ibus_ua.max), (-2_000_000, 0));
        // 2 s of ramp averaging -1 A, then 0.5 s at -2 A.
        assert!((stats.ibus_ua.mean + 1.2e6).abs() < 1.0, "{}", stats.ibus_ua.mean);
        assert!((stats.power_uw.mean - stats.energy_uwh * 3.6e9 / 2.5e6).abs() < 1e-3);

        // Two stretches that split the samples add up to the whole.
        let first = timeline.stats(0..10).unwrap();
        let second = timeline.stats(10..all.len()).unwrap();
        assert!((first.charge_uah + second.charge_uah - stats.charge_uah).abs() < 1e-9);
        assert_eq!(first.duration_us + second.duration_us, stats.duration_us);
        assert_eq!(first.samples + second.samples, stats.samples);
        assert!(timeline.stats(5..5).is_none());
    }

    #[test]
    fn time_the_accumulator_left_out_is_not_integrated() {
        // A second at 1 A, the meter away for ten and its clock started
        // over, a second more; then a gap too long to bridge, and a second.
        let second = |start: u32| {
            (0..=10)
                .map(move |n| sample(start + n * 100, 5.0, 1.0))
                .collect::<Vec<_>>()
        };
        let mut timeline = timeline_of(&second(100_000));
        timeline.restart_clock(10_000);
        timeline.push_samples(&second(0), SampleRate::Sps10);
        timeline.push_samples(&second(60_000), SampleRate::Sps10);
        let stats = timeline.stats(0..timeline.samples().len()).unwrap();
        let last = timeline.samples().back().unwrap().value;
        assert!(
            (stats.charge_uah - 1e6 * 3.0 / 3600.0).abs() < 1e-6,
            "{}",
            stats.charge_uah
        );
        assert!((stats.charge_uah - last.charge_uah).abs() < 1e-6);
        assert!((stats.energy_uwh - last.energy_uwh).abs() < 1e-6);
        assert!(!stats.both_ways(), "the throughput is what flowed one way");
        assert!((stats.ibus_ua.mean - 1e6).abs() < 1e-6);
    }

    #[test]
    fn a_stored_recording_sums_up_what_the_meter_counted() {
        let view = crate::offline_view::captured_test_view();
        let (first, last) = (view.samples[0], view.samples[2]);
        let stats = view.stats(0..3).unwrap();
        assert_eq!(stats.samples, 3);
        assert_eq!(stats.duration_us, last.elapsed_us);
        assert_eq!(stats.charge_uah, last.charge_uah - first.charge_uah);
        assert_eq!(stats.energy_uwh, last.energy_uwh - first.energy_uwh);
        assert_eq!(stats.lines_uv, None);
        // The sample after a range closes it, so parts add up to the whole.
        let parts = [view.stats(0..1).unwrap(), view.stats(1..3).unwrap()];
        assert_eq!(parts[0].charge_uah + parts[1].charge_uah, stats.charge_uah);
        assert_eq!(parts[0].duration_us + parts[1].duration_us, stats.duration_us);
        assert_eq!(view.stats(3..3), None);
        assert_eq!(view.stats(2..9).unwrap().samples, 1);
    }
}
