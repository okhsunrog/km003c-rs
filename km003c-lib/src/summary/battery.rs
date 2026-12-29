//! What reached the battery of the device being charged, against what came
//! from the charger.

use std::ops::RangeInclusive;

use crate::Timeline;
use crate::battery::BatteryReading;

/// The battery over a stretch of a recording.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct BatterySummary {
    pub readings: usize,
    /// The first and the last reading, and when they came, on the
    /// timeline's axis.
    pub first: BatteryReading,
    pub last: BatteryReading,
    pub first_ms: u64,
    pub last_ms: u64,
    /// The lowest and highest temperature of the battery, and of the
    /// device's surface, in thousandths of a degree Celsius.
    pub temperature_mc: Option<[i32; 2]>,
    pub skin_temperature_mc: Option<[i32; 2]>,
    /// What went into the battery between the first and the last reading,
    /// from its voltage and current. Negative when it drained.
    pub charge_uah: Option<f64>,
    pub energy_uwh: Option<f64>,
    /// What the meter measured in that time, whichever way it flowed.
    pub from_charger_uwh: Option<f64>,
}

impl BatterySummary {
    /// How much of the charger's energy reached the battery, from 0 to 1;
    /// the rest warmed the cable and the device, or ran it. `None` unless it
    /// was charged by enough to tell.
    pub fn efficiency(&self) -> Option<f64> {
        let (stored, taken) = (self.energy_uwh?, self.from_charger_uwh?);
        // Below a tenth of a watt-hour the readings' steps decide.
        (stored > 0.0 && taken > 100_000.0).then(|| stored / taken)
    }

    /// The mean power into the battery, in µW.
    pub fn mean_power_uw(&self) -> Option<f64> {
        let hours = (self.last_ms - self.first_ms) as f64 / 3_600_000.0;
        self.energy_uwh.filter(|_| hours > 0.0).map(|energy| energy / hours)
    }
}

/// The battery between two times on the timeline's axis; `None` without a
/// reading there.
///
/// Between readings its power goes over in a line, across a while without
/// any too.
pub fn battery(timeline: &Timeline, range: &RangeInclusive<u64>) -> Option<BatterySummary> {
    let readings: Vec<_> = timeline
        .battery()
        .iter()
        .filter(|timed| range.contains(&timed.time_ms))
        .collect();
    let (first, last) = (*readings.first()?, *readings.last()?);
    let extremes = |of: fn(&BatteryReading) -> Option<i32>| {
        let values = || readings.iter().filter_map(|timed| of(&timed.value));
        Some([values().min()?, values().max()?])
    };
    let integral = |of: fn(&BatteryReading) -> Option<f64>| {
        let mut sum = None;
        for pair in readings.windows(2) {
            let (Some(before), Some(after)) = (of(&pair[0].value), of(&pair[1].value)) else {
                continue;
            };
            // By the host's clock, which goes on while the meter is away.
            let ms = pair[1].value.unix_ms.saturating_sub(pair[0].value.unix_ms);
            *sum.get_or_insert(0.0) += (before + after) / 2.0 * ms as f64 / 3_600_000.0;
        }
        sum
    };
    let samples = timeline.samples_in(&(first.time_ms..=last.time_ms));
    Some(BatterySummary {
        readings: readings.len(),
        first: first.value,
        last: last.value,
        first_ms: first.time_ms,
        last_ms: last.time_ms,
        temperature_mc: extremes(|reading| reading.temperature_mc),
        skin_temperature_mc: extremes(|reading| reading.skin_temperature_mc),
        charge_uah: integral(|reading| reading.current_ua.map(|current| current as f64)),
        energy_uwh: integral(|reading| reading.power_uw().map(|power| power as f64)),
        from_charger_uwh: timeline.stats(samples).map(|stats| stats.energy_uwh.abs()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SampleRate;

    #[test]
    fn what_the_battery_took_is_set_against_what_the_charger_gave() {
        // Half an hour: 20 V at 1.5 A from the charger, 4 V at 6 A into the
        // battery, from 20% to 50%, warming from 30 °C to 36 °C.
        let mut timeline = Timeline::default();
        for minute in 0..=30u32 {
            let samples: Vec<_> = (0..600)
                .map(|n| super::super::test_sample(minute * 60_000 + n * 100, 20.0, -1.5))
                .collect();
            timeline.push_samples(&samples[..1], SampleRate::Sps10);
            timeline.push_battery(BatteryReading {
                level_percent: Some(20 + minute as u8),
                voltage_uv: Some(4_000_000),
                current_ua: Some(6_000_000),
                temperature_mc: Some(30_000 + 200 * minute as i32),
                unix_ms: 1_798_000_000_000 + u64::from(minute) * 60_000,
                ..BatteryReading::default()
            });
            timeline.push_samples(&samples[1..], SampleRate::Sps10);
        }
        let all = battery(&timeline, &(0..=u64::MAX)).unwrap();
        assert_eq!(all.readings, 31);
        assert_eq!((all.first.level_percent, all.last.level_percent), (Some(20), Some(50)));
        assert_eq!(all.temperature_mc, Some([30_000, 36_000]));
        assert_eq!(all.skin_temperature_mc, None);
        assert!((all.charge_uah.unwrap() - 3_000_000.0).abs() < 1.0);
        assert!((all.energy_uwh.unwrap() - 12_000_000.0).abs() < 1.0);
        assert!((all.from_charger_uwh.unwrap() - 15_000_000.0).abs() < 10_000.0);
        assert!((all.efficiency().unwrap() - 0.8).abs() < 0.001);
        assert!((all.mean_power_uw().unwrap() - 24_000_000.0).abs() < 1.0);

        let part = battery(&timeline, &(600_000..=1_200_000)).unwrap();
        assert_eq!(
            (part.first.level_percent, part.last.level_percent),
            (Some(30), Some(40))
        );
        assert!((part.efficiency().unwrap() - 0.8).abs() < 0.001);
        // Too little to tell, and nothing at all.
        assert_eq!(battery(&timeline, &(0..=5_000)).unwrap().efficiency(), None);
        assert_eq!(battery(&timeline, &(1..=2)), None);
    }

    #[test]
    fn a_draining_battery_has_no_efficiency() {
        let mut timeline = Timeline::default();
        for second in 0..100u32 {
            timeline.push_samples(&[super::super::test_sample(second * 1000, 5.0, 0.0)], SampleRate::Sps2);
            timeline.push_battery(BatteryReading {
                voltage_uv: Some(3_700_000),
                current_ua: Some(-500_000),
                unix_ms: 1_000 * u64::from(second),
                ..BatteryReading::default()
            });
        }
        let summary = battery(&timeline, &(0..=u64::MAX)).unwrap();
        assert!(summary.energy_uwh.unwrap() < 0.0);
        assert_eq!(summary.efficiency(), None);
        assert_eq!(summary.temperature_mc, None);
    }
}
