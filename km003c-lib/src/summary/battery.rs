//! What reached the battery of the device being charged, against what came
//! from the charger.

use std::ops::RangeInclusive;

use crate::battery::{BatteryReading, BatteryStatus};
use crate::{Timed, Timeline};

/// The battery over a stretch of a recording.
#[derive(Debug, Clone, PartialEq)]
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
    /// The time it was charging, if it was.
    pub charging: Option<BatteryCharging>,
}

/// The battery from when it began to charge until it last did: a device left
/// on the charger when full goes on running from it, which says nothing of
/// the charging.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct BatteryCharging {
    /// On the timeline's axis.
    pub from_ms: u64,
    pub to_ms: u64,
    pub energy_uwh: Option<f64>,
    /// What the meter measured in that time, whichever way it flowed.
    pub from_charger_uwh: Option<f64>,
    /// Every full ten percent the battery came to, and when, counted from
    /// `from_ms`.
    pub reached: Vec<(u8, u64)>,
}

impl BatteryCharging {
    /// How much of the charger's energy reached the battery, from 0 to 1;
    /// the rest warmed the cable and the device, or ran it. `None` when too
    /// little flowed to tell.
    pub fn efficiency(&self) -> Option<f64> {
        let (stored, taken) = (self.energy_uwh?, self.from_charger_uwh?);
        // Below a tenth of a watt-hour the readings' steps decide.
        (stored > 0.0 && taken > 100_000.0).then(|| stored / taken)
    }
}

impl BatterySummary {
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
    Some(BatterySummary {
        readings: readings.len(),
        first: first.value,
        last: last.value,
        first_ms: first.time_ms,
        last_ms: last.time_ms,
        temperature_mc: extremes(|reading| reading.temperature_mc),
        skin_temperature_mc: extremes(|reading| reading.skin_temperature_mc),
        charge_uah: integral(&readings, |reading| reading.current_ua.map(|current| current as f64)),
        energy_uwh: energy_uwh(&readings),
        charging: charging(timeline, &readings),
    })
}

fn energy_uwh(readings: &[&Timed<BatteryReading>]) -> Option<f64> {
    integral(readings, |reading| reading.power_uw().map(|power| power as f64))
}

/// A quantity per hour summed over the readings' time; `None` without two
/// that have it.
fn integral(readings: &[&Timed<BatteryReading>], of: fn(&BatteryReading) -> Option<f64>) -> Option<f64> {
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
}

fn charging(timeline: &Timeline, readings: &[&Timed<BatteryReading>]) -> Option<BatteryCharging> {
    let charges = |timed: &&Timed<BatteryReading>| timed.value.status == BatteryStatus::Charging;
    let from = readings.iter().position(charges)?;
    let to = readings.iter().rposition(charges)?;
    // The last reading that still charged tells the power until the next.
    let readings = &readings[from..=(to + 1).min(readings.len() - 1)];
    let (first, last) = (readings.first()?, readings.last()?);
    let samples = timeline.samples_in(&(first.time_ms..=last.time_ms));
    let mut reached = Vec::new();
    let mut level = first.value.level_percent?;
    for timed in readings {
        let Some(now) = timed.value.level_percent else { continue };
        // A level the device takes back and tells again counts once.
        for ten in (level / 10 + 1..=now / 10).map(|tens| tens * 10) {
            reached.push((ten, timed.time_ms - first.time_ms));
        }
        level = level.max(now);
    }
    Some(BatteryCharging {
        from_ms: first.time_ms,
        to_ms: last.time_ms,
        energy_uwh: energy_uwh(readings),
        from_charger_uwh: timeline.stats(samples).map(|stats| stats.energy_uwh.abs()),
        reached,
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
                status: BatteryStatus::Charging,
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
        let charging = all.charging.as_ref().unwrap();
        assert!((charging.from_charger_uwh.unwrap() - 15_000_000.0).abs() < 10_000.0);
        assert!((charging.efficiency().unwrap() - 0.8).abs() < 0.001);
        assert_eq!(
            charging.reached,
            [(30, 600_000), (40, 1_200_000), (50, 1_800_000)],
            "not the 20% it began at"
        );
        assert!((all.mean_power_uw().unwrap() - 24_000_000.0).abs() < 1.0);

        let part = battery(&timeline, &(600_000..=1_200_000)).unwrap();
        assert_eq!(
            (part.first.level_percent, part.last.level_percent),
            (Some(30), Some(40))
        );
        assert!((part.charging.unwrap().efficiency().unwrap() - 0.8).abs() < 0.001);
        // Too little to tell, and nothing at all.
        assert_eq!(
            battery(&timeline, &(0..=5_000)).unwrap().charging.unwrap().efficiency(),
            None
        );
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
        assert_eq!(summary.charging, None);
        assert_eq!(summary.temperature_mc, None);
    }

    /// Left on the charger after it was full, and a level told twice.
    #[test]
    fn what_a_full_device_goes_on_taking_is_not_the_chargings() {
        let mut timeline = Timeline::default();
        let levels = [98, 99, 100, 99, 100, 100, 100, 100, 100, 100];
        for (minute, level) in (0..).zip(levels) {
            let charges = minute < 5;
            let amps = if charges { -1.0 } else { -0.1 };
            let samples: Vec<_> = (0..600)
                .map(|n| super::super::test_sample(minute * 60_000 + n * 100, 10.0, amps))
                .collect();
            timeline.push_samples(&samples[..1], SampleRate::Sps10);
            timeline.push_battery(BatteryReading {
                level_percent: Some(level),
                voltage_uv: Some(4_500_000),
                current_ua: Some(if charges { 2_000_000 } else { 0 }),
                status: if charges {
                    BatteryStatus::Charging
                } else {
                    BatteryStatus::Full
                },
                unix_ms: u64::from(minute) * 60_000,
                ..BatteryReading::default()
            });
            timeline.push_samples(&samples[1..], SampleRate::Sps10);
        }
        let charging = battery(&timeline, &(0..=u64::MAX)).unwrap().charging.unwrap();
        assert_eq!((charging.from_ms, charging.to_ms), (0, 300_000));
        assert_eq!(charging.reached, [(100, 120_000)]);
        // Five minutes at 10 W, not the ten the recording lasts.
        assert!((charging.from_charger_uwh.unwrap() - 833_333.0).abs() < 500.0);
        assert!((charging.efficiency().unwrap() - 0.81).abs() < 0.01);
    }
}
