//! What the samples of the selected range sum up to, as the chart shows it.

use km003c_lib::summary::{Spread, Stats};

use super::*;
use crate::RangeStat;

/// The samples summed up last, so that a refresh, of which there are many a
/// second, sums them up again only when they changed: the document, the
/// numbers of the first sample and of the one after the last, and whether
/// the latter was there to close the range.
pub(super) type RangeKey = (u64, u64, u64, bool);

/// The means with their extremes, and what flowed. The chart draws current
/// and power whichever way they flow, and so are they here, unless they
/// flowed both ways within the range.
pub(super) fn range_stats(stats: &Stats) -> Vec<RangeStat> {
    // Below a µAh it is the noise around no current that goes both ways.
    let both_ways = stats.both_ways() && stats.charge_throughput_uah >= 1.;
    let sign = |amount: f64| if !both_ways && amount < 0. { -1. } else { 1. };
    let (current, power) = (sign(stats.charge_uah), sign(stats.energy_uwh));
    let mean = |label: &str, spread: Spread, sign: f64, unit: &str, series: i32| {
        let mut ends = [spread.min, spread.max].map(|end| end as f64 * sign);
        ends.sort_by(f64::total_cmp);
        RangeStat {
            label: format!("{label} avg").into(),
            value: format!("{} {unit}", decimals(spread.mean * sign / 1e6, 3)).into(),
            detail: format!("{}–{} {unit}", decimals(ends[0] / 1e6, 3), decimals(ends[1] / 1e6, 3)).into(),
            series,
        }
    };
    let flowed = |label: &str, amount: f64, through: f64, unit: &str| RangeStat {
        label: label.into(),
        value: format!("{} {unit}", significant(amount)).into(),
        detail: if both_ways {
            format!("{} {unit} through, both ways", significant(through)).into()
        } else {
            SharedString::default()
        },
        series: -1,
    };
    let (energy_unit, energy_scale) = if stats.energy_throughput_uwh < 1e6 {
        ("mWh", 1e3)
    } else {
        ("Wh", 1e6)
    };
    vec![
        mean("VBUS", stats.vbus_uv, 1., "V", 0),
        mean(
            if both_ways { "IBUS" } else { "|IBUS|" },
            stats.ibus_ua,
            current,
            "A",
            1,
        ),
        mean("Power", stats.power_uw, power, "W", 2),
        flowed(
            "Charge",
            stats.charge_uah * current / 1e3,
            stats.charge_throughput_uah / 1e3,
            "mAh",
        ),
        flowed(
            "Energy",
            stats.energy_uwh * power / energy_scale,
            stats.energy_throughput_uwh / energy_scale,
            energy_unit,
        ),
    ]
}

/// `value` with so many decimals, and no minus before a zero.
fn decimals(value: f64, count: usize) -> String {
    let text = format!("{value:.count$}");
    match text.strip_prefix('-') {
        Some(zero) if zero.bytes().all(|byte| matches!(byte, b'0' | b'.')) => zero.to_owned(),
        _ => text,
    }
}

/// An amount with about four digits that tell something.
fn significant(value: f64) -> String {
    decimals(
        value,
        match value.abs() {
            ..10. => 3,
            10. ..100. => 2,
            _ => 1,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(stats: &Stats) -> Vec<String> {
        range_stats(stats)
            .into_iter()
            .map(|stat| {
                format!("{} {} {}", stat.label, stat.value, stat.detail)
                    .trim_end()
                    .to_owned()
            })
            .collect()
    }

    #[test]
    fn a_range_shows_its_means_extremes_and_what_flowed() {
        let bytes = include_bytes!("../../tests/fixtures/negotiation.km003c");
        let doc = Document::decode(bytes, EntryFilter::default()).unwrap().0;
        let samples = doc.samples_between([10.5, 20.5]);
        assert_eq!(samples.len(), 10_001);
        let mut stats = doc.stats(samples).unwrap();
        stats.vbus_uv = Spread {
            min: 8_900_000,
            mean: 8_974_400.,
            max: 9_120_000,
        };
        stats.ibus_ua = Spread {
            min: -1_430_000,
            mean: -1_133_000.,
            max: 20,
        };
        stats.power_uw = Spread {
            min: -12_800_000,
            mean: -10_168_000.,
            max: 100,
        };
        (stats.charge_uah, stats.charge_throughput_uah) = (-3_147., 3_147.);
        (stats.energy_uwh, stats.energy_throughput_uwh) = (-28_244., 28_244.);
        assert_eq!(
            texts(&stats),
            [
                "VBUS avg 8.974 V 8.900–9.120 V",
                "|IBUS| avg 1.133 A 0.000–1.430 A",
                "Power avg 10.168 W 0.000–12.800 W",
                "Charge 3.147 mAh",
                "Energy 28.24 mWh",
            ]
        );
        // Charged and discharged within the range: signed, with the total.
        stats.charge_throughput_uah = 5_000.;
        stats.energy_throughput_uwh = 1_250_000.;
        assert_eq!(
            texts(&stats)[1..],
            [
                "IBUS avg -1.133 A -1.430–0.000 A",
                "Power avg -10.168 W -12.800–0.000 W",
                "Charge -3.147 mAh 5.000 mAh through, both ways",
                "Energy -0.028 Wh 1.250 Wh through, both ways",
            ]
        );
        // Nothing connected: the noise around zero is no flow.
        stats.vbus_uv = Spread {
            min: 100,
            mean: 600.,
            max: 1_100,
        };
        stats.ibus_ua = Spread {
            min: -30,
            mean: -2.,
            max: 25,
        };
        stats.power_uw = stats.ibus_ua;
        (stats.charge_uah, stats.charge_throughput_uah) = (-0.01, 0.4);
        (stats.energy_uwh, stats.energy_throughput_uwh) = (0., 0.);
        assert_eq!(
            texts(&stats),
            [
                "VBUS avg 0.001 V 0.000–0.001 V",
                "|IBUS| avg 0.000 A 0.000–0.000 A",
                "Power avg 0.000 W 0.000–0.000 W",
                "Charge 0.000 mAh",
                "Energy 0.000 mWh",
            ]
        );
    }
}
