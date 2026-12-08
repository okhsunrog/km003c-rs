//! The value axes and the time ticks.

use super::*;

pub(super) struct AxisScale {
    pub(super) unit: &'static str,
    pub(super) range: [f32; 2],
    /// The shown series on this axis.
    pub(super) series: Vec<usize>,
}

/// Four round steps from zero, or from a round value below zero, to just
/// above the data; at least up to `least`, so noise does not fill the chart.
pub(super) fn axis_range([lo, hi]: [f32; 2], least: f32) -> [f32; 2] {
    let (lo, hi, least) = (f64::from(lo), f64::from(hi), f64::from(least));
    let (lo, hi) = if lo <= hi {
        (lo, (hi * 1.02).max(least))
    } else {
        (0., least)
    };
    // Noise just below zero does not move the axis off zero.
    let lo = if lo < -0.05 * hi { lo } else { 0. };
    let steps = (-6..8).flat_map(|exp| [1., 1.5, 2., 2.5, 3., 4., 5., 6., 8.].map(|m| m * 10_f64.powi(exp)));
    for step in steps {
        let bottom = (lo / step).floor() * step;
        if bottom + 4. * step >= hi * 0.9999 {
            return [bottom as f32, (bottom + 4. * step) as f32];
        }
    }
    [lo as f32, hi as f32]
}

pub(super) fn axis_labels(unit: &str, [lo, hi]: [f32; 2]) -> Vec<SharedString> {
    let step = (hi - lo) / 4.;
    // The fewest decimals that show the step exactly.
    let decimals = (0..4)
        .find(|&d| {
            let scaled = step * 10_f32.powi(d);
            (scaled - scaled.round()).abs() < 1e-3 * scaled.max(1.)
        })
        .unwrap_or(4) as usize;
    (0..=4)
        .map(|i| format!("{:.decimals$} {unit}", lo + step * (4 - i) as f32).into())
        .collect()
}

/// Times at round steps across `range`, about one per 110 pixels of
/// `width`, with their labels: seconds for short spans, a clock for long ones.
pub(super) fn time_ticks(range: [f64; 2], width: f32) -> Vec<(f64, String)> {
    let span = range[1] - range[0];
    let wanted = span / f64::from((width / 110.).clamp(2., 10.));
    let mut steps = (-4..3).flat_map(|exp| [1., 2., 5.].map(|m| m * 10_f64.powi(exp)));
    let clock = [
        15., 30., 60., 120., 300., 600., 900., 1800., 3600., 7200., 10_800., 21_600., 43_200., 86_400.,
    ];
    let step = steps
        .find(|&step| step >= wanted && step < 10.)
        .or_else(|| clock.into_iter().find(|&step| step >= wanted))
        .unwrap_or(86_400.);
    let decimals = (-step.log10().floor()).max(0.) as usize;
    let label = |time: f64| {
        if step < 15. {
            return format!("{time:.decimals$} s");
        }
        let sign = if time < 0. { "-" } else { "" };
        let total = time.abs().round() as u64;
        let (hours, minutes, seconds) = (total / 3600, total / 60 % 60, total % 60);
        if hours > 0 {
            format!("{sign}{hours}:{minutes:02}:{seconds:02}")
        } else {
            format!("{sign}{minutes}:{seconds:02}")
        }
    };
    let first = (range[0] / step).ceil() as i64;
    let last = (range[1] / step).floor() as i64;
    (first..=last.min(first + 20))
        .map(|i| {
            let time = i as f64 * step;
            // Rounding leaves -0 just below zero.
            let time = if time == 0. { 0. } else { time };
            (time, label(time))
        })
        .collect()
}
