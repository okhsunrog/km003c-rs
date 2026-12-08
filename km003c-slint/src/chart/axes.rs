//! The value axes and the time ticks.

use super::*;

pub(super) struct AxisScale {
    pub(super) unit: &'static str,
    pub(super) range: [f32; 2],
    /// The shown series on this axis.
    pub(super) series: Vec<usize>,
}

/// The shown series grouped by unit, one axis per unit, each spanning
/// the `extents` of its series: round steps from zero over all the data
/// held, or fitted tightly to the data in view when `fit` is set.
pub(super) fn axes(shown: [bool; N], extents: &[[f32; 2]; N], fit: bool) -> Vec<AxisScale> {
    let mut axes: Vec<AxisScale> = Vec::new();
    for (i, metric) in SERIES.iter().enumerate() {
        let unit = metric.unit();
        let axis = match axes.iter_mut().position(|a| a.unit == unit) {
            Some(index) => &mut axes[index],
            None => {
                axes.push(AxisScale {
                    unit,
                    range: [f32::INFINITY, f32::NEG_INFINITY],
                    series: Vec::new(),
                });
                axes.last_mut().unwrap()
            }
        };
        if shown[i] {
            axis.series.push(i);
            let [lo, hi] = extents[i];
            axis.range = [axis.range[0].min(lo), axis.range[1].max(hi)];
        }
    }
    for axis in &mut axes {
        let least = if axis.unit == "A" { 0.1 } else { 1. };
        axis.range = if fit {
            fit_range(axis.range)
        } else {
            axis_range(axis.range, least)
        };
    }
    axes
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

/// Four round steps around the data, with a little room above and below,
/// for an axis fitted to the data in view.
pub(super) fn fit_range([lo, hi]: [f32; 2]) -> [f32; 2] {
    if lo > hi {
        return [0., 1.];
    }
    let (lo, hi) = (f64::from(lo), f64::from(hi));
    // A flat line still gets a span, a small one around its value.
    let pad = ((hi - lo) * 0.05).max(hi.abs().max(lo.abs()) * 0.001).max(1e-4);
    // Data that never goes below zero, such as |IBUS|, keeps the axis at zero.
    let (lo, hi) = (if lo >= 0. { (lo - pad).max(0.) } else { lo - pad }, hi + pad);
    let steps = (-6..8).flat_map(|exp| [1., 2., 2.5, 5.].map(|m| m * 10_f64.powi(exp)));
    for step in steps {
        let bottom = (lo / step).floor() * step;
        if bottom + 4. * step >= hi {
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
        // An axis zoomed by hand has an uneven step: enough decimals to
        // tell its labels apart.
        .unwrap_or_else(|| ((2. - step.abs().max(1e-6).log10().floor()) as i32).clamp(0, 4))
        as usize;
    (0..=4)
        .map(|i| {
            let value = lo + step * (4 - i) as f32;
            let text = format!("{value:.decimals$}");
            // A value that rounds to zero from below would read "-0".
            let text = match text.strip_prefix('-') {
                Some(rest) if rest.chars().all(|c| c == '0' || c == '.') => rest.to_owned(),
                _ => text,
            };
            format!("{text} {unit}").into()
        })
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
        .find(|&step| step >= wanted && step < 15.)
        .or_else(|| clock.into_iter().find(|&step| step >= wanted))
        .unwrap_or(86_400.);
    let decimals = (-step.log10().floor()).max(0.) as usize;
    let label = |time: f64| {
        if step < 60. {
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
