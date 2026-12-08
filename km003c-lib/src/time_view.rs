//! Shared device-time navigation for the measurement chart and its annotations.

/// A wheel burst keeps its first device timestamp as the groups under the pointer split.
#[derive(Clone, Copy, Debug)]
pub struct ZoomFocus {
    pointer: [f32; 2],
    time: f64,
    last_input: f64,
}

impl ZoomFocus {
    pub fn anchor(previous: &mut Option<Self>, pointer: [f32; 2], now: f64, hit: impl FnOnce() -> f64) -> f64 {
        let mut focus = previous
            .filter(|f| {
                (now - f.last_input) < 0.35 && (pointer[0] - f.pointer[0]).hypot(pointer[1] - f.pointer[1]) < 3.0
            })
            .unwrap_or_else(|| Self {
                pointer,
                time: hit(),
                last_input: now,
            });
        focus.last_input = now;
        *previous = Some(focus);
        focus.time
    }
}

#[derive(Default, Debug)]
pub struct TimeView {
    /// None follows the latest sample; Some is a shared historical viewport.
    pub history: Option<[f64; 2]>,
}

impl TimeView {
    pub fn live(&mut self) {
        self.history = None;
    }

    pub fn range(&self, first: f64, last: f64, window: Option<f64>) -> [f64; 2] {
        self.history.unwrap_or_else(|| {
            let span = window.unwrap_or((last - first).max(1.0));
            [last - span, last]
        })
    }

    /// Keep device time under the cursor fixed, including empty plot margins.
    pub fn zoom(&mut self, range: [f64; 2], anchor: f64, factor: f64, max_span: f64) {
        if !factor.is_finite() || factor <= 0.0 {
            return;
        }
        let span = ((range[1] - range[0]) / factor).clamp(0.002, max_span.max(0.002));
        let time = range[0] + anchor * (range[1] - range[0]);
        self.history = Some([time - anchor * span, time + (1.0 - anchor) * span]);
    }

    pub fn pan(&mut self, range: [f64; 2], fraction: f64, first: f64, last: f64) {
        let span = range[1] - range[0];
        // A reversed or non-finite view, as from a bad time window, has no
        // place to pan to.
        if !(span.is_finite() && span > 0.0 && fraction.is_finite() && first.is_finite() && last.is_finite()) {
            return;
        }
        // Allow a viewport of margin at either end, while keeping history reachable.
        let end = (range[1] + fraction * span).clamp(first, last.max(first) + span);
        self.history = Some([end - span, end]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panning_a_reversed_or_broken_view_does_nothing() {
        let mut view = TimeView::default();
        view.pan([10.0, 0.0], 0.5, 0.0, 100.0);
        view.pan([f64::NAN, 1.0], 0.5, 0.0, 100.0);
        view.pan([0.0, f64::INFINITY], 0.5, 0.0, 100.0);
        assert!(view.history.is_none());
        view.pan([0.0, 10.0], 0.5, 0.0, 100.0);
        assert_eq!(view.history, Some([5.0, 15.0]));
    }
}
