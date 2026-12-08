//! Series reduced in blocks, so a zoomed out view draws the extremes of
//! each block instead of every sample.

use super::*;

#[derive(Clone, Copy)]
pub(super) struct Frame {
    pub(super) time: f64,
    pub(super) values: [f32; N],
}

impl Frame {
    pub(super) fn of(time: f64, sample: &MeasurementSample) -> Self {
        Self {
            time,
            values: SERIES.map(|metric| metric.value(sample) as f32),
        }
    }

    /// A sample of a recording stored on the meter, which lacks the CC and
    /// D+/D- lines.
    pub(super) fn of_stored(time: f64, sample: km003c_lib::OfflineViewSample) -> Self {
        Self {
            time,
            values: SERIES.map(|metric| sample.metric_value(metric).map_or(f32::NAN, |v| v as f32)),
        }
    }

    /// Breaks the lines before a sample that follows lost ones.
    pub(super) const fn gap(time: f64) -> Self {
        Self {
            time,
            values: [f32::NAN; N],
        }
    }

    pub(super) fn is_gap(&self) -> bool {
        self.values[0].is_nan()
    }
}

/// Frames of one level that the next level reduces at a time.
pub(super) const BLOCK: usize = 128;

#[derive(Default)]
pub(super) struct Level {
    pub(super) frames: VecDeque<Frame>,
    /// The frames at the front that the next level holds reduced.
    pub(super) reduced: usize,
}

/// The series at full resolution and reduced again and again, so that any
/// time span fits the GPU buffer at the finest level holding it.
#[derive(Default)]
pub(super) struct Levels(pub(super) Vec<Level>);

impl Levels {
    pub(super) fn push(&mut self, frame: Frame) {
        if self.0.is_empty() {
            self.0.push(Level::default());
        }
        self.0[0].frames.push_back(frame);
        let mut k = 0;
        while self.0[k].frames.len() - self.0[k].reduced >= BLOCK {
            let level = &mut self.0[k];
            let block: Vec<Frame> = level
                .frames
                .range(level.reduced..level.reduced + BLOCK)
                .copied()
                .collect();
            level.reduced += BLOCK;
            if k + 1 == self.0.len() {
                self.0.push(Level::default());
            }
            let next = &mut self.0[k + 1].frames;
            reduce(&block, |frame| next.push_back(frame));
            k += 1;
        }
    }

    pub(super) fn trim_before(&mut self, time: f64) {
        for level in &mut self.0 {
            let old = level.frames.partition_point(|f| f.time < time);
            level.frames.drain(..old);
            level.reduced = level.reduced.saturating_sub(old);
        }
    }

    /// Level `l` up to the newest frame: a level lags the one below it by
    /// the frames not reduced yet, so their tails follow it.
    pub(super) fn span(&self, l: usize) -> Span<'_> {
        Span {
            main: &self.0[l].frames,
            tail: (0..l)
                .rev()
                .flat_map(|k| self.0[k].frames.range(self.0[k].reduced..).copied())
                .collect(),
        }
    }

    /// The finest level whose frames in `range` fit the GPU buffer, and
    /// those frames with one more on either side.
    pub(super) fn pick(&self, range: [f64; 2]) -> Option<(usize, Span<'_>, Range<usize>)> {
        for l in 0..self.0.len() {
            let span = self.span(l);
            let start = span.partition_point(|f| f.time < range[0]).saturating_sub(1);
            let end = (span.partition_point(|f| f.time <= range[1]) + 1).min(span.len());
            if end.saturating_sub(start) <= CAPACITY || l + 1 == self.0.len() {
                return Some((l, span, end.saturating_sub(CAPACITY).max(start)..end));
            }
        }
        None
    }
}

pub(super) struct Span<'a> {
    pub(super) main: &'a VecDeque<Frame>,
    pub(super) tail: Vec<Frame>,
}

impl Span<'_> {
    pub(super) fn len(&self) -> usize {
        self.main.len() + self.tail.len()
    }

    pub(super) fn get(&self, index: usize) -> &Frame {
        self.main
            .get(index)
            .unwrap_or_else(|| &self.tail[index - self.main.len()])
    }

    pub(super) fn partition_point(&self, pred: impl Fn(&Frame) -> bool) -> usize {
        let main = self.main.partition_point(&pred);
        if main < self.main.len() {
            main
        } else {
            main + self.tail.partition_point(pred)
        }
    }

    pub(super) fn frames(&self, range: Range<usize>) -> impl Iterator<Item = &Frame> {
        let split = self.main.len();
        let main = range.start.min(split)..range.end.min(split);
        let tail = range.start.max(split) - split..range.end.max(split) - split;
        self.main.range(main).chain(&self.tail[tail])
    }
}

// Retain the first/last frame and the extrema of every series in time order.
// Preserve a gap between retained frames whenever the original block was broken.
pub(super) fn reduce(block: &[Frame], mut push: impl FnMut(Frame)) {
    let valid = |f: &Frame| !f.is_gap();
    let Some(first) = block.iter().position(valid) else {
        push(block[0]);
        return;
    };
    let mut indices = [first; 2 + 2 * N];
    for (i, frame) in block.iter().enumerate().filter(|(_, f)| valid(f)) {
        indices[1] = i;
        for ch in 0..N {
            let slot = 2 + 2 * ch;
            if frame.values[ch] < block[indices[slot]].values[ch] {
                indices[slot] = i;
            }
            if frame.values[ch] > block[indices[slot + 1]].values[ch] {
                indices[slot + 1] = i;
            }
        }
    }
    indices.sort_unstable();
    let mut next = 0;
    for index in indices {
        if index < next {
            continue;
        }
        if let Some(gap) = block[next..index].iter().find(|f| !valid(f)) {
            push(*gap);
        }
        push(block[index]);
        next = index + 1;
    }
    if next < block.len() {
        push(block[next]);
    }
}
