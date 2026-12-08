//! The chart screen. The meter's data and an opened capture are the same kind
//! of [`Document`]: a [`Timeline`], its series reduced for zooming out and its
//! PD packets listed. The view follows the newest data of the meter and shows
//! a whole capture.

// The browser opens captures only, until it streams from the meter over WebUSB.
#![cfg_attr(target_arch = "wasm32", allow(dead_code))]

use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::ops::Range;
use std::rc::{Rc, Weak};

use km003c_lib::bytes::Bytes;
use km003c_lib::capture::{Capture, CaptureMetadata};
use km003c_lib::pd_log::format_hex;
use km003c_lib::pd_tracks::{EntryFilter, Group, Lane, PacketStairs, heading, sender, short_label};
use km003c_lib::time_view::{TimeView, ZoomFocus};
use km003c_lib::{MeasurementSample, Metric, OfflineRecordingView, PdLogEntry, SampleRate, Sop, Timeline};
use slint::{ComponentHandle, Model, ModelNotify, ModelRc, ModelTracker, SharedString, VecModel};
use slint_realtime_plot::{PlotBuffer, PlotConfig, PlotRenderer, PlotView};

use crate::{App, Axis, CAPACITY, Chart, DataColors, Packet, PacketMark, PacketOrigin, Tick};

/// The series the chart can show, in the order of its chips.
pub const SERIES: [Metric; 7] = [
    Metric::Voltage,
    Metric::Current,
    Metric::Power,
    Metric::Cc1,
    Metric::Cc2,
    Metric::DPlus,
    Metric::DMinus,
];
const N: usize = SERIES.len();

/// The meter's data shown at most: the newest samples, with room left in the
/// GPU buffer for the gaps between them.
pub const LIVE_SAMPLES: usize = CAPACITY - CAPACITY / 8;

/// The longest span the view follows the meter with, in seconds.
const MAX_WINDOW: f64 = 3600.0;

/// How far the meter's responses kept in memory may reach before its oldest
/// sample, so trimming them runs now and then rather than on every response.
const LIVE_CAPTURE_SLACK_MS: u64 = 10_000;

impl PacketOrigin {
    fn of(entry: &PdLogEntry) -> Self {
        if matches!(entry.sop, Some(Sop::SopPrime | Sop::SopDoublePrime)) {
            return Self::Cable;
        }
        match sender(entry) {
            Lane::Source => Self::Source,
            Lane::Sink => Self::Sink,
            _ => Self::Neutral,
        }
    }

    fn of_group(timeline: &Timeline, group: &Group) -> Self {
        let mut origins = group
            .items
            .iter()
            .map(|item| Self::of(&timeline.pd_entries()[item.first].value));
        let first = origins.next().unwrap_or(Self::Neutral);
        if origins.all(|origin| origin == first) {
            first
        } else {
            Self::Neutral
        }
    }
}

#[derive(Clone, Copy)]
struct Frame {
    time: f64,
    values: [f32; N],
}

impl Frame {
    fn of(time: f64, sample: &MeasurementSample) -> Self {
        Self {
            time,
            values: SERIES.map(|metric| metric.value(sample) as f32),
        }
    }

    /// A sample of a recording stored on the meter, which lacks the CC and
    /// D+/D- lines.
    fn of_stored(time: f64, sample: km003c_lib::OfflineViewSample) -> Self {
        Self {
            time,
            values: SERIES.map(|metric| sample.metric_value(metric).map_or(f32::NAN, |v| v as f32)),
        }
    }

    /// Breaks the lines before a sample that follows lost ones.
    const fn gap(time: f64) -> Self {
        Self {
            time,
            values: [f32::NAN; N],
        }
    }

    fn is_gap(&self) -> bool {
        self.values[0].is_nan()
    }
}

/// Frames of one level that the next level reduces at a time.
const BLOCK: usize = 128;

#[derive(Default)]
struct Level {
    frames: VecDeque<Frame>,
    /// The frames at the front that the next level holds reduced.
    reduced: usize,
}

/// The series at full resolution and reduced again and again, so that any
/// time span fits the GPU buffer at the finest level holding it.
#[derive(Default)]
struct Levels(Vec<Level>);

impl Levels {
    fn push(&mut self, frame: Frame) {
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

    fn trim_before(&mut self, time: f64) {
        for level in &mut self.0 {
            let old = level.frames.partition_point(|f| f.time < time);
            level.frames.drain(..old);
            level.reduced = level.reduced.saturating_sub(old);
        }
    }

    /// Level `l` up to the newest frame: a level lags the one below it by
    /// the frames not reduced yet, so their tails follow it.
    fn span(&self, l: usize) -> Span<'_> {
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
    fn pick(&self, range: [f64; 2]) -> Option<(usize, Span<'_>, Range<usize>)> {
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

struct Span<'a> {
    main: &'a VecDeque<Frame>,
    tail: Vec<Frame>,
}

impl Span<'_> {
    fn len(&self) -> usize {
        self.main.len() + self.tail.len()
    }

    fn get(&self, index: usize) -> &Frame {
        self.main
            .get(index)
            .unwrap_or_else(|| &self.tail[index - self.main.len()])
    }

    fn partition_point(&self, pred: impl Fn(&Frame) -> bool) -> usize {
        let main = self.main.partition_point(&pred);
        if main < self.main.len() {
            main
        } else {
            main + self.tail.partition_point(pred)
        }
    }

    fn frames(&self, range: Range<usize>) -> impl Iterator<Item = &Frame> {
        let split = self.main.len();
        let main = range.start.min(split)..range.end.min(split);
        let tail = range.start.max(split) - split..range.end.max(split) - split;
        self.main.range(main).chain(&self.tail[tail])
    }
}

// Retain the first/last frame and the extrema of every series in time order.
// Preserve a gap between retained frames whenever the original block was broken.
fn reduce(block: &[Frame], mut push: impl FnMut(Frame)) {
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

/// An entry in the packet list. Numbers stay valid while older entries drop
/// off a live timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Row {
    Pd(u64),
    Trace(u64),
}

/// How the listed rows changed, for the list's views.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Added(usize, usize),
    Reset,
}

pub struct Document {
    timeline: Timeline,
    /// The responses behind the timeline, for saving a part of it.
    capture: Capture,
    filter: EntryFilter,
    stairs: PacketStairs,
    levels: Levels,
    /// The lowest and highest value of every series.
    extents: [[f32; 2]; N],
    /// The listed rows in time order, with their times.
    rows: Vec<(u64, Row)>,
    samples_seen: u64,
    pd_seen: u64,
    trace_seen: u64,
    /// Changes whenever the reduced levels do.
    generation: u64,
    /// A recording stored on the meter: its samples are in the levels only,
    /// without a timeline or responses behind them.
    stored: bool,
}

impl Document {
    pub fn new(timeline: Timeline, filter: EntryFilter) -> Self {
        let mut doc = Self {
            timeline,
            capture: Capture::default(),
            filter,
            stairs: PacketStairs::default(),
            levels: Levels::default(),
            extents: [[f32::INFINITY, f32::NEG_INFINITY]; N],
            rows: Vec::new(),
            samples_seen: 0,
            pd_seen: 0,
            trace_seen: 0,
            generation: 0,
            stored: false,
        };
        doc.sync();
        doc
    }

    /// A recording stored on the meter, on its own time axis from zero.
    pub fn stored(view: &OfflineRecordingView) -> Self {
        let mut doc = Self::new(Timeline::default(), EntryFilter::default());
        doc.stored = true;
        for &sample in &view.samples {
            let frame = Frame::of_stored(sample.elapsed_seconds(), sample);
            note_extents(&mut doc.extents, &frame);
            doc.levels.push(frame);
        }
        doc
    }

    fn decode(bytes: &[u8], filter: EntryFilter) -> Result<(Self, bool), String> {
        let capture = km003c_lib::capture::Capture::read(bytes).map_err(|e| e.to_string())?;
        let timeline = Timeline::from_capture(&capture).map_err(|e| e.to_string())?;
        let truncated = capture.truncated;
        let mut doc = Self::new(timeline, filter);
        doc.capture = capture;
        Ok((doc, truncated))
    }

    /// Keep a response of the meter, dropping those the timeline no longer
    /// holds samples for.
    pub fn keep_frame(&mut self, frame: &Bytes, rate: SampleRate) {
        self.capture.push_frame(frame, rate, false);
        let Some(first_sample) = self.timeline.samples().front().map(|s| s.value.timestamp.as_millis()) else {
            return;
        };
        let first_kept = self
            .capture
            .pd_statuses
            .first()
            .map(|status| status.timestamp.as_millis());
        if first_kept.is_some_and(|first| u64::from(first) + LIVE_CAPTURE_SLACK_MS < u64::from(first_sample)) {
            self.capture.trim_before(u64::from(first_sample));
        }
    }

    /// Who and what the meter's responses come from, for saved parts.
    pub fn set_metadata(&mut self, metadata: CaptureMetadata) {
        self.capture.metadata = metadata;
    }

    /// The responses between two times in seconds, as a capture of their own.
    fn part(&self, [from, to]: [f64; 2]) -> Capture {
        let t = &self.timeline;
        let mut part = self.capture.slice(&(t.time_ms_at(from)..=t.time_ms_at(to)));
        part.metadata.note = Some(format!("{from:.3}–{to:.3} s of the original"));
        part
    }

    pub fn timeline_mut(&mut self) -> &mut Timeline {
        &mut self.timeline
    }

    /// The time of the newest sample, in seconds.
    fn newest_sample(&self) -> Option<f64> {
        Some(self.levels.0.first()?.frames.back()?.time)
    }

    /// The first and last time of anything held, in seconds.
    fn full(&self) -> Option<[f64; 2]> {
        if self.stored {
            let frames = &self.levels.0.first()?.frames;
            return Some([frames.front()?.time, frames.back()?.time]);
        }
        let t = &self.timeline;
        t.time_range_ms().map(|r| [t.seconds(*r.start()), t.seconds(*r.end())])
    }

    /// Take in what was added to the timeline since the last call.
    fn sync(&mut self) -> Vec<Change> {
        let t = &self.timeline;
        let added = t.samples_added() - self.samples_seen;
        if added > 0 {
            let samples = t.samples();
            let new = usize::try_from(added).unwrap_or(usize::MAX).min(samples.len());
            for sample in samples.range(samples.len() - new..) {
                let time = t.seconds(sample.time_ms);
                if sample.value.missing_samples > 0 {
                    self.levels.push(Frame::gap(time));
                }
                let frame = Frame::of(time, &sample.value);
                note_extents(&mut self.extents, &frame);
                self.levels.push(frame);
            }
            self.samples_seen = t.samples_added();
            if let Some(front) = samples.front() {
                self.levels.trim_before(t.seconds(front.time_ms));
            }
            self.generation += 1;
        }

        let pd_end = t.first_pd_number() + t.pd_entries().len() as u64;
        let trace_end = t.first_trace_number() + t.trace_entries().len() as u64;
        if (pd_end, trace_end) == (self.pd_seen, self.trace_seen) {
            return Vec::new();
        }
        let mut changes = Vec::new();
        let (first_pd, first_trace) = (t.first_pd_number(), t.first_trace_number());
        let before = self.rows.len();
        self.rows.retain(|(_, row)| match *row {
            Row::Pd(n) => n >= first_pd,
            Row::Trace(n) => n >= first_trace,
        });
        if self.rows.len() != before {
            changes.push(Change::Reset);
        }
        let mut new: Vec<(u64, Row)> = (self.pd_seen.max(first_pd)..pd_end)
            .filter_map(|n| {
                let entry = &t.pd_entries()[t.pd_index(n)?];
                self.filter.keeps(&entry.value).then_some((entry.time_ms, Row::Pd(n)))
            })
            .collect();
        new.extend(
            (self.trace_seen.max(first_trace)..trace_end)
                .filter_map(|n| Some((t.trace_entries()[t.trace_index(n)?].time_ms, Row::Trace(n)))),
        );
        new.sort_by_key(|(time, _)| *time);
        if pd_end != self.pd_seen {
            self.stairs = PacketStairs::new(t, self.filter);
        }
        self.pd_seen = pd_end;
        self.trace_seen = trace_end;
        for (time, row) in new {
            let at = self.rows.partition_point(|(t, _)| *t <= time);
            self.rows.insert(at, (time, row));
            match changes.last_mut() {
                Some(Change::Added(start, count)) if *start + *count == at => *count += 1,
                _ => changes.push(Change::Added(at, 1)),
            }
        }
        changes
    }

    fn set_filter(&mut self, filter: EntryFilter) {
        if filter != self.filter {
            self.filter = filter;
            self.rows.clear();
            self.pd_seen = 0;
            self.trace_seen = 0;
            self.sync();
        }
    }

    /// Forget the data, keeping the decoder state of the meter.
    fn clear(&mut self) {
        let filter = self.filter;
        let metadata = std::mem::take(&mut self.capture.metadata);
        self.timeline.clear();
        *self = Self::new(std::mem::take(&mut self.timeline), filter);
        self.capture.metadata = metadata;
    }

    fn row_time(&self, row: Row) -> Option<u64> {
        let t = &self.timeline;
        Some(match row {
            Row::Pd(n) => t.pd_entries()[t.pd_index(n)?].time_ms,
            Row::Trace(n) => t.trace_entries()[t.trace_index(n)?].time_ms,
        })
    }

    fn position(&self, row: Row) -> Option<usize> {
        let time = self.row_time(row)?;
        let start = self.rows.partition_point(|(t, _)| *t < time);
        self.rows[start..]
            .iter()
            .take_while(|(t, _)| *t == time)
            .position(|(_, r)| *r == row)
            .map(|i| start + i)
    }

    fn packet(&self, row: Row, expanded: bool) -> Option<Packet> {
        let t = &self.timeline;
        match row {
            Row::Pd(n) => {
                let index = t.pd_index(n)?;
                let entry = &t.pd_entries()[index];
                let request = self.stairs.unsupported_request(index);
                Some(Packet {
                    origin: PacketOrigin::of(&entry.value),
                    time: format!("{:.3} s", t.seconds(entry.time_ms)).into(),
                    sop: entry.value.sop.map(|s| s.to_string()).unwrap_or_default().into(),
                    label: match request {
                        Some(i) => format!("{} · {}", entry.value.title, short_label(&t.pd_entries()[i].value)),
                        None => short_label(&entry.value),
                    }
                    .into(),
                    detail: if expanded {
                        packet_detail(t, index, request).into()
                    } else {
                        SharedString::default()
                    },
                })
            }
            Row::Trace(n) => {
                let entry = &t.trace_entries()[t.trace_index(n)?];
                let seconds = t.seconds(entry.time_ms);
                Some(Packet {
                    origin: PacketOrigin::Neutral,
                    time: format!("{seconds:.3} s").into(),
                    sop: "FW".into(),
                    label: entry.value.label.as_str().into(),
                    detail: if expanded {
                        format!(
                            "{seconds:.3} s · firmware {}\n{}",
                            entry.value.source, entry.value.label
                        )
                        .into()
                    } else {
                        SharedString::default()
                    },
                })
            }
        }
    }

    /// The scale of every series: the range of its unit's axis. Hidden
    /// series share their unit's range too, so showing them is seamless.
    fn axes(&self, shown: [bool; N]) -> Vec<AxisScale> {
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
                let [lo, hi] = self.extents[i];
                axis.range = [axis.range[0].min(lo), axis.range[1].max(hi)];
            }
        }
        for axis in &mut axes {
            let least = if axis.unit == "A" { 0.1 } else { 1. };
            axis.range = axis_range(axis.range, least);
        }
        axes
    }
}

/// Widen the lowest and highest value of every series to a frame's.
fn note_extents(extents: &mut [[f32; 2]; N], frame: &Frame) {
    for (extent, value) in extents.iter_mut().zip(frame.values) {
        if value.is_finite() {
            *extent = [extent[0].min(value), extent[1].max(value)];
        }
    }
}

struct AxisScale {
    unit: &'static str,
    range: [f32; 2],
    /// The shown series on this axis.
    series: Vec<usize>,
}

/// Four round steps from zero, or from a round value below zero, to just
/// above the data; at least up to `least`, so noise does not fill the chart.
fn axis_range([lo, hi]: [f32; 2], least: f32) -> [f32; 2] {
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

fn axis_labels(unit: &str, [lo, hi]: [f32; 2]) -> Vec<SharedString> {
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
fn time_ticks(range: [f64; 2], width: f32) -> Vec<(f64, String)> {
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

fn packet_detail(timeline: &Timeline, index: usize, request: Option<usize>) -> String {
    let packet = &timeline.pd_entries()[index];
    let mut lines = vec![heading(timeline.seconds(packet.time_ms), &packet.value)];
    if let Some(request) = request {
        let request = &timeline.pd_entries()[request];
        lines.push(format!(
            "In response to {} at {:.3} s (+{} ms)",
            short_label(&request.value),
            timeline.seconds(request.time_ms),
            packet.time_ms - request.time_ms
        ));
    }
    lines.extend(packet.value.details.iter().cloned());
    if !packet.value.details.is_empty() && (!packet.value.raw.is_empty() || !timeline.samples().is_empty()) {
        lines.push(String::new());
    }
    if !packet.value.raw.is_empty() {
        lines.push(format!("Raw: {}", format_hex(&packet.value.raw)));
    }
    if let Some(sample) = timeline.sample_near(packet.time_ms) {
        lines.push(format!(
            "At {:.3} s · VBUS {:.3} V · |IBUS| {:.3} A",
            timeline.seconds(sample.time_ms),
            Metric::Voltage.value(&sample.value),
            Metric::Current.value(&sample.value)
        ));
    }
    lines.join("\n")
}

// The virtualized list formats only requested rows. Expansion follows the
// entry even when the panel switches between a group and all packets.
struct PacketList {
    doc: Rc<RefCell<Document>>,
    group: RefCell<Option<Vec<Row>>>,
    expanded: RefCell<HashSet<Row>>,
    notify: ModelNotify,
}

impl PacketList {
    fn new(doc: Rc<RefCell<Document>>) -> Self {
        Self {
            doc,
            group: RefCell::default(),
            expanded: RefCell::default(),
            notify: ModelNotify::default(),
        }
    }

    fn row(&self, position: usize) -> Option<Row> {
        match &*self.group.borrow() {
            Some(rows) => rows.get(position).copied(),
            None => self.doc.borrow().rows.get(position).map(|(_, row)| *row),
        }
    }

    fn position(&self, row: Row) -> Option<usize> {
        match &*self.group.borrow() {
            Some(rows) => rows.iter().position(|r| *r == row),
            None => self.doc.borrow().position(row),
        }
    }

    fn set_group(&self, group: Option<Vec<Row>>) {
        self.group.replace(group);
        self.notify.reset();
    }

    fn apply(&self, changes: Vec<Change>) {
        if self.group.borrow().is_some() {
            return;
        }
        for change in changes {
            match change {
                Change::Added(at, count) => self.notify.row_added(at, count),
                Change::Reset => self.notify.reset(),
            }
        }
    }

    fn toggle_detail(&self, row: Row) -> bool {
        let mut expanded = self.expanded.borrow_mut();
        let opening = expanded.insert(row);
        if !opening {
            expanded.remove(&row);
        }
        drop(expanded);
        if let Some(position) = self.position(row) {
            self.notify.row_changed(position);
        }
        opening
    }
}

impl Model for PacketList {
    type Data = Packet;
    fn row_count(&self) -> usize {
        match &*self.group.borrow() {
            Some(rows) => rows.len(),
            None => self.doc.borrow().rows.len(),
        }
    }
    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
    fn row_data(&self, position: usize) -> Option<Self::Data> {
        let row = self.row(position)?;
        let expanded = self.expanded.borrow().contains(&row);
        Some(self.doc.borrow().packet(row, expanded).unwrap_or(Packet {
            time: "—".into(),
            sop: SharedString::default(),
            label: "No longer held".into(),
            detail: SharedString::default(),
            origin: PacketOrigin::Neutral,
        }))
    }
}

#[derive(Default)]
pub struct State {
    /// The meter's data; absent in the browser.
    live: Option<Rc<RefCell<Document>>>,
    capture: Option<Rc<RefCell<Document>>>,
    list: Option<Rc<PacketList>>,
    view: TimeView,
    size: [f32; 2],
    marks: Vec<Group>,
    selected: Option<Row>,
    group: Option<[f64; 2]>,
    // Pointer position, device time and last input of a continuous wheel gesture.
    focus: Option<ZoomFocus>,
    shown: [bool; N],
    /// A range of the shown data, in seconds.
    selection: Option<[f64; 2]>,
    /// Saves a part of the shown data, as the platform does: a file dialog,
    /// the recordings folder or a browser download.
    save: Option<Saver>,
    /// Talks to the sharing service, as the platform does.
    sharer: Option<Rc<dyn Sharer>>,
    /// The file being shared and its name, between asking and uploading.
    pending_share: Option<(Vec<u8>, String)>,
    /// The terms version the service showed for it.
    share_terms: Option<String>,
    models: Models,
}

/// The models behind the chart's repeated elements. They are kept and
/// updated row by row: a new model would rebuild every element, and the
/// meter's data refreshes the chart many times a second, so a packet label
/// would lose the pointer's hover and a click between its press and release.
#[derive(Default)]
struct Models {
    marks: Rc<VecModel<PacketMark>>,
    ticks: Rc<VecModel<Tick>>,
    axes: Rc<VecModel<Axis>>,
}

/// Make `model` hold `rows`, changing only the rows that differ.
fn update_rows<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    let kept = model.row_count().min(rows.len());
    for (index, row) in rows.iter().enumerate().take(kept) {
        if model.row_data(index).as_ref() != Some(row) {
            model.set_row_data(index, row.clone());
        }
    }
    while model.row_count() > rows.len() {
        model.remove(model.row_count() - 1);
    }
    for row in rows.into_iter().skip(kept) {
        model.push(row);
    }
}

pub type Shared = Rc<RefCell<State>>;

/// Saves a part of the shown data.
type Saver = Rc<dyn Fn(&App, Capture)>;

/// Called back on the UI thread with a request's outcome.
pub type Done<T> = Box<dyn FnOnce(&App, Result<T, String>)>;

/// The requests to the sharing service, made the platform's way. Each
/// answers on the UI thread.
pub trait Sharer {
    /// The service's address, shown to the user.
    fn server(&self) -> String;
    fn info(&self, app: &App, done: Done<crate::share::Info>);
    fn upload(
        &self,
        app: &App,
        capture: Vec<u8>,
        terms_version: String,
        name: String,
        done: Done<crate::share::Shared>,
    );
    fn download(&self, app: &App, id: String, done: Done<Vec<u8>>);
}

/// The steps of the share dialog, as `Chart.share-step` shows them.
#[derive(Clone, Copy)]
enum ShareStep {
    Closed = 0,
    Asking = 1,
    Confirm = 2,
    Uploading = 3,
    Done = 4,
    Failed = 5,
}

fn show_share_step(app: &App, step: ShareStep, text: impl Into<SharedString>) {
    let ui = app.global::<Chart>();
    ui.set_share_step(step as i32);
    ui.set_share_text(text.into());
}

/// A capture's bytes, as a file.
fn encode(capture: &Capture) -> Result<Vec<u8>, String> {
    let sink = std::io::Cursor::new(Vec::new());
    let mut writer =
        km003c_lib::capture::CaptureWriter::new(sink, &capture.metadata, false).map_err(|error| error.to_string())?;
    writer.write_capture(capture).map_err(|error| error.to_string())?;
    writer
        .finish()
        .map(std::io::Cursor::into_inner)
        .map_err(|error| error.to_string())
}

impl State {
    fn current(&self) -> Option<&Rc<RefCell<Document>>> {
        self.capture.as_ref().or(self.live.as_ref())
    }

    fn showing_live(&self) -> bool {
        self.capture.is_none() && self.live.is_some()
    }

    fn following(&self) -> bool {
        self.showing_live() && self.view.history.is_none()
    }

    fn range(&self, doc: &Document, window: f64) -> [f64; 2] {
        let full = doc.full();
        match self.view.history {
            Some(range) => range,
            None if self.showing_live() => {
                // The newest sample, not the newest of anything: PD status
                // keeps arriving while the measurements are paused, and the
                // chart must hold still then.
                let last = doc.newest_sample().or(full.map(|f| f[1])).unwrap_or(0.);
                [last - window, last]
            }
            None => full.map_or([0., 1.], |[a, b]| [a, b.max(a + 0.002)]),
        }
    }

    /// Show a document from the start: its whole capture, or the newest data
    /// of the meter.
    fn show(&mut self, app: &App, doc: Option<Rc<RefCell<Document>>>) {
        self.view = TimeView::default();
        self.selected = None;
        self.group = None;
        self.focus = None;
        self.selection = None;
        self.marks.clear();
        let ui = app.global::<Chart>();
        ui.set_selected_row(-1);
        ui.set_grouped(false);
        ui.set_waveform(Default::default());
        self.list = doc.map(|doc| Rc::new(PacketList::new(doc)));
        ui.set_packets(self.list.clone().map(ModelRc::from).unwrap_or_default());
        self.refresh(app);
    }

    fn refresh(&mut self, app: &App) {
        let ui = app.global::<Chart>();
        ui.set_live(self.showing_live());
        ui.set_following(self.following());
        let Some(doc) = self.current().cloned() else {
            update_rows(&self.models.marks, Vec::new());
            return;
        };
        let doc = doc.borrow();
        let range = self.range(&doc, f64::from(ui.get_time_window()));
        let span = range[1] - range[0];
        let (left, right, text) = match self.selection {
            Some([a, b]) => (
                ((a - range[0]) / span) as f32,
                ((b - range[0]) / span) as f32,
                format!("{a:.3}–{b:.3} s · {:.3} s selected", b - a),
            ),
            None => (-1., -1., String::new()),
        };
        ui.set_selection_left(left);
        ui.set_selection_right(right);
        ui.set_selection_text(text.into());
        let ticks: Vec<Tick> = time_ticks(range, self.size[0])
            .into_iter()
            .map(|(time, label)| Tick {
                position: ((time - range[0]) / span) as f32,
                label: label.into(),
            })
            .collect();
        update_rows(&self.models.ticks, ticks);

        let axes: Vec<Axis> = doc
            .axes(self.shown)
            .into_iter()
            .filter(|axis| !axis.series.is_empty())
            .map(|axis| Axis {
                labels: ModelRc::new(VecModel::from(axis_labels(axis.unit, axis.range))),
                series: axis.series[0] as i32,
            })
            .collect();
        update_rows(&self.models.axes, axes);

        let [width, height] = self.size;
        let timeline = &doc.timeline;
        let selected_time = self
            .selected
            .and_then(|row| doc.row_time(row))
            .map(|ms| timeline.seconds(ms));
        ui.set_cursor(selected_time.map_or(-1., |t| ((t - range[0]) / span) as f32));
        let selected_index = match self.selected {
            Some(Row::Pd(n)) => timeline.pd_index(n),
            _ => None,
        };
        ui.set_selected_row(
            self.selected
                .and_then(|row| self.list.as_ref()?.position(row))
                .map_or(-1, |p| p as i32),
        );

        let x = |time| (((time - range[0]) / span) as f32 * width).clamp(0., width);
        let mut marks = Vec::new();
        self.marks.clear();
        // Each row occupies 22 logical pixels. Reserve at least half the plot for the curves.
        let row_count = ((height / 44.) as usize).clamp(2, 6);
        for (row_index, row) in doc
            .stairs
            .rows(timeline, range, width, row_count)
            .into_iter()
            .enumerate()
        {
            let mut row = row.into_iter().peekable();
            while let Some(group) = row.next() {
                // Keep the final instant visible in the plot's last pixel column.
                let left = x(group.anchor_time).min((width - 1.).max(0.));
                let right = row.peek().map_or(width, |next| x(next.anchor_time));
                marks.push(PacketMark {
                    caption: group.caption.as_str().into(),
                    row: row_index as i32,
                    left,
                    right,
                    last_x: x(group.span[1]),
                    selected: selected_index.is_some_and(|i| group.items.iter().any(|item| item.first == i)),
                    origin: PacketOrigin::of_group(timeline, &group),
                });
                self.marks.push(group);
            }
        }
        update_rows(&self.models.marks, marks);
        app.window().request_redraw();
    }

    fn select(&mut self, app: &App, row: Row, reveal_in_list: bool) {
        let Some(doc) = self.current().cloned() else { return };
        let doc = doc.borrow();
        let Some(time) = doc.row_time(row).map(|ms| doc.timeline.seconds(ms)) else {
            return;
        };
        let ui = app.global::<Chart>();
        let [left, right] = self.range(&doc, f64::from(ui.get_time_window()));
        if !(left..=right).contains(&time) {
            let half = (right - left) / 2.;
            self.view.history = Some([time - half, time + half]);
            self.focus = None;
        }
        self.selected = Some(row);
        if reveal_in_list {
            ui.set_panel_open(true);
            if let Some(position) = self.list.as_ref().and_then(|list| list.position(row)) {
                ui.set_selected_row(position as i32);
            }
            ui.set_reveal_request(ui.get_reveal_request().wrapping_add(1));
        }
    }

    fn pick(&mut self, app: &App, index: usize) {
        let (Some(group), Some(list), Some(doc)) = (self.marks.get(index), self.list.clone(), self.current().cloned())
        else {
            return;
        };
        let grouped = group.items.len() > 1;
        let span = group.span;
        let doc = doc.borrow();
        let t = &doc.timeline;
        let number = |i: usize| t.first_pd_number() + i as u64;
        let selected = group
            .items
            .iter()
            .map(|item| item.first)
            .find(|&i| t.seconds(t.pd_entries()[i].time_ms) == group.anchor_time)
            .unwrap_or(group.items[0].first);
        list.set_group(grouped.then(|| group.items.iter().map(|item| Row::Pd(number(item.first))).collect()));
        let selected = Row::Pd(number(selected));
        self.group = grouped.then_some(span);
        drop(doc);
        app.global::<Chart>().set_grouped(grouped);
        self.select(app, selected, true);
    }

    fn all_packets(&mut self, app: &App) {
        let Some(list) = &self.list else { return };
        list.set_group(None);
        self.group = None;
        app.global::<Chart>().set_grouped(false);
        if let Some(row) = self.selected {
            self.select(app, row, true);
        }
    }

    fn zoom(&mut self, app: &App, fraction: f32, y: f32, index: i32, factor: f32) {
        static ORIGIN: std::sync::OnceLock<km003c_lib::runtime::Instant> = std::sync::OnceLock::new();
        let Some(doc) = self.current().cloned() else { return };
        let doc = doc.borrow();
        let ui = app.global::<Chart>();
        let window = f64::from(ui.get_time_window());
        if self.following() {
            // Keep following: the newest data stays at the right edge.
            ui.set_time_window((window / f64::from(factor)).clamp(0.002, MAX_WINDOW) as f32);
            return;
        }
        let range = self.range(&doc, window);
        let span = range[1] - range[0];
        let pos = fraction * self.size[0];
        let now = ORIGIN
            .get_or_init(km003c_lib::runtime::Instant::now)
            .elapsed()
            .as_secs_f64();
        let time = ZoomFocus::anchor(&mut self.focus, [pos, y], now, || {
            usize::try_from(index)
                .ok()
                .and_then(|i| self.marks.get(i))
                .map_or(range[0] + f64::from(fraction) * span, |mark| mark.anchor_time)
        });
        let full = doc.full().unwrap_or([0., 1.]);
        self.view.zoom(
            range,
            ((time - range[0]) / span).clamp(0., 1.),
            f64::from(factor),
            ((full[1] - full[0]).max(1.) * 2.).max(window),
        );
    }

    fn pan(&mut self, app: &App, fraction: f32) {
        let Some(doc) = self.current().cloned() else { return };
        let doc = doc.borrow();
        let ui = app.global::<Chart>();
        let range = self.range(&doc, f64::from(ui.get_time_window()));
        let [first, last] = doc.full().unwrap_or([0., 1.]);
        self.view.pan(range, f64::from(fraction), first, last);
        self.focus = None;
        // Panning to the newest data follows the meter again.
        if self.showing_live()
            && let Some([left, right]) = self.view.history
            && fraction > 0.
            && right >= last
        {
            ui.set_time_window((right - left).clamp(0.002, MAX_WINDOW) as f32);
            self.view.live();
        }
    }

    fn fit(&mut self) {
        self.focus = None;
        if self.showing_live() {
            self.view.history = self
                .current()
                .and_then(|doc| doc.borrow().full())
                .map(|[a, b]| [a, b.max(a + 0.002)]);
        } else {
            self.view.live();
        }
    }

    fn entry_filter(app: &App) -> EntryFilter {
        EntryFilter {
            good_crc: !app.get_pd_hide_good_crc(),
            diagnostics: false,
        }
    }

    fn set_shown(&mut self, app: &App, shown: [bool; N]) {
        self.shown = shown;
        app.global::<Chart>()
            .set_shown(ModelRc::new(VecModel::from(shown.to_vec())));
    }

    /// The series shown, for the preferences.
    pub fn shown_series(&self) -> Vec<Metric> {
        SERIES
            .iter()
            .zip(self.shown)
            .filter(|(_, shown)| *shown)
            .map(|(metric, _)| *metric)
            .collect()
    }
}

/// Open a capture's bytes in place of what is shown.
fn open_capture(app: &App, state: &Shared, name: &str, doc: Document, truncated: bool) {
    let ui = app.global::<Chart>();
    ui.set_panel_open(false);
    ui.set_status(if truncated {
        "Recovered through the last complete capture block".into()
    } else {
        "".into()
    });
    ui.set_name(name.into());
    let doc = Rc::new(RefCell::new(doc));
    let mut s = state.borrow_mut();
    s.capture = Some(doc.clone());
    s.show(app, Some(doc));
}

/// Show a recording stored on the meter.
#[cfg(not(target_arch = "wasm32"))]
pub fn open_stored(app: &App, state: &Shared, name: &str, view: &OfflineRecordingView) {
    open_capture(app, state, name, Document::stored(view), false);
}

#[cfg(target_arch = "wasm32")]
pub fn load(app: &App, state: &Shared, name: &str, bytes: &[u8]) -> Result<(), String> {
    let (doc, truncated) = Document::decode(bytes, State::entry_filter(app))?;
    open_capture(app, state, name, doc, truncated);
    Ok(())
}

/// Set how the app talks to the sharing service.
pub fn set_sharer(state: &Shared, sharer: impl Sharer + 'static) {
    state.borrow_mut().sharer = Some(Rc::new(sharer));
}

/// Ask to share the selected range, or the whole capture shown.
fn share_shown(app: &App, state: &Shared, selected: bool) {
    let mut s = state.borrow_mut();
    let (Some(doc), Some(sharer)) = (s.current().cloned(), s.sharer.clone()) else {
        return;
    };
    let doc = doc.borrow();
    if doc.stored {
        show_share_step(
            app,
            ShareStep::Failed,
            "A recording stored on the meter holds measurements only: export it from Files to send it.",
        );
        return;
    }
    let capture = match (selected, s.selection) {
        (true, Some(range)) => doc.part(range),
        (true, None) => return,
        (false, _) => doc.capture.clone(),
    };
    let ui = app.global::<Chart>();
    let name = match ui.get_name().as_str() {
        "" => "KM003C live".to_string(),
        name => name.trim_end_matches(".km003c").to_string(),
    };
    let samples = capture.adc_sample_count();
    let packets = capture.pd_packets.len();
    let identified = capture.metadata.serial.is_some();
    let bytes = match encode(&capture) {
        Ok(bytes) => bytes,
        Err(error) => {
            return show_share_step(
                app,
                ShareStep::Failed,
                format!("Could not prepare the capture: {error}"),
            );
        }
    };
    let size = bytes.len();
    s.pending_share = Some((bytes, name.clone()));
    let server = sharer.server();
    show_share_step(app, ShareStep::Asking, format!("Asking {server}…"));
    drop(doc);
    drop(s);
    let state = state.clone();
    sharer.info(
        app,
        Box::new(move |app, info| {
            let info = match info {
                Ok(info) => info,
                Err(error) => {
                    return show_share_step(app, ShareStep::Failed, format!("Could not reach {server}: {error}"));
                }
            };
            if size as u64 > info.max_upload_bytes {
                return show_share_step(
                    app,
                    ShareStep::Failed,
                    format!(
                        "The capture takes {:.1} MB; {server} takes up to {:.1} MB. Select a shorter range.",
                        size as f64 / 1e6,
                        info.max_upload_bytes as f64 / 1e6
                    ),
                );
            }
            let mut text = format!(
                "Upload {name} ({samples} samples, {packets} PD packets, {:.0} KB) to {server}? \
                 Anyone with the link can open it, for as long as the service keeps it.",
                size as f64 / 1024.
            );
            text += if identified {
                " It includes the meter's serial number."
            } else {
                " The meter's serial number is left out."
            };
            if let Some(url) = &info.terms_url {
                text += &format!(" Uploading accepts the terms at {url}.");
            }
            state.borrow_mut().share_terms = Some(info.terms_version);
            show_share_step(app, ShareStep::Confirm, text);
        }),
    );
}

fn upload_pending(app: &App, state: &Shared) {
    let s = state.borrow();
    let (Some((bytes, name)), Some(terms), Some(sharer)) =
        (s.pending_share.clone(), s.share_terms.clone(), s.sharer.clone())
    else {
        return;
    };
    drop(s);
    show_share_step(app, ShareStep::Uploading, "Uploading…");
    sharer.upload(
        app,
        bytes,
        terms,
        name,
        Box::new(|app, shared| match shared {
            Ok(shared) => {
                app.global::<Chart>().set_share_link(shared.url.into());
                show_share_step(
                    app,
                    ShareStep::Done,
                    format!(
                        "Anyone with this link can open the capture. To delete it later, keep this code: {}",
                        shared.delete_token
                    ),
                );
            }
            Err(error) => show_share_step(app, ShareStep::Failed, format!("The upload failed: {error}")),
        }),
    );
}

/// Open a shared capture from its link, and show `time` in it if given.
pub fn open_link(app: &App, state: &Shared, link: &str, time: Option<f64>) {
    let ui = app.global::<Chart>();
    let Some(id) = crate::share::link_id(link) else {
        ui.set_status(format!("Not a link to a shared capture: {link}").into());
        return;
    };
    let Some(sharer) = state.borrow().sharer.clone() else {
        return;
    };
    ui.set_status("Downloading the shared capture…".into());
    let state = state.clone();
    sharer.download(
        app,
        id.clone(),
        Box::new(move |app, bytes| {
            let opened = bytes.and_then(|bytes| Document::decode(&bytes, State::entry_filter(app)));
            match opened {
                Ok((doc, truncated)) => {
                    open_capture(app, &state, &format!("Shared capture {id}"), doc, truncated);
                    if let Some(time) = time {
                        show_time(app, &state, time);
                    }
                }
                Err(error) => app
                    .global::<Chart>()
                    .set_status(format!("Could not open the shared capture: {error}").into()),
            }
        }),
    );
}

/// Centre the view on `time`, in seconds, a few seconds wide.
pub fn show_time(app: &App, state: &Shared, time: f64) {
    let mut s = state.borrow_mut();
    let span = s
        .current()
        .and_then(|doc| doc.borrow().full())
        .map_or(4., |[a, b]| (b - a).clamp(0.002, 4.));
    s.view.history = Some([time - span / 2., time + span / 2.]);
    s.focus = None;
    s.refresh(app);
}

/// Keep a response of the meter for saving a part of its data.
pub fn keep_live_frame(state: &Shared, frame: &Bytes, rate: SampleRate) {
    if let Some(doc) = &state.borrow().live {
        doc.borrow_mut().keep_frame(frame, rate);
    }
}

/// Set who the meter's data comes from, for the parts saved from it.
pub fn set_live_metadata(state: &Shared, metadata: CaptureMetadata) {
    if let Some(doc) = &state.borrow().live {
        doc.borrow_mut().set_metadata(metadata);
    }
}

/// Set how a selected part of the shown data is saved.
pub fn set_saver(state: &Shared, save: impl Fn(&App, Capture) + 'static) {
    state.borrow_mut().save = Some(Rc::new(save));
}

/// Add data to the meter's document: `feed` pushes it into the timeline.
pub fn feed_live(app: &App, state: &Shared, feed: impl FnOnce(&mut Timeline)) {
    let mut s = state.borrow_mut();
    let Some(doc) = s.live.clone() else { return };
    feed(doc.borrow_mut().timeline_mut());
    let changes = doc.borrow_mut().sync();
    if s.showing_live() {
        if let Some(list) = &s.list {
            list.apply(changes);
        }
        s.refresh(app);
    }
}

/// Read the meter's document, as for its PD status.
pub fn with_live<R>(state: &Shared, read: impl FnOnce(&Timeline) -> R) -> Option<R> {
    let s = state.borrow();
    let doc = s.live.as_ref()?.borrow();
    Some(read(&doc.timeline))
}

/// Set up the chart screen; `live` holds the meter's data, if there is a meter.
pub fn install(app: &App, live: Option<Timeline>, shown: &[Metric]) -> Shared {
    let state = Shared::default();
    {
        let mut s = state.borrow_mut();
        let filter = State::entry_filter(app);
        s.live = live.map(|timeline| Rc::new(RefCell::new(Document::new(timeline, filter))));
        // Earlier versions saved the signed current and power.
        let saved = |metric: Metric| match metric {
            Metric::SignedCurrent => Metric::Current,
            Metric::SignedPower => Metric::Power,
            other => other,
        };
        s.set_shown(app, SERIES.map(|metric| shown.iter().any(|&m| saved(m) == metric)));
        let ui = app.global::<Chart>();
        ui.set_marks(ModelRc::from(s.models.marks.clone()));
        ui.set_ticks(ModelRc::from(s.models.ticks.clone()));
        ui.set_axes(ModelRc::from(s.models.axes.clone()));
        let doc = s.live.clone();
        s.show(app, doc);
    }
    let ui = app.global::<Chart>();
    macro_rules! action {
        ($callback:ident, |$s:ident, $a:ident $(, $arg:ident)*| $body:block) => {{
            let state = state.clone();
            let weak = app.as_weak();
            ui.$callback(move |$($arg),*| {
                if let Some($a) = weak.upgrade() {
                    let mut $s = state.borrow_mut();
                    $body
                    $s.refresh(&$a);
                }
            });
        }};
    }
    action!(on_zoom, |s, app, x, y, mark, factor| {
        s.zoom(&app, x, y, mark, factor);
    });
    action!(on_pan, |s, app, fraction| {
        s.pan(&app, fraction);
    });
    action!(on_resize, |s, app, w, h| {
        if s.size == [w, h] {
            return;
        }
        s.size = [w.max(1.), h.max(1.)];
    });
    action!(on_pick, |s, app, i| {
        s.pick(&app, i as usize);
    });
    action!(on_clear_selection, |s, app| {
        s.selected = None;
    });
    action!(on_inspect, |s, app, position| {
        if let Some(row) = s.list.as_ref().and_then(|list| list.row(position as usize)) {
            s.select(&app, row, false);
        }
    });
    action!(on_toggle_detail, |s, app, position| {
        if let Some(list) = s.list.clone()
            && let Some(row) = list.row(position as usize)
        {
            let opening = list.toggle_detail(row);
            s.select(&app, row, opening);
        }
    });
    action!(on_all_packets, |s, app| {
        s.all_packets(&app);
    });
    action!(on_fit, |s, app| {
        s.fit();
    });
    action!(on_follow, |s, app| {
        s.view.live();
        s.focus = None;
    });
    action!(on_fit_group, |s, app| {
        if let Some([a, b]) = s.group {
            let margin = ((b - a) * 0.2).max(0.002);
            s.view.history = Some([a - margin, b + margin]);
            s.focus = None;
            s.all_packets(&app);
        }
    });
    action!(on_toggle_series, |s, app, index| {
        let mut shown = s.shown;
        if let Some(flag) = shown.get_mut(index as usize) {
            *flag = !*flag;
        }
        s.set_shown(&app, shown);
    });
    action!(on_select_range, |s, app, from, to| {
        if let Some(doc) = s.current().cloned() {
            let range = s.range(&doc.borrow(), f64::from(app.global::<Chart>().get_time_window()));
            let at = |fraction: f32| range[0] + f64::from(fraction.clamp(0., 1.)) * (range[1] - range[0]);
            let (a, b) = (at(from.min(to)), at(from.max(to)));
            s.selection = (b - a > 0.0005).then_some([a, b]);
        }
    });
    action!(on_clear_range, |s, app| {
        s.selection = None;
    });
    action!(on_zoom_range, |s, app| {
        if let Some(range) = s.selection {
            s.view.history = Some(range);
            s.focus = None;
        }
    });
    action!(on_save_range, |s, app| {
        if let (Some(range), Some(doc), Some(save)) = (s.selection, s.current(), s.save.clone()) {
            if doc.borrow().stored {
                app.global::<Chart>()
                    .set_status("A recording stored on the meter holds measurements only: export it from Files".into());
            } else {
                let part = doc.borrow().part(range);
                save(&app, part);
            }
        }
    });
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_share_range(move || {
            if let Some(app) = weak.upgrade() {
                share_shown(&app, &state, true);
            }
        });
    }
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_share_all(move || {
            if let Some(app) = weak.upgrade() {
                share_shown(&app, &state, false);
            }
        });
    }
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_share_confirm(move || {
            if let Some(app) = weak.upgrade() {
                upload_pending(&app, &state);
            }
        });
    }
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_share_close(move || {
            if let Some(app) = weak.upgrade() {
                let mut s = state.borrow_mut();
                s.pending_share = None;
                s.share_terms = None;
                show_share_step(&app, ShareStep::Closed, "");
                app.global::<Chart>().set_share_link("".into());
            }
        });
    }
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_open_link(move |link| {
            if let Some(app) = weak.upgrade() {
                open_link(&app, &state, &link, None);
            }
        });
    }
    action!(on_close, |s, app| {
        s.capture = None;
        let ui = app.global::<Chart>();
        ui.set_name("".into());
        ui.set_status("".into());
        ui.set_panel_open(false);
        let doc = s.live.clone();
        s.show(&app, doc);
    });
    ui.set_size_request(ui.get_size_request().wrapping_add(1));
    state
}

/// Show GoodCRC or not, in every document.
pub fn set_entry_filter(app: &App, state: &Shared) {
    let mut s = state.borrow_mut();
    let filter = State::entry_filter(app);
    for doc in [&s.live, &s.capture].into_iter().flatten() {
        doc.borrow_mut().set_filter(filter);
    }
    let doc = s.current().cloned();
    s.show(app, doc);
}

/// Forget the meter's data.
pub fn clear_live(app: &App, state: &Shared) {
    let mut s = state.borrow_mut();
    let Some(doc) = s.live.clone() else { return };
    doc.borrow_mut().clear();
    if s.showing_live() {
        s.show(app, Some(doc));
    }
}

/// Opens a capture file, or asks for one when given none.
#[cfg(not(target_arch = "wasm32"))]
pub type Opener = Rc<dyn Fn(Option<std::path::PathBuf>)>;

/// Open captures from files and save selected parts to files, on the desktop
/// and Android. Android has no file dialogs: parts go to `recordings`, and
/// captures open from the list of that folder.
#[cfg(not(target_arch = "wasm32"))]
pub fn install_files(
    app: &App,
    state: &Shared,
    path: Option<std::path::PathBuf>,
    recordings: std::path::PathBuf,
    runtime: &tokio::runtime::Handle,
) -> Opener {
    install_saver(state, recordings, runtime.clone());
    let ui = app.global::<Chart>();
    ui.set_desktop(!cfg!(target_os = "android"));
    // File I/O and decoding run outside the event loop. Only the most recent
    // request may replace the displayed document.
    let generation = Rc::new(std::cell::Cell::new(0u64));
    let open = {
        let runtime = runtime.clone();
        let weak = app.as_weak();
        let state = state.clone();
        let generation = generation.clone();
        move |path: Option<std::path::PathBuf>| {
            let ticket = generation.get() + 1;
            generation.set(ticket);
            let generation = generation.clone();
            let weak = weak.clone();
            let state = state.clone();
            let Some(app) = weak.upgrade() else { return };
            let filter = State::entry_filter(&app);
            let task = runtime.spawn_blocking(move || {
                #[cfg(not(target_os = "android"))]
                let path = path.or_else(|| {
                    rfd::FileDialog::new()
                        .add_filter("KM003C capture", &["km003c"])
                        .pick_file()
                });
                let path = path?;
                let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let result = std::fs::read(path)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| Document::decode(&bytes, filter));
                Some((name, result))
            });
            slint::spawn_local(async move {
                let (Ok(Some((name, result))), Some(app)) = (task.await, weak.upgrade()) else {
                    return;
                };
                if generation.get() != ticket {
                    return;
                }
                match result {
                    Ok((doc, truncated)) => open_capture(&app, &state, &name, doc, truncated),
                    Err(error) => app
                        .global::<Chart>()
                        .set_status(format!("Could not open {name}: {error}").into()),
                }
            })
            .expect("called on the Slint event loop");
        }
    };
    let open: Opener = Rc::new(open);
    if let Some(path) = path {
        open(Some(path));
    }
    {
        let open = open.clone();
        ui.on_open(move || open(None));
    }
    open
}

#[cfg(not(target_arch = "wasm32"))]
fn install_saver(state: &Shared, recordings: std::path::PathBuf, runtime: tokio::runtime::Handle) {
    set_saver(state, move |app, part| {
        let name = crate::files::capture_file_name("km003c-part");
        let recordings = recordings.clone();
        let task = runtime.spawn_blocking(move || {
            #[cfg(not(target_os = "android"))]
            let path = rfd::FileDialog::new()
                .add_filter("KM003C capture", &[km003c_lib::capture::CAPTURE_EXTENSION])
                .set_directory(&recordings)
                .set_file_name(&name)
                .save_file()?;
            #[cfg(target_os = "android")]
            let path = recordings.join(&name);
            let result = crate::files::write_capture(&path, &part).map(|()| {
                format!(
                    "Saved {} samples and {} PD packets to {}",
                    part.adc_sample_count(),
                    part.pd_packets.len(),
                    path.file_name().unwrap_or_default().to_string_lossy()
                )
            });
            Some(result)
        });
        let weak = app.as_weak();
        slint::spawn_local(async move {
            let (Ok(Some(result)), Some(app)) = (task.await, weak.upgrade()) else {
                return;
            };
            app.global::<Chart>()
                .set_status(result.unwrap_or_else(|error| format!("Could not save: {error}")).into());
            app.invoke_captures_refresh();
        })
        .expect("called on the Slint event loop");
    });
}

/// The GPU side of the chart, kept between frames.
pub struct Waveform {
    doc: Weak<RefCell<Document>>,
    renderer: PlotRenderer,
    buffer: PlotBuffer,
    loaded: Option<Loaded>,
}

/// What the GPU buffer holds: consecutive frames of one level.
struct Loaded {
    level: usize,
    scales: [[f32; 2]; N],
    generation: u64,
    first: f64,
    last: f64,
    count: usize,
}

impl State {
    pub fn render(&self, app: &App, gpu: &slint::GraphicsAPI<'_>, cache: &mut Option<Waveform>) {
        let ui = app.global::<Chart>();
        let Some(doc_rc) = self.current() else {
            if cache.take().is_some() {
                ui.set_waveform(Default::default());
            }
            return;
        };
        let slint::GraphicsAPI::WGPU31 { device, queue, .. } = gpu else {
            return;
        };
        let doc = doc_rc.borrow();
        let range = self.range(&doc, f64::from(ui.get_time_window()));
        let picked = doc.levels.pick(range);
        let Some((level, span, visible)) = picked.filter(|(_, _, v)| v.len() >= 2 && !self.size.contains(&0.)) else {
            if cache.take().is_some() {
                ui.set_waveform(Default::default());
            }
            return;
        };
        if cache.as_ref().is_none_or(|c| !c.doc.ptr_eq(&Rc::downgrade(doc_rc))) {
            *cache = Some(Waveform {
                doc: Rc::downgrade(doc_rc),
                buffer: PlotBuffer::new(N, CAPACITY),
                renderer: PlotRenderer::new(
                    device,
                    queue,
                    PlotConfig {
                        num_channels: N,
                        capacity: CAPACITY,
                        y_min: 0.,
                        y_max: 1.,
                        auto_range: false,
                        channel_colors: vec![[1.; 4]; N],
                    },
                ),
                loaded: None,
            });
        }
        let wave = cache.as_mut().unwrap();
        let mut scales = [[0., 1.]; N];
        for axis in doc.axes(self.shown) {
            for (i, metric) in SERIES.iter().enumerate() {
                if metric.unit() == axis.unit {
                    scales[i] = axis.range;
                }
            }
        }
        let first = span.get(visible.start).time;
        let last = span.get(visible.end - 1).time;
        let fresh = |l: &Loaded| l.level == level && l.scales == scales;
        let covers = |l: &Loaded| l.first <= first && l.last >= last;
        let upload = |frames: &mut dyn Iterator<Item = &Frame>, buffer: &PlotBuffer| {
            let mut times = Vec::new();
            let mut values = Vec::new();
            for frame in frames {
                times.push(frame.time);
                values.extend(
                    frame
                        .values
                        .iter()
                        .zip(scales)
                        .map(|(v, [lo, hi])| (v - lo) / (hi - lo)),
                );
            }
            buffer.push_timed_batch(&times, &values);
            times.len()
        };
        match &mut wave.loaded {
            // Frames of the finest level never change, so newer ones append.
            Some(l) if level == 0 && fresh(l) && l.first <= first && l.last < last && l.last >= first => {
                let from = span.partition_point(|f| f.time <= l.last);
                let added = upload(&mut span.frames(from..span.len()), &wave.buffer);
                l.count = (l.count + added).min(CAPACITY);
                l.last = span.get(span.len() - 1).time;
                l.first = match span.len().checked_sub(l.count) {
                    Some(index) => span.get(index).time,
                    None => f64::NEG_INFINITY,
                };
            }
            Some(l) if fresh(l) && covers(l) && (level == 0 || l.generation == doc.generation) => {}
            _ => {
                let start = if span.len() <= CAPACITY {
                    0
                } else {
                    visible.start.min(span.len() - CAPACITY)
                };
                let end = (start + CAPACITY).min(span.len());
                wave.buffer.clear();
                upload(&mut span.frames(start..end), &wave.buffer);
                wave.loaded = Some(Loaded {
                    level,
                    scales,
                    generation: doc.generation,
                    first: span.get(start).time,
                    last: span.get(end - 1).time,
                    count: end - start,
                });
            }
        }
        let loaded = wave.loaded.as_ref().unwrap();
        let newest = span.partition_point(|f| f.time <= loaded.last).saturating_sub(1);
        let scale = app.window().scale_factor();
        let colors = app.global::<DataColors>().get_series();
        let colors: Vec<_> = (0..N)
            .map(|i| crate::plot_color(colors.row_data(i).unwrap_or_default(), self.shown[i]))
            .collect();
        wave.renderer.set_channel_colors(&colors);
        let result = wave.renderer.render_view(
            &wave.buffer,
            PlotView {
                width: (self.size[0] * scale).round() as u32,
                height: (self.size[1] * scale).round() as u32,
                visible_samples: visible.len() as u32,
                view_offset: newest.saturating_sub(visible.end - 1) as u32,
                scale_factor: scale,
                x_range: Some(range),
                y_range: Some([0., 1.]),
            },
        );
        if result.rendered {
            match slint::Image::try_from(result.texture) {
                Ok(image) => ui.set_waveform(image),
                Err(e) => tracing::warn!("Could not wrap the chart texture: {e:?}"),
            }
            app.window().request_redraw();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../../km003c-egui/tests/fixtures/negotiation.km003c");

    fn fixture() -> Document {
        Document::decode(FIXTURE, EntryFilter::default()).unwrap().0
    }

    #[test]
    fn expanded_packets_keep_their_identity_between_group_and_full_list() {
        let list = PacketList::new(Rc::new(RefCell::new(fixture())));
        assert_eq!(list.row_count(), 7);
        let (first, last) = (list.row(1).unwrap(), list.row(6).unwrap());
        list.toggle_detail(first);
        list.toggle_detail(last);
        list.set_group(Some(vec![first, last]));
        let request = list.row_data(0).unwrap();
        assert!(request.detail.contains("RDO:") && request.detail.contains("Raw:") && request.detail.contains("VBUS"));
        assert!(!list.row_data(1).unwrap().detail.is_empty());
        list.toggle_detail(first);
        list.set_group(None);
        assert!(list.row_data(1).unwrap().detail.is_empty());
        assert!(!list.row_data(6).unwrap().detail.is_empty());
    }

    #[test]
    fn overview_keeps_channel_extrema_at_their_original_times_and_breaks_at_a_gap() {
        let mut frames: Vec<_> = (0..BLOCK)
            .map(|i| Frame {
                time: i as f64 * 0.012,
                values: [0.4; N],
            })
            .collect();
        frames[7].values[0] = 0.98;
        frames[18].values[1] = 0.02;
        frames[40] = Frame::gap(frames[40].time);
        frames[90].values[6] = -1.;
        let mut overview = Vec::new();
        reduce(&frames, |f| overview.push(f));
        assert_eq!(
            overview.iter().map(|f| f.time).collect::<Vec<_>>(),
            [0, 7, 18, 40, 90, 127].map(|i| frames[i].time)
        );
        assert!(overview[3].is_gap());
    }

    #[test]
    fn coarser_levels_reach_the_newest_frame_and_drop_trimmed_ones() {
        let mut levels = Levels::default();
        let count = BLOCK * BLOCK * 3 + 5;
        for i in 0..count {
            levels.push(Frame {
                time: i as f64,
                values: [(i % 7) as f32; N],
            });
        }
        assert!(levels.0.len() >= 3);
        for l in 0..levels.0.len() {
            let span = levels.span(l);
            assert_eq!(span.get(0).time, 0.);
            assert_eq!(span.get(span.len() - 1).time, (count - 1) as f64, "level {l}");
            let times: Vec<_> = span.frames(0..span.len()).map(|f| f.time).collect();
            assert!(times.windows(2).all(|w| w[0] < w[1]), "level {l} is in time order");
        }
        let (level, _, visible) = levels.pick([0., count as f64]).unwrap();
        assert_eq!(level, 0, "{count} frames fit the buffer");
        assert_eq!(visible, 0..count);
        levels.trim_before(1000.);
        assert_eq!(levels.span(0).get(0).time, 1000.);
        assert!(levels.span(1).get(0).time >= 1000.);
    }

    #[test]
    fn live_rows_arrive_in_time_order_and_follow_the_filter() {
        let capture = km003c_lib::capture::Capture::read(FIXTURE).unwrap();
        let events: Vec<_> = capture.pd_streams().flat_map(|stream| stream.unwrap().events).collect();
        let full = fixture();
        let mut live = Document::new(Timeline::live(Default::default()), EntryFilter::default());
        let (a, b) = events.split_at(events.len() / 2);
        let now = km003c_lib::runtime::Instant::now();
        live.timeline_mut().push_pd_events(a, now);
        let [Change::Added(0, early)] = live.sync()[..] else {
            panic!("the first rows are added at the start");
        };
        live.timeline_mut().push_pd_events(b, now);
        assert_eq!(live.sync(), [Change::Added(early, full.rows.len() - early)]);
        assert_eq!(live.rows, full.rows);

        let mut with_crc = fixture();
        with_crc.set_filter(EntryFilter {
            good_crc: true,
            diagnostics: false,
        });
        assert!(with_crc.rows.len() > full.rows.len());
        let row = full.rows[3].1;
        assert_eq!(
            with_crc.position(row),
            with_crc.rows.iter().position(|(_, r)| *r == row)
        );
    }

    #[test]
    fn a_selected_part_holds_only_its_range() {
        let doc = fixture();
        let whole = doc.capture.adc_sample_count();
        let first_packet = doc.timeline.seconds(doc.timeline.pd_entries()[1].time_ms);
        let part = doc.part([first_packet - 0.5, first_packet + 0.5]);
        assert!(part.adc_sample_count() > 0 && part.adc_sample_count() < whole);
        assert!(!part.pd_packets.is_empty());
        assert!(
            part.metadata
                .note
                .as_deref()
                .is_some_and(|note| note.contains("of the original"))
        );
        // The part reads back as a capture of its own.
        let sink = std::io::Cursor::new(Vec::new());
        let mut writer = km003c_lib::capture::CaptureWriter::new(sink, &part.metadata, false).unwrap();
        writer.write_capture(&part).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let (again, truncated) = Document::decode(&bytes, EntryFilter::default()).unwrap();
        assert!(!truncated);
        assert_eq!(again.capture.adc_sample_count(), part.adc_sample_count());
    }

    #[test]
    fn a_recording_stored_on_the_meter_starts_at_zero_without_cc_lines() {
        use km003c_lib::uom::si::electric_charge::microampere_hour;
        use km003c_lib::uom::si::energy::microwatt_hour;
        use km003c_lib::uom::si::f64::{ElectricCharge, Energy, Time};
        use km003c_lib::uom::si::time::{millisecond, second};
        use km003c_lib::{LogMetadata, OfflineLog};
        // Three samples read from a KM003C, ten seconds apart.
        let bytes: Vec<u8> = [
            "81494c0021f0e2ff56ebffffb998ffff",
            "bcaa89006e25f2ff2dd5f8fff7fdd6ff",
            "cf2a8900947dfeffa1a2f3ffe04da8ff",
        ]
        .into_iter()
        .flat_map(|sample| {
            (0..sample.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&sample[i..i + 2], 16).unwrap())
        })
        .collect();
        let metadata = LogMetadata {
            filename_raw: *b"A01.d\0\0\0\0\0\0\0\0\0\0\0",
            completion_marker: km003c_lib::offline::LOG_METADATA_FINISHED,
            sample_count: 3,
            interval: Time::new::<millisecond>(10_000.0),
            max_samples: 10_000,
            reserved_0x16: 0,
            recorded_duration: Time::new::<second>(20.0),
            final_charge: ElectricCharge::new::<microampere_hour>(-810_335.0),
            final_energy: Energy::new::<microwatt_hour>(-5_747_232.0),
            data_offset: 0,
            reserved_0x28: [0; 4],
            checksum: 0,
        };
        let view = OfflineRecordingView::new(OfflineLog::from_bytes(metadata, &bytes).unwrap());
        let doc = Document::stored(&view);
        assert_eq!(doc.full(), Some([0., 20.]));
        assert!(doc.rows.is_empty());
        let frames = &doc.levels.0[0].frames;
        assert_eq!(frames.len(), 3);
        assert!(frames[1].values[0] > 4. && frames[1].values[1] >= 0.);
        assert!(frames[1].values[3].is_nan(), "the meter stores no CC lines");
        let mut shown = [false; N];
        shown[0] = true;
        let volts = doc.axes(shown).into_iter().find(|a| a.unit == "V").unwrap();
        assert!(volts.range[1] >= 5.);
    }

    #[test]
    fn time_ticks_sit_at_round_times() {
        let labels = |range, width| time_ticks(range, width).into_iter().map(|(_, l)| l).collect::<Vec<_>>();
        assert_eq!(
            labels([-13.46, 16.54], 900.),
            ["-10 s", "-5 s", "0 s", "5 s", "10 s", "15 s"]
        );
        assert_eq!(
            labels([0.012, 0.0182], 880.),
            [
                "0.012 s", "0.013 s", "0.014 s", "0.015 s", "0.016 s", "0.017 s", "0.018 s"
            ]
        );
        assert_eq!(labels([0., 1020.], 880.), ["0:00", "5:00", "10:00", "15:00"]);
        assert_eq!(labels([-7_300., 30.], 440.), ["-2:00:00", "-1:00:00", "0:00"]);
        assert!(
            time_ticks([7971.37, 8001.37], 880.)
                .iter()
                .all(|(t, _)| t.fract() == 0.)
        );
    }

    #[test]
    fn rows_update_in_place() {
        let model = VecModel::from(vec![1, 2, 3]);
        update_rows(&model, vec![1, 5, 3, 4]);
        assert_eq!(model.iter().collect::<Vec<_>>(), [1, 5, 3, 4]);
        update_rows(&model, vec![1, 5]);
        assert_eq!(model.iter().collect::<Vec<_>>(), [1, 5]);
        update_rows(&model, Vec::new());
        assert_eq!(model.row_count(), 0);
    }

    #[test]
    fn axes_share_a_unit_and_take_round_steps() {
        assert_eq!(axis_range([0.1, 9.2], 1.), [0., 10.]);
        assert_eq!(axis_range([-0.003, 0.004], 0.1), [0., 0.1]);
        assert_eq!(axis_range([-1.4, 1.9], 0.1), [-2., 2.]);
        assert_eq!(axis_range([0., 20.3], 1.), [0., 24.]);
        assert_eq!(axis_range([f32::INFINITY, f32::NEG_INFINITY], 1.), [0., 1.]);
        assert_eq!(
            axis_labels("V", [0., 10.]),
            ["10.0 V", "7.5 V", "5.0 V", "2.5 V", "0.0 V"].map(SharedString::from)
        );
        assert_eq!(
            axis_labels("A", [-2., 2.]),
            ["2 A", "1 A", "0 A", "-1 A", "-2 A"].map(SharedString::from)
        );
        let doc = fixture();
        let mut shown = [false; N];
        shown[0] = true;
        shown[3] = true;
        let axes = doc.axes(shown);
        let volts = axes.iter().find(|a| a.unit == "V").unwrap();
        assert_eq!(volts.series, [0, 3]);
        assert!(axes.iter().filter(|a| a.unit != "V").all(|a| a.series.is_empty()));
    }
}
