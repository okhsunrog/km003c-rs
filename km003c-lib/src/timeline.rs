//! One time axis for everything the meter reports, live or from a capture.
//!
//! A [`Timeline`] holds measurements, PD status blocks and described PD
//! events, each stamped with the meter's clock in milliseconds. Front ends
//! fill it from a running session or from a [`Capture`] and draw the same
//! screen either way: the chart, the PD markers on it and the message list
//! all look things up here by time.
//!
//! The meter's clock is 32 bits wide and restarts when the meter does; the
//! timeline extends it into one increasing axis, so a capture spanning a
//! restart or the wrap still reads in order.
//!
//! [`Capture`]: crate::capture::Capture

use std::collections::VecDeque;
use std::ops::RangeInclusive;

use crate::adcqueue::{AdcQueueSample, SampleRate};
use crate::battery::BatteryReading;
use crate::device_time::DeviceTime;
use crate::marker::Marker;
use crate::measurement::{MeasurementAccumulator, MeasurementSample};
use crate::message::{Packet, PayloadData};
use crate::pd::{PdEvent, PdStatus};
use crate::pd_contract::PdContract;
use crate::pd_log::PdLogEntry;
use crate::pd_monitor::PdMonitor;
use crate::pd_trace::{PdTrace, PdTraceEntry};
use crate::runtime::Instant;

/// A clock step back larger than this is a restart or the wrap, not the
/// jitter between streams or a repeated sample.
const RESTART_STEP_BACK_MS: u32 = 60_000;

/// Something on the timeline, at a time on its axis.
#[derive(Debug, Clone, PartialEq)]
pub struct Timed<T> {
    /// Milliseconds on the timeline's axis: the meter's clock, extended.
    pub time_ms: u64,
    pub value: T,
}

/// What [`Timeline::push_packet`] added: the newest of each kind, at the
/// end of [`Timeline::samples`], [`Timeline::statuses`],
/// [`Timeline::pd_entries`] and [`Timeline::trace_entries`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pushed {
    pub samples: usize,
    pub statuses: usize,
    pub pd_entries: usize,
    pub trace_entries: usize,
}

/// How much a live timeline keeps; the oldest entries drop off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimelineCapacity {
    pub samples: usize,
    pub statuses: usize,
    pub pd_entries: usize,
    pub trace_entries: usize,
}

impl Default for TimelineCapacity {
    /// About four minutes at 1000 SPS, an hour of status blocks and the PD
    /// messages of a long session.
    fn default() -> Self {
        Self {
            samples: 1 << 18,
            statuses: 1 << 18,
            pd_entries: 50_000,
            trace_entries: 10_000,
        }
    }
}

/// Measurements, PD status blocks, PD log entries and firmware trace
/// entries on one time axis.
///
/// Entries keep their place across trimming through stable numbers: the
/// `n`-th sample, PD entry or trace entry ever added is number `n`, whatever
/// has dropped off the front since.
#[derive(Debug, Clone, Default)]
pub struct Timeline {
    capacity: Option<TimelineCapacity>,
    samples: VecDeque<Timed<MeasurementSample>>,
    statuses: VecDeque<Timed<PdStatus>>,
    pd_entries: VecDeque<Timed<PdLogEntry>>,
    trace_entries: VecDeque<Timed<PdTraceEntry>>,
    markers: VecDeque<Timed<Marker>>,
    battery: VecDeque<Timed<BatteryReading>>,
    accumulator: MeasurementAccumulator,
    monitor: PdMonitor,
    sample_clock: AxisClock,
    status_clock: AxisClock,
    pd_clock: AxisClock,
    trace_clock: AxisClock,
    marker_clock: AxisClock,
    /// The earliest and the latest time added.
    earliest_ms: Option<u64>,
    latest_ms: Option<u64>,
    /// The meter connected again and no event has told yet whether its
    /// clock restarted while it was away.
    reconnected: bool,
    /// How long it was away, when known: its clock started over if the
    /// first time after does not follow on by about that much, and a new
    /// epoch then begins that much after the last.
    away_ms: Option<u64>,
    /// What the axis adds to the meter's clock in the current epoch, and
    /// how many epochs began: one more at every restart of the clock.
    offset_ms: u64,
    epoch: u64,
    /// Where the current epoch begins on the axis.
    epoch_start_ms: u64,
    /// The time of the first measurement, shown as zero.
    first_sample_ms: Option<u64>,
    samples_added: u64,
    pd_entries_added: u64,
    trace_entries_added: u64,
    version: u64,
}

impl Timeline {
    /// An empty timeline that keeps at most `capacity`, for a live session.
    pub fn live(capacity: TimelineCapacity) -> Self {
        Self {
            capacity: Some(capacity),
            ..Self::default()
        }
    }

    /// Everything in a capture, decoded. The axis is the capture's own time,
    /// so a time on it is one of the file's, as its markers have.
    #[cfg(feature = "capture")]
    pub fn from_capture(capture: &crate::capture::Capture) -> Result<Self, crate::error::KMError> {
        let mut timeline = Self::default();
        let now = Instant::now();
        let mut events = Vec::new();
        // One stretch of the meter's clock at a time: where it started over,
        // the streams cannot be told apart by their times.
        let mut start = crate::capture::ClockRestart {
            statuses: 0,
            samples: 0,
            pd_packets: 0,
            pd_traces: 0,
            markers: 0,
            away_ms: 0,
            offset_ms: 0,
        };
        let end = crate::capture::ClockRestart {
            statuses: capture.pd_statuses.len(),
            samples: capture.adc_sample_count(),
            pd_packets: capture.pd_packets.len(),
            pd_traces: capture.pd_traces.len(),
            markers: capture.markers.len(),
            away_ms: 0,
            offset_ms: 0,
        };
        for &next in capture.clock_restarts.iter().chain([&end]) {
            if start.statuses > 0 || start.samples > 0 || start.pd_packets > 0 {
                timeline.restart_clock(start.away_ms, start.offset_ms);
            }
            for status in &capture.pd_statuses[start.statuses..next.statuses.max(start.statuses)] {
                timeline.push_status(*status, now);
            }
            let mut stretch = Vec::new();
            for packet in &capture.pd_packets[start.pd_packets..next.pd_packets.max(start.pd_packets)] {
                stretch.extend(crate::pd::PdEventStream::from_bytes(packet.payload.clone())?.events);
            }
            timeline.push_pd_events(&stretch, now);
            events.extend(stretch);
            for marker in &capture.markers[start.markers..next.markers.max(start.markers)] {
                // The low 32 bits are the meter's clock; the rest counts its
                // wraps and restarts.
                let meter_ms = marker.time_ms.wrapping_sub(start.offset_ms) as u32;
                timeline.push_marker(DeviceTime::from_millis(meter_ms), marker.marker.clone());
            }
            // The firmware trace, read with the layout of the recorded firmware.
            let layout = capture.parse_context().layout();
            for trace in &capture.pd_traces[start.pd_traces..next.pd_traces.max(start.pd_traces)] {
                match crate::pd_trace::PdTrace::from_bytes(&trace.payload, layout) {
                    Ok(trace) => timeline.push_trace(&trace),
                    Err(error) => tracing::debug!("A recorded firmware trace does not read: {error}"),
                }
            }
            let mut index = 0;
            let mut rate = None;
            for block in &capture.adc_blocks {
                let range = start.samples.saturating_sub(index).min(block.samples.len())
                    ..next.samples.saturating_sub(index).min(block.samples.len());
                index += block.samples.len();
                if range.is_empty() {
                    continue;
                }
                // A new rate is a new stream, as live: its first sample is
                // neither a gap nor a repeat of the last one before it.
                if rate.is_some_and(|rate| rate != block.rate) {
                    timeline.reset_continuity();
                }
                rate = Some(block.rate);
                let samples: Vec<_> = block.samples[range]
                    .iter()
                    .map(|&raw| AdcQueueSample::from_raw(raw, block.rate))
                    .collect();
                timeline.push_samples(&samples, block.rate);
            }
            start = next;
        }
        // The axis is the capture's time, which these have already.
        timeline.battery = capture
            .battery
            .iter()
            .map(|battery| Timed {
                time_ms: battery.time_ms,
                value: battery.reading,
            })
            .collect();
        timeline.infer_requests(&events);
        Ok(timeline)
    }

    /// Read the Requests among `events`, the last PD events added, that
    /// came without Source_Capabilities against capabilities from elsewhere
    /// in them, as [`RequestCapabilities`](crate::pd_log::RequestCapabilities)
    /// finds them; a whole recording can look ahead, a live stream cannot.
    pub fn infer_requests(&mut self, events: &[PdEvent]) {
        let inferred = crate::pd_log::RequestCapabilities::infer(events);
        let Some(first) = self.pd_entries.len().checked_sub(events.len()) else {
            return;
        };
        for (index, request) in inferred.iter() {
            if let Some(entry) = self.pd_entries.get_mut(first + index) {
                entry.value.details = crate::pd_log::request_details(request);
            }
        }
        self.version += 1;
    }

    /// Add AdcQueue samples; repeats are dropped and gaps counted, as
    /// [`MeasurementAccumulator`] does. Returns the measurements added, the
    /// newest last.
    pub fn push_samples(&mut self, samples: &[AdcQueueSample], rate: SampleRate) -> Vec<MeasurementSample> {
        let mut added = Vec::with_capacity(samples.len());
        for &sample in samples {
            if let Some(measurement) = self.accumulator.push(sample, rate) {
                let time_ms = self.extend(Stream::Samples, measurement.timestamp);
                self.note_time(time_ms);
                self.first_sample_ms.get_or_insert(time_ms);
                self.samples.push_back(Timed {
                    time_ms,
                    value: measurement,
                });
                added.push(measurement);
            }
        }
        self.samples_added += added.len() as u64;
        if let Some(capacity) = self.capacity {
            trim(&mut self.samples, capacity.samples);
        }
        self.version += 1;
        added
    }

    /// Add everything in a response to a stream poll: AdcQueue samples, PD
    /// events with the status block before them, status blocks and the
    /// firmware trace. Returns how many of each were added, all at the end.
    pub fn push_packet(&mut self, packet: Packet, now: Instant) -> Pushed {
        let mut pushed = Pushed::default();
        for payload in packet.into_payloads() {
            match payload {
                PayloadData::AdcQueue(queue) => {
                    pushed.samples += self.push_samples(&queue.samples, queue.rate).len();
                }
                PayloadData::PdEvents(stream) => {
                    self.push_status(stream.preamble, now);
                    pushed.statuses += 1;
                    pushed.pd_entries += self.push_pd_events(&stream.events, now);
                }
                PayloadData::PdStatus(status) => {
                    self.push_status(status, now);
                    pushed.statuses += 1;
                }
                PayloadData::PdTrace(trace) => {
                    let before = self.trace_entries_added;
                    self.push_trace(&trace);
                    pushed.trace_entries += (self.trace_entries_added - before) as usize;
                }
                _ => {}
            }
        }
        pushed
    }

    fn note_time(&mut self, time_ms: u64) {
        self.earliest_ms = Some(self.earliest_ms.map_or(time_ms, |earliest| earliest.min(time_ms)));
        self.latest_ms = Some(self.latest_ms.map_or(time_ms, |latest| latest.max(time_ms)));
    }

    fn clock(&mut self, stream: Stream) -> &mut AxisClock {
        match stream {
            Stream::Samples => &mut self.sample_clock,
            Stream::Statuses => &mut self.status_clock,
            Stream::PdEvents => &mut self.pd_clock,
            Stream::Trace => &mut self.trace_clock,
            Stream::Markers => &mut self.marker_clock,
        }
    }

    /// A meter time on the axis, which never runs backwards: the lookups
    /// by time need every stream sorted. All streams share one offset, so
    /// a restart seen in one stream moves them all to a new epoch.
    fn extend(&mut self, stream: Stream, time: DeviceTime) -> u64 {
        let raw = time.as_millis();
        // The accumulator has dropped repeated samples already, so any step
        // back left in their clock is a restart; between the other streams
        // a smaller step back is jitter.
        let restart_after = if stream == Stream::Samples {
            0
        } else {
            RESTART_STEP_BACK_MS
        };
        let away = self.away_ms;
        let restarted = self.clock(stream).last_raw.is_some_and(|last| match away {
            // The first event since the meter connected again tells
            // whether its clock restarted meanwhile.
            Some(away_ms) if self.reconnected => crate::device_time::clock_restarted(last, raw, away_ms),
            // Without how long, a restart within a minute only shows as
            // a step back.
            _ => raw < last && (self.reconnected || last - raw > restart_after),
        });
        if self.clock(stream).last_raw.is_some() {
            self.reconnected = false;
            self.away_ms = None;
        }
        if restarted {
            // A new epoch, after the latest time held by the time away.
            let start = self.latest_ms.map_or(0, |latest| latest + 1 + away.unwrap_or(0));
            self.begin_epoch(start, start.saturating_sub(u64::from(raw)));
        }
        self.clock(stream).last_raw = Some(raw);
        self.offset_ms + u64::from(raw)
    }

    /// The meter's clock counts anew from here on the axis, which adds
    /// `offset_ms` to it.
    fn begin_epoch(&mut self, start_ms: u64, offset_ms: u64) {
        self.offset_ms = offset_ms;
        self.epoch += 1;
        self.epoch_start_ms = start_ms;
        for clock in [
            &mut self.sample_clock,
            &mut self.status_clock,
            &mut self.pd_clock,
            &mut self.trace_clock,
            &mut self.marker_clock,
        ] {
            clock.last_raw = None;
        }
    }

    /// How many times the meter's clock restarted, as far as the timeline
    /// saw; data from before the latest restart has meter times that overlap
    /// the current ones.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The meter's own time of a time on the axis, in the current epoch;
    /// `None` before it began.
    pub fn device_ms(&self, time_ms: u64) -> Option<u64> {
        if time_ms < self.epoch_start_ms {
            return None;
        }
        time_ms.checked_sub(self.offset_ms)
    }

    /// Start a new continuity run, as after a rate change: the gap before
    /// the next sample is neither counted nor integrated.
    pub fn reset_continuity(&mut self) {
        self.accumulator.reset_continuity();
    }

    /// Add the entries of a firmware trace read.
    pub fn push_trace(&mut self, trace: &PdTrace) {
        for entry in trace.entries() {
            let time_ms = self.extend(Stream::Trace, entry.timestamp);
            self.note_time(time_ms);
            self.trace_entries.push_back(Timed { time_ms, value: entry });
            self.trace_entries_added += 1;
        }
        if let Some(capacity) = self.capacity {
            trim(&mut self.trace_entries, capacity.trace_entries);
        }
        self.version += 1;
    }

    /// Add a marker made when the meter's clock read `timestamp`.
    pub fn push_marker(&mut self, timestamp: DeviceTime, marker: Marker) {
        let time_ms = self.extend(Stream::Markers, timestamp);
        self.markers.push_back(Timed { time_ms, value: marker });
        self.version += 1;
    }

    /// The markers, in the order they were added.
    pub fn markers(&self) -> &VecDeque<Timed<Marker>> {
        &self.markers
    }

    /// Add a reading of the battery being charged, at the latest time held.
    pub fn push_battery(&mut self, reading: BatteryReading) {
        let Some(time_ms) = self.latest_ms else { return };
        self.battery.push_back(Timed {
            time_ms,
            value: reading,
        });
        if let Some(capacity) = self.capacity {
            trim(&mut self.battery, capacity.statuses);
        }
        self.version += 1;
    }

    /// What the device being charged told of its battery, in time order.
    pub fn battery(&self) -> &VecDeque<Timed<BatteryReading>> {
        &self.battery
    }

    /// Add a PD status block; `now` drives the sink detection.
    pub fn push_status(&mut self, status: PdStatus, now: Instant) {
        self.monitor.observe_status(&status, now);
        let time_ms = self.extend(Stream::Statuses, status.timestamp);
        self.note_time(time_ms);
        self.statuses.push_back(Timed { time_ms, value: status });
        if let Some(capacity) = self.capacity {
            trim(&mut self.statuses, capacity.statuses);
        }
        self.version += 1;
    }

    /// Describe and add PD events; returns how many were added, all at the
    /// end of [`pd_entries`](Self::pd_entries).
    pub fn push_pd_events(&mut self, events: &[PdEvent], now: Instant) -> usize {
        for event in events {
            let entry = self.monitor.observe_event(event, now);
            let time_ms = self.extend(Stream::PdEvents, entry.timestamp);
            self.note_time(time_ms);
            self.pd_entries.push_back(Timed { time_ms, value: entry });
        }
        self.pd_entries_added += events.len() as u64;
        if let Some(capacity) = self.capacity {
            trim(&mut self.pd_entries, capacity.pd_entries);
        }
        self.version += 1;
        events.len()
    }

    /// Settle the debounced sink detection; call it now and then while live.
    pub fn update(&mut self, now: Instant) {
        self.monitor.update(now);
    }

    /// The meter connected again: decoding and sink detection start over,
    /// the data and the contract stay.
    pub fn device_connected(&mut self) {
        self.monitor.device_connected();
        self.accumulator.reset_continuity();
        self.reconnected = true;
    }

    /// The meter connected again after `away`, as the host measured it:
    /// as [`Self::device_connected`], and if its clock started over
    /// meanwhile, the new epoch begins that much after the last, so times
    /// on the axis keep their distance on the host's clock.
    pub fn device_reconnected_after(&mut self, away: std::time::Duration) {
        self.device_connected();
        self.away_ms = Some(u64::try_from(away.as_millis()).unwrap_or(u64::MAX));
    }

    /// The meter's clock started over after it was away for `away_ms`, as
    /// a capture records it: whatever comes next begins a new epoch, in
    /// which the axis adds `offset_ms` to that clock, and the samples a gap
    /// of the time away.
    pub fn restart_clock(&mut self, away_ms: u64, offset_ms: u64) {
        self.monitor.device_connected();
        self.accumulator.resume_after(away_ms.saturating_mul(1000));
        self.begin_epoch(self.latest_ms.map_or(0, |latest| latest + 1), offset_ms);
    }

    /// The meter went away; the data stays.
    pub fn device_disconnected(&mut self) {
        self.monitor.device_disconnected();
    }

    /// Forget everything, as for a different meter.
    pub fn clear(&mut self) {
        let capacity = self.capacity;
        let version = self.version + 1;
        *self = Self {
            capacity,
            version,
            ..Self::default()
        };
    }

    pub fn samples(&self) -> &VecDeque<Timed<MeasurementSample>> {
        &self.samples
    }

    pub fn statuses(&self) -> &VecDeque<Timed<PdStatus>> {
        &self.statuses
    }

    pub fn pd_entries(&self) -> &VecDeque<Timed<PdLogEntry>> {
        &self.pd_entries
    }

    pub fn trace_entries(&self) -> &VecDeque<Timed<PdTraceEntry>> {
        &self.trace_entries
    }

    /// The latest PD status block.
    pub fn last_status(&self) -> Option<&PdStatus> {
        self.statuses.back().map(|status| &status.value)
    }

    /// Number of the first sample still held; see the type's docs.
    pub fn first_sample_number(&self) -> u64 {
        self.samples_added - self.samples.len() as u64
    }

    /// Samples ever added, including those trimmed since.
    pub const fn samples_added(&self) -> u64 {
        self.samples_added
    }

    /// Number of the first PD entry still held.
    pub fn first_pd_number(&self) -> u64 {
        self.pd_entries_added - self.pd_entries.len() as u64
    }

    /// The index of PD entry `number`, if it is still held.
    pub fn pd_index(&self, number: u64) -> Option<usize> {
        let index = usize::try_from(number.checked_sub(self.first_pd_number())?).ok()?;
        (index < self.pd_entries.len()).then_some(index)
    }

    /// Number of the first firmware trace entry still held.
    pub fn first_trace_number(&self) -> u64 {
        self.trace_entries_added - self.trace_entries.len() as u64
    }

    /// The index of trace entry `number`, if it is still held.
    pub fn trace_index(&self, number: u64) -> Option<usize> {
        let index = usize::try_from(number.checked_sub(self.first_trace_number())?).ok()?;
        (index < self.trace_entries.len()).then_some(index)
    }

    /// Charge, energy and gap totals of the measurements so far.
    pub const fn accumulator(&self) -> &MeasurementAccumulator {
        &self.accumulator
    }

    /// The time shown as zero: the first measurement, where the session
    /// starts. PD events the meter kept from before it come out negative.
    /// Without measurements, the earliest time added.
    pub fn origin_ms(&self) -> u64 {
        self.first_sample_ms.or(self.earliest_ms).unwrap_or(0)
    }

    /// Seconds since the origin for a time on the axis.
    pub fn seconds(&self, time_ms: u64) -> f64 {
        time_ms as f64 / 1000.0 - self.origin_ms() as f64 / 1000.0
    }

    /// The time on the axis for seconds since the origin.
    pub fn time_ms_at(&self, seconds: f64) -> u64 {
        let millis = (seconds * 1000.0).round();
        if millis <= 0.0 {
            self.origin_ms().saturating_sub((-millis) as u64)
        } else {
            self.origin_ms() + millis as u64
        }
    }

    pub const fn contract(&self) -> &PdContract {
        self.monitor.contract()
    }

    /// Whether a sink is attached; `None` until detection settles.
    pub fn sink_attached(&self) -> Option<bool> {
        self.monitor.sink_attached()
    }

    /// Changes whenever the contents do, for caches of what is drawn.
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// The first and last time of anything on the timeline.
    pub fn time_range_ms(&self) -> Option<RangeInclusive<u64>> {
        let ends = [ends(&self.samples), ends(&self.statuses), ends(&self.pd_entries)];
        let first = ends.iter().flatten().map(|(first, _)| *first).min()?;
        let last = ends.iter().flatten().map(|(_, last)| *last).max()?;
        Some(first..=last)
    }

    /// Indices of the samples inside `range`.
    pub fn samples_in(&self, range: &RangeInclusive<u64>) -> std::ops::Range<usize> {
        indices_in(&self.samples, range)
    }

    /// VBUS, current and power over the samples at `range`, and what
    /// flowed; `None` without any. The sample after the range closes its
    /// last interval, so consecutive ranges add up.
    pub fn stats(&self, range: std::ops::Range<usize>) -> Option<crate::summary::Stats> {
        let end = range.end.min(self.samples.len());
        let count = end.checked_sub(range.start)?;
        let closed = (end + 1).min(self.samples.len());
        crate::summary::Stats::of(
            self.samples.range(range.start..closed).map(|sample| &sample.value),
            count,
        )
    }

    /// Indices of the PD entries inside `range`.
    pub fn pd_entries_in(&self, range: &RangeInclusive<u64>) -> std::ops::Range<usize> {
        indices_in(&self.pd_entries, range)
    }

    /// The sample closest to `time_ms`.
    pub fn sample_near(&self, time_ms: u64) -> Option<&Timed<MeasurementSample>> {
        nearest(&self.samples, time_ms).map(|index| &self.samples[index])
    }

    /// Index of the PD entry closest to `time_ms` among those `keep`
    /// accepts, such as all but GoodCRC.
    pub fn pd_entry_near(&self, time_ms: u64, keep: impl Fn(&PdLogEntry) -> bool) -> Option<usize> {
        self.pd_entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| keep(&entry.value))
            .min_by_key(|(_, entry)| entry.time_ms.abs_diff(time_ms))
            .map(|(index, _)| index)
    }
}

/// The streams of a timeline, each with its own clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stream {
    Samples,
    Statuses,
    PdEvents,
    Trace,
    Markers,
}

/// The last meter time one stream saw, in the current epoch.
#[derive(Debug, Clone, Copy, Default)]
struct AxisClock {
    last_raw: Option<u32>,
}

fn trim<T>(items: &mut VecDeque<T>, capacity: usize) {
    let excess = items.len().saturating_sub(capacity);
    items.drain(..excess);
}

fn ends<T>(items: &VecDeque<Timed<T>>) -> Option<(u64, u64)> {
    Some((items.front()?.time_ms, items.back()?.time_ms))
}

fn indices_in<T>(items: &VecDeque<Timed<T>>, range: &RangeInclusive<u64>) -> std::ops::Range<usize> {
    let start = items.partition_point(|item| item.time_ms < *range.start());
    let end = items.partition_point(|item| item.time_ms <= *range.end());
    start..end.max(start)
}

fn nearest<T>(items: &VecDeque<Timed<T>>, time_ms: u64) -> Option<usize> {
    let after = items.partition_point(|item| item.time_ms < time_ms);
    [after.checked_sub(1), (after < items.len()).then_some(after)]
        .into_iter()
        .flatten()
        .min_by_key(|&index| items[index].time_ms.abs_diff(time_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pd::{PdEventData, Sop};
    use uom::si::electric_current::ampere;
    use uom::si::electric_potential::volt;
    use uom::si::f64::{ElectricCurrent, ElectricPotential};

    fn sample(time_ms: u32) -> AdcQueueSample {
        let vbus = ElectricPotential::new::<volt>(5.0);
        let ibus = ElectricCurrent::new::<ampere>(1.0);
        AdcQueueSample {
            timestamp: DeviceTime::from_millis(time_ms),
            vbus,
            ibus,
            power: vbus * ibus,
            cc1: ElectricPotential::new::<volt>(0.8),
            cc2: ElectricPotential::new::<volt>(0.0),
            vdp: ElectricPotential::new::<volt>(0.0),
            vdm: ElectricPotential::new::<volt>(0.0),
        }
    }

    fn message(time_ms: u32, wire_hex: &str) -> PdEvent {
        PdEvent {
            timestamp: DeviceTime::from_millis(time_ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: Sop::Sop,
                wire_data: hex::decode(wire_hex).unwrap().into(),
            },
        }
    }

    #[test]
    fn samples_and_messages_share_one_axis() {
        let mut timeline = Timeline::live(TimelineCapacity::default());
        let now = Instant::now();
        timeline.push_samples(&(1_000..1_100).map(sample).collect::<Vec<_>>(), SampleRate::Sps1000);
        timeline.push_pd_events(
            &[
                message(1_020, "a1612c9101082cd102002cc103002cb10400454106003c21dcc0"),
                message(1_040, "4102"),
                message(1_050, "8210dc700323"),
            ],
            now,
        );

        assert_eq!(timeline.time_range_ms(), Some(1_000..=1_099));
        assert_eq!(timeline.samples_in(&(1_010..=1_019)), 10..20);
        assert_eq!(timeline.pd_entries_in(&(1_030..=1_060)), 1..3);
        assert_eq!(timeline.sample_near(1_049).unwrap().time_ms, 1_049);
        // The nearest message other than GoodCRC.
        assert_eq!(timeline.pd_entry_near(1_041, |entry| !entry.is_good_crc()), Some(2));
        assert_eq!(timeline.pd_entry_near(1_041, |_| true), Some(1));
    }

    #[test]
    fn a_meter_restart_continues_the_axis() {
        let mut timeline = Timeline::default();
        timeline.push_samples(&[sample(500_000), sample(500_001)], SampleRate::Sps1000);
        timeline.device_connected();
        timeline.push_samples(&[sample(10), sample(11)], SampleRate::Sps1000);

        let times: Vec<_> = timeline.samples().iter().map(|sample| sample.time_ms).collect();
        assert!(times.windows(2).all(|pair| pair[0] < pair[1]), "{times:?}");
        // Between the other streams a small step back is jitter, not a restart.
        let mut timeline = Timeline::default();
        let now = Instant::now();
        timeline.push_pd_events(&[message(1_000, "a305"), message(990, "a607")], now);
        assert_eq!(timeline.pd_entries()[1].time_ms, 990);
        assert_eq!(timeline.epoch(), 0);
    }

    fn sorted<T>(items: &VecDeque<Timed<T>>) -> bool {
        items
            .iter()
            .zip(items.iter().skip(1))
            .all(|(a, b)| a.time_ms <= b.time_ms)
    }

    #[test]
    fn a_restart_within_a_minute_starts_a_new_epoch_for_every_stream() {
        let mut timeline = Timeline::default();
        let now = Instant::now();
        timeline.push_samples(&(40_000..40_200).map(sample).collect::<Vec<_>>(), SampleRate::Sps1000);
        timeline.push_pd_events(&[message(40_100, "a305")], now);
        // The meter restarted and came back after a few seconds.
        timeline.device_connected();
        timeline.push_samples(&(3_000..3_200).map(sample).collect::<Vec<_>>(), SampleRate::Sps1000);
        timeline.push_pd_events(&[message(3_050, "a607")], now);

        assert!(sorted(timeline.samples()) && sorted(timeline.pd_entries()));
        assert_eq!(
            timeline.samples_in(&(40_000..=40_199)).len(),
            200,
            "the first run is still found"
        );
        // Both streams continue on the same new epoch, just after 40 199.
        let restart = timeline.samples()[200].time_ms;
        assert_eq!(restart, 40_200);
        assert_eq!(timeline.pd_entries()[1].time_ms, restart + 50);
        assert_eq!(timeline.epoch(), 1);
        assert_eq!(timeline.device_ms(restart + 50), Some(3_050));
        assert_eq!(timeline.device_ms(39_000), None, "before the current epoch");
    }

    #[test]
    fn a_reconnect_without_a_restart_keeps_the_axis() {
        let mut timeline = Timeline::default();
        timeline.push_samples(&(40_000..40_010).map(sample).collect::<Vec<_>>(), SampleRate::Sps1000);
        timeline.device_connected();
        timeline.push_samples(&(45_000..45_010).map(sample).collect::<Vec<_>>(), SampleRate::Sps1000);
        assert_eq!(timeline.samples()[10].time_ms, 45_000);
    }

    #[test]
    fn samples_never_run_backwards() {
        // A clock step back the accumulator takes as a restart, without a
        // reconnect: the axis continues rather than going back.
        let mut timeline = Timeline::default();
        timeline.push_samples(&(10_000..10_100).map(sample).collect::<Vec<_>>(), SampleRate::Sps1000);
        timeline.push_samples(&(5_000..5_100).map(sample).collect::<Vec<_>>(), SampleRate::Sps1000);
        assert!(sorted(timeline.samples()));
        assert_eq!(timeline.samples_in(&(10_000..=10_099)).len(), 100);
    }

    #[test]
    fn time_counts_from_the_first_sample() {
        let mut timeline = Timeline::default();
        let now = Instant::now();
        // PD events the meter kept from long before the session.
        timeline.push_pd_events(&[message(1_260, "a305")], now);
        assert_eq!(timeline.origin_ms(), 1_260);
        timeline.push_samples(&[sample(8_000_000), sample(8_000_001)], SampleRate::Sps1000);
        assert_eq!(timeline.origin_ms(), 8_000_000);
        assert_eq!(timeline.seconds(8_000_500), 0.5);
        assert!(timeline.seconds(timeline.pd_entries()[0].time_ms) < -7_000.);
    }

    #[test]
    fn a_live_timeline_keeps_its_capacity() {
        let mut timeline = Timeline::live(TimelineCapacity {
            samples: 50,
            statuses: 10,
            pd_entries: 2,
            trace_entries: 10,
        });
        let before = timeline.version();
        timeline.push_samples(&(0..200).map(sample).collect::<Vec<_>>(), SampleRate::Sps1000);
        assert_eq!(timeline.samples().len(), 50);
        assert_eq!(timeline.samples().front().unwrap().time_ms, 150);
        assert_eq!(timeline.first_sample_number(), 150);
        assert_eq!(timeline.samples_added(), 200);
        assert_ne!(timeline.version(), before);
        // The origin stays at the first sample even after it is trimmed.
        assert_eq!(timeline.origin_ms(), 0);
        assert_eq!(timeline.seconds(1_500), 1.5);
        assert_eq!(timeline.time_ms_at(1.5), 1_500);

        // PD entries keep their numbers as older ones drop off.
        let now = Instant::now();
        timeline.push_pd_events(&[message(10, "a305"), message(20, "a607"), message(30, "4102")], now);
        assert_eq!(timeline.first_pd_number(), 1);
        assert_eq!(timeline.pd_index(0), None);
        assert_eq!(timeline.pd_index(2), Some(1));
        assert!(timeline.pd_entries()[timeline.pd_index(2).unwrap()].value.is_good_crc());

        timeline.clear();
        assert!(timeline.samples().is_empty());
        timeline.push_samples(&(0..200).map(sample).collect::<Vec<_>>(), SampleRate::Sps1000);
        assert_eq!(timeline.samples().len(), 50, "clear keeps the capacity");
    }

    #[cfg(feature = "capture")]
    #[test]
    fn a_capture_fills_the_same_timeline() {
        use crate::capture::{Capture, CapturedAdcBlock, CapturedPayload};
        let mut payload = 2_000_u32.to_le_bytes().to_vec();
        payload.extend([0x88, 0x13, 0, 0, 0x20, 0x03, 0, 0]);
        payload.push(0x80 | 7);
        payload.extend(2_000_u32.to_le_bytes());
        payload.extend([0x00, 0x41, 0x02]);
        let capture = Capture {
            pd_packets: vec![CapturedPayload {
                time_ms: 2_000,
                payload: payload.into(),
            }],
            adc_blocks: vec![CapturedAdcBlock {
                rate: SampleRate::Sps1000,
                samples: (1_990..2_010)
                    .map(|time| crate::adcqueue::AdcQueueSampleRaw {
                        timestamp: DeviceTime::from_millis(time),
                        vbus_uv: 5_000_000,
                        ibus_ua: 0,
                        cc1_raw: 0,
                        cc2_raw: 0,
                        vdp_raw: 0,
                        vdm_raw: 0,
                    })
                    .collect(),
            }],
            ..Capture::default()
        };

        let timeline = Timeline::from_capture(&capture).unwrap();
        assert_eq!(timeline.samples().len(), 20);
        assert_eq!(timeline.pd_entries().len(), 1);
        assert!(timeline.pd_entries()[0].value.is_good_crc());
        assert_eq!(timeline.pd_entries()[0].time_ms, 2_000);
        assert_eq!(timeline.time_range_ms(), Some(1_990..=2_009));
    }

    #[cfg(feature = "capture")]
    #[test]
    fn a_capture_keeps_its_trace_and_starts_each_rate_afresh() {
        use crate::capture::{Capture, CapturedAdcBlock, CapturedPayload};
        let raw = |time| crate::adcqueue::AdcQueueSampleRaw {
            timestamp: DeviceTime::from_millis(time),
            vbus_uv: 5_000_000,
            ibus_ua: 0,
            cc1_raw: 0,
            cc2_raw: 0,
            vdp_raw: 0,
            vdm_raw: 0,
        };
        let capture = Capture {
            // One Type-C state record.
            pd_traces: vec![CapturedPayload {
                time_ms: 1_000,
                payload: vec![5, 0x0f, 0xe8, 0x03, 0, 0, 0].into(),
            }],
            adc_blocks: vec![
                CapturedAdcBlock {
                    rate: SampleRate::Sps50,
                    samples: (0..10).map(|n| raw(1_000 + n * 20)).collect(),
                },
                // At 1000 SPS from 1203 ms: 23 ms after the last 50 SPS
                // sample, which at either rate would read as a gap.
                CapturedAdcBlock {
                    rate: SampleRate::Sps1000,
                    samples: (0..10).map(|n| raw(1_203 + n)).collect(),
                },
            ],
            ..Capture::default()
        };

        let timeline = Timeline::from_capture(&capture).unwrap();
        assert_eq!(timeline.trace_entries().len(), 1);
        let first_fast = &timeline.samples()[10].value;
        assert_eq!((first_fast.missing_samples, first_fast.discarded_repeats), (0, 0));
        assert_eq!(timeline.samples().len(), 20);
    }

    #[test]
    fn a_reconnection_after_a_restart_keeps_the_time_away_on_the_axis() {
        let mut timeline = Timeline::default();
        let samples: Vec<_> = (0..10).map(|n| sample(5_000 + n * 100)).collect();
        timeline.push_samples(&samples, SampleRate::Sps10);
        let last = timeline.samples().back().unwrap().time_ms;
        // Away 30 s, and the clock reads 20 s: more than it ran before, but
        // not the 35 s it would read had it gone on.
        timeline.device_reconnected_after(std::time::Duration::from_secs(30));
        timeline.push_samples(&[sample(20_000), sample(20_100)], SampleRate::Sps10);
        assert_eq!(timeline.epoch(), 1);
        assert_eq!(timeline.samples()[10].time_ms, last + 1 + 30_000);

        // A clock that went on stays in its epoch.
        let mut timeline = Timeline::default();
        timeline.push_samples(&samples, SampleRate::Sps10);
        timeline.device_reconnected_after(std::time::Duration::from_secs(30));
        timeline.push_samples(&[sample(35_950)], SampleRate::Sps10);
        assert_eq!(timeline.epoch(), 0);
        assert_eq!(timeline.samples()[10].time_ms, 35_950);
    }
}
