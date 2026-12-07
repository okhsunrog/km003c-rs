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
use crate::device_time::DeviceTime;
use crate::measurement::{MeasurementAccumulator, MeasurementSample};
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
    accumulator: MeasurementAccumulator,
    monitor: PdMonitor,
    sample_clock: AxisClock,
    status_clock: AxisClock,
    pd_clock: AxisClock,
    trace_clock: AxisClock,
    /// The earliest time added.
    earliest_ms: Option<u64>,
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

    /// Everything in a capture, decoded.
    #[cfg(feature = "capture")]
    pub fn from_capture(capture: &crate::capture::Capture) -> Result<Self, crate::error::KMError> {
        let mut timeline = Self::default();
        let now = Instant::now();
        for status in &capture.pd_statuses {
            timeline.push_status(*status, now);
        }
        for stream in capture.pd_streams() {
            timeline.push_pd_events(&stream?.events, now);
        }
        for block in &capture.adc_blocks {
            let samples: Vec<_> = block
                .samples
                .iter()
                .map(|&raw| AdcQueueSample::from_raw(raw, block.rate))
                .collect();
            timeline.push_samples(&samples, block.rate);
        }
        Ok(timeline)
    }

    /// Add AdcQueue samples; repeats are dropped and gaps counted, as
    /// [`MeasurementAccumulator`] does. Returns the measurements added, the
    /// newest last.
    pub fn push_samples(&mut self, samples: &[AdcQueueSample], rate: SampleRate) -> Vec<MeasurementSample> {
        let mut added = Vec::with_capacity(samples.len());
        for &sample in samples {
            if let Some(measurement) = self.accumulator.push(sample, rate) {
                let time_ms = self.sample_clock.extend(measurement.timestamp);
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

    fn note_time(&mut self, time_ms: u64) {
        self.earliest_ms = Some(self.earliest_ms.map_or(time_ms, |earliest| earliest.min(time_ms)));
    }

    /// Start a new continuity run, as after a rate change: the gap before
    /// the next sample is neither counted nor integrated.
    pub fn reset_continuity(&mut self) {
        self.accumulator.reset_continuity();
    }

    /// Add the entries of a firmware trace read.
    pub fn push_trace(&mut self, trace: &PdTrace) {
        for entry in trace.entries() {
            let time_ms = self.trace_clock.extend(entry.timestamp);
            self.note_time(time_ms);
            self.trace_entries.push_back(Timed { time_ms, value: entry });
            self.trace_entries_added += 1;
        }
        if let Some(capacity) = self.capacity {
            trim(&mut self.trace_entries, capacity.trace_entries);
        }
        self.version += 1;
    }

    /// Add a PD status block; `now` drives the sink detection.
    pub fn push_status(&mut self, status: PdStatus, now: Instant) {
        self.monitor.observe_status(&status, now);
        let time_ms = self.status_clock.extend(status.timestamp);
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
            let time_ms = self.pd_clock.extend(entry.timestamp);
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

/// Extends one stream's 32-bit meter clock into an increasing axis.
#[derive(Debug, Clone, Copy, Default)]
struct AxisClock {
    last_raw: Option<u32>,
    offset: u64,
}

impl AxisClock {
    fn extend(&mut self, time: DeviceTime) -> u64 {
        let raw = time.as_millis();
        if let Some(last) = self.last_raw
            && raw < last
            && last - raw > RESTART_STEP_BACK_MS
        {
            // A restart or the wrap: continue just after the last time.
            self.offset += u64::from(last - raw) + 1;
        }
        self.last_raw = Some(raw);
        self.offset + u64::from(raw)
    }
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
        // A small step back is a repeat, not a restart.
        let mut clock = AxisClock::default();
        assert_eq!(clock.extend(DeviceTime::from_millis(1_000)), 1_000);
        assert_eq!(clock.extend(DeviceTime::from_millis(990)), 990);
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
}
