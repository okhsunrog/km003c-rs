//! `.km003c` captures: what the meter sent, kept raw, in one file.
//!
//! A capture stores the meter's responses as they arrived, so that decoding,
//! integration and alignment run when the file is opened and improve with
//! the code. It is an [MCAP](https://mcap.dev) file with profile `km003c`:
//!
//! | Topic | Message | Contents |
//! |---|---|---|
//! | `/pd` | `PdPacket` | each PdPacket payload that has PD event records, whole |
//! | `/pd_status` | `PdStatusBlock` | the status block (VBUS, IBUS, CC1, CC2) of every PdPacket, column by column in pco |
//! | `/adc` | `AdcQueueBlock` | AdcQueue samples in raw units, column by column, each column compressed with [pco](https://github.com/pcodec/pcodec) |
//! | `/pd_trace` | `PdTrace` | PdTrace payloads, when requested |
//! | `/adc_snapshot` | `AdcSnapshot` | Adc payloads, when requested |
//! | `/raw` | `RawResponse` | whole responses, on request or when one does not parse |
//! | `/marker` | `Marker` | notes on the time axis: the user's, and where the meter went away and came back; [`replace_markers`] changes them later |
//! | `/battery` | `BatteryReading` | the battery of the device being charged, as it tells |
//! | `/battery_source` | `BatterySource` | whose battery it is |
//!
//! Messages are Protobuf; the schema is in the file as `.proto` text, and
//! each channel's `message` metadata names its message type. A
//! message's log time is the meter's millisecond clock (in nanoseconds,
//! extended past its 32-bit wrap), which PD records, status blocks and
//! AdcQueue samples all carry, so the streams share one time axis without
//! host timestamps. The `km003c` metadata record names the meter and the
//! capture.
//!
//! The writer gathers status blocks and AdcQueue samples into blocks of at
//! most 10 000 values or ten seconds and ends an MCAP chunk with each, so a
//! capture that never finished still reads up to its last complete chunk;
//! [`Capture::truncated`] tells.
//!
//! The format stays `km003c-capture/1` as channels are added: a reader
//! skips the channels it does not know, so what is on a newer one is lost to
//! older readers but does not stop them.

mod markers;
mod reader;
mod schema;
mod writer;

use std::collections::BTreeMap;

use bytes::Bytes;

use crate::adcqueue::{AdcQueueRawData, AdcQueueSample, AdcQueueSampleRaw, SampleRate};
use crate::battery::{BatteryReading, BatterySource};
use crate::constants::PD_STATUS_SIZE;
use crate::device::DeviceState;
use crate::device_time::DeviceTime;
use crate::error::KMError;
use crate::firmware_version::{FirmwareVersion, ParseContext};
use crate::marker::Marker;
use crate::measurement::{MeasurementAccumulator, MeasurementSample};
use crate::packet::{Attribute, RawPacket};
use crate::pd::{PdEvent, PdEventStream, PdStatus, PdStatusRaw};
use std::ops::RangeInclusive;
use zerocopy::FromBytes;

pub use markers::replace_markers;
pub use writer::CaptureWriter;

/// File extension of a capture, without the dot.
pub const CAPTURE_EXTENSION: &str = "km003c";
/// The MCAP profile and metadata record name.
const PROFILE: &str = "km003c";
/// Version of the channel layout, stored in the metadata.
pub const CAPTURE_FORMAT: &str = "km003c-capture/1";

const TOPIC_PD: &str = "/pd";
const TOPIC_PD_STATUS: &str = "/pd_status";
const TOPIC_ADC: &str = "/adc";
const TOPIC_PD_TRACE: &str = "/pd_trace";
const TOPIC_ADC_SNAPSHOT: &str = "/adc_snapshot";
const TOPIC_RAW: &str = "/raw";
const TOPIC_MARKER: &str = "/marker";
const TOPIC_BATTERY: &str = "/battery";
const TOPIC_BATTERY_SOURCE: &str = "/battery_source";

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaptureError {
    #[error("not a .km003c recording: {0}")]
    NotACapture(String),
    #[error("the recording's format {0} is newer than this program reads")]
    UnsupportedFormat(String),
    #[error("corrupt {what}: {detail}")]
    Corrupt { what: &'static str, detail: String },
    /// The file declares more rows than the reader allows: a capture longer
    /// than the limit, or a small file built to expand into a huge one.
    #[error("the recording holds more than {limit} rows")]
    TooLarge { limit: usize },
    #[error(transparent)]
    Mcap(#[from] mcap::McapError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl CaptureError {
    fn corrupt(what: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::Corrupt {
            what,
            detail: detail.to_string(),
        }
    }
}

/// How much a capture may expand into when read.
///
/// The columns are compressed, and a column of a billion equal values takes
/// a few bytes, so a small file can declare far more data than it holds.
/// The reader checks every column's row count against what is left of
/// `max_rows` before decoding it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadLimits {
    /// AdcQueue samples and PD status rows together.
    pub max_rows: usize,
}

impl ReadLimits {
    /// About 9 hours at 1000 SPS, some 700 MB once decoded.
    pub const DEFAULT: Self = Self { max_rows: 1 << 25 };
}

impl Default for ReadLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Who recorded what, stored in the `km003c` metadata record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CaptureMetadata {
    pub model: String,
    pub firmware: String,
    pub hardware: String,
    /// The program that wrote the file, such as `km003c-rs 1.0.0`.
    pub software: String,
    /// Host time when the capture started, in Unix milliseconds: that of
    /// its first AdcQueue sample, or of its first status block without any.
    /// Zero when it is not known.
    pub started_unix_ms: u64,
    pub title: Option<String>,
    pub note: Option<String>,
    /// The meter's serial number; stored only when the user chooses to.
    pub serial: Option<String>,
    /// The meter's UUID; stored only when the user chooses to.
    pub uuid: Option<String>,
}

impl CaptureMetadata {
    /// Metadata for a capture of a meter starting now, written by this
    /// library; [`Self::with_software`] names the program.
    pub fn new(model: impl Into<String>, firmware: impl Into<String>, hardware: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            firmware: firmware.into(),
            hardware: hardware.into(),
            software: concat!("km003c-lib ", env!("CARGO_PKG_VERSION")).to_string(),
            started_unix_ms: crate::runtime::SystemTime::now()
                .duration_since(crate::runtime::SystemTime::UNIX_EPOCH)
                .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)),
            ..Self::default()
        }
    }

    /// Metadata for a capture from `state`, without the meter's serial number
    /// and UUID unless `identify` is set.
    pub fn from_device(state: &DeviceState, identify: bool) -> Self {
        let info = &state.info;
        Self {
            serial: identify.then(|| info.serial_id.clone()),
            uuid: identify.then(|| info.uuid.clone()),
            ..Self::new(&info.model, &info.fw_version, &info.hw_version)
        }
    }

    /// The program that writes the capture, with its version.
    pub fn with_software(mut self, software: impl Into<String>) -> Self {
        self.software = software.into();
        self
    }

    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    pub fn with_note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// The firmware version, when it parses; it selects the response layouts.
    pub fn firmware_version(&self) -> Option<FirmwareVersion> {
        self.firmware.parse().ok()
    }

    fn to_map(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::from([
            ("format".to_string(), CAPTURE_FORMAT.to_string()),
            ("model".to_string(), self.model.clone()),
            ("firmware".to_string(), self.firmware.clone()),
            ("hardware".to_string(), self.hardware.clone()),
            ("software".to_string(), self.software.clone()),
            ("started_unix_ms".to_string(), self.started_unix_ms.to_string()),
        ]);
        for (key, value) in [
            ("title", &self.title),
            ("note", &self.note),
            ("serial", &self.serial),
            ("uuid", &self.uuid),
        ] {
            if let Some(value) = value {
                map.insert(key.to_string(), value.clone());
            }
        }
        map
    }

    fn from_map(map: &BTreeMap<String, String>) -> Result<Self, CaptureError> {
        match map.get("format").map(String::as_str) {
            Some(CAPTURE_FORMAT) => {}
            Some(other) => return Err(CaptureError::UnsupportedFormat(other.to_string())),
            None => return Err(CaptureError::NotACapture("the metadata names no format".into())),
        }
        let text = |key: &str| map.get(key).cloned().unwrap_or_default();
        Ok(Self {
            model: text("model"),
            firmware: text("firmware"),
            hardware: text("hardware"),
            software: text("software"),
            started_unix_ms: map
                .get("started_unix_ms")
                .and_then(|value| value.parse().ok())
                .unwrap_or_default(),
            title: map.get("title").cloned(),
            note: map.get("note").cloned(),
            serial: map.get("serial").cloned(),
            uuid: map.get("uuid").cloned(),
        })
    }
}

/// A payload with the meter time it was logged at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedPayload {
    /// The meter's clock in milliseconds, extended past its 32-bit wrap.
    pub time_ms: u64,
    pub payload: Bytes,
}

/// AdcQueue samples recorded at one rate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedAdcBlock {
    pub rate: SampleRate,
    pub samples: Vec<AdcQueueSampleRaw>,
}

/// A response kept whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedRawResponse {
    pub time_ms: u64,
    pub frame: Bytes,
    /// Why it was kept: the parse error, or `None` when the capture kept
    /// every response.
    pub reason: Option<String>,
}

/// A marker with the capture time it was logged at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedMarker {
    /// The meter's time of the moment it marks, in milliseconds, extended
    /// as [`CapturedPayload::time_ms`] is.
    pub time_ms: u64,
    pub marker: Marker,
}

/// A reading of the battery being charged, with the capture time it came at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapturedBattery {
    /// The meter's latest time when it came, extended as
    /// [`CapturedPayload::time_ms`] is.
    pub time_ms: u64,
    pub reading: BatteryReading,
}

/// A capture read back from a file.
#[derive(Debug, Clone, Default, PartialEq)]
#[non_exhaustive]
pub struct Capture {
    pub metadata: CaptureMetadata,
    /// PdPacket payloads with PD event records.
    pub pd_packets: Vec<CapturedPayload>,
    /// The status block of every PdPacket: VBUS, IBUS and CC on the PD clock.
    pub pd_statuses: Vec<PdStatus>,
    pub adc_blocks: Vec<CapturedAdcBlock>,
    pub pd_traces: Vec<CapturedPayload>,
    pub adc_snapshots: Vec<CapturedPayload>,
    pub raw_responses: Vec<CapturedRawResponse>,
    /// Markers, in time order.
    pub markers: Vec<CapturedMarker>,
    /// What the device being charged told of its battery, in time order.
    pub battery: Vec<CapturedBattery>,
    pub battery_source: Option<BatterySource>,
    /// Where the meter's clock started over while recording, in order.
    pub clock_restarts: Vec<ClockRestart>,
    /// The file ended early, as when the program writing it stopped: it was
    /// read up to its last complete chunk.
    pub truncated: bool,
}

impl Capture {
    /// The context to parse the stored payloads with: the recorded firmware.
    pub fn parse_context(&self) -> ParseContext {
        self.metadata
            .firmware_version()
            .map_or_else(ParseContext::new, |firmware| {
                ParseContext::new().with_firmware(firmware)
            })
    }

    /// Every PD packet's status block and events, in recording order.
    pub fn pd_streams(&self) -> impl Iterator<Item = Result<PdEventStream, KMError>> + '_ {
        self.pd_packets
            .iter()
            .map(|packet| PdEventStream::from_bytes(packet.payload.clone()))
    }

    /// Every PD event, in recording order.
    pub fn pd_events(&self) -> Result<Vec<PdEvent>, KMError> {
        let mut events = Vec::new();
        for stream in self.pd_streams() {
            events.extend(stream?.events);
        }
        Ok(events)
    }

    /// Every AdcQueue sample in physical units, with its rate.
    pub fn adc_samples(&self) -> impl Iterator<Item = (SampleRate, AdcQueueSample)> + '_ {
        self.adc_blocks.iter().flat_map(|block| {
            block
                .samples
                .iter()
                .map(|&raw| (block.rate, AdcQueueSample::from_raw(raw, block.rate)))
        })
    }

    /// The AdcQueue samples as measurements: repeats dropped, gaps counted,
    /// charge and energy integrated from the first sample.
    ///
    /// Where the meter's clock started over ([`Self::clock_restarts`]), the
    /// time it was away is kept as a gap that is not integrated.
    pub fn measurements(&self) -> Vec<MeasurementSample> {
        let mut accumulator = MeasurementAccumulator::default();
        let mut restarts = self.clock_restarts.iter().peekable();
        self.adc_samples()
            .enumerate()
            .filter_map(|(index, (rate, sample))| {
                if let Some(restart) = restarts.next_if(|restart| restart.samples == index) {
                    accumulator.resume_after(restart.away_ms.saturating_mul(1000));
                }
                accumulator.push(sample, rate)
            })
            .collect()
    }

    /// Number of AdcQueue samples.
    pub fn adc_sample_count(&self) -> usize {
        self.adc_blocks.iter().map(|block| block.samples.len()).sum()
    }

    /// First and last meter time of the PD packets, status blocks and
    /// AdcQueue samples.
    pub fn time_range_ms(&self) -> Option<(u64, u64)> {
        let pd = self.pd_packets.iter().map(|packet| packet.time_ms);
        // Status blocks and samples carry the 32-bit clock; captures do not
        // run for the 49.7 days it takes to wrap.
        let status = self
            .pd_statuses
            .iter()
            .map(|status| u64::from(status.timestamp.as_millis()));
        let adc = self.adc_blocks.iter().flat_map(|block| {
            block
                .samples
                .iter()
                .map(|sample| u64::from(sample.timestamp.as_millis()))
        });
        let times = pd.chain(status).chain(adc);
        times.fold(None, |range, time| match range {
            None => Some((time, time)),
            Some((first, last)) => Some((first.min(time), last.max(time))),
        })
    }
}

impl Capture {
    /// Add a response frame the way a [`CaptureWriter`] stores it, for a
    /// capture kept in memory, such as the last minutes of a live session.
    /// Times are the meter's 32-bit clock, not extended.
    pub fn push_frame(&mut self, frame: &Bytes, rate: SampleRate, keep_raw: bool) {
        let packet = match RawPacket::try_from(frame.clone()) {
            Ok(packet) => packet,
            Err(error) => return self.push_raw(frame, Some(error.to_string())),
        };
        let mut problems = Vec::new();
        if let RawPacket::Data { logical_packets, .. } = packet {
            for logical in logical_packets {
                if let Err(problem) = self.push_payload(logical.attribute, logical.payload, rate) {
                    problems.push(problem);
                }
            }
        }
        if !problems.is_empty() {
            self.push_raw(frame, Some(problems.join("; ")));
        } else if keep_raw {
            self.push_raw(frame, None);
        }
    }

    fn push_payload(&mut self, attribute: Attribute, payload: Bytes, rate: SampleRate) -> Result<(), String> {
        match attribute {
            Attribute::PdPacket => {
                let status = payload
                    .get(..PD_STATUS_SIZE)
                    .and_then(|block| PdStatusRaw::read_from_bytes(block).ok())
                    .ok_or("PdPacket payload is shorter than its status block")?;
                let time_ms = u64::from(status.timestamp_ms.get());
                self.pd_statuses.push(PdStatus::from(status));
                if payload.len() > PD_STATUS_SIZE {
                    self.pd_packets.push(CapturedPayload { time_ms, payload });
                }
            }
            Attribute::AdcQueue => {
                let samples = AdcQueueRawData::from_bytes(&payload).map_err(|error| error.to_string())?;
                match self.adc_blocks.last_mut() {
                    Some(block) if block.rate == rate => block.samples.extend(samples.samples),
                    _ => self.adc_blocks.push(CapturedAdcBlock {
                        rate,
                        samples: samples.samples,
                    }),
                }
            }
            Attribute::PdTrace if payload[..] == [0, 0] => {}
            Attribute::PdTrace => {
                let time_ms = self.latest_time_ms();
                self.pd_traces.push(CapturedPayload { time_ms, payload });
            }
            Attribute::Adc => {
                let time_ms = self.latest_time_ms();
                self.adc_snapshots.push(CapturedPayload { time_ms, payload });
            }
            other => return Err(format!("{other:?} is not recorded")),
        }
        Ok(())
    }

    fn push_raw(&mut self, frame: &Bytes, reason: Option<String>) {
        let time_ms = self.latest_time_ms();
        self.raw_responses.push(CapturedRawResponse {
            time_ms,
            frame: frame.clone(),
            reason,
        });
    }

    /// The latest status or sample time, or zero.
    fn latest_time_ms(&self) -> u64 {
        let status = self.pd_statuses.last().map(|status| status.timestamp.as_millis());
        let sample = self
            .adc_blocks
            .last()
            .and_then(|block| block.samples.last())
            .map(|sample| sample.timestamp.as_millis());
        u64::from(status.max(sample).unwrap_or(0))
    }

    /// The part of the capture between two meter times, inclusive, with the
    /// same metadata but its own start time. Status blocks and samples are
    /// compared on the meter's 32-bit clock, so a range spanning its wrap or
    /// a restart of the meter's clock is not supported.
    pub fn slice(&self, range: &RangeInclusive<u64>) -> Self {
        let inside = |time_ms: u64| range.contains(&time_ms);
        let payloads = |items: &[CapturedPayload]| items.iter().filter(|item| inside(item.time_ms)).cloned().collect();
        let mut part = Self {
            metadata: self.metadata.clone(),
            pd_packets: payloads(&self.pd_packets),
            pd_statuses: self
                .pd_statuses
                .iter()
                .filter(|status| inside(u64::from(status.timestamp.as_millis())))
                .copied()
                .collect(),
            adc_blocks: self
                .adc_blocks
                .iter()
                .map(|block| CapturedAdcBlock {
                    rate: block.rate,
                    samples: block
                        .samples
                        .iter()
                        .filter(|sample| inside(u64::from(sample.timestamp.as_millis())))
                        .copied()
                        .collect(),
                })
                .filter(|block| !block.samples.is_empty())
                .collect(),
            pd_traces: payloads(&self.pd_traces),
            adc_snapshots: payloads(&self.adc_snapshots),
            raw_responses: self
                .raw_responses
                .iter()
                .filter(|raw| inside(raw.time_ms))
                .cloned()
                .collect(),
            battery: self
                .battery
                .iter()
                .filter(|battery| inside(battery.time_ms))
                .copied()
                .collect(),
            battery_source: self.battery_source.clone(),
            markers: self
                .markers
                .iter()
                .filter(|marker| inside(marker.time_ms))
                .cloned()
                .collect(),
            clock_restarts: Vec::new(),
            truncated: false,
        };
        // The host's time of the part's first sample, not of the whole's.
        let own_start = part.start_ms();
        let started = &mut part.metadata.started_unix_ms;
        if *started != 0
            && let (Some(whole), Some(own)) = (self.start_ms(), own_start)
        {
            *started = started.saturating_add(own).saturating_sub(whole);
        }
        part
    }

    /// The meter's time that [`CaptureMetadata::started_unix_ms`] stands
    /// for: the first AdcQueue sample's, or the first status block's
    /// without any.
    fn start_ms(&self) -> Option<u64> {
        let sample = self.adc_blocks.iter().find_map(|block| block.samples.first());
        sample
            .map(|sample| sample.timestamp)
            .or_else(|| self.pd_statuses.first().map(|status| status.timestamp))
            .map(|time| u64::from(time.as_millis()))
    }

    /// Drop everything before `time_ms`, to bound a capture kept in memory.
    pub fn trim_before(&mut self, time_ms: u64) {
        if let Some(end) = self.time_range_ms().map(|(_, last)| last)
            && end >= time_ms
        {
            *self = self.slice(&(time_ms..=end));
        }
    }
}

/// Extends the meter's 32-bit millisecond clock past its wrap, and past a
/// restart the recorder was told to expect, so a capture's log times keep
/// increasing.
#[derive(Debug, Clone, Copy, Default)]
struct ClockExtender {
    last: Option<u32>,
    /// What the extended time adds to the meter's clock.
    offset: u64,
    /// The latest time extended.
    latest: u64,
    /// The meter came back after this many milliseconds away; the next time
    /// tells whether its clock went on or started over.
    away_ms: Option<u64>,
}

impl ClockExtender {
    fn extend(&mut self, time: DeviceTime) -> u64 {
        let millis = time.as_millis();
        let latest = self.latest.checked_sub(self.offset).map(|latest| latest as u32);
        if let (Some(latest), Some(away_ms)) = (latest.filter(|_| self.last.is_some()), self.away_ms.take())
            && crate::device_time::clock_restarted(latest, millis, away_ms)
        {
            // The new clock goes on from where the old one would be now.
            self.offset = (self.latest + away_ms.max(1)).saturating_sub(u64::from(millis));
        } else if let Some(last) = self.last
            && millis < last
            && last - millis > u32::MAX / 2
        {
            self.offset += 1 << 32;
        }
        self.last = Some(millis);
        let extended = self.offset + u64::from(millis);
        self.latest = self.latest.max(extended);
        extended
    }

    /// The latest time extended, or zero before the first.
    fn current(&self) -> u64 {
        self.last.map_or(0, |last| self.offset + u64::from(last))
    }

    /// The meter is back after `away_ms`: if the next time shows that its
    /// clock started over meanwhile, go on from where it would have been.
    fn expect_restart(&mut self, away_ms: u64) {
        self.away_ms = Some(away_ms);
    }
}

/// Where the meter's clock started over in a capture, as when it lost power
/// while the recorder waited for it to come back: from these items on, its
/// times count from the restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockRestart {
    /// The first status block, AdcQueue sample (counted across the blocks),
    /// PD packet, trace read and marker of the new clock.
    pub statuses: usize,
    pub samples: usize,
    pub pd_packets: usize,
    pub pd_traces: usize,
    pub markers: usize,
    /// How long the meter was away, as the recorder measured it.
    pub away_ms: u64,
    /// What the capture's times add to the meter's clock from here: they
    /// keep increasing across the restart.
    pub offset_ms: u64,
}

#[cfg(test)]
mod tests;
