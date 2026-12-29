//! Writing a capture as responses arrive.

use std::collections::BTreeMap;
use std::io::{Seek, Write};

use bytes::Bytes;
use mcap::records::{MessageHeader, Metadata};
use zerocopy::FromBytes;

use super::schema::{self, PROTO};
use super::{
    Capture, CaptureError, CaptureMetadata, ClockExtender, PROFILE, TOPIC_ADC, TOPIC_ADC_SNAPSHOT, TOPIC_BATTERY,
    TOPIC_BATTERY_SOURCE, TOPIC_MARKER, TOPIC_PD, TOPIC_PD_STATUS, TOPIC_PD_TRACE, TOPIC_RAW,
};
use crate::adcqueue::{AdcQueueRawData, AdcQueueSampleRaw, SampleRate};
use crate::battery::{BatteryReading, BatterySource};
use crate::constants::PD_STATUS_SIZE;
use crate::device_time::DeviceTime;
use crate::marker::Marker;
use crate::packet::{Attribute, RawPacket};
use crate::pd::PdStatusRaw;

/// A status or AdcQueue block ends at this many values or this much meter
/// time.
const BLOCK_SAMPLES: usize = 10_000;
const BLOCK_MS: u32 = 10_000;
pub(super) const MESSAGE_ENCODING: &str = "protobuf";
pub(super) const SCHEMA_ENCODING: &str = "km003c-proto3";
pub(super) const SCHEMA_NAME: &str = "km003c.capture.v1";

/// The metadata of the channel that carries `message`.
pub(super) fn channel_metadata(message: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("message".to_string(), format!("{SCHEMA_NAME}.{message}"))])
}

#[derive(Debug, Clone, Copy)]
struct Channel {
    id: u16,
    sequence: u32,
}

/// Writes a capture: hand it every response with [`record`](Self::record),
/// then [`finish`](Self::finish) it. Dropping it unfinished writes the
/// summary but loses the status blocks and samples of the open block.
pub struct CaptureWriter<W: Write + Seek> {
    mcap: mcap::Writer<W>,
    pd: Channel,
    pd_status: Channel,
    adc: Channel,
    pd_trace: Channel,
    adc_snapshot: Channel,
    raw: Channel,
    marker: Channel,
    /// Few captures have these: they get their channels when they are
    /// first written.
    schema: u16,
    battery: Option<Channel>,
    battery_source: Option<Channel>,
    clock: ClockExtender,
    /// The latest meter time of a status block or sample, extended.
    latest_ms: u64,
    keep_raw: bool,
    adc_rate: Option<SampleRate>,
    adc_samples: Vec<AdcQueueSampleRaw>,
    statuses: Vec<PdStatusRaw>,
}

impl<W: Write + Seek> CaptureWriter<W> {
    /// Start a capture in `writer`. With `keep_raw` every response is also
    /// stored whole; otherwise only those that do not parse are.
    pub fn new(writer: W, metadata: &CaptureMetadata, keep_raw: bool) -> Result<Self, CaptureError> {
        let mut mcap = mcap::WriteOptions::new()
            .profile(PROFILE)
            .library(concat!("km003c-lib ", env!("CARGO_PKG_VERSION")))
            .compression(None)
            // Chunks end with each block instead of by size.
            .chunk_size(None)
            .create(writer)?;
        // One schema holds every message type, so the text is stored once;
        // each channel names its message.
        let schema = mcap.add_schema(SCHEMA_NAME, SCHEMA_ENCODING, PROTO.as_bytes())?;
        let mut channel = |name: &str, topic: &str| -> Result<Channel, CaptureError> {
            let id = mcap.add_channel(schema, topic, MESSAGE_ENCODING, &channel_metadata(name))?;
            Ok(Channel { id, sequence: 0 })
        };
        let pd = channel("PdPacket", TOPIC_PD)?;
        let pd_status = channel("PdStatusBlock", TOPIC_PD_STATUS)?;
        let adc = channel("AdcQueueBlock", TOPIC_ADC)?;
        let pd_trace = channel("PdTrace", TOPIC_PD_TRACE)?;
        let adc_snapshot = channel("AdcSnapshot", TOPIC_ADC_SNAPSHOT)?;
        let raw = channel("RawResponse", TOPIC_RAW)?;
        let marker = channel("Marker", TOPIC_MARKER)?;
        mcap.write_metadata(&Metadata {
            name: PROFILE.to_string(),
            metadata: metadata.to_map(),
        })?;
        Ok(Self {
            mcap,
            pd,
            pd_status,
            adc,
            pd_trace,
            adc_snapshot,
            raw,
            marker,
            schema,
            battery: None,
            battery_source: None,
            clock: ClockExtender::default(),
            latest_ms: 0,
            keep_raw,
            adc_rate: None,
            adc_samples: Vec::new(),
            statuses: Vec::new(),
        })
    }

    /// Store one response frame, as the meter sent it, recorded with
    /// AdcQueue at `rate`. A frame or payload that does not parse is kept
    /// whole with the reason, and the capture goes on.
    pub fn record(&mut self, frame: &Bytes, rate: SampleRate) -> Result<(), CaptureError> {
        let packet = match RawPacket::try_from(frame.clone()) {
            Ok(packet) => packet,
            Err(error) => return self.write_raw(frame, &error.to_string()),
        };
        let mut problems = Vec::new();
        if let RawPacket::Data { logical_packets, .. } = packet {
            for logical in logical_packets {
                if let Some(problem) = self.record_payload(logical.attribute, logical.payload, rate)? {
                    problems.push(problem);
                }
            }
        }
        if !problems.is_empty() {
            self.write_raw(frame, &problems.join("; "))
        } else if self.keep_raw {
            self.write_raw(frame, "")
        } else {
            Ok(())
        }
    }

    /// Add a marker at the meter's latest time, and write it out at once
    /// with the open block, so that a recording cut short keeps it. Returns
    /// the time it was logged at.
    pub fn mark(&mut self, marker: &Marker) -> Result<u64, CaptureError> {
        let time_ms = self.latest_ms;
        self.mark_at(time_ms, marker)?;
        Ok(time_ms)
    }

    /// The meter's latest time, as [`Self::mark`] would place a marker.
    pub const fn latest_ms(&self) -> u64 {
        self.latest_ms
    }

    /// Add a marker at an earlier [`Self::latest_ms`], as when what happened
    /// is named after the moment.
    pub fn mark_at(&mut self, time_ms: u64, marker: &Marker) -> Result<(), CaptureError> {
        // The blocks first, so that a marker never comes before the data
        // it follows in the file.
        self.flush_blocks()?;
        self.write_marker(time_ms, marker)?;
        self.mcap.flush()?;
        Ok(())
    }

    /// The meter is back after being away for `away`, as when it was
    /// unplugged or stopped answering: write out what came before, and if
    /// its clock started over meanwhile, go on from where it would have
    /// been, so the capture's times keep increasing and a reader can tell
    /// the restart ([`Capture::clock_restarts`]).
    pub fn reconnected(&mut self, away: std::time::Duration) -> Result<(), CaptureError> {
        self.flush_blocks()?;
        self.clock
            .expect_restart(u64::try_from(away.as_millis()).unwrap_or(u64::MAX));
        Ok(())
    }

    /// Store whose battery the readings to come are of.
    pub fn battery_source(&mut self, source: &BatterySource) -> Result<(), CaptureError> {
        self.write(
            Kind::BatterySource,
            self.latest_ms,
            &schema::BatterySource::from(source),
        )
    }

    /// Store a reading of the battery being charged at the meter's latest
    /// time, and return that.
    pub fn battery(&mut self, reading: &BatteryReading) -> Result<u64, CaptureError> {
        let time_ms = self.latest_ms;
        self.write_battery(time_ms, reading)?;
        Ok(time_ms)
    }

    fn write_battery(&mut self, time_ms: u64, reading: &BatteryReading) -> Result<(), CaptureError> {
        self.write(Kind::Battery, time_ms, &schema::BatteryReading::from(reading))
    }

    /// The channel for a kind of message only some captures have.
    fn late_channel(&mut self, name: &str, topic: &str) -> Result<Channel, CaptureError> {
        let id = self
            .mcap
            .add_channel(self.schema, topic, MESSAGE_ENCODING, &channel_metadata(name))?;
        Ok(Channel { id, sequence: 0 })
    }

    fn write_marker(&mut self, time_ms: u64, marker: &Marker) -> Result<(), CaptureError> {
        self.write(Kind::Marker, time_ms, &schema::Marker::from(marker))
    }

    /// Write the contents of `capture` (not its metadata), as when saving a
    /// slice of one.
    pub fn write_capture(&mut self, capture: &Capture) -> Result<(), CaptureError> {
        for status in &capture.pd_statuses {
            self.push_status(PdStatusRaw::from(*status))?;
        }
        for packet in &capture.pd_packets {
            let payload = packet.payload.clone();
            self.write(Kind::Pd, packet.time_ms, &schema::PdPacket { payload })?;
        }
        for block in &capture.adc_blocks {
            self.push_adc(block.samples.clone(), block.rate)?;
        }
        for trace in &capture.pd_traces {
            let payload = trace.payload.clone();
            self.write(Kind::PdTrace, trace.time_ms, &schema::PdTrace { payload })?;
        }
        for snapshot in &capture.adc_snapshots {
            let payload = snapshot.payload.clone();
            self.write(Kind::AdcSnapshot, snapshot.time_ms, &schema::AdcSnapshot { payload })?;
        }
        for raw in &capture.raw_responses {
            let message = schema::RawResponse {
                frame: raw.frame.clone(),
                reason: raw.reason.clone().unwrap_or_default(),
            };
            self.write(Kind::Raw, raw.time_ms, &message)?;
        }
        if let Some(source) = &capture.battery_source {
            self.battery_source(source)?;
        }
        for battery in &capture.battery {
            self.write_battery(battery.time_ms, &battery.reading)?;
        }
        for marker in &capture.markers {
            self.write_marker(marker.time_ms, &marker.marker)?;
        }
        Ok(())
    }

    /// Store one payload; `Ok(Some(reason))` when it could not be stored.
    fn record_payload(
        &mut self,
        attribute: Attribute,
        payload: Bytes,
        rate: SampleRate,
    ) -> Result<Option<String>, CaptureError> {
        match attribute {
            Attribute::PdPacket => {
                let Some(status) = payload
                    .get(..PD_STATUS_SIZE)
                    .and_then(|block| PdStatusRaw::read_from_bytes(block).ok())
                else {
                    return Ok(Some("PdPacket payload is shorter than its status block".into()));
                };
                let time_ms = self.clock.extend(DeviceTime::from_millis(status.timestamp_ms.get()));
                self.push_status(status)?;
                if payload.len() > PD_STATUS_SIZE {
                    self.write(Kind::Pd, time_ms, &schema::PdPacket { payload })?;
                }
            }
            Attribute::AdcQueue => match AdcQueueRawData::from_bytes(&payload) {
                Ok(samples) => self.push_adc(samples.samples, rate)?,
                Err(error) => return Ok(Some(error.to_string())),
            },
            // A read that found both queues empty says nothing.
            Attribute::PdTrace if payload[..] == [0, 0] => {}
            Attribute::PdTrace => self.write(Kind::PdTrace, self.clock.current(), &schema::PdTrace { payload })?,
            Attribute::Adc => self.write(
                Kind::AdcSnapshot,
                self.clock.current(),
                &schema::AdcSnapshot { payload },
            )?,
            other => return Ok(Some(format!("{other:?} is not recorded"))),
        }
        Ok(None)
    }

    /// Follow the meter's clock to its latest time.
    fn follow(&mut self, time: DeviceTime) {
        let time_ms = self.clock.extend(time);
        self.latest_ms = self.latest_ms.max(time_ms);
    }

    fn push_status(&mut self, status: PdStatusRaw) -> Result<(), CaptureError> {
        let time = DeviceTime::from_millis(status.timestamp_ms.get());
        self.follow(time);
        let first = self
            .statuses
            .first()
            .map(|first| DeviceTime::from_millis(first.timestamp_ms.get()));
        if block_full(self.statuses.len(), first, time) {
            self.flush_blocks()?;
        }
        self.statuses.push(status);
        Ok(())
    }

    fn push_adc(&mut self, samples: Vec<AdcQueueSampleRaw>, rate: SampleRate) -> Result<(), CaptureError> {
        if self.adc_rate.is_some_and(|current| current != rate) {
            self.flush_blocks()?;
        }
        self.adc_rate = Some(rate);
        for sample in samples {
            self.follow(sample.timestamp);
            let first = self.adc_samples.first().map(|first| first.timestamp);
            if block_full(self.adc_samples.len(), first, sample.timestamp) {
                self.flush_blocks()?;
            }
            self.adc_samples.push(sample);
        }
        Ok(())
    }

    /// Write the buffered status blocks and samples and end the chunk.
    fn flush_blocks(&mut self) -> Result<(), CaptureError> {
        self.write_status_block()?;
        self.write_adc_block()?;
        // A chunk per block: a capture cut short keeps everything before it.
        self.mcap.flush()?;
        Ok(())
    }

    fn write_status_block(&mut self) -> Result<(), CaptureError> {
        let Some(first) = self.statuses.first() else {
            return Ok(());
        };
        let time_ms = self.clock.extend(DeviceTime::from_millis(first.timestamp_ms.get()));
        let statuses = std::mem::take(&mut self.statuses);
        let block = schema::PdStatusBlock {
            count: u32::try_from(statuses.len()).expect("a block holds at most BLOCK_SAMPLES"),
            time_ms: compress(&statuses.iter().map(|s| s.timestamp_ms.get()).collect::<Vec<_>>())?,
            vbus_mv: compress(&statuses.iter().map(|s| s.vbus_mv.get()).collect::<Vec<_>>())?,
            ibus_ma: compress(&statuses.iter().map(|s| s.ibus_ma.get()).collect::<Vec<_>>())?,
            cc1_mv: compress(&statuses.iter().map(|s| s.cc1_mv.get()).collect::<Vec<_>>())?,
            cc2_mv: compress(&statuses.iter().map(|s| s.cc2_mv.get()).collect::<Vec<_>>())?,
        };
        self.write(Kind::PdStatus, time_ms, &block)
    }

    fn write_adc_block(&mut self) -> Result<(), CaptureError> {
        let (Some(rate), Some(first)) = (self.adc_rate, self.adc_samples.first()) else {
            return Ok(());
        };
        let time_ms = self.clock.extend(first.timestamp);
        let samples = std::mem::take(&mut self.adc_samples);
        let block = schema::AdcQueueBlock {
            rate_index: u32::from(rate.index()),
            count: u32::try_from(samples.len()).expect("a block holds at most BLOCK_SAMPLES"),
            time_ms: compress(&samples.iter().map(|s| s.timestamp.as_millis()).collect::<Vec<_>>())?,
            vbus_uv: compress(&samples.iter().map(|s| s.vbus_uv).collect::<Vec<_>>())?,
            ibus_ua: compress(&samples.iter().map(|s| s.ibus_ua).collect::<Vec<_>>())?,
            cc1: compress(&samples.iter().map(|s| s.cc1_raw).collect::<Vec<_>>())?,
            cc2: compress(&samples.iter().map(|s| s.cc2_raw).collect::<Vec<_>>())?,
            dp: compress(&samples.iter().map(|s| s.vdp_raw).collect::<Vec<_>>())?,
            dm: compress(&samples.iter().map(|s| s.vdm_raw).collect::<Vec<_>>())?,
        };
        self.write(Kind::Adc, time_ms, &block)
    }

    fn write_raw(&mut self, frame: &Bytes, reason: &str) -> Result<(), CaptureError> {
        let message = schema::RawResponse {
            frame: frame.clone(),
            reason: reason.to_string(),
        };
        self.write(Kind::Raw, self.clock.current(), &message)
    }

    fn write(&mut self, kind: Kind, time_ms: u64, message: &impl prost::Message) -> Result<(), CaptureError> {
        match kind {
            Kind::Battery if self.battery.is_none() => {
                self.battery = Some(self.late_channel("BatteryReading", TOPIC_BATTERY)?);
            }
            Kind::BatterySource if self.battery_source.is_none() => {
                self.battery_source = Some(self.late_channel("BatterySource", TOPIC_BATTERY_SOURCE)?);
            }
            _ => {}
        }
        let channel = match kind {
            Kind::Pd => &mut self.pd,
            Kind::PdStatus => &mut self.pd_status,
            Kind::Adc => &mut self.adc,
            Kind::PdTrace => &mut self.pd_trace,
            Kind::AdcSnapshot => &mut self.adc_snapshot,
            Kind::Raw => &mut self.raw,
            Kind::Marker => &mut self.marker,
            Kind::Battery => self.battery.as_mut().expect("added above"),
            Kind::BatterySource => self.battery_source.as_mut().expect("added above"),
        };
        let header = MessageHeader {
            channel_id: channel.id,
            sequence: channel.sequence,
            log_time: time_ms.saturating_mul(1_000_000),
            publish_time: time_ms.saturating_mul(1_000_000),
        };
        channel.sequence = channel.sequence.wrapping_add(1);
        self.mcap.write_to_known_channel(&header, &message.encode_to_vec())?;
        Ok(())
    }

    /// Write the remaining samples and the file's summary, and return the
    /// writer.
    pub fn finish(mut self) -> Result<W, CaptureError> {
        self.flush_blocks()?;
        self.mcap.finish()?;
        Ok(self.mcap.into_inner())
    }
}

#[derive(Debug, Clone, Copy)]
enum Kind {
    Pd,
    PdStatus,
    Adc,
    PdTrace,
    AdcSnapshot,
    Raw,
    Marker,
    Battery,
    BatterySource,
}

/// Whether a block holding `len` values starting at `first` must end before
/// a value at `time`.
fn block_full(len: usize, first: Option<DeviceTime>, time: DeviceTime) -> bool {
    let span = first.and_then(|first| time.since(first)).unwrap_or(0);
    len >= BLOCK_SAMPLES || span >= BLOCK_MS
}

fn compress<T: pco::data_types::Number>(values: &[T]) -> Result<Bytes, CaptureError> {
    pco::standalone::simple_compress(values, &pco::ChunkConfig::default())
        .map(Bytes::from)
        .map_err(|error| CaptureError::corrupt("AdcQueue column", error))
}

#[cfg(test)]
impl<W: Write + Seek> CaptureWriter<W> {
    /// Write an AdcQueue block as given, for files no meter would produce.
    pub(super) fn write_adc_message(&mut self, block: &schema::AdcQueueBlock) -> Result<(), CaptureError> {
        self.write(Kind::Adc, 0, block)
    }
}

#[cfg(test)]
impl CaptureWriter<std::io::Cursor<Vec<u8>>> {
    /// The bytes written so far, as a program that stopped would leave them.
    pub(super) fn into_partial(self) -> Vec<u8> {
        self.mcap.into_inner().into_inner()
    }
}
