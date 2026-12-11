//! Reading a capture back, including one that was cut short.

use std::collections::HashMap;

use bytes::Bytes;
use mcap::read::{ChunkFlattener, Options};
use mcap::records::Record;
use prost::Message as _;

use super::schema;
use super::{
    Capture, CaptureError, CaptureMetadata, CapturedAdcBlock, CapturedMarker, CapturedPayload, CapturedRawResponse,
    PROFILE, ReadLimits, TOPIC_ADC, TOPIC_ADC_SNAPSHOT, TOPIC_MARKER, TOPIC_PD, TOPIC_PD_STATUS, TOPIC_PD_TRACE,
    TOPIC_RAW,
};
use crate::adcqueue::{AdcQueueSampleRaw, SampleRate};
use crate::device_time::DeviceTime;
use crate::marker::{Marker, MarkerKind};
use crate::pd::{PdStatus, PdStatusRaw};
use zerocopy::byteorder::little_endian::{I16, U16, U32};

impl Capture {
    /// Read a capture from its bytes.
    ///
    /// A file without its summary, as left by a writer that never finished,
    /// is read up to its last complete chunk and marked
    /// [`truncated`](Self::truncated). Channels this version does not know
    /// are skipped. A file that expands past [`ReadLimits::DEFAULT`] is
    /// refused with [`CaptureError::TooLarge`].
    pub fn read(bytes: &[u8]) -> Result<Self, CaptureError> {
        Self::read_with_limits(bytes, ReadLimits::DEFAULT)
    }

    /// [`Self::read`] with other limits, as for files from strangers.
    pub fn read_with_limits(bytes: &[u8], limits: ReadLimits) -> Result<Self, CaptureError> {
        let records = ChunkFlattener::new_with_options(bytes, Options::IgnoreEndMagic.into())?;
        let mut budget = Budget {
            left: limits.max_rows,
            limit: limits.max_rows,
        };
        let mut capture = Self::default();
        let mut topics = HashMap::new();
        let mut metadata = None;
        let mut saw_header = false;
        let mut finished = false;

        for record in records {
            let record = match record {
                Ok(record) => record,
                // Without a header this is not an MCAP file at all.
                Err(error) if !saw_header => return Err(error.into()),
                Err(_) => break,
            };
            match record {
                Record::Header(header) => {
                    if header.profile != PROFILE {
                        return Err(CaptureError::NotACapture(format!(
                            "the MCAP profile is {:?}",
                            header.profile
                        )));
                    }
                    saw_header = true;
                }
                Record::Channel(channel) => {
                    topics.insert(channel.id, channel.topic);
                }
                Record::Metadata(record) if record.name == PROFILE => {
                    metadata = Some(CaptureMetadata::from_map(&record.metadata)?);
                }
                Record::Message { header, data } => {
                    let time_ms = header.log_time / 1_000_000;
                    let topic = topics.get(&header.channel_id).map(String::as_str);
                    capture.add_message(topic, time_ms, &data, &mut budget)?;
                }
                Record::DataEnd(_) => finished = true,
                _ => {}
            }
        }

        capture.metadata =
            metadata.ok_or_else(|| CaptureError::NotACapture("the file has no km003c metadata".into()))?;
        capture.truncated = !finished;
        Ok(capture)
    }

    fn add_message(
        &mut self,
        topic: Option<&str>,
        time_ms: u64,
        data: &[u8],
        budget: &mut Budget,
    ) -> Result<(), CaptureError> {
        let decode_error = |what| move |error: prost::DecodeError| CaptureError::corrupt(what, error);
        match topic {
            Some(TOPIC_PD) => {
                let message = schema::PdPacket::decode(data).map_err(decode_error("PD packet"))?;
                self.pd_packets.push(CapturedPayload {
                    time_ms,
                    payload: message.payload,
                });
            }
            Some(TOPIC_PD_STATUS) => {
                let message = schema::PdStatusBlock::decode(data).map_err(decode_error("PD status block"))?;
                self.pd_statuses.extend(decode_status_block(&message, budget)?);
            }
            Some(TOPIC_ADC) => {
                let message = schema::AdcQueueBlock::decode(data).map_err(decode_error("AdcQueue block"))?;
                self.adc_blocks.push(decode_adc_block(&message, budget)?);
            }
            Some(TOPIC_PD_TRACE) => {
                let message = schema::PdTrace::decode(data).map_err(decode_error("PD trace"))?;
                self.pd_traces.push(CapturedPayload {
                    time_ms,
                    payload: message.payload,
                });
            }
            Some(TOPIC_ADC_SNAPSHOT) => {
                let message = schema::AdcSnapshot::decode(data).map_err(decode_error("ADC snapshot"))?;
                self.adc_snapshots.push(CapturedPayload {
                    time_ms,
                    payload: message.payload,
                });
            }
            Some(TOPIC_RAW) => {
                let message = schema::RawResponse::decode(data).map_err(decode_error("raw response"))?;
                self.raw_responses.push(CapturedRawResponse {
                    time_ms,
                    frame: message.frame,
                    reason: (!message.reason.is_empty()).then_some(message.reason),
                });
            }
            Some(TOPIC_MARKER) => {
                let message = schema::Marker::decode(data).map_err(decode_error("marker"))?;
                self.markers.push(CapturedMarker {
                    time_ms,
                    marker: Marker {
                        kind: MarkerKind::from_name(&message.kind),
                        text: message.text,
                        unix_ms: message.unix_ms,
                    },
                });
            }
            // A channel from a newer writer.
            _ => {}
        }
        Ok(())
    }
}

/// The rows a reader may still decode.
struct Budget {
    left: usize,
    limit: usize,
}

impl Budget {
    /// Take `count` rows, before anything is allocated for them.
    fn take(&mut self, count: u32) -> Result<usize, CaptureError> {
        let count = usize::try_from(count)
            .ok()
            .filter(|&count| count <= self.left)
            .ok_or(CaptureError::TooLarge { limit: self.limit })?;
        self.left -= count;
        Ok(count)
    }
}

fn decode_status_block(block: &schema::PdStatusBlock, budget: &mut Budget) -> Result<Vec<PdStatus>, CaptureError> {
    let count = budget.take(block.count)?;
    let what = "PD status column";
    let times: Vec<u32> = decompress(&block.time_ms, count, what)?;
    let vbus: Vec<u16> = decompress(&block.vbus_mv, count, what)?;
    let ibus: Vec<i16> = decompress(&block.ibus_ma, count, what)?;
    let cc1: Vec<u16> = decompress(&block.cc1_mv, count, what)?;
    let cc2: Vec<u16> = decompress(&block.cc2_mv, count, what)?;
    Ok((0..count)
        .map(|index| {
            PdStatus::from(PdStatusRaw {
                timestamp_ms: U32::new(times[index]),
                vbus_mv: U16::new(vbus[index]),
                ibus_ma: I16::new(ibus[index]),
                cc1_mv: U16::new(cc1[index]),
                cc2_mv: U16::new(cc2[index]),
            })
        })
        .collect())
}

fn decode_adc_block(block: &schema::AdcQueueBlock, budget: &mut Budget) -> Result<CapturedAdcBlock, CaptureError> {
    let rate = u8::try_from(block.rate_index)
        .ok()
        .filter(|&index| index < 4)
        .map(SampleRate::from_index_bits)
        .ok_or_else(|| CaptureError::corrupt("AdcQueue block", format!("rate index {}", block.rate_index)))?;
    let count = budget.take(block.count)?;
    let what = "AdcQueue column";
    let times: Vec<u32> = decompress(&block.time_ms, count, what)?;
    let vbus: Vec<i32> = decompress(&block.vbus_uv, count, what)?;
    let ibus: Vec<i32> = decompress(&block.ibus_ua, count, what)?;
    let cc1: Vec<u16> = decompress(&block.cc1, count, what)?;
    let cc2: Vec<u16> = decompress(&block.cc2, count, what)?;
    let dp: Vec<u16> = decompress(&block.dp, count, what)?;
    let dm: Vec<u16> = decompress(&block.dm, count, what)?;
    let samples = (0..count)
        .map(|index| AdcQueueSampleRaw {
            timestamp: DeviceTime::from_millis(times[index]),
            vbus_uv: vbus[index],
            ibus_ua: ibus[index],
            cc1_raw: cc1[index],
            cc2_raw: cc2[index],
            vdp_raw: dp[index],
            vdm_raw: dm[index],
        })
        .collect();
    Ok(CapturedAdcBlock { rate, samples })
}

/// Decode a column of exactly `count` values, which the budget has allowed:
/// pco writes into a buffer of that size and never past it, so a column that
/// holds more values fails instead of growing.
fn decompress<T: pco::data_types::Number + Default>(
    column: &Bytes,
    count: usize,
    what: &'static str,
) -> Result<Vec<T>, CaptureError> {
    let mut values = vec![T::default(); count];
    let progress = pco::standalone::simple_decompress_into(column, &mut values)
        .map_err(|error| CaptureError::corrupt(what, error))?;
    if !progress.finished || progress.n_processed != count {
        return Err(CaptureError::corrupt(
            what,
            if progress.finished {
                format!("{} values for {count} rows", progress.n_processed)
            } else {
                format!("more values than its {count} rows")
            },
        ));
    }
    Ok(values)
}
