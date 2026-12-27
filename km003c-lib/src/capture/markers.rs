//! Changing the markers of a capture that is finished.

use std::collections::HashMap;
use std::io::Cursor;

use mcap::read::{ChunkFlattener, Options};
use mcap::records::{MessageHeader, Metadata, Record};
use prost::Message as _;

use super::writer::{MESSAGE_ENCODING, SCHEMA_ENCODING, SCHEMA_NAME, channel_metadata};
use super::{CaptureError, CaptureMetadata, CapturedMarker, PROFILE, TOPIC_MARKER, schema};

/// A capture's file with `markers` in place of its own, and everything else
/// the meter sent copied as it is, message by message: also what this
/// version does not know.
///
/// The markers may be in any order. A file cut short comes out complete,
/// with what [`Capture::read`](super::Capture::read) reads of it. Files older than markers get the
/// channel for them.
pub fn replace_markers(bytes: &[u8], markers: &[CapturedMarker]) -> Result<Vec<u8>, CaptureError> {
    let mut out: Option<mcap::Writer<Cursor<Vec<u8>>>> = None;
    let mut schemas = HashMap::new();
    let mut channels = HashMap::new();
    let mut marker_channel = None;
    let missing = |what: &str| CaptureError::NotACapture(format!("a message has no {what}"));
    for record in ChunkFlattener::new_with_options(bytes, Options::IgnoreEndMagic.into())? {
        let record = match record {
            Ok(record) => record,
            Err(error) if out.is_none() => return Err(error.into()),
            // Cut short here.
            Err(_) => break,
        };
        if let Record::Header(header) = record {
            if header.profile != PROFILE {
                return Err(CaptureError::NotACapture(format!(
                    "the MCAP profile is {:?}",
                    header.profile
                )));
            }
            let options = mcap::WriteOptions::new()
                .profile(header.profile)
                .library(header.library)
                .compression(None)
                .chunk_size(None);
            out = Some(options.create(Cursor::new(Vec::with_capacity(bytes.len())))?);
            continue;
        }
        let Some(out) = out.as_mut() else { continue };
        match record {
            Record::Schema { header, data } => {
                let id = out.add_schema(&header.name, &header.encoding, &data)?;
                schemas.insert(header.id, id);
            }
            Record::Channel(channel) => {
                // A channel without a schema says so with zero.
                let schema = match channel.schema_id {
                    0 => 0,
                    id => *schemas.get(&id).ok_or_else(|| missing("schema"))?,
                };
                let id = out.add_channel(schema, &channel.topic, &channel.message_encoding, &channel.metadata)?;
                if channel.topic == TOPIC_MARKER {
                    marker_channel = Some(id);
                }
                channels.insert(channel.id, id);
            }
            Record::Metadata(metadata) => out.write_metadata(&metadata)?,
            Record::Message { header, data } => {
                let id = *channels.get(&header.channel_id).ok_or_else(|| missing("channel"))?;
                if Some(id) != marker_channel {
                    out.write_to_known_channel(
                        &MessageHeader {
                            channel_id: id,
                            ..header
                        },
                        &data,
                    )?;
                }
            }
            // The indexes after it are written anew.
            Record::DataEnd(_) => break,
            _ => {}
        }
    }
    let mut out = out.ok_or_else(|| CaptureError::NotACapture("the file is empty".into()))?;
    out.flush()?;

    let mut markers: Vec<_> = markers.iter().collect();
    markers.sort_by_key(|marker| marker.time_ms);
    let channel = match marker_channel {
        Some(id) => id,
        None if markers.is_empty() => 0,
        None => {
            let schema = out.add_schema(SCHEMA_NAME, SCHEMA_ENCODING, schema::PROTO.as_bytes())?;
            out.add_channel(schema, TOPIC_MARKER, MESSAGE_ENCODING, &channel_metadata("Marker"))?
        }
    };
    for (sequence, captured) in (0..).zip(markers) {
        let time = captured.time_ms.saturating_mul(1_000_000);
        out.write_to_known_channel(
            &MessageHeader {
                channel_id: channel,
                sequence,
                log_time: time,
                publish_time: time,
            },
            &schema::Marker::from(&captured.marker).encode_to_vec(),
        )?;
    }
    out.finish()?;
    Ok(out.into_inner().into_inner())
}

impl CaptureMetadata {
    /// The metadata of a capture, read from the start of its file: a few
    /// kilobytes are enough, as for listing files. `None` when `start` is
    /// not a capture's or ends before them.
    pub fn read_start(start: &[u8]) -> Option<Self> {
        let records = ChunkFlattener::new_with_options(start, Options::IgnoreEndMagic.into()).ok()?;
        for record in records {
            match record.ok()? {
                Record::Metadata(Metadata { name, metadata }) if name == PROFILE => {
                    return Self::from_map(&metadata).ok();
                }
                _ => {}
            }
        }
        None
    }
}
