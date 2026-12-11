//! A PD log entry as a record of the `pd/1` table: what `km003c watch
//! --json` prints for a PD message and what exports write, with the same
//! fields under the same names.

use crate::pd_log::{format_hex, message_type_name};
use crate::pd_tracks::{LinkPlace, PdLinks, short_label};
use crate::usbpd::protocol_layer::message::header::{Header, MessageType};
use crate::usbpd::{DataRole, PowerRole};
use crate::{PdLinkEvent, PdLogEntry, PdLogKind, Timeline};

/// Version of the PD record layout.
pub const PD_RECORD_SCHEMA: &str = "pd/1";

/// One PD log entry with its place on the timeline and in its exchange.
///
/// Times: `device_time_ms` is the meter's own clock, `elapsed_us` the
/// timeline's, zero at the first measurement, as in the measurement table.
/// Fields that do not apply, such as the roles of a connection event, are
/// `None` and left out of JSON.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct PdRecord {
    /// The entry's number on the timeline, counting from its first entry
    /// ever, so it stays the same when older entries are trimmed.
    pub index: u64,
    pub elapsed_us: i64,
    pub device_time_ms: u32,
    /// `message`, `chunk`, `parse_error`, `connect`, `disconnect`,
    /// `hard_reset`, `cable_reset`, `transmit_retry`, `receive_error` or
    /// `unknown_status`.
    pub kind: &'static str,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub sop: Option<String>,
    /// `source` or `sink` on SOP; `cable` for a cable plug's answer, `port`
    /// for a port's message to the cable, `meter` for what the meter's own
    /// eMarker module sent.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub sender: Option<&'static str>,
    pub sent_by_meter: bool,
    /// The CC line of a connection event.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub cc: Option<String>,
    /// The message name as the USB PD specification spells it.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub message_type: Option<&'static str>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub message_id: Option<u8>,
    /// `source` or `sink`; on SOP only.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub power_role: Option<&'static str>,
    /// `ufp` or `dfp`; on SOP only.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub data_role: Option<&'static str>,
    /// A short label: the message name, the RDO of a Request, the command of
    /// a VDM.
    pub label: String,
    /// The decoded details, one line each.
    pub details: Vec<String>,
    /// The wire bytes, lowercase hex without spaces; empty for events.
    pub raw_hex: String,
    /// The exchange the message belongs to: a negotiation, or a query and
    /// its answer.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub exchange: Option<usize>,
    /// `first`, `middle`, `last`, `only` or `through`.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub exchange_place: Option<&'static str>,
    /// The `index` of the message this one answers.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub reply_to: Option<u64>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub reply_delay_ms: Option<u64>,
    /// The `index` of another message this one may answer instead of
    /// `reply_to`, when both were waiting for an answer and the message
    /// does not tell which: a Not_Supported after a Discover SVIDs REQ and
    /// a Request.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub reply_or: Option<u64>,
    /// What the exchange ended without, such as `no PS_RDY seen`.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub missing: Option<&'static str>,
    /// The measurement nearest the message, if one is within a second.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub vbus_uv: Option<i64>,
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub ibus_ua: Option<i64>,
}

/// How far the nearest measurement may be from a message to describe it.
const NEAREST_SAMPLE_MS: u64 = 1000;

impl PdRecord {
    /// The record of the PD entry at `position` in `timeline`, linked to its
    /// exchange through `links` when they are given.
    pub fn new(timeline: &Timeline, position: usize, links: Option<&PdLinks>) -> Option<Self> {
        let timed = timeline.pd_entries().get(position)?;
        let entry = &timed.value;
        let first = timeline.first_pd_number();
        let header = header(entry);
        let port = entry.sop.is_some_and(crate::Sop::is_port);
        let link = links.and_then(|links| links.link(position));
        let sample = timeline
            .sample_near(timed.time_ms)
            .filter(|sample| sample.time_ms.abs_diff(timed.time_ms) <= NEAREST_SAMPLE_MS);
        Some(Self {
            index: first + position as u64,
            elapsed_us: (timeline.seconds(timed.time_ms) * 1e6).round() as i64,
            device_time_ms: entry.timestamp.as_millis(),
            kind: kind(entry.kind),
            sop: entry.sop.map(|sop| sop.to_string()),
            sender: sender(entry, header.as_ref()),
            sent_by_meter: entry.sent_by_meter,
            cc: match entry.kind {
                PdLogKind::Connect { cc } | PdLogKind::Disconnect { cc } => Some(cc.to_string()),
                _ => None,
            },
            message_type: match entry.kind {
                PdLogKind::Message(message_type) => Some(message_type_name(message_type)),
                PdLogKind::Chunk(extended) => Some(message_type_name(MessageType::Extended(extended))),
                _ => None,
            },
            message_id: header.as_ref().map(Header::message_id),
            power_role: header
                .as_ref()
                .filter(|_| port)
                .map(|header| match header.port_power_role() {
                    PowerRole::Source => "source",
                    PowerRole::Sink => "sink",
                }),
            data_role: header
                .as_ref()
                .filter(|_| port)
                .map(|header| match header.port_data_role() {
                    DataRole::Ufp => "ufp",
                    DataRole::Dfp => "dfp",
                }),
            label: short_label(entry),
            details: entry.details.clone(),
            raw_hex: format_hex(&entry.raw).replace(' ', "").to_lowercase(),
            exchange: link.map(|link| link.exchange),
            exchange_place: link.map(|link| match link.place {
                LinkPlace::First => "first",
                LinkPlace::Middle => "middle",
                LinkPlace::Last => "last",
                LinkPlace::Only => "only",
                LinkPlace::Through => "through",
            }),
            reply_to: link.and_then(|link| link.reply_to).map(|(to, _)| first + to as u64),
            reply_delay_ms: link.and_then(|link| link.reply_to).map(|(_, ms)| ms),
            reply_or: link.and_then(|link| link.also).map(|other| first + other as u64),
            missing: link.and_then(|link| link.missing),
            vbus_uv: sample.map(|sample| sample.value.vbus_uv),
            ibus_ua: sample.map(|sample| sample.value.ibus_ua),
        })
    }

    /// Only what is final when the message arrives: while streaming, a
    /// later message can still join the exchange or bring what it missed,
    /// but what a message answers is known when it comes.
    #[must_use]
    pub fn live(mut self) -> Self {
        self.exchange = None;
        self.exchange_place = None;
        self.missing = None;
        self
    }
}

fn header(entry: &PdLogEntry) -> Option<Header> {
    match entry.kind {
        PdLogKind::Message(_) | PdLogKind::Chunk(_) | PdLogKind::ParseError => {
            entry.raw.get(..2).and_then(|bytes| Header::from_bytes(bytes).ok())
        }
        _ => None,
    }
}

const fn kind(kind: PdLogKind) -> &'static str {
    match kind {
        PdLogKind::Connect { .. } => "connect",
        PdLogKind::Disconnect { .. } => "disconnect",
        PdLogKind::Link(PdLinkEvent::HardReset) => "hard_reset",
        PdLogKind::Link(PdLinkEvent::CableReset) => "cable_reset",
        PdLogKind::Link(PdLinkEvent::TransmitRetry) => "transmit_retry",
        PdLogKind::Link(PdLinkEvent::ReceiveError(_)) => "receive_error",
        PdLogKind::UnknownStatus { .. } => "unknown_status",
        PdLogKind::Message(_) => "message",
        PdLogKind::Chunk(_) => "chunk",
        PdLogKind::ParseError => "parse_error",
    }
}

/// Who sent a message, as [`crate::pd_tracks::direction`] tells it.
fn sender(entry: &PdLogEntry, header: Option<&Header>) -> Option<&'static str> {
    let sop = entry.sop?;
    // Bit 8 is the port's power role on SOP, and on SOP'/SOP'' whether the
    // cable plug sent the message.
    let role_bit = header.map(|header| matches!(header.port_power_role(), PowerRole::Source));
    if sop.is_port() {
        return role_bit.map(|source| if source { "source" } else { "sink" });
    }
    match (entry.sent_by_meter, role_bit) {
        (true, _) => Some("meter"),
        (false, Some(true)) => Some("cable"),
        (false, Some(false)) => Some("port"),
        (false, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pd_tracks::EntryFilter;
    use crate::{DeviceTime, PdEvent, PdEventData, Sop, runtime::Instant};

    fn timeline() -> Timeline {
        let events = [
            (132, "a1612c9101082cd102002cc103002cb10400454106003c21dcc0"),
            (140, "8210dc700323"),
            (142, "a305"),
            (423, "a607"),
        ]
        .map(|(ms, wire)| PdEvent {
            timestamp: DeviceTime::from_millis(ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: Sop::Sop,
                wire_data: hex::decode(wire).unwrap().into(),
            },
        });
        let mut timeline = Timeline::default();
        timeline.push_pd_events(&events, Instant::now());
        timeline
    }

    #[test]
    fn a_negotiation_becomes_linked_records() {
        let timeline = timeline();
        let links = PdLinks::new(
            &timeline,
            EntryFilter {
                good_crc: false,
                diagnostics: false,
            },
        );
        let records: Vec<_> = (0..4)
            .map(|position| PdRecord::new(&timeline, position, Some(&links)).unwrap())
            .collect();

        let caps = &records[0];
        assert_eq!(caps.kind, "message");
        assert_eq!(caps.message_type, Some("Source_Capabilities"));
        assert_eq!(caps.sender, Some("source"));
        assert_eq!((caps.power_role, caps.data_role), (Some("source"), Some("dfp")));
        assert_eq!(caps.exchange_place, Some("first"));

        let request = &records[1];
        assert_eq!(request.sender, Some("sink"));
        assert_eq!(request.message_type, Some("Request"));
        assert_eq!((request.reply_to, request.reply_delay_ms), (Some(0), Some(8)));
        assert_eq!(request.raw_hex, "8210dc700323");

        let accept = &records[2];
        assert_eq!(accept.message_type, Some("Accept"));
        assert_eq!(accept.message_id, Some(2));
        assert_eq!((accept.reply_to, accept.reply_delay_ms), (Some(1), Some(2)));
        assert_eq!(records[3].exchange_place, Some("last"));
        assert_eq!(records[3].exchange, caps.exchange);

        // While streaming, only what a message answers is final.
        let live = records[2].clone().live();
        assert_eq!((live.exchange, live.exchange_place), (None, None));
        assert_eq!(live.reply_to, Some(1));
    }

    #[cfg(feature = "serde")]
    #[test]
    fn json_leaves_out_what_does_not_apply() {
        let timeline = timeline();
        let record = PdRecord::new(&timeline, 2, None).unwrap();
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["message_type"], "Accept");
        assert_eq!(json["index"], 2);
        assert!(json.get("cc").is_none());
        assert!(json.get("reply_to").is_none());
    }
}
