//! Human-readable log entries for a stream of KM003C USB PD events.
//!
//! [`PdLogger`] runs events through the stateful [`PdSessionDecoder`] and
//! describes each result for display: a category for colour coding, the
//! message name as the USB PD specification spells it, the header fields, and
//! detail lines for capabilities and requests. Front ends lay the fields out
//! as they see fit; [`PdLogEntry::summary`] joins them into one line.

mod extended;
mod format;
mod infer;
mod request;

use bytes::Bytes;
use usbpd::protocol_layer::message::Payload;
use usbpd::protocol_layer::message::data::{Data, vendor_defined::VdmHeader};
use usbpd::protocol_layer::message::extended::Extended;
use usbpd::protocol_layer::message::header::{ControlMessageType, ExtendedMessageType, MessageType};

pub use extended::{
    describe_extended, describe_get_manufacturer_info, describe_manufacturer_info, describe_pps_status,
    describe_revision, describe_source_capabilities_extended, describe_status,
};
pub(crate) use format::set_flags;
pub use format::{format_header, format_hex, format_pdo, message_type_name};
pub use infer::RequestCapabilities;
pub use request::{Inferred, PdRequest, RdoKind, RdoReading};

use crate::DeviceTime;
use crate::pd::{CcLine, PdEvent, PdEventData, PdLinkEvent, Sop};
use crate::pd_decode::{
    DecodedPdEvent, DecodedPdMessage, PdChunkState, PdChunkStatus, PdDecodeFailure, PdSessionDecoder,
};
use format::format_capabilities;
use usbpd::protocol_layer::message::data::source_capabilities::SourceCapabilities;

/// Kind of a log entry, for colour coding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdLogCategory {
    Connect,
    Disconnect,
    /// A Hard Reset or Cable Reset signal.
    Reset,
    SourceCaps,
    Request,
    Control,
    Extended,
    Error,
    Diagnostic,
}

/// What a log entry records, for code that acts on entries rather than
/// showing them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdLogKind {
    Connect {
        cc: CcLine,
    },
    Disconnect {
        cc: CcLine,
    },
    Link(PdLinkEvent),
    UnknownStatus {
        code: u8,
    },
    /// A decoded wire message of this type.
    Message(MessageType),
    /// Progress of a chunked extended message.
    Chunk(ExtendedMessageType),
    /// A wire message that failed to decode.
    ParseError,
}

/// One PD event described for display.
#[derive(Debug, Clone, PartialEq)]
pub struct PdLogEntry {
    /// Device time of the event.
    pub timestamp: DeviceTime,
    pub kind: PdLogKind,
    pub category: PdLogCategory,
    /// Recipient of a wire message; `None` for connection and link events.
    pub sop: Option<Sop>,
    /// The meter transmitted this message or reset itself rather than
    /// receiving it, as in eMarker mode, where it queries the cable.
    pub sent_by_meter: bool,
    /// What happened, such as `Source_Capabilities` or `Connect`.
    pub title: String,
    /// Decoded VDM header for matching requests to responses.
    pub vdm: Option<VdmHeader>,
    /// Concise identity for graph annotations.
    pub identity_label: Option<String>,
    /// Header fields of a decoded message: ID and power/data roles.
    pub header: Option<String>,
    /// Detail lines, such as one per PDO or the decoded RDO.
    pub details: Vec<String>,
    /// The bytes behind the entry: a wire message as captured, or the record
    /// of an unknown status event. Empty for connection and link events.
    pub raw: Bytes,
}

impl PdLogEntry {
    /// The entry as a single line: `[12.345s] SOP: Accept (ID=3, Source/Dfp)`,
    /// with `SOP' (sent by meter)` for a message the meter transmitted.
    pub fn summary(&self) -> String {
        let time = format!("[{:.3}s]", self.timestamp.as_seconds());
        let origin = if self.sent_by_meter { " (sent by meter)" } else { "" };
        match (self.sop, &self.header) {
            (None, _) => format!("{time} ** {} **{origin}", self.title.to_uppercase()),
            (Some(sop), None) => format!("{time} {sop}{origin}: {}", self.title),
            (Some(sop), Some(header)) => format!("{time} {sop}{origin}: {} ({header})", self.title),
        }
    }

    /// Whether this is a GoodCRC acknowledgement, which follows nearly every
    /// message and is usually hidden.
    pub fn is_good_crc(&self) -> bool {
        self.kind == PdLogKind::Message(MessageType::Control(ControlMessageType::GoodCRC))
    }

    fn new(timestamp: DeviceTime, kind: PdLogKind, category: PdLogCategory, title: impl Into<String>) -> Self {
        Self {
            timestamp,
            kind,
            category,
            sop: None,
            sent_by_meter: false,
            title: title.into(),
            header: None,
            vdm: None,
            identity_label: None,
            details: Vec::new(),
            raw: Bytes::new(),
        }
    }
}

/// Describes KM003C PD events, keeping the decoding state across them.
#[derive(Debug, Clone, Default)]
pub struct PdLogger {
    decoder: PdSessionDecoder,
    /// The latest SPR capabilities seen, kept across resets and
    /// reconnections to read a Request that comes without them.
    remembered: Option<SourceCapabilities>,
}

impl PdLogger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget the connection state, as a new connection does.
    pub fn reset(&mut self) {
        self.decoder.reset();
    }

    /// Most recently observed SPR source capabilities.
    pub fn source_capabilities(&self) -> Option<&SourceCapabilities> {
        self.decoder.source_capabilities()
    }

    pub fn log_event(&mut self, event: &PdEvent) -> PdLogEntry {
        self.decode_and_log(event).1
    }

    /// Decode `event` and describe it, keeping the decoded form for code that
    /// acts on the messages, such as [`PdContract`](crate::PdContract).
    pub fn decode_and_log(&mut self, event: &PdEvent) -> (DecodedPdEvent, PdLogEntry) {
        let decoded = self.decoder.decode_event(event);
        let mut entry = self.describe(&decoded);
        if let Some(capabilities) = self.decoder.source_capabilities() {
            self.remembered = Some(capabilities.clone());
        }
        entry.raw = match &event.data {
            PdEventData::PdMessage { wire_data, .. } => wire_data.clone(),
            PdEventData::UnknownStatus { raw, .. } => raw.clone(),
            PdEventData::Connect { .. } | PdEventData::Disconnect { .. } | PdEventData::Link(_) => Bytes::new(),
        };
        (decoded, entry)
    }

    fn describe(&self, decoded: &DecodedPdEvent) -> PdLogEntry {
        match decoded {
            &DecodedPdEvent::Connect { timestamp, cc } => connection_entry(timestamp, true, cc),
            &DecodedPdEvent::Disconnect { timestamp, cc } => connection_entry(timestamp, false, cc),
            &DecodedPdEvent::Link {
                timestamp,
                sent_by_meter,
                event,
            } => link_entry(timestamp, sent_by_meter, event),
            DecodedPdEvent::UnknownStatus { timestamp, code, raw } => PdLogEntry {
                details: vec![
                    format!("Flags: {:02X}", raw.first().copied().unwrap_or(0)),
                    format!("Raw: {}", format_hex(raw)),
                ],
                ..PdLogEntry::new(
                    *timestamp,
                    PdLogKind::UnknownStatus { code: *code },
                    PdLogCategory::Diagnostic,
                    format!("Unknown status record 0x{code:02X}"),
                )
            },
            DecodedPdEvent::Message(message) => self.message_entry(message),
            &DecodedPdEvent::Chunk(status) => chunk_entry(status),
            DecodedPdEvent::Error(failure) => failure_entry(failure),
        }
    }

    fn message_entry(&self, decoded: &DecodedPdMessage) -> PdLogEntry {
        let message = &decoded.message;
        let mut vdm = None;
        let mut identity_label = None;
        let (category, details) = match &message.payload {
            Some(Payload::Data(Data::SourceCapabilities(capabilities))) => (
                PdLogCategory::SourceCaps,
                format_capabilities(capabilities.pdos(), "SPR Source Capabilities"),
            ),
            Some(Payload::Data(Data::Request(request))) => {
                let offered = self.source_capabilities().map_or(&[][..], SourceCapabilities::pdos);
                let mut request = PdRequest::new(*request, offered);
                // Without capabilities on this connection, those seen
                // before it, if they have the PDO.
                if decoded.sop.is_port()
                    && request.readings().is_some()
                    && let Some(earlier) = self
                        .remembered
                        .as_ref()
                        .and_then(|remembered| PdRequest::inferred(request.rdo(), remembered.pdos(), Inferred::Earlier))
                {
                    request = earlier;
                }
                (PdLogCategory::Request, request_details(&request))
            }
            Some(Payload::Data(Data::EprMode(mode))) => (PdLogCategory::Extended, vec![format!("EPR Mode: {mode:?}")]),
            Some(Payload::Data(Data::VendorDefined((header, vdos)))) => {
                vdm = Some(*header);
                let description = crate::pd_vdm::vdm_description(
                    decoded.sop,
                    crate::pd_vdm::message_revision(message),
                    *header,
                    vdos,
                );
                identity_label = description.1;
                (PdLogCategory::Control, description.0)
            }
            Some(Payload::Data(Data::Revision(revision))) => {
                (PdLogCategory::Control, vec![describe_revision(revision)])
            }
            Some(Payload::Data(Data::Unknown)) => (PdLogCategory::Control, vec!["Unknown Data Message".to_string()]),
            Some(Payload::Data(data)) => (PdLogCategory::Control, vec![format!("Data: {data:?}")]),
            Some(Payload::Extended(Extended::EprSourceCapabilities(pdos))) => (
                PdLogCategory::Extended,
                format_capabilities(pdos.as_slice(), "EPR Source Capabilities"),
            ),
            Some(Payload::Extended(Extended::ExtendedControl(control))) => (
                PdLogCategory::Extended,
                vec![match control.try_message_type() {
                    Ok(message_type) => format!("Extended Control: {message_type:?} (data=0x{:02X})", control.data()),
                    Err(_) => format!(
                        "Extended Control: reserved type 0x{:02X} (data=0x{:02X})",
                        control.0 & 0xFF,
                        control.data()
                    ),
                }],
            ),
            Some(Payload::Extended(extended)) => (
                PdLogCategory::Extended,
                describe_extended(decoded.sop, extended).unwrap_or_else(|| vec![format!("Extended: {extended:?}")]),
            ),
            None => (PdLogCategory::Control, Vec::new()),
        };

        let message_type = message.header.message_type();
        PdLogEntry {
            sop: Some(decoded.sop),
            sent_by_meter: decoded.sent_by_meter,
            vdm,
            identity_label,
            header: Some(format_header(decoded.sop, &message.header)),
            details,
            ..PdLogEntry::new(
                decoded.timestamp,
                PdLogKind::Message(message_type),
                category,
                message_type_name(message_type),
            )
        }
    }
}

/// The detail lines of a Request: the RDO, and for a PDO of unknown type
/// what it would ask of each type.
pub fn request_details(request: &PdRequest) -> Vec<String> {
    let mut details = vec![format!("RDO: {request}")];
    if let Some(readings) = request.readings() {
        details.push(format!("Unknown PDO type, read {}", RdoReading::text(&readings)));
    }
    details
}

fn connection_entry(timestamp: DeviceTime, connected: bool, cc: CcLine) -> PdLogEntry {
    let (kind, category, title) = if connected {
        (PdLogKind::Connect { cc }, PdLogCategory::Connect, "Connect")
    } else {
        (PdLogKind::Disconnect { cc }, PdLogCategory::Disconnect, "Disconnect")
    };
    PdLogEntry {
        details: vec![format!("{cc} active")],
        ..PdLogEntry::new(timestamp, kind, category, title)
    }
}

fn link_entry(timestamp: DeviceTime, sent_by_meter: bool, event: PdLinkEvent) -> PdLogEntry {
    let (category, detail) = match event {
        PdLinkEvent::HardReset | PdLinkEvent::CableReset => (
            PdLogCategory::Reset,
            if sent_by_meter {
                "Sent by the meter"
            } else {
                "Received from the bus"
            },
        ),
        PdLinkEvent::TransmitRetry => (
            PdLogCategory::Error,
            "The meter got no GoodCRC for its message and sends it again",
        ),
        PdLinkEvent::ReceiveError(_) => (PdLogCategory::Error, "The meter could not decode a message on the bus"),
    };
    PdLogEntry {
        sent_by_meter: sent_by_meter && matches!(event, PdLinkEvent::HardReset | PdLinkEvent::CableReset),
        details: vec![detail.to_string()],
        ..PdLogEntry::new(timestamp, PdLogKind::Link(event), category, event.title())
    }
}

fn chunk_entry(status: PdChunkStatus) -> PdLogEntry {
    let message_type = message_type_name(MessageType::Extended(status.message_type));
    let title = match status.state {
        PdChunkState::Request { chunk_number } => format!("Chunk Request (chunk={chunk_number}, type={message_type})"),
        PdChunkState::Pending {
            received_chunk,
            next_chunk,
        } => format!("{message_type} chunk {received_chunk} received, waiting for chunk {next_chunk}"),
        PdChunkState::Requested { chunk_number } => format!("{message_type} chunk {chunk_number} requested"),
        PdChunkState::Unsupported {
            chunk_number,
            data_size,
        } => format!("Chunked {message_type} (chunk {chunk_number}, {data_size} bytes) - not assembled"),
    };
    PdLogEntry {
        sop: Some(status.sop),
        ..PdLogEntry::new(
            status.timestamp,
            PdLogKind::Chunk(status.message_type),
            PdLogCategory::Extended,
            title,
        )
    }
}

fn failure_entry(failure: &PdDecodeFailure) -> PdLogEntry {
    PdLogEntry {
        sop: Some(failure.sop),
        details: vec![format!("Hex: {}", format_hex(&failure.wire_data))],
        ..PdLogEntry::new(
            failure.timestamp,
            PdLogKind::ParseError,
            PdLogCategory::Error,
            format!("Parse error: {}", failure.error),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pd::PdEventData;

    fn message(timestamp_ms: u32, wire_hex: &str) -> PdEvent {
        PdEvent {
            timestamp: crate::DeviceTime::from_millis(timestamp_ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: crate::pd::Sop::from_index(0),
                wire_data: hex::decode(wire_hex.replace('_', "")).unwrap().into(),
            },
        }
    }

    // Captured Source_Capabilities with six PDOs and the Request that follows.
    const SOURCE_CAPS: &str = "a1612c9101082cd102002cc103002cb10400454106003c21dcc0";
    const REQUEST: &str = "8210dc700323";

    #[test]
    fn source_capabilities_list_their_pdos() {
        let entry = PdLogger::new().log_event(&message(1_500, SOURCE_CAPS));

        assert_eq!(entry.category, PdLogCategory::SourceCaps);
        assert_eq!(entry.title, "Source_Capabilities");
        assert_eq!(entry.sop, Some(Sop::Sop));
        assert_eq!(entry.details[0], "[SPR Source Capabilities]");
        assert_eq!(entry.details.len(), 7);
        assert!(entry.details[1].starts_with("PDO[1]: Fixed 5V @ 3.0A (15W)"));
        // Fractional volts survive: usbpd's u32 storage used to cut 3.3 V to 3.
        assert!(entry.details[6].starts_with("PDO[6]: PPS 3.3-"), "{}", entry.details[6]);
        assert!(entry.summary().starts_with("[1.500s] SOP: Source_Capabilities (ID="));
    }

    #[test]
    fn a_request_names_the_pdo_it_selects() {
        let mut logger = PdLogger::new();
        logger.log_event(&message(0, SOURCE_CAPS));
        let entry = logger.log_event(&message(10, REQUEST));

        assert_eq!(entry.category, PdLogCategory::Request);
        assert_eq!(entry.title, "Request");
        assert_eq!(
            entry.details,
            vec!["RDO: PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A".to_string()]
        );
        assert_eq!(entry.raw, hex::decode(REQUEST).unwrap());
    }

    #[test]
    fn a_request_without_capabilities_shows_the_raw_rdo() {
        let entry = PdLogger::new().log_event(&message(10, REQUEST));
        // usbpd cannot type the RDO without the PDO it selects; both
        // readings are given, the well-formed one first.
        assert_eq!(
            entry.details,
            [
                "RDO: PDO#2 of unknown type (Raw=0x230370DC)",
                "Unknown PDO type, read as Fixed/Variable: 2.20A (Max 2.20A); as PPS: 8.80V / 4.60A, unlikely"
            ]
        );
    }

    /// A charger's capabilities with PPS 5-21 V at PDO 6, and a PPS
    /// Request for it at 9.00 V / 2.20 A (B1-tcpm-loop.km003c).
    const PPS_CAPS: &str = "a1612c91910a2cd112002cc113002cb11400f44116006432a4c9";
    const PPS_REQUEST: &str = "82162c840363";

    fn connect(timestamp_ms: u32) -> PdEvent {
        PdEvent {
            timestamp: crate::DeviceTime::from_millis(timestamp_ms),
            sent_by_meter: false,
            data: PdEventData::Connect { cc: CcLine::Cc1 },
        }
    }

    #[test]
    fn a_pps_request_without_capabilities_reads_as_pps_first() {
        let entry = PdLogger::new().log_event(&message(10, PPS_REQUEST));
        assert_eq!(
            entry.details,
            [
                "RDO: PDO#6 of unknown type (Raw=0x6303842C)",
                "Unknown PDO type, read as PPS: 9.00V / 2.20A; as Fixed/Variable: 2.25A (Max 0.44A), unlikely"
            ]
        );
    }

    #[test]
    fn a_request_after_a_reconnect_is_read_against_the_earlier_capabilities() {
        let mut logger = PdLogger::new();
        logger.log_event(&message(0, PPS_CAPS));
        logger.log_event(&connect(100));
        let entry = logger.log_event(&message(110, PPS_REQUEST));
        assert_eq!(
            entry.details,
            ["RDO: PPS PDO#6 @ 9.00V / 2.20A (PDO type from Source_Capabilities before a reset or reconnect)"]
        );
    }

    #[test]
    fn a_recording_reads_requests_against_capabilities_found_elsewhere() {
        let events = [
            message(0, PPS_REQUEST),
            message(5, REQUEST),
            connect(100),
            message(110, PPS_REQUEST),
            message(120, PPS_CAPS),
            message(130, PPS_REQUEST),
            connect(200),
            message(210, PPS_REQUEST),
            // Out of the PDO's 5-21 V range: 23 V.
            message(220, "82162cfc0863"),
        ];
        let inferred = RequestCapabilities::infer(&events);
        let read = |index| inferred.get(index).map(ToString::to_string);
        // Later on the same attachment comes before an earlier attachment.
        assert_eq!(
            read(3).as_deref(),
            Some("PPS PDO#6 @ 9.00V / 2.20A (PDO type from later Source_Capabilities)")
        );
        // The Request after them was read against them as usual.
        assert_eq!(read(5), None);
        // A later attachment when nothing else has them.
        assert!(read(0).unwrap().ends_with("(PDO type from later Source_Capabilities)"));
        assert!(read(1).unwrap().starts_with("PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A"));
        assert_eq!(inferred.get(7).unwrap().inferred_from(), Some(Inferred::Earlier));
        assert_eq!(read(8), None);
        assert_eq!(inferred.iter().count(), 4);
    }

    #[test]
    fn connection_events_have_no_sop() {
        let entry = PdLogger::new().log_event(&PdEvent {
            timestamp: crate::DeviceTime::from_millis(2_000),
            sent_by_meter: false,
            data: PdEventData::Connect { cc: CcLine::Cc2 },
        });

        assert_eq!(entry.category, PdLogCategory::Connect);
        assert_eq!(entry.details, ["CC2 active"]);
        assert_eq!(entry.sop, None);
        assert_eq!(entry.summary(), "[2.000s] ** CONNECT **");
        assert!(entry.raw.is_empty());
    }

    #[test]
    fn unknown_status_is_diagnostic_and_preserves_decoder_context() {
        // Event 2 without a CC line is not a disconnection the firmware writes.
        let raw = [0x45, 0x34, 0x12, 0, 0, 0x02];
        let mut bytes = vec![0; crate::constants::PD_STATUS_SIZE];
        bytes.extend(raw);
        let stream = crate::pd::PdEventStream::from_bytes(bytes.into()).unwrap();
        assert!(
            matches!(&stream.events[0].data, PdEventData::UnknownStatus { code: 2, raw: saved } if saved[..] == raw)
        );
        assert_eq!(stream.events[0].timestamp.as_millis(), 4660);
        let mut logger = PdLogger::new();
        logger.log_event(&message(0, SOURCE_CAPS));
        let entry = logger.log_event(&stream.events[0]);
        assert_eq!(entry.category, PdLogCategory::Diagnostic);
        assert_eq!(
            entry.details[0], "Flags: 45",
            "the record's first byte, not a timestamp byte"
        );
        assert_eq!(entry.details[1], "Raw: 45 34 12 00 00 02");
        assert_eq!(entry.raw, &raw[..]);
        let request = logger.log_event(&message(5_000, REQUEST));
        assert!(request.details[0].contains("Fixed 9V"));
        assert_eq!(logger.log_event(&message(6_000, "")).category, PdLogCategory::Error);
        for (code, category) in [
            (0x21, PdLogCategory::Connect),
            (0x11, PdLogCategory::Connect),
            (0x22, PdLogCategory::Disconnect),
            (0x12, PdLogCategory::Disconnect),
        ] {
            let mut bytes = vec![0; crate::constants::PD_STATUS_SIZE];
            bytes.extend([0x45, 0, 0, 0, 0, code]);
            let stream = crate::pd::PdEventStream::from_bytes(bytes.into()).unwrap();
            assert_eq!(logger.log_event(&stream.events[0]).category, category);
        }
    }

    #[test]
    fn good_crc_is_recognised() {
        let entry = PdLogger::new().log_event(&message(0, "4102"));
        assert!(entry.is_good_crc());
    }

    fn on_sop_prime(mut event: PdEvent) -> PdEvent {
        if let PdEventData::PdMessage { sop, .. } = &mut event.data {
            *sop = Sop::SopPrime;
        }
        event
    }

    // The meter's Discover Identity request on SOP' and a cable's answer,
    // captured from a KM003C (firmware 1.9.5) running its USB-C eMarker module.
    const DISCOVER_IDENTITY_REQUEST: &str = "8f1001a000ff";
    const CABLE_IDENTITY_ACK: &str = "8f5141a000ff3e16001800010000b602e90c41480800";

    #[test]
    fn a_cable_identity_ack_is_described() {
        let entry = PdLogger::new().log_event(&on_sop_prime(message(3_000, CABLE_IDENTITY_ACK)));

        assert_eq!(entry.title, "Vendor_Defined");
        assert_eq!(entry.sop, Some(Sop::SopPrime));
        assert_eq!(entry.header.as_deref(), Some("ID=0, from cable plug"));
        assert_eq!(
            entry.details,
            [
                "Discover Identity ACK, PD SID, SVDM 2.0",
                &format!(
                    "Passive cable, VID {}, PID 0x0CE9, bcdDevice 0x02B6, XID 0x00000100",
                    crate::pd_vdm::vid_label(0x163E)
                ),
                "Connector: not stated",
                "Passive cable: USB 3.2 Gen 1, 5 A, 20 V, latency 10-20 ns (~2 m), Type-C to Type-C, VCONN required, \
                 EPR no, HW 0 FW 0",
            ]
        );
    }

    #[test]
    fn a_discover_identity_request_is_described() {
        let entry = PdLogger::new().log_event(&on_sop_prime(message(2_990, DISCOVER_IDENTITY_REQUEST)));
        assert_eq!(entry.header.as_deref(), Some("ID=0, from port"));
        assert_eq!(entry.details, ["Discover Identity REQ, PD SID, SVDM 2.0"]);
    }

    #[test]
    fn a_displayport_attention_is_described() {
        // An Attention from a DisplayPort partner on SOP carrying a status VDO.
        let entry = PdLogger::new().log_event(&message(0, "4f2406a101ff9a000000"));
        assert_eq!(
            entry.details,
            [
                "Attention REQ, SVID 0xFF01, SVDM 2.0, object 1",
                "DisplayPort status: UFP_D connected, HPD high, enabled, multi-function preferred"
            ]
        );
    }

    // The eMarker module asks the cable plug about battery 1, then about itself
    // (firmware 2.0.7).
    #[test]
    fn manufacturer_info_is_described() {
        let mut logger = PdLogger::new();
        let entries = [
            "86940280_0101",
            "87d51280_ffff0000_4e6f7420537570706f7274656400",
            "86960280_0000",
            "87a70580_0f0600_0000",
        ]
        .map(|wire| logger.log_event(&on_sop_prime(message(0, &wire.replace('_', "")))));

        assert_eq!(entries[0].title, "Get_Manufacturer_Info");
        assert_eq!(entries[0].details, ["Manufacturer info of battery 1"]);
        assert_eq!(entries[1].title, "Manufacturer_Info");
        assert_eq!(entries[1].details, ["VID 0xFFFF, PID 0x0000 (not supported)"]);
        assert_eq!(entries[2].details, ["Manufacturer info of the port or cable plug"]);
        assert_eq!(entries[3].details, ["VID 0x060F, PID 0x0000"]);
        assert_eq!(entries[3].header.as_deref(), Some("ID=3, from cable plug"));
    }

    #[test]
    fn charger_status_messages_are_described() {
        let mut logger = PdLogger::new();
        let revision = logger.log_event(&message(0, "ac1100001132"));
        assert_eq!(revision.title, "Revision");
        assert_eq!(revision.details, ["USB PD Revision 3.2, Version 1.1"]);

        let pps = logger.log_event(&message(0, "8c910480fa003c0a"));
        assert_eq!(pps.title, "PPS_Status");
        assert_eq!(
            pps.details,
            ["PPS output 5.00 V, 3.00 A, current limit mode, temperature normal"]
        );

        // Status from a port: 45 °C, AC power, an OVP event.
        let status = logger.log_event(&message(0, "82910780_2d06000802000b"));
        assert_eq!(status.title, "Status");
        assert_eq!(
            status.details,
            ["Status: internal temperature 45 °C, temperature normal, AC power, OVP event"]
        );
        // The same message type from a cable plug carries two bytes.
        let plug = logger.log_event(&on_sop_prime(message(0, "82910280_3c01")));
        assert_eq!(
            plug.details,
            ["Cable plug: internal temperature 60 °C, thermal shutdown"]
        );

        // Source_Capabilities_Extended of a 100 W charger with a 10 ms holdup.
        let mut scedb = vec![0u8; 25];
        scedb[..4].copy_from_slice(&[0xD1, 0x2B, 0x01, 0x00]);
        scedb[8..12].copy_from_slice(&[3, 1, 0, 10]);
        scedb[12] = 0b011;
        scedb[23] = 100;
        let wire = format!("81{:02x}1980{}", 0x90 | 7, hex::encode(&scedb));
        let caps = logger.log_event(&message(0, &wire));
        assert_eq!(caps.title, "Source_Capabilities_Extended");
        assert_eq!(
            caps.details,
            [
                format!(
                    "VID {}, PID 0x0001, no XID, FW 3 HW 1",
                    crate::pd_vdm::vid_label(0x2BD1)
                ),
                "SPR PDP 100 W".to_string(),
                "150 mA/µs load step, 25 % of IoC, holdup 10 ms".to_string(),
                "LPS, PS1".to_string(),
            ]
        );
    }
}
