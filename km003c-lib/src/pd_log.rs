//! Human-readable log entries for a stream of KM003C USB PD events.
//!
//! [`PdLogger`] runs events through the stateful [`PdSessionDecoder`] and
//! describes each result for display: a category for colour coding, the
//! message name as the USB PD specification spells it, the header fields, and
//! detail lines for capabilities and requests. Front ends lay the fields out
//! as they see fit; [`PdLogEntry::summary`] joins them into one line.

use uom::si::electric_current::milliampere;
use uom::si::electric_potential::millivolt;
use uom::si::power::microwatt;
use uom::si::time::second;
use usbpd::PowerRole;
use usbpd::protocol_layer::message::Payload;
use usbpd::protocol_layer::message::data::source_capabilities::{Augmented, PowerDataObject, SourceCapabilities};
use usbpd::protocol_layer::message::data::{self, Data};
use usbpd::protocol_layer::message::extended::Extended;
use usbpd::protocol_layer::message::extended::manufacturer_info::{
    GetManufacturerInfo, ManufacturerInfo, ManufacturerInfoTarget,
};
use usbpd::protocol_layer::message::header::{
    ControlMessageType, DataMessageType, ExtendedMessageType, Header, MessageType,
};
use usbpd::units::{ElectricCurrent, ElectricPotential, Power};

use crate::pd::PdEvent;
use crate::pd_decode::{
    DecodedPdEvent, DecodedPdMessage, PdChunkState, PdChunkStatus, PdDecodeFailure, PdSessionDecoder,
};

// usbpd stores quantities as `u32` in milliamperes, millivolts and
// microwatts. Reading them in amperes or volts drops the fraction (2.2 A reads
// as 2 A), so these convert from the exact base units instead.
trait Amps {
    fn amps(self) -> f64;
}
trait Volts {
    fn volts(self) -> f64;
}
trait Watts {
    fn watts(self) -> f64;
}

impl Amps for ElectricCurrent {
    fn amps(self) -> f64 {
        f64::from(self.get::<milliampere>()) / 1e3
    }
}

impl Volts for ElectricPotential {
    fn volts(self) -> f64 {
        f64::from(self.get::<millivolt>()) / 1e3
    }
}

impl Watts for Power {
    fn watts(self) -> f64 {
        f64::from(self.get::<microwatt>()) / 1e6
    }
}

/// Kind of a log entry, for colour coding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdLogCategory {
    Connect,
    Disconnect,
    SourceCaps,
    Request,
    Control,
    Extended,
    Error,
    Diagnostic,
}

/// One PD event described for display.
#[derive(Debug, Clone, PartialEq)]
pub struct PdLogEntry {
    /// Device time of the event.
    pub timestamp_seconds: f64,
    pub category: PdLogCategory,
    /// SOP type of a wire message; `None` for connection events.
    pub sop: Option<u8>,
    /// What happened, such as `Source_Capabilities` or `Connect`.
    pub title: String,
    /// Header fields of a decoded message: ID and power/data roles.
    pub header: Option<String>,
    /// Detail lines, such as one per PDO or the decoded RDO.
    pub details: Vec<String>,
}

impl PdLogEntry {
    /// The entry as a single line: `[12.345s] SOP0: Accept (ID=3, Source/Dfp)`.
    pub fn summary(&self) -> String {
        let time = format!("[{:.3}s]", self.timestamp_seconds);
        match (self.sop, &self.header) {
            (None, _) => format!("{time} ** {} **", self.title.to_uppercase()),
            (Some(sop), None) => format!("{time} SOP{sop}: {}", self.title),
            (Some(sop), Some(header)) => format!("{time} SOP{sop}: {} ({header})", self.title),
        }
    }

    /// Whether this is a GoodCRC acknowledgement, which follows nearly every
    /// message and is usually hidden.
    pub fn is_good_crc(&self) -> bool {
        self.title == "GoodCRC"
    }
}

/// Describes KM003C PD events, keeping the decoding state across them.
#[derive(Debug, Clone, Default)]
pub struct PdLogger {
    session: PdSessionDecoder,
}

impl PdLogger {
    pub fn new() -> Self {
        Self::default()
    }

    /// Forget the connection state, as a new connection does.
    pub fn reset(&mut self) {
        self.session.reset();
    }

    /// Most recently observed SPR source capabilities.
    pub fn source_capabilities(&self) -> Option<&SourceCapabilities> {
        self.session.source_capabilities()
    }

    pub fn log_event(&mut self, event: &PdEvent) -> PdLogEntry {
        match self.session.decode_event(event) {
            DecodedPdEvent::Connect { timestamp } => connection_entry(timestamp.get::<second>(), true),
            DecodedPdEvent::Disconnect { timestamp } => connection_entry(timestamp.get::<second>(), false),
            DecodedPdEvent::DeviceStatus { timestamp, code, raw } => PdLogEntry {
                timestamp_seconds: timestamp.get::<second>(),
                category: PdLogCategory::Diagnostic,
                sop: None,
                title: format!("Device status 0x{code:02X}"),
                header: None,
                details: vec![
                    format!("Flags: {:02X}", raw.get(4).copied().unwrap_or(0)),
                    format!("Raw: {raw:02X?}"),
                ],
            },
            DecodedPdEvent::Message(message) => self.message_entry(&message),
            DecodedPdEvent::Chunk(status) => chunk_entry(status),
            DecodedPdEvent::Error(failure) => failure_entry(failure),
        }
    }

    fn message_entry(&self, decoded: &DecodedPdMessage) -> PdLogEntry {
        let message = &decoded.message;
        let (category, details) = match &message.payload {
            Some(Payload::Data(Data::SourceCapabilities(capabilities))) => (
                PdLogCategory::SourceCaps,
                format_capabilities(capabilities.pdos(), "SPR Source Capabilities"),
            ),
            Some(Payload::Data(Data::Request(request))) => (
                PdLogCategory::Request,
                format_request(request, self.session.source_capabilities()),
            ),
            Some(Payload::Data(Data::EprMode(mode))) => (PdLogCategory::Extended, vec![format!("EPR Mode: {mode:?}")]),
            Some(Payload::Data(Data::VendorDefined((header, vdos)))) => (
                PdLogCategory::Control,
                crate::pd_vdm::describe_vdm(decoded.sop, *header, vdos),
            ),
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
            Some(Payload::Extended(Extended::GetManufacturerInfo(request))) => {
                (PdLogCategory::Extended, vec![describe_get_manufacturer_info(request)])
            }
            Some(Payload::Extended(Extended::ManufacturerInfo(info))) => {
                (PdLogCategory::Extended, vec![describe_manufacturer_info(info)])
            }
            Some(Payload::Extended(extended)) => (PdLogCategory::Extended, vec![format!("Extended: {extended:?}")]),
            None => (PdLogCategory::Control, Vec::new()),
        };

        PdLogEntry {
            timestamp_seconds: decoded.timestamp.get::<second>(),
            category,
            sop: Some(decoded.sop),
            title: message_type_name(message.header.message_type()).to_string(),
            header: Some(format_header(decoded.sop, &message.header)),
            details,
        }
    }
}

fn connection_entry(timestamp_seconds: f64, connected: bool) -> PdLogEntry {
    PdLogEntry {
        timestamp_seconds,
        category: if connected {
            PdLogCategory::Connect
        } else {
            PdLogCategory::Disconnect
        },
        sop: None,
        title: if connected { "Connect" } else { "Disconnect" }.to_string(),
        header: None,
        details: Vec::new(),
    }
}

/// The message ID and who sent the message, as `ID=0, Source/Dfp`.
///
/// On SOP' and SOP'' (`sop` 1 and 2) bit 8 of the header tells whether a port
/// or a cable plug sent the message and bit 5 is reserved, so the power and
/// data roles only apply on SOP (PD 3.2 Table 6.1).
pub fn format_header(sop: u8, header: &Header) -> String {
    if sop == 0 {
        format!(
            "ID={}, {:?}/{:?}",
            header.message_id(),
            header.port_power_role(),
            header.port_data_role()
        )
    } else {
        // `port_power_role` reads bit 8, the Cable Plug bit here.
        let from = match header.port_power_role() {
            PowerRole::Source => "from cable plug",
            PowerRole::Sink => "from port",
        };
        format!("ID={}, {from}", header.message_id())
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
        timestamp_seconds: status.timestamp.get::<second>(),
        category: PdLogCategory::Extended,
        sop: Some(status.sop),
        title,
        header: None,
        details: Vec::new(),
    }
}

fn failure_entry(failure: PdDecodeFailure) -> PdLogEntry {
    PdLogEntry {
        timestamp_seconds: failure.timestamp.get::<second>(),
        category: PdLogCategory::Error,
        sop: Some(failure.sop),
        title: format!("Parse error: {}", failure.error),
        header: None,
        details: vec![format!("Hex: {:02X?}", failure.wire_data)],
    }
}

/// One line for a Get_Manufacturer_Info request.
pub fn describe_get_manufacturer_info(request: &GetManufacturerInfo) -> String {
    match request.target {
        ManufacturerInfoTarget::PortOrCablePlug => "Manufacturer info of the port or cable plug".to_string(),
        ManufacturerInfoTarget::Battery(battery) => format!("Manufacturer info of battery {battery}"),
        ManufacturerInfoTarget::Reserved { target, reference } => {
            format!("Manufacturer info of reserved target {target} (ref {reference})")
        }
    }
}

/// One line for a Manufacturer_Info answer.
pub fn describe_manufacturer_info(info: &ManufacturerInfo) -> String {
    let string = if info.is_not_supported() {
        " (not supported)".to_string()
    } else if info.string_bytes().is_empty() {
        String::new()
    } else {
        match info.string() {
            Some(string) => format!(", \"{}\"", string.escape_debug()),
            None => format!(", bytes {:02X?}", info.string_bytes()),
        }
    };
    format!("VID 0x{:04X}, PID 0x{:04X}{string}", info.vid, info.pid)
}

/// The message name as the USB PD specification spells it.
pub fn message_type_name(message_type: MessageType) -> &'static str {
    match message_type {
        MessageType::Control(control) => match control {
            ControlMessageType::GoodCRC => "GoodCRC",
            ControlMessageType::GotoMin => "GotoMin",
            ControlMessageType::Accept => "Accept",
            ControlMessageType::Reject => "Reject",
            ControlMessageType::Ping => "Ping",
            ControlMessageType::PsRdy => "PS_RDY",
            ControlMessageType::GetSourceCap => "Get_Source_Cap",
            ControlMessageType::GetSinkCap => "Get_Sink_Cap",
            ControlMessageType::DrSwap => "DR_Swap",
            ControlMessageType::PrSwap => "PR_Swap",
            ControlMessageType::VconnSwap => "VCONN_Swap",
            ControlMessageType::Wait => "Wait",
            ControlMessageType::SoftReset => "Soft_Reset",
            ControlMessageType::DataReset => "Data_Reset",
            ControlMessageType::DataResetComplete => "Data_Reset_Complete",
            ControlMessageType::NotSupported => "Not_Supported",
            ControlMessageType::GetSourceCapExtended => "Get_Source_Cap_Extended",
            ControlMessageType::GetStatus => "Get_Status",
            ControlMessageType::FrSwap => "FR_Swap",
            ControlMessageType::GetPpsStatus => "Get_PPS_Status",
            ControlMessageType::GetCountryCodes => "Get_Country_Codes",
            ControlMessageType::GetSinkCapExtended => "Get_Sink_Cap_Extended",
            ControlMessageType::GetSourceInfo => "Get_Source_Info",
            ControlMessageType::GetRevision => "Get_Revision",
            ControlMessageType::Reserved => "Reserved",
        },
        MessageType::Data(data) => match data {
            DataMessageType::SourceCapabilities => "Source_Capabilities",
            DataMessageType::Request => "Request",
            DataMessageType::Bist => "BIST",
            DataMessageType::SinkCapabilities => "Sink_Capabilities",
            DataMessageType::BatteryStatus => "Battery_Status",
            DataMessageType::Alert => "Alert",
            DataMessageType::GetCountryInfo => "Get_Country_Info",
            DataMessageType::EnterUsb => "Enter_USB",
            DataMessageType::EprRequest => "EPR_Request",
            DataMessageType::EprMode => "EPR_Mode",
            DataMessageType::SourceInfo => "Source_Info",
            DataMessageType::Revision => "Revision",
            DataMessageType::VendorDefined => "Vendor_Defined",
            DataMessageType::Reserved => "Reserved",
        },
        MessageType::Extended(extended) => match extended {
            ExtendedMessageType::SourceCapabilitiesExtended => "Source_Capabilities_Extended",
            ExtendedMessageType::Status => "Status",
            ExtendedMessageType::GetBatteryCap => "Get_Battery_Cap",
            ExtendedMessageType::GetBatteryStatus => "Get_Battery_Status",
            ExtendedMessageType::BatteryCapabilities => "Battery_Capabilities",
            ExtendedMessageType::GetManufacturerInfo => "Get_Manufacturer_Info",
            ExtendedMessageType::ManufacturerInfo => "Manufacturer_Info",
            ExtendedMessageType::SecurityRequest => "Security_Request",
            ExtendedMessageType::SecurityResponse => "Security_Response",
            ExtendedMessageType::FirmwareUpdateRequest => "Firmware_Update_Request",
            ExtendedMessageType::FirmwareUpdateResponse => "Firmware_Update_Response",
            ExtendedMessageType::PpsStatus => "PPS_Status",
            ExtendedMessageType::CountryInfo => "Country_Info",
            ExtendedMessageType::CountryCodes => "Country_Codes",
            ExtendedMessageType::SinkCapabilitiesExtended => "Sink_Capabilities_Extended",
            ExtendedMessageType::ExtendedControl => "Extended_Control",
            ExtendedMessageType::EprSourceCapabilities => "EPR_Source_Capabilities",
            ExtendedMessageType::EprSinkCapabilities => "EPR_Sink_Capabilities",
            ExtendedMessageType::VendorDefinedExtended => "Vendor_Defined_Extended",
            ExtendedMessageType::Reserved => "Reserved",
        },
    }
}

fn format_request(request: &data::request::PowerSource, source_caps: Option<&SourceCapabilities>) -> Vec<String> {
    use data::request::PowerSource;

    match request {
        PowerSource::FixedVariableSupply(request) => {
            let current = request.operating_current().amps();
            let max_current = request.max_operating_current().amps();
            let position = request.object_position();
            let pdo = source_caps
                .and_then(|capabilities| capabilities.pdos().get(usize::from(position).checked_sub(1)?))
                .map(format_pdo);

            if let Some(pdo) = pdo {
                vec![format!("RDO: PDO#{position} ({pdo}) @ {current:.1}A")]
            } else {
                vec![format!("RDO: PDO#{position} @ {current:.1}A (Max {max_current:.1}A)")]
            }
        }
        // usbpd returns this one in whole-watt u32 storage, so it is already
        // rounded down to the watt.
        PowerSource::Battery(request) => vec![format!(
            "RDO: Requesting Battery PDO#{} @ {}W",
            request.object_position(),
            request.operating_power().get::<uom::si::power::watt>()
        )],
        PowerSource::Pps(request) => vec![format!(
            "RDO: Requesting PPS PDO#{} @ {:.2}V / {:.2}A",
            request.object_position(),
            request.output_voltage().volts(),
            request.operating_current().amps()
        )],
        PowerSource::Avs(request) => vec![format!(
            "RDO: Requesting AVS PDO#{} @ {:.2}V / {:.2}A",
            request.object_position(),
            request.output_voltage().volts(),
            request.operating_current().amps()
        )],
        PowerSource::EprRequest(request) => {
            use data::request::{Avs as RdoAvs, FixedVariableSupply as RdoFixed, RawDataObject};

            let (rdo, pdo) = (&request.rdo, &request.pdo);
            let position = RawDataObject(*rdo).object_position();
            match pdo {
                PowerDataObject::FixedSupply(fixed) => {
                    let request = RdoFixed(*rdo);
                    vec![format!(
                        "RDO: EPR Fixed PDO#{position} ({:.1}V) @ {:.2}A (Max {:.2}A)",
                        fixed.voltage().volts(),
                        request.operating_current().amps(),
                        request.max_operating_current().amps()
                    )]
                }
                PowerDataObject::Augmented(Augmented::Spr(pps)) => {
                    let request = RdoAvs(*rdo);
                    vec![format!(
                        "RDO: EPR PPS PDO#{position} ({:.1}-{:.1}V) @ {:.2}V / {:.2}A",
                        pps.min_voltage().volts(),
                        pps.max_voltage().volts(),
                        request.output_voltage().volts(),
                        request.operating_current().amps()
                    )]
                }
                PowerDataObject::Augmented(Augmented::Epr(avs)) => {
                    let request = RdoAvs(*rdo);
                    vec![format!(
                        "RDO: EPR AVS PDO#{position} ({:.1}-{:.1}V @ {:.0}W) @ {:.2}V / {:.2}A",
                        avs.min_voltage().volts(),
                        avs.max_voltage().volts(),
                        avs.pd_power().watts(),
                        request.output_voltage().volts(),
                        request.operating_current().amps()
                    )]
                }
                PowerDataObject::Augmented(_) => {
                    vec![format!("RDO: EPR Augmented PDO#{position} (Raw=0x{rdo:08X})")]
                }
                _ => vec![format!("RDO: EPR PDO#{position} (Raw=0x{rdo:08X}, PDO={pdo:?})")],
            }
        }
        PowerSource::Unknown(raw) => {
            let position = raw.object_position();
            if let Some(pdo) =
                source_caps.and_then(|capabilities| capabilities.pdos().get(usize::from(position).checked_sub(1)?))
            {
                let request = data::request::FixedVariableSupply(raw.0);
                vec![format!(
                    "RDO: Requesting PDO#{position} ({}) @ {:.1}A",
                    format_pdo(pdo),
                    request.operating_current().amps()
                )]
            } else {
                vec![format!("RDO: Requesting PDO#{position} (Raw=0x{:08X})", raw.0)]
            }
        }
    }
}

/// One PDO as a short line, such as `Fixed 9V @ 3.0A (27W) [USB]`.
pub fn format_pdo(pdo: &PowerDataObject) -> String {
    match pdo {
        PowerDataObject::FixedSupply(fixed) => {
            let voltage = fixed.voltage().volts();
            let current = fixed.max_current().amps();
            let mut flags = Vec::new();
            if fixed.dual_role_power() {
                flags.push("DRP");
            }
            if fixed.usb_communications_capable() {
                flags.push("USB");
            }
            if fixed.dual_role_data() {
                flags.push("DRD");
            }
            if fixed.unconstrained_power() {
                flags.push("UP");
            }
            if fixed.epr_mode_capable() {
                flags.push("EPR");
            }
            let flags = if flags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", flags.join(","))
            };
            format!("Fixed {voltage:.0}V @ {current:.1}A ({:.0}W){flags}", voltage * current)
        }
        PowerDataObject::Battery(battery) => format!(
            "Battery {:.0}-{:.0}V @ {:.0}W",
            battery.min_voltage().volts(),
            battery.max_voltage().volts(),
            battery.max_power().watts()
        ),
        PowerDataObject::VariableSupply(variable) => format!(
            "Variable {:.0}-{:.0}V @ {:.1}A",
            variable.min_voltage().volts(),
            variable.max_voltage().volts(),
            variable.max_current().amps()
        ),
        PowerDataObject::Augmented(Augmented::Spr(pps)) => {
            let min_voltage = pps.min_voltage().volts();
            let max_voltage = pps.max_voltage().volts();
            let current = pps.max_current().amps();
            let limited = if pps.pps_power_limited() { " (limited)" } else { "" };
            format!(
                "PPS {min_voltage:.1}-{max_voltage:.1}V @ {current:.1}A ({:.0}W){limited}",
                max_voltage * current
            )
        }
        PowerDataObject::Augmented(Augmented::Epr(avs)) => format!(
            "EPR AVS {:.0}-{:.0}V @ {:.0}W",
            avs.min_voltage().volts(),
            avs.max_voltage().volts(),
            avs.pd_power().watts()
        ),
        PowerDataObject::Augmented(Augmented::Unknown(raw)) => format!("Augmented(0x{raw:08X})"),
        PowerDataObject::Unknown(raw) => format!("Unknown(0x{:08X})", raw.0),
    }
}

fn format_capabilities(capabilities: &[PowerDataObject], title: &str) -> Vec<String> {
    let mut lines = vec![format!("[{title}]")];
    for (index, pdo) in capabilities.iter().enumerate() {
        if matches!(pdo, PowerDataObject::FixedSupply(fixed) if fixed.0 == 0) {
            lines.push(format!("PDO[{}]: --- (separator) ---", index + 1));
        } else {
            lines.push(format!("PDO[{}]: {}", index + 1, format_pdo(pdo)));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pd::PdEventData;
    use uom::si::f64::Time;
    use uom::si::time::millisecond;

    fn message(timestamp_ms: f64, wire_hex: &str) -> PdEvent {
        PdEvent {
            timestamp: Time::new::<millisecond>(timestamp_ms),
            data: PdEventData::PdMessage {
                sop: 0,
                wire_data: hex::decode(wire_hex).unwrap(),
            },
        }
    }

    // Captured Source_Capabilities with six PDOs and the Request that follows.
    const SOURCE_CAPS: &str = "a1612c9101082cd102002cc103002cb10400454106003c21dcc0";
    const REQUEST: &str = "8210dc700323";

    #[test]
    fn source_capabilities_list_their_pdos() {
        let entry = PdLogger::new().log_event(&message(1_500.0, SOURCE_CAPS));

        assert_eq!(entry.category, PdLogCategory::SourceCaps);
        assert_eq!(entry.title, "Source_Capabilities");
        assert_eq!(entry.sop, Some(0));
        assert_eq!(entry.details[0], "[SPR Source Capabilities]");
        assert_eq!(entry.details.len(), 7);
        assert!(entry.details[1].starts_with("PDO[1]: Fixed 5V @ 3.0A (15W)"));
        // Fractional volts survive: usbpd's u32 storage used to cut 3.3 V to 3.
        assert!(entry.details[6].starts_with("PDO[6]: PPS 3.3-"), "{}", entry.details[6]);
        assert!(entry.summary().starts_with("[1.500s] SOP0: Source_Capabilities (ID="));
    }

    #[test]
    fn a_request_names_the_pdo_it_selects() {
        let mut logger = PdLogger::new();
        logger.log_event(&message(0.0, SOURCE_CAPS));
        let entry = logger.log_event(&message(10.0, REQUEST));

        assert_eq!(entry.category, PdLogCategory::Request);
        assert_eq!(entry.title, "Request");
        assert_eq!(
            entry.details,
            vec!["RDO: PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A".to_string()]
        );
    }

    #[test]
    fn connection_events_have_no_sop() {
        let entry = PdLogger::new().log_event(&PdEvent {
            timestamp: Time::new::<millisecond>(2_000.0),
            data: PdEventData::Connect,
        });

        assert_eq!(entry.category, PdLogCategory::Connect);
        assert_eq!(entry.sop, None);
        assert_eq!(entry.summary(), "[2.000s] ** CONNECT **");
    }

    #[test]
    fn unknown_device_status_is_diagnostic_and_preserves_decoder_context() {
        let raw = [0x45, 0x34, 0x12, 0, 0x80, 0x02];
        let mut bytes = vec![0; crate::constants::PD_STATUS_SIZE];
        bytes.extend(raw);
        let stream = crate::pd::PdEventStream::from_bytes(bytes.into()).unwrap();
        assert!(matches!(&stream.events[0].data, PdEventData::DeviceStatus { code: 2, raw: saved } if saved == &raw));
        assert_eq!(stream.events[0].timestamp.get::<millisecond>(), 4660.0);
        let mut logger = PdLogger::new();
        logger.log_event(&message(0.0, SOURCE_CAPS));
        let entry = logger.log_event(&stream.events[0]);
        assert_eq!(entry.category, PdLogCategory::Diagnostic);
        assert!(entry.details[1].contains("45, 34, 12, 00, 80, 02"));
        let request = logger.log_event(&message(5_000.0, REQUEST));
        assert!(request.details[0].contains("Fixed 9V"));
        assert_eq!(logger.log_event(&message(6_000.0, "")).category, PdLogCategory::Error);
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
        let entry = PdLogger::new().log_event(&message(0.0, "4102"));
        assert!(entry.is_good_crc());
    }

    fn on_sop_prime(mut event: PdEvent) -> PdEvent {
        if let PdEventData::PdMessage { sop, .. } = &mut event.data {
            *sop = 1;
        }
        event
    }

    // The meter's Discover Identity request on SOP' and a cable's answer,
    // captured from a KM003C (firmware 1.9.5) running its USB-C eMarker module.
    const DISCOVER_IDENTITY_REQUEST: &str = "8f1001a000ff";
    const CABLE_IDENTITY_ACK: &str = "8f5141a000ff3e16001800010000b602e90c41480800";

    #[test]
    fn a_cable_identity_ack_is_described() {
        let entry = PdLogger::new().log_event(&on_sop_prime(message(3_000.0, CABLE_IDENTITY_ACK)));

        assert_eq!(entry.title, "Vendor_Defined");
        assert_eq!(entry.sop, Some(1));
        assert_eq!(entry.header.as_deref(), Some("ID=0, from cable plug"));
        assert_eq!(
            entry.details,
            [
                "Discover Identity ACK, PD SID, SVDM 2.0",
                "Passive cable, VID 0x163E, PID 0x0CE9, bcdDevice 0x02B6, XID 0x00000100",
                "Passive cable: USB 3.2 Gen 1, 5 A, 20 V, latency 10-20 ns (~2 m), Type-C to Type-C, VCONN required, \
                 EPR no, HW 0 FW 0",
            ]
        );
    }

    #[test]
    fn a_discover_identity_request_is_described() {
        let entry = PdLogger::new().log_event(&on_sop_prime(message(2_990.0, DISCOVER_IDENTITY_REQUEST)));
        assert_eq!(entry.header.as_deref(), Some("ID=0, from port"));
        assert_eq!(entry.details, ["Discover Identity REQ, PD SID, SVDM 2.0"]);
    }

    #[test]
    fn other_vdms_list_their_vdos() {
        // An Attention from a DisplayPort partner on SOP carrying a status VDO.
        let entry = PdLogger::new().log_event(&message(0.0, "4f2406a101ff9a000000"));
        assert_eq!(
            entry.details,
            ["Attention REQ, SVID 0xFF01, SVDM 2.0, object 1", "VDOs: 0x0000009A"]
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
        .map(|wire| logger.log_event(&on_sop_prime(message(0.0, &wire.replace('_', "")))));

        assert_eq!(entries[0].title, "Get_Manufacturer_Info");
        assert_eq!(entries[0].details, ["Manufacturer info of battery 1"]);
        assert_eq!(entries[1].title, "Manufacturer_Info");
        assert_eq!(entries[1].details, ["VID 0xFFFF, PID 0x0000 (not supported)"]);
        assert_eq!(entries[2].details, ["Manufacturer info of the port or cable plug"]);
        assert_eq!(entries[3].details, ["VID 0x060F, PID 0x0000"]);
        assert_eq!(entries[3].header.as_deref(), Some("ID=3, from cable plug"));
    }
}
