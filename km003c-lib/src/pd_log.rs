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
use usbpd::PowerRole;
use usbpd::protocol_layer::message::Payload;
use usbpd::protocol_layer::message::data::revision::RevisionDataObject;
use usbpd::protocol_layer::message::data::source_capabilities::{Augmented, PowerDataObject, SourceCapabilities};
use usbpd::protocol_layer::message::data::{self, Data};
use usbpd::protocol_layer::message::extended::Extended;
use usbpd::protocol_layer::message::extended::manufacturer_info::{
    GetManufacturerInfo, ManufacturerInfo, ManufacturerInfoTarget,
};
use usbpd::protocol_layer::message::extended::source_capabilities_extended::SourceCapabilitiesExtended;
use usbpd::protocol_layer::message::extended::status::{PpsStatus, Status, TemperatureStatus};
use usbpd::protocol_layer::message::header::{
    ControlMessageType, DataMessageType, ExtendedMessageType, Header, MessageType,
};
use usbpd::units::{ElectricCurrent, ElectricPotential, Power};

use crate::pd::{CcLine, PdEvent, PdLinkEvent, Sop};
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
    pub timestamp_seconds: f64,
    pub kind: PdLogKind,
    pub category: PdLogCategory,
    /// Recipient of a wire message; `None` for connection and link events.
    pub sop: Option<Sop>,
    /// The meter transmitted this message or reset itself rather than
    /// receiving it, as in eMarker mode, where it queries the cable.
    pub sent_by_meter: bool,
    /// What happened, such as `Source_Capabilities` or `Connect`.
    pub title: String,
    /// Header fields of a decoded message: ID and power/data roles.
    pub header: Option<String>,
    /// Detail lines, such as one per PDO or the decoded RDO.
    pub details: Vec<String>,
}

impl PdLogEntry {
    /// The entry as a single line: `[12.345s] SOP: Accept (ID=3, Source/Dfp)`,
    /// with `SOP' (sent by meter)` for a message the meter transmitted.
    pub fn summary(&self) -> String {
        let time = format!("[{:.3}s]", self.timestamp_seconds);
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
            DecodedPdEvent::Connect { timestamp, cc } => connection_entry(timestamp.as_seconds(), true, cc),
            DecodedPdEvent::Disconnect { timestamp, cc } => connection_entry(timestamp.as_seconds(), false, cc),
            DecodedPdEvent::Link {
                timestamp,
                sent_by_meter,
                event,
            } => link_entry(timestamp.as_seconds(), sent_by_meter, event),
            DecodedPdEvent::UnknownStatus { timestamp, code, raw } => PdLogEntry {
                timestamp_seconds: timestamp.as_seconds(),
                kind: PdLogKind::UnknownStatus { code },
                category: PdLogCategory::Diagnostic,
                sop: None,
                sent_by_meter: false,
                title: format!("Unknown status record 0x{code:02X}"),
                header: None,
                details: vec![
                    format!("Flags: {:02X}", raw.first().copied().unwrap_or(0)),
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
                crate::pd_vdm::describe_vdm(decoded.sop, crate::pd_vdm::message_revision(message), *header, vdos),
            ),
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
            Some(Payload::Extended(extended)) if describe_extended(decoded.sop, extended).is_some() => (
                PdLogCategory::Extended,
                describe_extended(decoded.sop, extended).unwrap_or_default(),
            ),
            Some(Payload::Extended(extended)) => (PdLogCategory::Extended, vec![format!("Extended: {extended:?}")]),
            None => (PdLogCategory::Control, Vec::new()),
        };

        PdLogEntry {
            timestamp_seconds: decoded.timestamp.as_seconds(),
            kind: PdLogKind::Message(message.header.message_type()),
            category,
            sop: Some(decoded.sop),
            sent_by_meter: decoded.sent_by_meter,
            title: message_type_name(message.header.message_type()).to_string(),
            header: Some(format_header(decoded.sop, &message.header)),
            details,
        }
    }
}

fn connection_entry(timestamp_seconds: f64, connected: bool, cc: CcLine) -> PdLogEntry {
    PdLogEntry {
        timestamp_seconds,
        kind: if connected {
            PdLogKind::Connect { cc }
        } else {
            PdLogKind::Disconnect { cc }
        },
        category: if connected {
            PdLogCategory::Connect
        } else {
            PdLogCategory::Disconnect
        },
        sop: None,
        sent_by_meter: false,
        title: if connected { "Connect" } else { "Disconnect" }.to_string(),
        header: None,
        details: vec![format!("{cc} active")],
    }
}

fn link_entry(timestamp_seconds: f64, sent_by_meter: bool, event: PdLinkEvent) -> PdLogEntry {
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
        timestamp_seconds,
        kind: PdLogKind::Link(event),
        category,
        sop: None,
        sent_by_meter: sent_by_meter && matches!(event, PdLinkEvent::HardReset | PdLinkEvent::CableReset),
        title: event.title(),
        header: None,
        details: vec![detail.to_string()],
    }
}

/// The message ID and who sent the message, as `ID=0, Source/Dfp`.
///
/// On SOP' and SOP'' bit 8 of the header tells whether a port
/// or a cable plug sent the message and bit 5 is reserved, so the power and
/// data roles only apply on SOP (PD 3.2 Table 6.1).
pub fn format_header(sop: Sop, header: &Header) -> String {
    if sop.is_port() {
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
        timestamp_seconds: status.timestamp.as_seconds(),
        kind: PdLogKind::Chunk(status.message_type),
        category: PdLogCategory::Extended,
        sop: Some(status.sop),
        sent_by_meter: false,
        title,
        header: None,
        details: Vec::new(),
    }
}

fn failure_entry(failure: PdDecodeFailure) -> PdLogEntry {
    PdLogEntry {
        timestamp_seconds: failure.timestamp.as_seconds(),
        kind: PdLogKind::ParseError,
        category: PdLogCategory::Error,
        sop: Some(failure.sop),
        sent_by_meter: false,
        title: format!("Parse error: {}", failure.error),
        header: None,
        details: vec![format!("Hex: {:02X?}", failure.wire_data)],
    }
}

/// Detail lines for the extended messages this module describes, or `None`
/// for the others: Source_Capabilities_Extended, Status (read as a port's
/// on SOP and a cable plug's on SOP'/SOP''), PPS_Status and the manufacturer
/// info messages.
pub fn describe_extended(sop: Sop, extended: &Extended) -> Option<Vec<String>> {
    Some(match extended {
        Extended::SourceCapabilitiesExtended(caps) => describe_source_capabilities_extended(caps),
        Extended::Status(status) => vec![describe_status(sop, status)],
        Extended::PpsStatus(status) => vec![describe_pps_status(status)],
        Extended::GetManufacturerInfo(request) => vec![describe_get_manufacturer_info(request)],
        Extended::ManufacturerInfo(info) => vec![describe_manufacturer_info(info)],
        _ => return None,
    })
}

/// One line for a Revision message.
pub fn describe_revision(revision: &RevisionDataObject) -> String {
    format!(
        "USB PD Revision {}.{}, Version {}.{}",
        revision.revision_major(),
        revision.revision_minor(),
        revision.version_major(),
        revision.version_minor()
    )
}

fn temperature_status_name(status: TemperatureStatus) -> &'static str {
    match status {
        TemperatureStatus::NotSupported => "temperature status not supported",
        TemperatureStatus::Normal => "temperature normal",
        TemperatureStatus::Warning => "temperature warning",
        TemperatureStatus::OverTemperature => "over temperature",
    }
}

fn internal_temp(celsius: Option<u8>) -> String {
    match celsius {
        None => "internal temperature not supported".to_string(),
        Some(1) => "internal temperature under 2 °C".to_string(),
        Some(celsius) => format!("internal temperature {celsius} °C"),
    }
}

/// Detail lines for Source_Capabilities_Extended.
pub fn describe_source_capabilities_extended(caps: &SourceCapabilitiesExtended) -> Vec<String> {
    let xid = match caps.xid() {
        0 => "no XID".to_string(),
        xid => format!("XID 0x{xid:08X}"),
    };
    let mut lines = vec![format!(
        "VID {}, PID 0x{:04X}, {xid}, FW {} HW {}",
        crate::pd_vdm::vid_label(caps.vid()),
        caps.pid(),
        caps.fw_version(),
        caps.hw_version()
    )];
    let epr = match caps.epr_pdp_watts() {
        0 => String::new(),
        watts => format!(", EPR PDP {watts} W"),
    };
    lines.push(format!("SPR PDP {} W{epr}", caps.spr_pdp_watts()));
    let load_step = match caps.load_step_ma_per_us() {
        Some(step) => format!("{step} mA/µs load step"),
        None => "reserved load step".to_string(),
    };
    let holdup = match caps.holdup_time_ms() {
        0 => "holdup time not stated".to_string(),
        ms => format!("holdup {ms} ms"),
    };
    lines.push(format!(
        "{load_step}, {} of IoC, {holdup}",
        if caps.ioc_90_percent() { "90 %" } else { "25 %" }
    ));
    for (index, peak) in caps.peak_currents().iter().enumerate() {
        if peak.0 != 0 {
            lines.push(format!(
                "Peak current {}: {} % for {} ms at {} % duty{}",
                index + 1,
                peak.overload_percent(),
                peak.period_ms(),
                peak.duty_cycle_percent(),
                if peak.vbus_droop() { ", VBUS droops" } else { "" }
            ));
        }
    }
    let mut flags = Vec::new();
    for (set, name) in [
        (caps.lps_compliant(), "LPS"),
        (caps.ps1_compliant(), "PS1"),
        (caps.ps2_compliant(), "PS2"),
        (caps.low_touch_current(), "low touch current"),
        (caps.ground_pin(), "ground pin"),
        (caps.ground_pin_protective_earth(), "protective earth"),
        (caps.external_supply(), "external supply"),
        (caps.internal_battery(), "internal battery"),
    ] {
        if set {
            flags.push(name);
        }
    }
    if !flags.is_empty() {
        lines.push(flags.join(", "));
    }
    lines
}

/// One line for a Status message seen on `sop`.
pub fn describe_status(sop: Sop, status: &Status) -> String {
    if !sop.is_port() {
        return match status.cable_plug() {
            Some(plug) => format!(
                "Cable plug: {}{}",
                internal_temp(plug.internal_temp_celsius()),
                if plug.thermal_shutdown() {
                    ", thermal shutdown"
                } else {
                    ""
                }
            ),
            None => format!("Cable plug status: {:02X?}", status.as_bytes()),
        };
    }
    let Some(port) = status.port() else {
        return format!("Status: {:02X?}", status.as_bytes());
    };
    let mut parts = vec![
        internal_temp(port.internal_temp_celsius()),
        temperature_status_name(port.temperature_status()).to_string(),
    ];
    if port.external_power() {
        parts.push(
            if port.external_power_ac() {
                "AC power"
            } else {
                "DC power"
            }
            .to_string(),
        );
    }
    if port.battery_power() {
        parts.push("battery power".to_string());
    }
    for (set, name) in [
        (port.ocp_event(), "OCP event"),
        (port.otp_event(), "OTP event"),
        (port.ovp_event(), "OVP event"),
        (port.pps_current_limit(), "PPS current limit"),
    ] {
        if set {
            parts.push(name.to_string());
        }
    }
    if port.power_status() != 0 {
        parts.push(format!("power limited (flags 0x{:02X})", port.power_status()));
    }
    format!("Status: {}", parts.join(", "))
}

/// One line for a PPS_Status message.
pub fn describe_pps_status(status: &PpsStatus) -> String {
    let voltage = match status.output_voltage_mv() {
        Some(mv) => format!("{:.2} V", mv as f64 / 1000.0),
        None => "voltage not reported".to_string(),
    };
    let current = match status.output_current_ma() {
        Some(ma) => format!("{:.2} A", ma as f64 / 1000.0),
        None => "current not reported".to_string(),
    };
    format!(
        "PPS output {voltage}, {current}, {} mode, {}",
        if status.current_limit() {
            "current limit"
        } else {
            "constant voltage"
        },
        temperature_status_name(status.temperature_status())
    )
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

    fn message(timestamp_ms: u32, wire_hex: &str) -> PdEvent {
        PdEvent {
            timestamp: crate::DeviceTime::from_millis(timestamp_ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: crate::pd::Sop::from_index(0),
                wire_data: hex::decode(wire_hex.replace('_', "")).unwrap(),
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
    }

    #[test]
    fn unknown_status_is_diagnostic_and_preserves_decoder_context() {
        // Event 2 without a CC line is not a disconnection the firmware writes.
        let raw = [0x45, 0x34, 0x12, 0, 0, 0x02];
        let mut bytes = vec![0; crate::constants::PD_STATUS_SIZE];
        bytes.extend(raw);
        let stream = crate::pd::PdEventStream::from_bytes(bytes.into()).unwrap();
        assert!(matches!(&stream.events[0].data, PdEventData::UnknownStatus { code: 2, raw: saved } if saved == &raw));
        assert_eq!(stream.events[0].timestamp.as_millis(), 4660);
        let mut logger = PdLogger::new();
        logger.log_event(&message(0, SOURCE_CAPS));
        let entry = logger.log_event(&stream.events[0]);
        assert_eq!(entry.category, PdLogCategory::Diagnostic);
        assert_eq!(
            entry.details[0], "Flags: 45",
            "the record's first byte, not a timestamp byte"
        );
        assert!(entry.details[1].contains("45, 34, 12, 00, 00, 02"));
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
