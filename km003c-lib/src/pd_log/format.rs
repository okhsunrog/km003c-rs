//! Shared formatting: message names, header fields, PDOs and raw bytes.

use std::fmt::Write as _;

use uom::si::electric_current::milliampere;
use uom::si::electric_potential::millivolt;
use uom::si::power::microwatt;
use usbpd::PowerRole;
use usbpd::protocol_layer::message::data::source_capabilities::{Augmented, PowerDataObject};
use usbpd::protocol_layer::message::header::{
    ControlMessageType, DataMessageType, ExtendedMessageType, Header, MessageType,
};
use usbpd::units::{ElectricCurrent, ElectricPotential, Power};

use crate::pd::Sop;

// as 2 A), so these convert from the exact base units instead.
pub(crate) trait Amps {
    fn amps(self) -> f64;
}
pub(crate) trait Volts {
    fn volts(self) -> f64;
}
pub(crate) trait Watts {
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

/// The names whose flag is set, in order.
pub(crate) fn set_flags<const N: usize>(flags: [(bool, &str); N]) -> Vec<&str> {
    flags
        .into_iter()
        .filter_map(|(set, name)| set.then_some(name))
        .collect()
}

/// One PDO as a short line, such as `Fixed 9V @ 3.0A (27W) [USB]`.
pub fn format_pdo(pdo: &PowerDataObject) -> String {
    match pdo {
        PowerDataObject::FixedSupply(fixed) => {
            let voltage = fixed.voltage().volts();
            let current = fixed.max_current().amps();
            let flags = set_flags([
                (fixed.dual_role_power(), "DRP"),
                (fixed.usb_communications_capable(), "USB"),
                (fixed.dual_role_data(), "DRD"),
                (fixed.unconstrained_power(), "UP"),
                (fixed.epr_mode_capable(), "EPR"),
            ]);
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

pub(super) fn format_capabilities(capabilities: &[PowerDataObject], title: &str) -> Vec<String> {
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

/// Bytes as space-separated hex pairs, such as `45 34 12`.
pub fn format_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            text.push(' ');
        }
        let _ = write!(text, "{byte:02X}");
    }
    text
}
