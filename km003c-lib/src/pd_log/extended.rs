//! Detail lines for revision, status and other informational messages.

use usbpd::protocol_layer::message::data::revision::RevisionDataObject;
use usbpd::protocol_layer::message::extended::Extended;
use usbpd::protocol_layer::message::extended::manufacturer_info::{
    GetManufacturerInfo, ManufacturerInfo, ManufacturerInfoTarget,
};
use usbpd::protocol_layer::message::extended::source_capabilities_extended::SourceCapabilitiesExtended;
use usbpd::protocol_layer::message::extended::status::{PpsStatus, Status, TemperatureStatus};

use crate::pd::Sop;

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
        Some(mv) => format!("{:.2} V", f64::from(mv) / 1000.0),
        None => "voltage not reported".to_string(),
    };
    let current = match status.output_current_ma() {
        Some(ma) => format!("{:.2} A", f64::from(ma) / 1000.0),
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
