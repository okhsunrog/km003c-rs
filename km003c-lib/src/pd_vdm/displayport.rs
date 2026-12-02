//! DisplayPort alternate mode VDMs in words.

use super::*;

/// The DisplayPort status or configuration a DisplayPort VDM carries: the
/// status of Status Update and Attention, the configuration of Configure.
pub fn describe_displayport_command(header: VdmHeader, vdos: &[u32]) -> Option<String> {
    let VdmHeader::Structured(header) = header else {
        return None;
    };
    if header.standard_or_vid() != DPTC_SID {
        return None;
    }
    let &vdo = vdos.first()?;
    let status_update = VdmCommand::SvidSpecific(u8::from(DisplayPortCommand::StatusUpdate));
    let configure = VdmCommand::SvidSpecific(u8::from(DisplayPortCommand::Configure));
    match header.command() {
        VdmCommand::Attention => Some(describe_displayport_status(DisplayPortStatus(vdo))),
        command if command == status_update => Some(describe_displayport_status(DisplayPortStatus(vdo))),
        command if command == configure => Some(describe_displayport_configure(DisplayPortConfigure(vdo))),
        _ => None,
    }
}

fn pins(mask: u8) -> String {
    let pins: String = pin_assignments(mask).collect();
    if pins.is_empty() { "none".to_string() } else { pins }
}

fn displayport_signalling(rate: u8) -> String {
    if rate == 0 {
        "no signalling bits".to_string()
    } else if rate == 0b0001 {
        "DP 1.3 rates (HBR3)".to_string()
    } else {
        format!("signalling 0b{rate:04b}")
    }
}

fn displayport_cable_name(cable: DisplayPortCableType) -> String {
    match cable {
        DisplayPortCableType::Passive => "passive cable".to_string(),
        DisplayPortCableType::Retimer => "re-timer cable".to_string(),
        DisplayPortCableType::Redriver => "re-driver cable".to_string(),
        DisplayPortCableType::Optical => "optical cable".to_string(),
        DisplayPortCableType::Reserved(code) => format!("reserved cable type {code}"),
    }
}

/// DisplayPort Capabilities in words.
pub fn describe_displayport_capabilities(caps: DisplayPortCapabilities) -> String {
    let capability = match caps.capability() {
        DisplayPortCapability::UfpD => "UFP_D (sink)".to_string(),
        DisplayPortCapability::DfpD => "DFP_D (source)".to_string(),
        DisplayPortCapability::UfpDAndDfpD => "UFP_D and DFP_D".to_string(),
        DisplayPortCapability::Reserved(code) => format!("reserved capability {code}"),
    };
    let pin_list = match caps.capability() {
        DisplayPortCapability::DfpD => format!("pins {}", pins(caps.effective_dfp_d_pins())),
        DisplayPortCapability::UfpDAndDfpD => format!(
            "pins as DFP_D {}, as UFP_D {}",
            pins(caps.effective_dfp_d_pins()),
            pins(caps.effective_ufp_d_pins())
        ),
        _ => format!("pins {}", pins(caps.effective_ufp_d_pins())),
    };
    let mut line = format!(
        "DisplayPort {capability}, {}, {pin_list}, {}",
        if caps.receptacle_indication() {
            "receptacle"
        } else {
            "captive plug"
        },
        displayport_signalling(caps.signaling_rate()),
    );
    if caps.usb20_signalling_not_used() {
        line.push_str(", no USB 2.0");
    }
    if caps.dpam_2_1() {
        line.push_str(&format!(", DPAM 2.1, {}", displayport_cable_name(caps.cable_type())));
        if caps.uhbr13_5() {
            line.push_str(", UHBR13.5");
        }
    }
    line
}

/// A DisplayPort Status VDO in words.
pub fn describe_displayport_status(status: DisplayPortStatus) -> String {
    let connection = match status.connection() {
        DisplayPortConnection::Disabled => "nothing connected".to_string(),
        DisplayPortConnection::DfpD => "DFP_D connected".to_string(),
        DisplayPortConnection::UfpD => "UFP_D connected".to_string(),
        DisplayPortConnection::Both => "DFP_D and UFP_D connected".to_string(),
        DisplayPortConnection::Reserved(code) => format!("reserved connection {code}"),
    };
    let mut flags = vec![
        connection,
        format!("HPD {}", if status.hpd_high() { "high" } else { "low" }),
    ];
    flags.extend(
        crate::pd_log::set_flags([
            (status.irq_hpd(), "IRQ_HPD"),
            (status.enabled(), "enabled"),
            (status.power_low(), "low power"),
            (status.multi_function_preferred(), "multi-function preferred"),
            (status.usb_configuration_request(), "USB configuration requested"),
            (status.exit_dp_mode_request(), "exit requested"),
        ])
        .into_iter()
        .map(str::to_string),
    );
    format!("DisplayPort status: {}", flags.join(", "))
}

/// A DisplayPort Configure VDO in words.
pub fn describe_displayport_configure(configure: DisplayPortConfigure) -> String {
    match configure.configuration() {
        DisplayPortConfiguration::Usb => "DisplayPort configure: USB".to_string(),
        configuration => format!(
            "DisplayPort configure: {}, pins {}, {}",
            match configuration {
                DisplayPortConfiguration::UfpUAsDfpD => "UFP_U as DFP_D".to_string(),
                DisplayPortConfiguration::UfpUAsUfpD => "UFP_U as UFP_D".to_string(),
                DisplayPortConfiguration::Reserved(code) => format!("reserved configuration {code}"),
                DisplayPortConfiguration::Usb => unreachable!(),
            },
            pins(configure.pin_assignment()),
            displayport_signalling(configure.signaling_rate()),
        ),
    }
}
