//! Vendor defined messages described for display, above all the Discover
//! Identity answer of a port partner or a cable's e-marker.
//!
//! The KM003C sends Discover Identity on SOP' itself while its on-screen
//! *Application > Modules > USB-C eMarker* module runs with a cable seated in
//! the socket (observed with firmware 1.9.5), so the cable's answer appears in
//! the PD stream. The decoding is [`DiscoverIdentityAck`] from `usbpd`; this
//! module only words it.

use crate::pd::Sop;
use usbpd::protocol_layer::message::Message;
use usbpd::protocol_layer::message::data::vendor_defined::{
    ActiveCableTermination, ActiveCableVdo1, ActiveCableVdo2, ActiveElement, CableAssembly, CableLatency,
    CablePlugProductType, ConnectorType, DPTC_SID, DfpProductType, DfpVdo, DiscoverIdentityAck, DiscoverModesAck,
    DiscoverSvidsAck, DisplayPortCableType, DisplayPortCapabilities, DisplayPortCapability, DisplayPortCommand,
    DisplayPortConfiguration, DisplayPortConfigure, DisplayPortConnection, DisplayPortStatus, IdentityResponder,
    MaxVbusVoltage, PD_SID, PassiveCableTermination, PassiveCableVdo, PhysicalConnection, ProductTypeVdos, SbuType,
    TBT_MODE, TBT_SVID, ThunderboltCableModeVdo, ThunderboltCableSpeed, ThunderboltDeviceModeVdo,
    ThunderboltRoundedSupport, U3CldPower, UfpProductType, UfpVdo, UnsupportedLayout, UsbHighestSpeed,
    VbusCurrentHandling, VdmCommand, VdmCommandType, VdmHeader, VdmVersionMajor, VdmVersionMinor, VpdVdo,
    pin_assignments,
};
use usbpd::protocol_layer::message::header::SpecificationRevision;

/// Who answers Discover Identity on a KM003C SOP number: the port partner on
/// SOP (0), a cable plug or VPD on SOP' (1) and SOP'' (2).
pub fn identity_responder(sop: Sop) -> IdentityResponder {
    if sop.is_port() {
        IdentityResponder::PortPartner
    } else {
        IdentityResponder::CablePlug
    }
}

/// Decode a Discover Identity ACK seen on `sop` in a message of `revision`,
/// or `None` for any other VDM.
pub fn discover_identity(
    sop: Sop,
    revision: SpecificationRevision,
    header: VdmHeader,
    vdos: &[u32],
) -> Option<DiscoverIdentityAck> {
    DiscoverIdentityAck::parse(identity_responder(sop), revision, header, vdos).ok()
}

/// The message's Specification Revision; a reserved code reads as PD 3.x.
pub fn message_revision(message: &Message) -> SpecificationRevision {
    message.header.spec_revision().unwrap_or(SpecificationRevision::R3_X)
}

/// The vendor's name from the USB ID Repository, with the `usb-ids` feature.
pub fn vendor_name(vid: u16) -> Option<&'static str> {
    #[cfg(feature = "usb-ids")]
    {
        use usb_ids::FromId;
        usb_ids::Vendor::from_id(vid).map(usb_ids::Vendor::name)
    }
    #[cfg(not(feature = "usb-ids"))]
    {
        let _ = vid;
        None
    }
}

/// A vendor ID with its name when known, such as `0x060F (Joinsoon Electronics Mfg. Co., Ltd)`.
pub fn vid_label(vid: u16) -> String {
    match vendor_name(vid) {
        Some(name) => format!("0x{vid:04X} ({name})"),
        None => format!("0x{vid:04X}"),
    }
}

/// Decode a Discover Identity ACK from a captured wire message (message
/// header first) seen on `sop`, or `None` for any other message.
pub fn discover_identity_from_wire(sop: Sop, wire_data: &[u8]) -> Option<DiscoverIdentityAck> {
    if wire_data.len() < 2 {
        return None;
    }
    let message = Message::from_bytes(wire_data).ok()?;
    DiscoverIdentityAck::from_message(identity_responder(sop), &message).ok()
}

/// Detail lines for a vendor defined message seen on `sop`: the VDM header,
/// then the identity for a Discover Identity ACK or the raw VDOs otherwise.
pub fn describe_vdm(sop: Sop, revision: SpecificationRevision, header: VdmHeader, vdos: &[u32]) -> Vec<String> {
    let mut lines = vec![describe_header(header)];
    if let Some(ack) = discover_identity(sop, revision, header, vdos) {
        lines.extend(describe_identity(&ack));
    } else if let Ok(ack) = DiscoverSvidsAck::parse(header, vdos) {
        lines.push(describe_svids(&ack));
    } else if let Ok(ack) = DiscoverModesAck::parse(header, vdos) {
        lines.extend(describe_modes(sop, &ack));
    } else if let Some(line) = describe_displayport_command(header, vdos) {
        lines.push(line);
    } else if !vdos.is_empty() {
        lines.push(format!("VDOs: {}", hex_words(vdos)));
    }
    lines
}

/// The name of a well-known SVID.
pub fn svid_name(svid: u16) -> Option<&'static str> {
    match svid {
        PD_SID => Some("PD SID"),
        DPTC_SID => Some("DisplayPort"),
        TBT_SVID => Some("Thunderbolt"),
        _ => None,
    }
}

fn svid_label(svid: u16) -> String {
    match svid_name(svid) {
        Some(name) => format!("0x{svid:04X} ({name})"),
        None => format!("0x{svid:04X}"),
    }
}

/// One line for a Discover SVIDs ACK, such as `SVIDs: 0x8087 (Thunderbolt), 0x1E4E`.
pub fn describe_svids(ack: &DiscoverSvidsAck) -> String {
    let svids = if ack.svids().is_empty() {
        "none".to_string()
    } else {
        ack.svids()
            .iter()
            .map(|&svid| svid_label(svid))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let more = if ack.complete { "" } else { " (more follow)" };
    format!("SVIDs: {svids}{more}")
}

/// One line per mode of a Discover Modes ACK seen on `sop`.
pub fn describe_modes(sop: Sop, ack: &DiscoverModesAck) -> Vec<String> {
    ack.modes()
        .iter()
        .enumerate()
        .map(|(index, &mode)| {
            let description = match (ack.svid(), sop) {
                (TBT_SVID, Sop::Sop) => describe_thunderbolt_device_mode(ThunderboltDeviceModeVdo(mode)),
                (TBT_SVID, _) => describe_thunderbolt_cable_mode(ThunderboltCableModeVdo(mode)),
                (DPTC_SID, _) => describe_displayport_capabilities(DisplayPortCapabilities(mode)),
                _ => format!("0x{mode:08X}"),
            };
            format!("Mode {} of {}: {description}", index + 1, svid_label(ack.svid()))
        })
        .collect()
}

/// A Thunderbolt 3 cable mode VDO in words.
pub fn describe_thunderbolt_cable_mode(mode: ThunderboltCableModeVdo) -> String {
    let speed = match mode.cable_speed() {
        ThunderboltCableSpeed::Usb32Gen1 => "USB 3.2 Gen 1 cable".to_string(),
        ThunderboltCableSpeed::Usb32Gen2Passive => "10 Gb/s".to_string(),
        ThunderboltCableSpeed::Gbps10And20 => "10 and 20 Gb/s".to_string(),
        ThunderboltCableSpeed::Reserved(code) => format!("reserved speed {code}"),
    };
    let rounded = match mode.rounded_support() {
        ThunderboltRoundedSupport::Gen3NonRounded => "Gen 3 non-rounded".to_string(),
        ThunderboltRoundedSupport::Gen3Gen4RoundedAndNonRounded => "Gen 3/Gen 4 rounded and non-rounded".to_string(),
        ThunderboltRoundedSupport::Reserved(code) => format!("reserved rounding {code}"),
    };
    let mut line = format!(
        "Thunderbolt cable, {speed}, {rounded}, {}",
        if mode.active() { "active" } else { "passive" }
    );
    if mode.active() {
        line.push_str(if mode.retimer() { ", re-timer" } else { ", re-driver" });
        line.push_str(if mode.unidirectional_link_training() {
            ", unidirectional link training"
        } else {
            ", bidirectional link training"
        });
    }
    if mode.optical() {
        line.push_str(", optical");
    }
    if mode.tbt_mode() != TBT_MODE {
        line.push_str(&format!(", mode field 0x{:04X}", mode.tbt_mode()));
    }
    line
}

/// A Thunderbolt 3 device mode VDO in words.
pub fn describe_thunderbolt_device_mode(mode: ThunderboltDeviceModeVdo) -> String {
    let mut line = format!(
        "Thunderbolt device, {} adapter",
        if mode.tbt3_adapter() {
            "Thunderbolt 3"
        } else {
            "legacy Thunderbolt"
        }
    );
    if mode.tbt_mode() != TBT_MODE {
        line.push_str(&format!(", mode field 0x{:04X}", mode.tbt_mode()));
    }
    line
}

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
    for (set, name) in [
        (status.irq_hpd(), "IRQ_HPD"),
        (status.enabled(), "enabled"),
        (status.power_low(), "low power"),
        (status.multi_function_preferred(), "multi-function preferred"),
        (status.usb_configuration_request(), "USB configuration requested"),
        (status.exit_dp_mode_request(), "exit requested"),
    ] {
        if set {
            flags.push(name.to_string());
        }
    }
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

/// One line for a VDM header, such as `Discover Identity ACK, PD SID, SVDM 2.1`.
pub fn describe_header(header: VdmHeader) -> String {
    match header {
        VdmHeader::Unstructured(header) => format!(
            "Unstructured VDM, VID 0x{:04X}, data 0x{:04X}",
            header.standard_or_vid(),
            header.data()
        ),
        VdmHeader::Structured(header) => {
            let svid = match header.standard_or_vid() {
                PD_SID => "PD SID".to_string(),
                svid => format!("SVID 0x{svid:04X}"),
            };
            let position = match header.object_position() {
                0 => String::new(),
                position => format!(", object {position}"),
            };
            format!(
                "{} {}, {svid}, SVDM {}{position}",
                command_name(header.command()),
                command_type_name(header.command_type()),
                version_name(header.vdm_version_major(), header.vdm_version_minor()),
            )
        }
    }
}

/// Detail lines for a Discover Identity ACK: who answered, then one line per
/// product type VDO.
pub fn describe_identity(ack: &DiscoverIdentityAck) -> Vec<String> {
    let xid = match ack.cert_stat.xid() {
        0 => "no XID".to_string(),
        xid => format!("XID 0x{xid:08X}"),
    };
    let mut lines = vec![format!(
        "{}, VID {}, PID 0x{:04X}, bcdDevice 0x{:04X}, {xid}",
        product_type_name(ack),
        vid_label(ack.id_header.usb_vendor_id()),
        ack.product.usb_product_id(),
        ack.product.bcd_device(),
    )];
    let connector = match ack.id_header.connector_type() {
        ConnectorType::UsbTypeCPlug => "Type-C plug",
        ConnectorType::UsbTypeCReceptacle => "Type-C receptacle",
        ConnectorType::Legacy => "not stated",
        ConnectorType::Reserved => "reserved",
    };
    let mut capable = Vec::new();
    if ack.id_header.usb_host_capable() {
        capable.push("USB host");
    }
    if ack.id_header.usb_device_capable() {
        capable.push("USB device");
    }
    if ack.id_header.modal_operation_supported() {
        capable.push("alternate modes");
    }
    lines.push(if capable.is_empty() {
        format!("Connector: {connector}")
    } else {
        format!("Connector: {connector}; capable of: {}", capable.join(", "))
    });

    match ack.product_type_vdos {
        ProductTypeVdos::None => {}
        ProductTypeVdos::Ufp(ufp) => lines.push(describe_ufp(ufp)),
        ProductTypeVdos::Dfp(dfp) => lines.push(describe_dfp(dfp)),
        ProductTypeVdos::Drd { ufp, dfp } => {
            lines.push(describe_ufp(ufp));
            lines.push(describe_dfp(dfp));
        }
        ProductTypeVdos::PassiveCable(cable) => lines.push(describe_passive_cable(cable)),
        ProductTypeVdos::ActiveCable { vdo1, vdo2 } => {
            lines.push(describe_active_cable(vdo1));
            lines.push(describe_active_cable_vdo2(vdo2));
        }
        ProductTypeVdos::Vpd(vpd) => lines.push(describe_vpd(vpd)),
        ProductTypeVdos::Unsupported { layout, vdos } => {
            let reason = match layout {
                UnsupportedLayout::StructuredVdmVersion { major, minor } => {
                    format!("SVDM {} uses another layout", version_name(major, minor))
                }
                UnsupportedLayout::VdoVersion(version) => format!("VDO version {version} is not a known layout"),
                UnsupportedLayout::SpecificationRevision(revision) => {
                    format!("a PD {}.0 message uses another layout", revision + 1)
                }
            };
            lines.push(format!(
                "Product type VDOs not decoded ({reason}): {}",
                hex_words(vdos.as_slice())
            ));
        }
    }
    lines
}

/// What answered: the cable plug product type, or the port partner's UFP and DFP types.
pub fn product_type_name(ack: &DiscoverIdentityAck) -> String {
    let id_header = ack.id_header;
    match ack.responder {
        IdentityResponder::CablePlug => cable_plug_product_type_name(id_header.product_type_cable_plug()),
        IdentityResponder::PortPartner => match (id_header.product_type_ufp(), id_header.product_type_dfp()) {
            (UfpProductType::NotUfp, DfpProductType::NotDfp) => "Undefined product".to_string(),
            (ufp, DfpProductType::NotDfp) => ufp_product_type_name(ufp),
            (UfpProductType::NotUfp, dfp) => dfp_product_type_name(dfp),
            (ufp, dfp) => format!("{} / {}", ufp_product_type_name(ufp), dfp_product_type_name(dfp)),
        },
    }
}

/// One line for a Passive Cable VDO.
pub fn describe_passive_cable(cable: PassiveCableVdo) -> String {
    format!(
        "Passive cable: {}, {}, {}, latency {}, {}, {}, EPR {}, HW {} FW {}",
        usb_speed_name(cable.usb_highest_speed()),
        match cable.vbus_current() {
            // Every USB Type-C cable carries 3 A.
            VbusCurrentHandling::Reserved(code) => format!("reserved current {code} (3 A assumed)"),
            current => current_name(current),
        },
        voltage_name(cable.max_vbus_voltage()),
        latency_name(cable.cable_latency()),
        cable_assembly_name(cable.cable_assembly()),
        passive_termination_name(cable.termination()),
        yes_no(cable.epr_capable()),
        cable.hw_version(),
        cable.fw_version(),
    )
}

/// One line for an Active Cable VDO 1.
pub fn describe_active_cable(cable: ActiveCableVdo1) -> String {
    let vbus = if cable.vbus_through_cable() {
        format!(
            "{}, {}",
            current_name(cable.vbus_current()),
            voltage_name(cable.max_vbus_voltage())
        )
    } else {
        "no VBUS wire".to_string()
    };
    let sbu = if cable.sbu_not_supported() {
        "no SBU"
    } else {
        match cable.sbu_type() {
            SbuType::Passive => "passive SBU",
            SbuType::Active => "active SBU",
        }
    };
    format!(
        "Active cable: {}, {vbus}, latency {}, {}, {}, {sbu}, SOP'' {}, EPR {}, HW {} FW {}",
        usb_speed_name(cable.usb_highest_speed()),
        latency_name(cable.cable_latency()),
        cable_assembly_name(cable.cable_assembly()),
        active_termination_name(cable.termination()),
        if cable.sop_double_prime_controller_present() {
            "present"
        } else {
            "absent"
        },
        yes_no(cable.epr_capable()),
        cable.hw_version(),
        cable.fw_version(),
    )
}

/// One line for an Active Cable VDO 2.
pub fn describe_active_cable_vdo2(cable: ActiveCableVdo2) -> String {
    let mut supports = Vec::new();
    if !cable.usb4_not_supported() {
        supports.push(if cable.usb4_asymmetric_mode() {
            "USB4 (asymmetric)".to_string()
        } else {
            "USB4".to_string()
        });
    }
    if !cable.usb32_not_supported() {
        supports.push("USB 3.2".to_string());
    }
    if !cable.usb2_not_supported() {
        supports.push(format!("USB 2.0 ({} hub hops)", cable.usb2_hub_hops_consumed()));
    }
    let supports = if supports.is_empty() {
        "no USB data".to_string()
    } else {
        supports.join(", ")
    };
    format!(
        "Active cable VDO 2: {} {}{}, {} lane{}, {}, {supports}, U3/CLd {}, U3 to U0 {}, max {} °C, shutdown {} °C",
        match cable.physical_connection() {
            PhysicalConnection::Copper => "copper",
            PhysicalConnection::Optical => "optical",
        },
        match cable.active_element() {
            ActiveElement::Redriver => "re-driver",
            ActiveElement::Retimer => "re-timer",
        },
        if cable.optically_isolated() {
            ", optically isolated"
        } else {
            ""
        },
        if cable.two_lanes() { "two" } else { "one" },
        if cable.two_lanes() { "s" } else { "" },
        if cable.gen2_or_higher() {
            "Gen 2 or higher"
        } else {
            "Gen 1"
        },
        u3_cld_power_name(cable.u3_cld_power()),
        if cable.u3_to_u0_through_u3s() {
            "through U3S"
        } else {
            "direct"
        },
        cable.max_operating_temperature_celsius(),
        cable.shutdown_temperature_celsius(),
    )
}

/// One line for a VCONN Powered USB Device VDO.
pub fn describe_vpd(vpd: VpdVdo) -> String {
    let charge_through = match vpd.charge_through_current() {
        Some(current) => format!(
            "charge-through {} A, VBUS {} mΩ, ground {} mΩ",
            current.get::<uom::si::electric_current::ampere>(),
            vpd.vbus_impedance_milliohms().unwrap_or_default(),
            vpd.ground_impedance_milliohms().unwrap_or_default(),
        ),
        None => "no charge-through".to_string(),
    };
    format!("VPD: {charge_through}, HW {} FW {}", vpd.hw_version(), vpd.fw_version())
}

/// One line for a UFP VDO.
pub fn describe_ufp(ufp: UfpVdo) -> String {
    let mut devices = Vec::new();
    if ufp.usb4_device_capable() {
        devices.push("USB4");
    }
    if ufp.usb32_device_capable() {
        devices.push("USB 3.2");
    }
    if ufp.usb2_device_capable() {
        devices.push("USB 2.0");
    }
    if ufp.usb2_billboard_only() {
        devices.push("USB 2.0 Billboard only");
    }
    let mut line = format!(
        "UFP: {} device, {}",
        if devices.is_empty() {
            "no USB".to_string()
        } else {
            devices.join("/")
        },
        usb_speed_name(ufp.usb_highest_speed())
    );
    let mut modes = Vec::new();
    if ufp.tbt3_alternate_mode() {
        modes.push("TBT3");
    }
    if ufp.reconfiguring_alternate_modes() {
        modes.push("reconfiguring");
    }
    if ufp.non_reconfiguring_alternate_modes() {
        modes.push("non-reconfiguring");
    }
    if !modes.is_empty() {
        line.push_str(&format!(", alternate modes: {}", modes.join(", ")));
        if ufp.vconn_required() {
            match ufp.vconn_power().power() {
                Some(power) => line.push_str(&format!(
                    ", needs VCONN {} W",
                    f64::from(power.get::<uom::si::power::milliwatt>()) / 1000.0
                )),
                None => line.push_str(", needs VCONN"),
            }
        }
        line.push_str(if ufp.vbus_not_required() {
            ", works without VBUS"
        } else {
            ", needs VBUS"
        });
    }
    line
}

/// One line for a DFP VDO.
pub fn describe_dfp(dfp: DfpVdo) -> String {
    let mut hosts = Vec::new();
    if dfp.usb4_host_capable() {
        hosts.push("USB4");
    }
    if dfp.usb32_host_capable() {
        hosts.push("USB 3.2");
    }
    if dfp.usb2_host_capable() {
        hosts.push("USB 2.0");
    }
    format!(
        "DFP: {} host, port {}",
        if hosts.is_empty() {
            "no USB".to_string()
        } else {
            hosts.join("/")
        },
        dfp.port_number()
    )
}

/// The VDM command name.
pub fn command_name(command: VdmCommand) -> String {
    match command {
        VdmCommand::DiscoverIdentity => "Discover Identity".to_string(),
        VdmCommand::DiscoverSVIDS => "Discover SVIDs".to_string(),
        VdmCommand::DiscoverModes => "Discover Modes".to_string(),
        VdmCommand::EnterMode => "Enter Mode".to_string(),
        VdmCommand::ExitMode => "Exit Mode".to_string(),
        VdmCommand::Attention => "Attention".to_string(),
        VdmCommand::SvidSpecific(command) => format!("SVID command 0x{command:02X}"),
        VdmCommand::Reserved(command) => format!("Reserved command {command}"),
    }
}

fn command_type_name(command_type: VdmCommandType) -> &'static str {
    match command_type {
        VdmCommandType::InitiatorREQ => "REQ",
        VdmCommandType::ResponderACK => "ACK",
        VdmCommandType::ResponderNAK => "NAK",
        VdmCommandType::ResponderBSY => "BUSY",
    }
}

fn version_name(major: VdmVersionMajor, minor: VdmVersionMinor) -> String {
    match (major, minor) {
        (VdmVersionMajor::Version10, _) => "1.0".to_string(),
        (VdmVersionMajor::Version2x, VdmVersionMinor::Version20) => "2.0".to_string(),
        (VdmVersionMajor::Version2x, VdmVersionMinor::Version21) => "2.1".to_string(),
        (VdmVersionMajor::Version2x, VdmVersionMinor::Reserved(minor)) => format!("2.{minor} (reserved)"),
        (VdmVersionMajor::Reserved(major), _) => format!("reserved {major}"),
    }
}

/// The cable plug product type name.
pub fn cable_plug_product_type_name(product_type: CablePlugProductType) -> String {
    match product_type {
        CablePlugProductType::NotCablePlug => "Not a cable plug".to_string(),
        CablePlugProductType::PassiveCable => "Passive cable".to_string(),
        CablePlugProductType::ActiveCable => "Active cable".to_string(),
        CablePlugProductType::Vpd => "VCONN-powered USB device".to_string(),
        CablePlugProductType::Reserved(code) => format!("Reserved cable plug type {code}"),
    }
}

fn ufp_product_type_name(product_type: UfpProductType) -> String {
    match product_type {
        UfpProductType::NotUfp => "Not a UFP".to_string(),
        UfpProductType::PdUsbHub => "PDUSB hub".to_string(),
        UfpProductType::PdUsbPeripheral => "PDUSB peripheral".to_string(),
        UfpProductType::Psd => "Power sink device".to_string(),
        UfpProductType::Reserved(code) => format!("Reserved UFP type {code}"),
    }
}

fn dfp_product_type_name(product_type: DfpProductType) -> String {
    match product_type {
        DfpProductType::NotDfp => "Not a DFP".to_string(),
        DfpProductType::PdUsbHub => "PDUSB hub".to_string(),
        DfpProductType::PdUsbHost => "PDUSB host".to_string(),
        DfpProductType::PowerBrick => "Power brick".to_string(),
        DfpProductType::Reserved(code) => format!("Reserved DFP type {code}"),
    }
}

/// The USB Highest Speed as the specification lists it.
pub fn usb_speed_name(speed: UsbHighestSpeed) -> String {
    match speed {
        UsbHighestSpeed::Usb2Only => "USB 2.0 only".to_string(),
        UsbHighestSpeed::Usb32Gen1 => "USB 3.2 Gen 1".to_string(),
        UsbHighestSpeed::Usb32Usb4Gen2 => "USB 3.2/USB4 Gen 2".to_string(),
        UsbHighestSpeed::Usb4Gen3 => "USB4 Gen 3".to_string(),
        UsbHighestSpeed::Usb4Gen4 => "USB4 Gen 4".to_string(),
        UsbHighestSpeed::Reserved(code) => format!("reserved speed {code}"),
    }
}

fn current_name(current: VbusCurrentHandling) -> String {
    match current {
        VbusCurrentHandling::A3 => "3 A".to_string(),
        VbusCurrentHandling::A5 => "5 A".to_string(),
        VbusCurrentHandling::Reserved(code) => format!("reserved current {code}"),
    }
}

/// The maximum VBUS voltage; a deprecated code shows what it counts as.
pub fn voltage_name(voltage: MaxVbusVoltage) -> &'static str {
    match voltage {
        MaxVbusVoltage::V20 => "20 V",
        MaxVbusVoltage::V30 => "20 V (deprecated 30 V code)",
        MaxVbusVoltage::V40 => "20 V (deprecated 40 V code)",
        MaxVbusVoltage::V50 => "50 V",
    }
}

/// The cable latency and the length it suggests.
pub fn latency_name(latency: CableLatency) -> String {
    match latency {
        CableLatency::Under10ns => "<10 ns (~1 m)".to_string(),
        CableLatency::From10To20ns => "10-20 ns (~2 m)".to_string(),
        CableLatency::From20To30ns => "20-30 ns (~3 m)".to_string(),
        CableLatency::From30To40ns => "30-40 ns (~4 m)".to_string(),
        CableLatency::From40To50ns => "40-50 ns (~5 m)".to_string(),
        CableLatency::From50To60ns => "50-60 ns (~6 m)".to_string(),
        CableLatency::From60To70ns => "60-70 ns (~7 m)".to_string(),
        CableLatency::Over70ns => ">70 ns (>7 m)".to_string(),
        CableLatency::Ns1000 => "1000 ns (~100 m)".to_string(),
        CableLatency::Ns2000 => "2000 ns (~200 m)".to_string(),
        CableLatency::Ns3000 => "3000 ns (~300 m)".to_string(),
        CableLatency::Reserved(code) => format!("reserved code {code}"),
    }
}

fn cable_assembly_name(assembly: CableAssembly) -> String {
    match assembly {
        CableAssembly::TypeCToTypeC => "Type-C to Type-C".to_string(),
        CableAssembly::Captive => "captive".to_string(),
        CableAssembly::Reserved(code) => format!("reserved plug type {code}"),
    }
}

fn passive_termination_name(termination: PassiveCableTermination) -> String {
    match termination {
        PassiveCableTermination::VconnNotRequired => "VCONN not required".to_string(),
        PassiveCableTermination::VconnRequired => "VCONN required".to_string(),
        PassiveCableTermination::Reserved(code) => format!("reserved termination {code}"),
    }
}

fn active_termination_name(termination: ActiveCableTermination) -> String {
    match termination {
        ActiveCableTermination::OneEndActive => "one end active".to_string(),
        ActiveCableTermination::BothEndsActive => "both ends active".to_string(),
        ActiveCableTermination::Reserved(code) => format!("reserved termination {code}"),
    }
}

fn u3_cld_power_name(power: U3CldPower) -> String {
    match power {
        U3CldPower::Over10mW => ">10 mW".to_string(),
        U3CldPower::From5To10mW => "5-10 mW".to_string(),
        U3CldPower::From1To5mW => "1-5 mW".to_string(),
        U3CldPower::From0_5To1mW => "0.5-1 mW".to_string(),
        U3CldPower::From0_2To0_5mW => "0.2-0.5 mW".to_string(),
        U3CldPower::From50To200uW => "50-200 µW".to_string(),
        U3CldPower::Under50uW => "<50 µW".to_string(),
        U3CldPower::Reserved(code) => format!("reserved {code}"),
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Words as `0x0000ABCD`, separated by spaces.
pub fn hex_words(words: &[u32]) -> String {
    words
        .iter()
        .map(|word| format!("0x{word:08X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use usbpd::protocol_layer::message::data::vendor_defined::{VdmHeaderStructured, VdmHeaderUnstructured, VdmType};

    use super::*;

    const R3: SpecificationRevision = SpecificationRevision::R3_X;

    fn ack_header() -> VdmHeader {
        VdmHeader::Structured(
            VdmHeaderStructured::default()
                .with_standard_or_vid(PD_SID)
                .with_vdm_version_major(VdmVersionMajor::Version2x)
                .with_vdm_version_minor(VdmVersionMinor::Version21)
                .with_command_type(VdmCommandType::ResponderACK)
                .with_command(VdmCommand::DiscoverIdentity),
        )
    }

    #[test]
    fn spec_example_active_cable_is_described() {
        // PD 3.2 Appendix C.1.2, with the VDO version 1.3 real PD 3.x
        // cables send instead of the example's 1.2.
        let vdo1 = 0b011 << 21 | 0b10 << 18 | 1 << 13 | 0b11 << 11 | 0b01 << 5 | 1 << 4 | 1 << 3;
        let vdo2 = 70 << 24 | 80 << 16 | 0b010 << 12 | 2 << 6 | 1 << 3 | 1;
        let lines = describe_vdm(
            Sop::from_index(1),
            R3,
            ack_header(),
            &[0b100 << 27 | 1 << 26 | 0x1234, 7, 0x5678_0100, vdo1, vdo2],
        );
        assert_eq!(
            lines,
            [
                "Discover Identity ACK, PD SID, SVDM 2.1",
                &format!(
                    "Active cable, VID {}, PID 0x5678, bcdDevice 0x0100, XID 0x00000007",
                    vid_label(0x1234)
                ),
                "Connector: not stated; capable of: alternate modes",
                "Active cable: USB 2.0 only, 3 A, 20 V, latency <10 ns (~1 m), Type-C to Type-C, both ends active, \
                 passive SBU, SOP'' present, EPR no, HW 0 FW 0",
                "Active cable VDO 2: copper re-driver, two lanes, Gen 2 or higher, USB4, USB 3.2, USB 2.0 (2 hub \
                 hops), U3/CLd 1-5 mW, U3 to U0 direct, max 70 °C, shutdown 80 °C",
            ]
        );
    }

    #[test]
    fn port_partner_identity_is_described() {
        let id_header = 1 << 31 | 1 << 30 | 0b010 << 27 | 0b011 << 23 | 0x1209;
        let ufp = 0b011 << 29 | 1 << 26 | 0b010;
        let dfp = 0b010 << 29 | 0b011 << 24 | 2;
        let lines = describe_vdm(Sop::from_index(0), R3, ack_header(), &[id_header, 0, 0, ufp, 0, dfp]);
        assert_eq!(
            lines[1],
            format!(
                "PDUSB peripheral / Power brick, VID {}, PID 0x0000, bcdDevice 0x0000, no XID",
                vid_label(0x1209)
            )
        );
        assert_eq!(lines[2], "Connector: not stated; capable of: USB host, USB device");
        assert_eq!(lines[3], "UFP: USB 3.2 device, USB 3.2/USB4 Gen 2");
        assert_eq!(lines[4], "DFP: USB 3.2/USB 2.0 host, port 2");
        // On SOP' the same bits announce a passive cable, whose Cable VDO is missing here.
        assert!(discover_identity(Sop::from_index(0), R3, ack_header(), &[0b011 << 27, 0, 0]).is_some());
        assert!(discover_identity(Sop::from_index(1), R3, ack_header(), &[0b011 << 27, 0, 0]).is_none());
    }

    #[test]
    fn unstructured_and_short_messages() {
        let header = VdmHeader::Unstructured(
            VdmHeaderUnstructured(0)
                .with_standard_or_vid(0x2E8A)
                .with_vdm_type(VdmType::Unstructured)
                .with_data(0x42),
        );
        assert_eq!(
            describe_vdm(Sop::from_index(0), R3, header, &[1]),
            ["Unstructured VDM, VID 0x2E8A, data 0x0042", "VDOs: 0x00000001"]
        );
        assert!(discover_identity_from_wire(Sop::from_index(1), &[]).is_none());
        assert!(discover_identity_from_wire(Sop::from_index(1), &[0x8F]).is_none());
        // A GoodCRC is not a VDM.
        assert!(discover_identity_from_wire(Sop::from_index(1), &[0x41, 0x02]).is_none());
        // A deprecated voltage code says what it counts as.
        assert_eq!(voltage_name(MaxVbusVoltage::V30), "20 V (deprecated 30 V code)");
    }

    #[test]
    fn unsupported_layouts_keep_their_vdos() {
        let svdm_1_0 = VdmHeader::Structured(
            VdmHeaderStructured::default()
                .with_standard_or_vid(PD_SID)
                .with_command_type(VdmCommandType::ResponderACK)
                .with_command(VdmCommand::DiscoverIdentity),
        );
        let vdos = [0b011 << 27 | 0x05AC, 0, 0, 0x0000_0640];
        let lines = describe_vdm(Sop::from_index(1), SpecificationRevision::R2_0, svdm_1_0, &vdos);
        assert_eq!(lines[0], "Discover Identity ACK, PD SID, SVDM 1.0");
        assert_eq!(
            lines[3],
            "Product type VDOs not decoded (a PD 2.0 message uses another layout): 0x00000640"
        );
        // A PD 3.x cable answering in SVDM 1.0 keeps its PD 3.x VDOs.
        assert!(describe_vdm(Sop::from_index(1), R3, svdm_1_0, &vdos)[3].starts_with("Passive cable: "));
        let lines = describe_vdm(Sop::from_index(1), R3, ack_header(), &[0b011 << 27, 0, 0, 1 << 21]);
        assert_eq!(
            lines[3],
            "Product type VDOs not decoded (VDO version 1 is not a known layout): 0x00200000"
        );
        // A reserved current code falls back to the Type-C default.
        assert!(describe_passive_cable(PassiveCableVdo(0)).contains("reserved current 0 (3 A assumed)"));
    }

    #[test]
    fn svids_and_thunderbolt_modes_are_described() {
        // Discover SVIDs ACK of a USB4 Gen 3 passive cable.
        let header = VdmHeader::from(0xFF00_A042);
        assert_eq!(
            describe_vdm(Sop::from_index(1), R3, header, &[0x8087_1E4E, 0]),
            [
                "Discover SVIDs ACK, PD SID, SVDM 2.0",
                "SVIDs: 0x8087 (Thunderbolt), 0x1E4E"
            ]
        );
        assert_eq!(
            describe_vdm(Sop::from_index(1), R3, header, &[0x0001_0002; 6])[1],
            "SVIDs: 0x0001, 0x0002, 0x0001, 0x0002, 0x0001, 0x0002, 0x0001, 0x0002, 0x0001, 0x0002, 0x0001, 0x0002 \
             (more follow)"
        );

        let modes = VdmHeader::from(0x8087_A043);
        let cable = u32::from(TBT_MODE) | 0b011 << 16 | 0b01 << 19 | 1 << 22 | 1 << 25;
        assert_eq!(
            describe_vdm(Sop::from_index(1), R3, modes, &[cable]),
            [
                "Discover Modes ACK, SVID 0x8087, SVDM 2.0",
                "Mode 1 of 0x8087 (Thunderbolt): Thunderbolt cable, 10 and 20 Gb/s, Gen 3/Gen 4 rounded and \
                 non-rounded, active, re-timer, bidirectional link training",
            ]
        );
        assert_eq!(
            describe_vdm(Sop::from_index(0), R3, modes, &[u32::from(TBT_MODE) | 1 << 16])[1],
            "Mode 1 of 0x8087 (Thunderbolt): Thunderbolt device, Thunderbolt 3 adapter"
        );
        assert_eq!(
            describe_vdm(Sop::from_index(0), R3, VdmHeader::from(0xFF01_A043), &[0x0000_0C05])[1],
            "Mode 1 of 0xFF01 (DisplayPort): DisplayPort UFP_D (sink), captive plug, pins CD, DP 1.3 rates (HBR3)"
        );
    }
}
