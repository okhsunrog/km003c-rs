//! Discover Identity answers in words: who answered and its product VDOs.

use super::*;

pub(super) fn identity_label(ack: &DiscoverIdentityAck) -> String {
    let vid = ack.id_header.usb_vendor_id();
    let mut label = product_type_name(ack);
    if let ProductTypeVdos::PassiveCable(cable) = ack.product_type_vdos {
        label.push_str(&format!(
            " · {} · {} · {}",
            current_name(cable.vbus_current()),
            voltage_name(cable.max_vbus_voltage()),
            usb_speed_name(cable.usb_highest_speed())
        ));
        if cable.epr_capable() {
            label.push_str(" · EPR");
        }
    }
    label.push_str(&format!(" · {vid:04X}:{:04X}", ack.product.usb_product_id()));
    if let Some(name) = vendor_name(vid) {
        label.push_str(&format!(" ({name})"));
    }
    label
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
    let capable = crate::pd_log::set_flags([
        (ack.id_header.usb_host_capable(), "USB host"),
        (ack.id_header.usb_device_capable(), "USB device"),
        (ack.id_header.modal_operation_supported(), "alternate modes"),
    ]);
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
