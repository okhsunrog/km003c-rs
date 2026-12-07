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

mod displayport;
mod identity;
mod thunderbolt;

pub use displayport::*;
pub use identity::*;
pub use thunderbolt::*;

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
    vdm_description(sop, revision, header, vdos).0
}

pub(crate) fn vdm_description(
    sop: Sop,
    revision: SpecificationRevision,
    header: VdmHeader,
    vdos: &[u32],
) -> (Vec<String>, Option<String>) {
    let mut identity = None;
    let mut lines = vec![describe_header(header)];
    if let Some(ack) = discover_identity(sop, revision, header, vdos) {
        identity = Some(identity::identity_label(&ack));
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
    (lines, identity)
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

pub fn command_type_name(command_type: VdmCommandType) -> &'static str {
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
