use std::time::{Duration, Instant};

use clap::Args;
use km003c_lib::packet::{Attribute, AttributeSet};
use km003c_lib::pd::PdEventData;
use km003c_lib::pd_vdm::{self, discover_identity_from_wire};
use km003c_lib::uom::si::electric_current::ampere;
use km003c_lib::uom::si::electric_potential::volt;
use km003c_lib::usbpd::protocol_layer::message::data::vendor_defined::{
    ActiveCableVdo1, ActiveCableVdo2, CableAssembly, DiscoverIdentityAck, PassiveCableTermination, PassiveCableVdo,
    ProductTypeVdos, VpdVdo,
};
use km003c_lib::{KM003C, PdEvent};
use serde_json::{Value, json};

use crate::Result;

#[derive(Debug, Args)]
pub struct CableArgs {
    /// Seconds to wait for the cable's answer.
    #[arg(short, long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout: u64,
    /// Print the identity as JSON.
    #[arg(long)]
    pub json: bool,
}

/// The first Discover Identity ACK from a cable plug (SOP' or SOP'').
struct CableIdentity {
    sop: u8,
    ack: DiscoverIdentityAck,
}

/// Wait for the seated cable's Discover Identity answer and print it.
///
/// The meter queries the cable's e-marker itself when its USB-C eMarker
/// module runs; the host cannot send the request, so this only listens.
pub async fn identify(device: &mut KM003C, args: CableArgs) -> Result {
    device.enable_pd_monitor().await?;
    if !args.json {
        println!("Waiting up to {} seconds for a cable identity.", args.timeout);
        println!("Seat the cable in the meter's socket and run Application > Modules > USB-C eMarker on the meter.");
    }

    let identity = {
        let wait = wait_for_identity(device, Duration::from_secs(args.timeout));
        tokio::select! {
            result = wait => result,
            signal = tokio::signal::ctrl_c() => signal.map(|()| None).map_err(Into::into),
        }
    };
    // Stop the stream after a timeout, an error or Ctrl+C alike.
    let stopped = device.disable_pd_monitor().await;
    let identity = identity?;
    stopped?;

    let Some(identity) = identity else {
        return Err(format!(
            "no cable identity seen within {} seconds. Is the USB-C eMarker module running with the cable seated? \
             If the meter keeps showing \"Please Plug-in an USB-C cable\", the cable has no e-marker: the meter \
             only queries a cable whose plug presents one, and an unmarked cable answers nothing",
            args.timeout
        )
        .into());
    };
    if args.json {
        println!("{}", serde_json::to_string_pretty(&identity_json(&identity))?);
    } else {
        print_identity(&identity);
    }
    Ok(())
}

async fn wait_for_identity(device: &mut KM003C, timeout: Duration) -> Result<Option<CableIdentity>> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let packet = device.request_data(AttributeSet::single(Attribute::PdPacket)).await?;
        if let Some(stream) = KM003C::extract_pd_events(&packet)
            && let Some(identity) = stream.events.iter().find_map(cable_identity)
        {
            return Ok(Some(identity));
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    Ok(None)
}

fn cable_identity(event: &PdEvent) -> Option<CableIdentity> {
    let PdEventData::PdMessage { sop, wire_data } = &event.data else {
        return None;
    };
    // The cable plug answers on SOP'/SOP''; the meter's own requests there
    // are never its identity.
    if *sop == 0 || event.sent_by_meter {
        return None;
    }
    discover_identity_from_wire(*sop, wire_data).map(|ack| CableIdentity { sop: *sop, ack })
}

fn sop_name(sop: u8) -> String {
    format!("SOP{}", "'".repeat(usize::from(sop)))
}

fn print_identity(identity: &CableIdentity) {
    println!("Cable identity ({}):", sop_name(identity.sop));
    for line in pd_vdm::describe_identity(&identity.ack) {
        println!("  {line}");
    }
    println!("  Raw VDOs: {}", pd_vdm::hex_words(&identity.ack.vdos()));
}

fn identity_json(identity: &CableIdentity) -> Value {
    let ack = &identity.ack;
    let product_type_vdos = match ack.product_type_vdos {
        ProductTypeVdos::PassiveCable(cable) => passive_cable_json(cable),
        ProductTypeVdos::ActiveCable { vdo1, vdo2 } => active_cable_json(vdo1, vdo2),
        ProductTypeVdos::Vpd(vpd) => vpd_json(vpd),
        ProductTypeVdos::Unsupported { vdos, .. } => json!({
            "kind": "unsupported_layout",
            "description": pd_vdm::describe_identity(ack).last(),
            "raw": vdos.as_slice().iter().map(|vdo| format!("0x{vdo:08X}")).collect::<Vec<_>>(),
        }),
        _ => Value::Null,
    };
    json!({
        "sop": identity.sop,
        "product_type": pd_vdm::product_type_name(ack),
        "vendor_id": format!("0x{:04X}", ack.id_header.usb_vendor_id()),
        "product_id": format!("0x{:04X}", ack.product.usb_product_id()),
        "bcd_device": format!("0x{:04X}", ack.product.bcd_device()),
        "xid": format!("0x{:08X}", ack.cert_stat.xid()),
        "modal_operation_supported": ack.id_header.modal_operation_supported(),
        "cable": product_type_vdos,
        "vdos": ack.vdos().iter().map(|vdo| format!("0x{vdo:08X}")).collect::<Vec<_>>(),
    })
}

fn passive_cable_json(cable: PassiveCableVdo) -> Value {
    json!({
        "kind": "passive",
        "raw": format!("0x{:08X}", cable.0),
        "usb_highest_speed": pd_vdm::usb_speed_name(cable.usb_highest_speed()),
        "max_vbus_current_a": cable.assumed_max_vbus_current().get::<ampere>(),
        "max_vbus_current_code": u8::from(cable.vbus_current()),
        "max_vbus_voltage_v": cable.effective_max_vbus_voltage().get::<volt>(),
        "max_vbus_voltage_code": u8::from(cable.max_vbus_voltage()),
        "latency": pd_vdm::latency_name(cable.cable_latency()),
        "latency_code": cable.cable_latency_code(),
        "captive": cable.cable_assembly() == CableAssembly::Captive,
        "vconn_required": cable.termination() == PassiveCableTermination::VconnRequired,
        "epr_capable": cable.epr_capable(),
        "vdo_version": cable.vdo_version(),
        "hardware_version": cable.hw_version(),
        "firmware_version": cable.fw_version(),
    })
}

fn active_cable_json(cable: ActiveCableVdo1, vdo2: ActiveCableVdo2) -> Value {
    json!({
        "kind": "active",
        "raw": format!("0x{:08X}", cable.0),
        "usb_highest_speed": pd_vdm::usb_speed_name(cable.usb_highest_speed()),
        "vbus_through_cable": cable.vbus_through_cable(),
        "max_vbus_current_a": cable.max_vbus_current().map(|current| current.get::<ampere>()),
        "max_vbus_voltage_v": cable.effective_max_vbus_voltage().get::<volt>(),
        "max_vbus_voltage_code": u8::from(cable.max_vbus_voltage()),
        "latency": pd_vdm::latency_name(cable.cable_latency()),
        "latency_code": cable.cable_latency_code(),
        "sop_double_prime_controller_present": cable.sop_double_prime_controller_present(),
        "sbu_supported": !cable.sbu_not_supported(),
        "epr_capable": cable.epr_capable(),
        "vdo_version": cable.vdo_version(),
        "hardware_version": cable.hw_version(),
        "firmware_version": cable.fw_version(),
        "vdo2": json!({
            "raw": format!("0x{:08X}", vdo2.0),
            "description": pd_vdm::describe_active_cable_vdo2(vdo2),
            "max_operating_temperature_c": vdo2.max_operating_temperature_celsius(),
            "shutdown_temperature_c": vdo2.shutdown_temperature_celsius(),
            "usb4_supported": !vdo2.usb4_not_supported(),
            "usb32_supported": !vdo2.usb32_not_supported(),
            "usb2_supported": !vdo2.usb2_not_supported(),
            "two_lanes": vdo2.two_lanes(),
            "gen2_or_higher": vdo2.gen2_or_higher(),
        }),
    })
}

fn vpd_json(vpd: VpdVdo) -> Value {
    json!({
        "kind": "vpd",
        "raw": format!("0x{:08X}", vpd.0),
        "charge_through_current_a": vpd.charge_through_current().map(|current| current.get::<ampere>()),
        "vbus_impedance_mohm": vpd.vbus_impedance_milliohms(),
        "ground_impedance_mohm": vpd.ground_impedance_milliohms(),
        "hardware_version": vpd.hw_version(),
        "firmware_version": vpd.fw_version(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_names_the_fields_of_a_captured_cable() {
        let wire = hex::decode("8f5141a000ff3e16001800010000b602e90c41480800").unwrap();
        let identity = CableIdentity {
            sop: 1,
            ack: discover_identity_from_wire(1, &wire).unwrap(),
        };
        let value = identity_json(&identity);

        assert_eq!(value["product_type"], "Passive cable");
        assert_eq!(value["vendor_id"], "0x163E");
        assert_eq!(value["product_id"], "0x0CE9");
        assert_eq!(value["cable"]["kind"], "passive");
        assert_eq!(value["cable"]["usb_highest_speed"], "USB 3.2 Gen 1");
        assert_eq!(value["cable"]["max_vbus_current_a"], 5);
        assert_eq!(value["cable"]["max_vbus_voltage_v"], 20);
        assert_eq!(value["cable"]["vconn_required"], true);
        assert_eq!(value["cable"]["epr_capable"], false);
        assert_eq!(value["vdos"][3], "0x00084841");
        assert_eq!(sop_name(identity.sop), "SOP'");
        print_identity(&identity);
    }

    #[test]
    fn port_partner_answers_are_not_cable_identities() {
        let event = PdEvent {
            timestamp: km003c_lib::uom::si::f64::Time::new::<km003c_lib::uom::si::time::second>(0.0),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: 0,
                wire_data: hex::decode("8f5141a000ff3e16001800010000b602e90c41480800").unwrap(),
            },
        };
        assert!(cable_identity(&event).is_none());
    }
}
