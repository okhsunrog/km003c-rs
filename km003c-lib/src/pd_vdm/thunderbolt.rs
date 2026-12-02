//! Thunderbolt 3 mode VDOs in words.

use super::*;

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
