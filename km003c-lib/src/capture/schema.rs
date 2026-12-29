//! The Protobuf messages a capture's channels carry.
//!
//! The structs are written with `prost`'s derive rather than generated, and
//! [`PROTO`] is the same schema as text, stored in each file so that a reader
//! without this crate can decode the channels.

use bytes::Bytes;

/// The schema of every channel, as `.proto` text.
pub(crate) const PROTO: &str = r#"syntax = "proto3";
package km003c.capture.v1;

// /pd: a PdPacket payload with PD event records, as the meter sent it: the
// 12-byte status block, then the records.
message PdPacket {
  bytes payload = 1;
}

// /pd_status: the status block of every PdPacket in columns, each compressed
// with pco: milliseconds on the meter's clock, VBUS in mV, IBUS in signed mA,
// CC1 and CC2 in mV.
message PdStatusBlock {
  uint32 count = 1;
  bytes time_ms = 2;  // u32
  bytes vbus_mv = 3;  // u16
  bytes ibus_ma = 4;  // i16
  bytes cc1_mv = 5;   // u16
  bytes cc2_mv = 6;   // u16
}

// /adc: AdcQueue samples in columns, each compressed with pco
// (https://github.com/pcodec/pcodec). Values are the meter's raw units:
// milliseconds on the meter's clock, microvolts, microamperes, and the
// auxiliary-line counts whose unit depends on the rate.
message AdcQueueBlock {
  uint32 rate_index = 1;  // StartGraph index: 0 = 2, 1 = 10, 2 = 50, 3 = 1000 SPS
  uint32 count = 2;
  bytes time_ms = 3;      // u32
  bytes vbus_uv = 4;      // i32
  bytes ibus_ua = 5;      // i32
  bytes cc1 = 6;          // u16
  bytes cc2 = 7;          // u16
  bytes dp = 8;           // u16
  bytes dm = 9;           // u16
}

// /pd_trace: a PdTrace payload as the meter sent it; reads that found both
// queues empty are left out.
message PdTrace {
  bytes payload = 1;
}

// /adc_snapshot: an Adc payload as the meter sent it.
message AdcSnapshot {
  bytes payload = 1;
}

// /raw: a whole response, kept on request or because it did not parse.
message RawResponse {
  bytes frame = 1;
  string reason = 2;  // empty when kept on request
}

// /marker: a note on the time axis, logged at the meter's time of the moment
// it marks. Kinds: note (from the user), disconnected and reconnected
// (the meter went away and came back while recording). Added after
// km003c-rs 0.4; older readers skip the channel.
message Marker {
  string kind = 1;
  string text = 2;
  uint64 unix_ms = 3;  // the host's time of that moment
}

// /battery: the battery of the device being charged, as it tells, logged at
// the meter's latest time when it came. A device tells what it can.
message BatteryReading {
  optional uint32 level_percent = 1;
  optional int64 voltage_uv = 2;
  optional sint64 current_ua = 3;            // into the battery
  optional sint64 charge_uah = 4;            // the device's count
  optional sint32 temperature_mc = 5;        // thousandths of a degree Celsius
  optional sint32 skin_temperature_mc = 6;   // of the device's surface
  string status = 7;  // charging, discharging, not_charging, full, unknown
  uint64 unix_ms = 8;                        // the host's time
}

// /battery_source: whose battery it is, once before its readings.
message BatterySource {
  string device = 1;
  string method = 2;  // adb
  optional uint64 full_charge_uah = 3;
  optional uint64 design_charge_uah = 4;
  optional uint32 cycles = 5;
}
"#;

#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct PdPacket {
    #[prost(bytes = "bytes", tag = "1")]
    pub payload: Bytes,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct PdStatusBlock {
    #[prost(uint32, tag = "1")]
    pub count: u32,
    #[prost(bytes = "bytes", tag = "2")]
    pub time_ms: Bytes,
    #[prost(bytes = "bytes", tag = "3")]
    pub vbus_mv: Bytes,
    #[prost(bytes = "bytes", tag = "4")]
    pub ibus_ma: Bytes,
    #[prost(bytes = "bytes", tag = "5")]
    pub cc1_mv: Bytes,
    #[prost(bytes = "bytes", tag = "6")]
    pub cc2_mv: Bytes,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct AdcQueueBlock {
    #[prost(uint32, tag = "1")]
    pub rate_index: u32,
    #[prost(uint32, tag = "2")]
    pub count: u32,
    #[prost(bytes = "bytes", tag = "3")]
    pub time_ms: Bytes,
    #[prost(bytes = "bytes", tag = "4")]
    pub vbus_uv: Bytes,
    #[prost(bytes = "bytes", tag = "5")]
    pub ibus_ua: Bytes,
    #[prost(bytes = "bytes", tag = "6")]
    pub cc1: Bytes,
    #[prost(bytes = "bytes", tag = "7")]
    pub cc2: Bytes,
    #[prost(bytes = "bytes", tag = "8")]
    pub dp: Bytes,
    #[prost(bytes = "bytes", tag = "9")]
    pub dm: Bytes,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct PdTrace {
    #[prost(bytes = "bytes", tag = "1")]
    pub payload: Bytes,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct AdcSnapshot {
    #[prost(bytes = "bytes", tag = "1")]
    pub payload: Bytes,
}

#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct Marker {
    #[prost(string, tag = "1")]
    pub kind: String,
    #[prost(string, tag = "2")]
    pub text: String,
    #[prost(uint64, tag = "3")]
    pub unix_ms: u64,
}

impl From<&crate::marker::Marker> for Marker {
    fn from(marker: &crate::marker::Marker) -> Self {
        Self {
            kind: marker.kind.name().to_owned(),
            text: marker.text.clone(),
            unix_ms: marker.unix_ms,
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct BatteryReading {
    #[prost(uint32, optional, tag = "1")]
    pub level_percent: Option<u32>,
    #[prost(int64, optional, tag = "2")]
    pub voltage_uv: Option<i64>,
    #[prost(sint64, optional, tag = "3")]
    pub current_ua: Option<i64>,
    #[prost(sint64, optional, tag = "4")]
    pub charge_uah: Option<i64>,
    #[prost(sint32, optional, tag = "5")]
    pub temperature_mc: Option<i32>,
    #[prost(sint32, optional, tag = "6")]
    pub skin_temperature_mc: Option<i32>,
    #[prost(string, tag = "7")]
    pub status: String,
    #[prost(uint64, tag = "8")]
    pub unix_ms: u64,
}

impl From<&crate::battery::BatteryReading> for BatteryReading {
    fn from(reading: &crate::battery::BatteryReading) -> Self {
        Self {
            level_percent: reading.level_percent.map(u32::from),
            voltage_uv: reading.voltage_uv,
            current_ua: reading.current_ua,
            charge_uah: reading.charge_uah,
            temperature_mc: reading.temperature_mc,
            skin_temperature_mc: reading.skin_temperature_mc,
            status: reading.status.name().to_owned(),
            unix_ms: reading.unix_ms,
        }
    }
}

impl From<BatteryReading> for crate::battery::BatteryReading {
    fn from(message: BatteryReading) -> Self {
        Self {
            level_percent: message.level_percent.and_then(|level| u8::try_from(level).ok()),
            voltage_uv: message.voltage_uv,
            current_ua: message.current_ua,
            charge_uah: message.charge_uah,
            temperature_mc: message.temperature_mc,
            skin_temperature_mc: message.skin_temperature_mc,
            status: crate::battery::BatteryStatus::from_name(&message.status),
            unix_ms: message.unix_ms,
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct BatterySource {
    #[prost(string, tag = "1")]
    pub device: String,
    #[prost(string, tag = "2")]
    pub method: String,
    #[prost(uint64, optional, tag = "3")]
    pub full_charge_uah: Option<u64>,
    #[prost(uint64, optional, tag = "4")]
    pub design_charge_uah: Option<u64>,
    #[prost(uint32, optional, tag = "5")]
    pub cycles: Option<u32>,
}

impl From<&crate::battery::BatterySource> for BatterySource {
    fn from(source: &crate::battery::BatterySource) -> Self {
        Self {
            device: source.device.clone(),
            method: source.method.clone(),
            full_charge_uah: source.full_charge_uah,
            design_charge_uah: source.design_charge_uah,
            cycles: source.cycles,
        }
    }
}

impl From<BatterySource> for crate::battery::BatterySource {
    fn from(message: BatterySource) -> Self {
        Self {
            device: message.device,
            method: message.method,
            full_charge_uah: message.full_charge_uah,
            design_charge_uah: message.design_charge_uah,
            cycles: message.cycles,
        }
    }
}

#[derive(Clone, PartialEq, prost::Message)]
pub(crate) struct RawResponse {
    #[prost(bytes = "bytes", tag = "1")]
    pub frame: Bytes,
    #[prost(string, tag = "2")]
    pub reason: String,
}
