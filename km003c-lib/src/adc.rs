use std::fmt;
use uom::si::electric_current::{ampere, microampere};
use uom::si::electric_potential::{microvolt, millivolt, volt};
use uom::si::f64::{ElectricCurrent, ElectricPotential, Power, ThermodynamicTemperature};
use uom::si::power::watt;
use uom::si::thermodynamic_temperature::degree_celsius;
use zerocopy::byteorder::little_endian::{I16, I32, U16};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

use crate::adcqueue::SampleRate;
use crate::firmware_version::FirmwareLayout;

/// [`AdcDataRaw::temp_raw`] when the firmware has no temperature reading.
///
/// Setting a sample rate writes it, and only the 2, 10 and 50 SPS paths replace
/// it with a reading, so it stays while streaming at 1000 SPS.
pub const TEMPERATURE_NOT_MEASURED: i16 = i16::MIN;

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct AdcDataRaw {
    pub vbus_uv: I32,          // Microvolts (µV)
    pub ibus_ua: I32,          // Microamps (µA)
    pub vbus_avg_uv: I32,      // Microvolts (µV)
    pub ibus_avg_ua: I32,      // Microamps (µA)
    pub vbus_ori_avg_raw: I32, // Uncalibrated
    pub ibus_ori_avg_raw: I32, // Uncalibrated
    /// Temperature register, LSB = 1/128 °C (7.8125 m°C);
    /// [`TEMPERATURE_NOT_MEASURED`] when the firmware has no reading.
    pub temp_raw: I16,
    pub vcc1_tenth_mv: U16,    // 0.1 millivolts
    pub vcc2_raw: U16,         // 0.1 millivolts (instantaneous)
    pub vdp_mv: U16,           // 0.1 millivolts (instantaneous)
    pub vdm_mv: U16,           // 0.1 millivolts (instantaneous)
    pub internal_vdd_raw: U16, // Internal VDD (0.1 millivolts)
    /// Constant 0x8000 that the AdcQueue rate setter writes (V1.9.9
    /// `0x14402`); no firmware code reads it.
    pub reserved_36: U16,
    /// Bytes 38-43. Byte 38's low two bits are the AdcQueue rate index; the
    /// rest depends on the firmware, see [`AdcReplyTail`].
    pub tail: [u8; 6],
}

/// Bytes 38-43 of the ADC reply beyond the rate index, which the firmware
/// generations fill differently.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum AdcReplyTail {
    /// Firmware 1.x: averages in millivolts. The CC2 average shares its u16
    /// with the rate index, so it has a 4 mV resolution.
    V1 {
        cc2_average: ElectricPotential,
        vdp_average: ElectricPotential,
        vdm_average: ElectricPotential,
    },
    /// Firmware 2.x (from the 2.0.7 code; meanings inferred, not measured).
    V2 {
        /// Byte 39: a value read from the I²C device at address 0x19, most
        /// likely the accelerometer used for screen orientation. Updated only
        /// while automatic orientation (settings-A bit 27) is on.
        i2c_0x19: u8,
        /// Bytes 40-41: 1000 × a gauge's present capacity ÷ its last full
        /// capacity, most likely a battery's charge in tenths of a percent;
        /// zero outside protocol state 0x79.
        capacity_permille: u16,
        /// Bytes 42-43; byte 42 reads 0xFF.
        reserved_42: [u8; 2],
    },
}

impl AdcReplyTail {
    fn decode(tail: [u8; 6], layout: FirmwareLayout) -> Self {
        match layout {
            FirmwareLayout::V1 => Self::V1 {
                cc2_average: ElectricPotential::new::<millivolt>(f64::from(
                    u16::from_le_bytes([tail[0], tail[1]]) & !0b11,
                )),
                vdp_average: ElectricPotential::new::<millivolt>(f64::from(u16::from_le_bytes([tail[2], tail[3]]))),
                vdm_average: ElectricPotential::new::<millivolt>(f64::from(u16::from_le_bytes([tail[4], tail[5]]))),
            },
            FirmwareLayout::V2 => Self::V2 {
                i2c_0x19: tail[1],
                capacity_permille: u16::from_le_bytes([tail[2], tail[3]]),
                reserved_42: [tail[4], tail[5]],
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object, name = "AdcData"))]
pub struct AdcDataSimple {
    // Main measurements
    pub vbus: ElectricPotential,
    /// Current in amperes. Sign indicates power flow direction through the tester:
    /// - Positive: Power flows from USB female (input) to USB male (output)
    /// - Negative: Power flows from USB male (input) to USB female (output)
    pub ibus: ElectricCurrent,
    /// Power in watts. Sign indicates power flow direction through the tester:
    /// - Positive: Power flows from USB female (input) to USB male (output)
    /// - Negative: Power flows from USB male (input) to USB female (output)
    pub power: Power,

    // Averaged measurements
    pub vbus_average: ElectricPotential,
    pub ibus_average: ElectricCurrent,
    /// Uncalibrated VBUS average preserved verbatim from the device.
    pub vbus_uncalibrated_average_raw: i32,
    /// Uncalibrated IBUS average preserved verbatim from the device.
    pub ibus_uncalibrated_average_raw: i32,

    /// Meter temperature. `None` while the firmware has no reading: it is not
    /// measured at 1000 SPS, nor for one sample period after a rate change.
    pub temperature: Option<ThermodynamicTemperature>,

    // USB data lines
    pub vdp: ElectricPotential,
    pub vdm: ElectricPotential,

    // USB CC lines
    pub cc1: ElectricPotential,
    pub cc2: ElectricPotential,

    // Internal voltage
    pub internal_vdd: ElectricPotential,

    /// The AdcQueue sample rate selected with StartGraph.
    pub sample_rate: SampleRate,
    /// Bytes 38-43 as decoded for the firmware generation.
    pub tail: AdcReplyTail,
    /// Bytes 38-43 as received, so the reply re-encodes byte for byte.
    pub tail_raw: [u8; 6],
    /// Payload bytes 36-37, a constant 0x8000 the firmware never reads,
    /// kept so the reply re-encodes byte for byte.
    pub reserved_36: u16,
}

impl AdcDataSimple {
    /// Decode a reply laid out as the given firmware generation sends it.
    pub fn decode(raw: AdcDataRaw, layout: FirmwareLayout) -> Self {
        let vbus = ElectricPotential::new::<microvolt>(f64::from(raw.vbus_uv.get()));
        let ibus = ElectricCurrent::new::<microampere>(f64::from(raw.ibus_ua.get()));

        AdcDataSimple {
            vbus,
            ibus,
            power: vbus * ibus,
            vbus_average: ElectricPotential::new::<microvolt>(f64::from(raw.vbus_avg_uv.get())),
            ibus_average: ElectricCurrent::new::<microampere>(f64::from(raw.ibus_avg_ua.get())),
            vbus_uncalibrated_average_raw: raw.vbus_ori_avg_raw.get(),
            ibus_uncalibrated_average_raw: raw.ibus_ori_avg_raw.get(),
            temperature: (raw.temp_raw.get() != TEMPERATURE_NOT_MEASURED)
                .then(|| ThermodynamicTemperature::new::<degree_celsius>(f64::from(raw.temp_raw.get()) / 128.0)),
            vdp: ElectricPotential::new::<millivolt>(f64::from(raw.vdp_mv.get()) / 10.0),
            vdm: ElectricPotential::new::<millivolt>(f64::from(raw.vdm_mv.get()) / 10.0),
            cc1: ElectricPotential::new::<millivolt>(f64::from(raw.vcc1_tenth_mv.get()) / 10.0),
            cc2: ElectricPotential::new::<millivolt>(f64::from(raw.vcc2_raw.get()) / 10.0),
            internal_vdd: ElectricPotential::new::<millivolt>(f64::from(raw.internal_vdd_raw.get()) / 10.0),
            sample_rate: SampleRate::from_index_bits(raw.tail[0]),
            tail: AdcReplyTail::decode(raw.tail, layout),
            tail_raw: raw.tail,
            reserved_36: raw.reserved_36.get(),
        }
    }
}

impl From<AdcDataSimple> for AdcDataRaw {
    fn from(data: AdcDataSimple) -> Self {
        AdcDataRaw {
            vbus_uv: I32::new(data.vbus.get::<microvolt>().round() as i32),
            ibus_ua: I32::new(data.ibus.get::<microampere>().round() as i32),
            vbus_avg_uv: I32::new(data.vbus_average.get::<microvolt>().round() as i32),
            ibus_avg_ua: I32::new(data.ibus_average.get::<microampere>().round() as i32),
            vbus_ori_avg_raw: I32::new(data.vbus_uncalibrated_average_raw),
            ibus_ori_avg_raw: I32::new(data.ibus_uncalibrated_average_raw),
            // Encode temperature back to raw register: °C * 128
            temp_raw: I16::new(data.temperature.map_or(TEMPERATURE_NOT_MEASURED, |temperature| {
                (temperature.get::<degree_celsius>() * 128.0).round() as i16
            })),
            vcc1_tenth_mv: U16::new((data.cc1.get::<millivolt>() * 10.0).round() as u16),
            vcc2_raw: U16::new((data.cc2.get::<millivolt>() * 10.0).round() as u16),
            vdp_mv: U16::new((data.vdp.get::<millivolt>() * 10.0).round() as u16),
            vdm_mv: U16::new((data.vdm.get::<millivolt>() * 10.0).round() as u16),
            internal_vdd_raw: U16::new((data.internal_vdd.get::<millivolt>() * 10.0).round() as u16),
            reserved_36: U16::new(data.reserved_36),
            tail: data.tail_raw,
        }
    }
}

impl AdcDataSimple {
    /// Get the absolute current in amperes (magnitude regardless of direction)
    pub fn current_abs(&self) -> ElectricCurrent {
        self.ibus.abs()
    }

    /// Get the absolute power in watts (magnitude regardless of direction)
    pub fn power_abs(&self) -> Power {
        self.power.abs()
    }

    /// The temperature as `25.6 °C`, or `n/a` while it is not measured.
    pub fn temperature_label(&self) -> String {
        self.temperature.map_or_else(
            || "n/a".to_string(),
            |temperature| format!("{:.1} °C", temperature.get::<degree_celsius>()),
        )
    }
}

impl fmt::Display for AdcDataSimple {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VBUS: {:.3} V, IBUS: {:.3} A, Power: {:.3} W, Temp: {}, Rate: {}",
            self.vbus.get::<volt>(),
            self.ibus.get::<ampere>(),
            self.power.get::<watt>(),
            self.temperature_label(),
            self.sample_rate
        )
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl AdcDataSimple {
    #[getter]
    fn vbus_v(&self) -> f64 {
        self.vbus.get::<volt>()
    }
    #[getter]
    fn ibus_a(&self) -> f64 {
        self.ibus.get::<ampere>()
    }
    #[getter]
    fn power_w(&self) -> f64 {
        self.power.get::<watt>()
    }
    #[getter]
    fn vbus_avg_v(&self) -> f64 {
        self.vbus_average.get::<volt>()
    }
    #[getter]
    fn ibus_avg_a(&self) -> f64 {
        self.ibus_average.get::<ampere>()
    }
    #[getter]
    fn temp_c(&self) -> Option<f64> {
        self.temperature.map(|temperature| temperature.get::<degree_celsius>())
    }
    #[getter]
    fn vdp_v(&self) -> f64 {
        self.vdp.get::<volt>()
    }
    #[getter]
    fn vdm_v(&self) -> f64 {
        self.vdm.get::<volt>()
    }
    /// D+ average in volts on firmware 1.x; None on 2.x, which does not send it.
    #[getter]
    fn vdp_avg_v(&self) -> Option<f64> {
        match self.tail {
            AdcReplyTail::V1 { vdp_average, .. } => Some(vdp_average.get::<volt>()),
            AdcReplyTail::V2 { .. } => None,
        }
    }
    /// D- average in volts on firmware 1.x; None on 2.x.
    #[getter]
    fn vdm_avg_v(&self) -> Option<f64> {
        match self.tail {
            AdcReplyTail::V1 { vdm_average, .. } => Some(vdm_average.get::<volt>()),
            AdcReplyTail::V2 { .. } => None,
        }
    }
    #[getter]
    fn cc1_v(&self) -> f64 {
        self.cc1.get::<volt>()
    }
    #[getter]
    fn cc2_v(&self) -> f64 {
        self.cc2.get::<volt>()
    }
    /// CC2 average in volts on firmware 1.x; None on 2.x.
    #[getter]
    fn cc2_avg_v(&self) -> Option<f64> {
        match self.tail {
            AdcReplyTail::V1 { cc2_average, .. } => Some(cc2_average.get::<volt>()),
            AdcReplyTail::V2 { .. } => None,
        }
    }
    #[getter]
    fn internal_vdd_v(&self) -> f64 {
        self.internal_vdd.get::<volt>()
    }
    #[getter]
    fn sample_rate(&self) -> SampleRate {
        self.sample_rate
    }
    #[getter]
    fn tail_raw(&self) -> Vec<u8> {
        self.tail_raw.to_vec()
    }
    #[getter]
    fn reserved_36(&self) -> u16 {
        self.reserved_36
    }
    #[getter]
    fn vbus_uncalibrated_average_raw(&self) -> i32 {
        self.vbus_uncalibrated_average_raw
    }
    #[getter]
    fn ibus_uncalibrated_average_raw(&self) -> i32 {
        self.ibus_uncalibrated_average_raw
    }

    fn __repr__(&self) -> String {
        format!(
            "AdcData(vbus={:.3}V, ibus={:.3}A, power={:.3}W, temp={})",
            self.vbus.get::<volt>(),
            self.ibus.get::<ampere>(),
            self.power.get::<watt>(),
            self.temperature_label()
        )
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }
}
