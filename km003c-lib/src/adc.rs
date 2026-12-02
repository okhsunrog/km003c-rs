use num_enum::{IntoPrimitive, TryFromPrimitive};
use std::fmt;
use strum_macros::Display;
use uom::si::electric_current::{ampere, microampere};
use uom::si::electric_potential::{microvolt, millivolt, volt};
use uom::si::f64::{ElectricCurrent, ElectricPotential, Frequency, Power, ThermodynamicTemperature};
use uom::si::frequency::hertz;
use uom::si::power::watt;
use uom::si::thermodynamic_temperature::degree_celsius;
use zerocopy::byteorder::little_endian::{I16, I32, U16};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Display, Default, TryFromPrimitive, IntoPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(eq, skip_from_py_object, name = "SampleRate"))]
#[repr(u8)]
pub enum SampleRate {
    #[default]
    #[strum(to_string = "2 SPS")]
    Sps2 = 0,
    #[strum(to_string = "10 SPS")]
    Sps10 = 1,
    #[strum(to_string = "50 SPS")]
    Sps50 = 2,
    #[strum(to_string = "1 kSPS")]
    Sps1000 = 3,
}

impl SampleRate {
    /// Get the sample rate in samples per second
    pub fn frequency(self) -> Frequency {
        Frequency::new::<hertz>(match self {
            Self::Sps2 => 2.0,
            Self::Sps10 => 10.0,
            Self::Sps50 => 50.0,
            Self::Sps1000 => 1_000.0,
        })
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl SampleRate {
    #[getter]
    fn hz(&self) -> f64 {
        self.frequency().get::<hertz>()
    }

    #[getter]
    fn name(&self) -> String {
        self.to_string()
    }

    fn __repr__(&self) -> String {
        format!("SampleRate({})", self)
    }

    fn __str__(&self) -> String {
        self.to_string()
    }
}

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
    /// Averaged CC2 in millivolts. The firmware puts the AdcQueue rate index
    /// (0-3) in the low two bits, so the voltage has a 4 mV resolution.
    pub vcc2_avg_and_rate: U16,
    pub vdp_avg_mv: U16, // 1 millivolt (averaged)
    pub vdm_avg_mv: U16, // 1 millivolt (averaged)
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
    pub vdp_average: ElectricPotential,
    pub vdm_average: ElectricPotential,

    // USB CC lines
    pub cc1: ElectricPotential,
    pub cc2: ElectricPotential,
    pub cc2_average: ElectricPotential,

    // Internal voltage
    pub internal_vdd: ElectricPotential,

    /// The AdcQueue sample rate. The index is two bits wide, so every value
    /// names a rate; the `Option` remains for API stability.
    pub sample_rate: Option<SampleRate>,
    /// The two-bit rate index as sent.
    pub sample_rate_raw: u8,
    /// Payload bytes 36-37, a constant 0x8000 the firmware never reads,
    /// kept so the reply re-encodes byte for byte.
    pub reserved_36: u16,
}

impl From<AdcDataRaw> for AdcDataSimple {
    fn from(raw: AdcDataRaw) -> Self {
        let vbus = ElectricPotential::new::<microvolt>(f64::from(raw.vbus_uv.get()));
        let ibus = ElectricCurrent::new::<microampere>(f64::from(raw.ibus_ua.get()));

        let cc2_average_and_rate = raw.vcc2_avg_and_rate.get();
        let rate_index = (cc2_average_and_rate & 0b11) as u8;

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
            vdp_average: ElectricPotential::new::<millivolt>(f64::from(raw.vdp_avg_mv.get())),
            vdm_average: ElectricPotential::new::<millivolt>(f64::from(raw.vdm_avg_mv.get())),
            cc1: ElectricPotential::new::<millivolt>(f64::from(raw.vcc1_tenth_mv.get()) / 10.0),
            cc2: ElectricPotential::new::<millivolt>(f64::from(raw.vcc2_raw.get()) / 10.0),
            cc2_average: ElectricPotential::new::<millivolt>(f64::from(cc2_average_and_rate & !0b11)),
            internal_vdd: ElectricPotential::new::<millivolt>(f64::from(raw.internal_vdd_raw.get()) / 10.0),
            sample_rate: SampleRate::try_from(rate_index).ok(),
            sample_rate_raw: rate_index,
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
            // Averaged fields are in 1 mV units; CC2's low two bits hold the rate index.
            vcc2_avg_and_rate: U16::new(
                (data.cc2_average.get::<millivolt>().round() as u16 & !0b11)
                    | u16::from(data.sample_rate.map_or(data.sample_rate_raw, u8::from) & 0b11),
            ),
            vdp_avg_mv: U16::new(data.vdp_average.get::<millivolt>().round() as u16),
            vdm_avg_mv: U16::new(data.vdm_average.get::<millivolt>().round() as u16),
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
            self.sample_rate.map_or_else(
                || format!("Unknown ({})", self.sample_rate_raw),
                |rate| rate.to_string()
            )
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
    #[getter]
    fn vdp_avg_v(&self) -> f64 {
        self.vdp_average.get::<volt>()
    }
    #[getter]
    fn vdm_avg_v(&self) -> f64 {
        self.vdm_average.get::<volt>()
    }
    #[getter]
    fn cc1_v(&self) -> f64 {
        self.cc1.get::<volt>()
    }
    #[getter]
    fn cc2_v(&self) -> f64 {
        self.cc2.get::<volt>()
    }
    #[getter]
    fn cc2_avg_v(&self) -> f64 {
        self.cc2_average.get::<volt>()
    }
    #[getter]
    fn internal_vdd_v(&self) -> f64 {
        self.internal_vdd.get::<volt>()
    }
    #[getter]
    fn sample_rate(&self) -> Option<SampleRate> {
        self.sample_rate
    }
    #[getter]
    fn sample_rate_raw(&self) -> u8 {
        self.sample_rate_raw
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
