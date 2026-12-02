use num_enum::TryFromPrimitive;
use std::fmt;
use uom::si::electric_current::microampere;
use uom::si::electric_potential::{microvolt, millivolt};
use uom::si::f64::{ElectricCurrent, ElectricPotential, Frequency, Power};
use uom::si::frequency::hertz;
use zerocopy::byteorder::little_endian::{I32, U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::device_time::DeviceTime;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

#[cfg(feature = "python")]
use uom::si::{electric_current::ampere, electric_potential::volt, power::watt};

/// AdcQueue sample rate.
///
/// StartGraph (0x0E) selects it by index (0-3), and the ADC reply reports the
/// selected index in the low two bits of byte 38.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(eq, skip_from_py_object, name = "SampleRate"))]
#[repr(u16)]
pub enum SampleRate {
    /// 2 samples per second
    Sps2 = 0,
    /// 10 samples per second
    Sps10 = 1,
    /// 50 samples per second
    Sps50 = 2,
    /// 1000 samples per second
    Sps1000 = 3,
}

impl SampleRate {
    /// Every rate, slowest first, in StartGraph index order.
    pub const ALL: [Self; 4] = [Self::Sps2, Self::Sps10, Self::Sps50, Self::Sps1000];

    /// The device clock that stamps samples ticks once per millisecond.
    const DEVICE_CLOCK_HZ: u32 = 1000;

    /// Samples per second.
    pub const fn hz(self) -> u32 {
        match self {
            Self::Sps2 => 2,
            Self::Sps10 => 10,
            Self::Sps50 => 50,
            Self::Sps1000 => 1000,
        }
    }

    /// The rate for display, such as `50 SPS`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sps2 => "2 SPS",
            Self::Sps10 => "10 SPS",
            Self::Sps50 => "50 SPS",
            Self::Sps1000 => "1000 SPS",
        }
    }

    /// Device time between consecutive samples, in milliseconds.
    pub const fn step_ms(self) -> u32 {
        Self::DEVICE_CLOCK_HZ / self.hz()
    }

    /// Sampling frequency represented as a typed physical quantity.
    pub fn frequency(self) -> Frequency {
        Frequency::new::<hertz>(f64::from(self.hz()))
    }

    /// Frequency of the device clock that stamps samples.
    pub fn device_clock_frequency() -> Frequency {
        Frequency::new::<hertz>(f64::from(Self::DEVICE_CLOCK_HZ))
    }

    /// Voltage represented by one auxiliary-line raw count.
    ///
    /// Recorded traffic and measurements against firmware 1.9.9 show that
    /// 2 SPS uses 0.1 mV units, while faster graph modes use 1 mV units.
    pub fn auxiliary_voltage_lsb(self) -> ElectricPotential {
        match self {
            Self::Sps2 => ElectricPotential::new::<millivolt>(0.1),
            Self::Sps10 | Self::Sps50 | Self::Sps1000 => ElectricPotential::new::<millivolt>(1.0),
        }
    }

    /// Infer the configured rate from the time between two samples.
    pub const fn from_step_ms(step: u32) -> Option<Self> {
        match step {
            500 => Some(Self::Sps2),
            100 => Some(Self::Sps10),
            20 => Some(Self::Sps50),
            1 => Some(Self::Sps1000),
            _ => None,
        }
    }

    /// Samples missing between two sample times. A sample at or before
    /// `previous` (a repeat) misses none.
    pub fn missing_samples(self, previous: DeviceTime, current: DeviceTime) -> u32 {
        let elapsed = current.since(previous).unwrap_or(0);
        elapsed.saturating_sub(self.step_ms()) / self.step_ms()
    }
}

impl SampleRate {
    /// The rate a two-bit index names; every index names one.
    pub const fn from_index_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::Sps2,
            1 => Self::Sps10,
            2 => Self::Sps50,
            _ => Self::Sps1000,
        }
    }

    /// The index StartGraph takes and the ADC reply reports.
    pub const fn index(self) -> u8 {
        self as u8
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
#[allow(clippy::trivially_copy_pass_by_ref, reason = "pyo3 methods take &self")]
impl SampleRate {
    #[getter(hz)]
    fn py_hz(&self) -> f64 {
        f64::from(self.hz())
    }

    #[getter(index)]
    fn py_index(&self) -> u8 {
        self.index()
    }

    #[getter]
    fn name(&self) -> String {
        self.to_string()
    }

    fn __repr__(&self) -> String {
        format!("SampleRate({self})")
    }

    fn __str__(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for SampleRate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// AdcQueue sample structure (20 bytes)
///
/// AdcQueue provides high-rate streaming of power measurements.
/// Each sample contains voltage/current measurements for all major lines
/// (VBUS, IBUS, CC1, CC2, D+, D-) but without statistics or temperature.
///
/// Typical usage: Device buffers 5-48 samples and sends them in a single
/// USB transfer for efficient high-rate logging (up to 1000 SPS).
///
/// Fields NOT included (unlike ADC):
/// - Temperature (always request ADC separately for temp)
/// - Statistics (min/max/avg)
/// - VDD (internal voltage)
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
struct AdcQueueSampleWire {
    /// Device time in milliseconds: the low 32 bits of the uptime counter.
    pub timestamp: U32,
    /// VBUS voltage in microvolts (µV)
    pub vbus_uv: I32,
    /// IBUS current in microamperes (µA), signed
    pub ibus_ua: I32,
    /// CC1 line voltage; units depend on the configured graph sample rate
    pub cc1_raw: U16,
    /// CC2 line voltage; units depend on the configured graph sample rate
    pub cc2_raw: U16,
    /// D+ line voltage; units depend on the configured graph sample rate
    pub vdp_raw: U16,
    /// D- line voltage; units depend on the configured graph sample rate
    pub vdm_raw: U16,
}

/// Lossless raw AdcQueue sample.
///
/// The firmware stamps each sample with the low 32 bits of its millisecond
/// uptime counter, the clock of the PD timestamps too. Earlier readings split
/// it into a 16-bit "sequence" and a "marker". The four auxiliary-line fields
/// are device counts rather than voltages; converting them requires the
/// sample rate selected by `StartGraph`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(get_all, skip_from_py_object))]
pub struct AdcQueueSampleRaw {
    /// When the sample was taken, on the clock of the PD timestamps.
    pub timestamp: DeviceTime,
    pub vbus_uv: i32,
    pub ibus_ua: i32,
    pub cc1_raw: u16,
    pub cc2_raw: u16,
    pub vdp_raw: u16,
    pub vdm_raw: u16,
}

impl From<AdcQueueSampleWire> for AdcQueueSampleRaw {
    fn from(raw: AdcQueueSampleWire) -> Self {
        Self {
            timestamp: DeviceTime::from_millis(raw.timestamp.get()),
            vbus_uv: raw.vbus_uv.get(),
            ibus_ua: raw.ibus_ua.get(),
            cc1_raw: raw.cc1_raw.get(),
            cc2_raw: raw.cc2_raw.get(),
            vdp_raw: raw.vdp_raw.get(),
            vdm_raw: raw.vdm_raw.get(),
        }
    }
}

impl From<AdcQueueSampleRaw> for AdcQueueSampleWire {
    fn from(raw: AdcQueueSampleRaw) -> Self {
        Self {
            timestamp: U32::new(raw.timestamp.as_millis()),
            vbus_uv: I32::new(raw.vbus_uv),
            ibus_ua: I32::new(raw.ibus_ua),
            cc1_raw: U16::new(raw.cc1_raw),
            cc2_raw: U16::new(raw.cc2_raw),
            vdp_raw: U16::new(raw.vdp_raw),
            vdm_raw: U16::new(raw.vdm_raw),
        }
    }
}

/// AdcQueue payload parsed without guessing the graph sample rate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object))]
pub struct AdcQueueRawData {
    pub samples: Vec<AdcQueueSampleRaw>,
}

impl AdcQueueRawData {
    pub(crate) const SAMPLE_SIZE: usize = 20;

    /// Parse a payload losslessly without assigning units to auxiliary counts.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, crate::error::KMError> {
        if !bytes.len().is_multiple_of(Self::SAMPLE_SIZE) {
            return Err(crate::error::KMError::NotAMultiple {
                what: "AdcQueue payload",
                unit: Self::SAMPLE_SIZE,
                actual: bytes.len(),
            });
        }

        let samples = bytes
            .as_chunks::<{ Self::SAMPLE_SIZE }>()
            .0
            .iter()
            .map(|sample| {
                AdcQueueSampleWire::ref_from_bytes(sample)
                    .map(|wire| AdcQueueSampleRaw::from(*wire))
                    .map_err(|_| crate::error::KMError::WrongLength {
                        what: "AdcQueue sample",
                        expected: Self::SAMPLE_SIZE,
                        actual: sample.len(),
                    })
            })
            .collect::<Result<_, _>>()?;

        Ok(Self { samples })
    }

    /// Convert raw auxiliary counts using an explicitly known graph rate.
    pub fn decode(&self, rate: SampleRate) -> AdcQueueData {
        AdcQueueData {
            rate,
            samples: self
                .samples
                .iter()
                .copied()
                .map(|sample| AdcQueueSample::from_raw(sample, rate))
                .collect(),
        }
    }

    /// Device times of the first and last sample.
    pub fn time_range(&self) -> Option<(DeviceTime, DeviceTime)> {
        self.samples
            .first()
            .zip(self.samples.last())
            .map(|(first, last)| (first.timestamp, last.timestamp))
    }

    pub fn has_dropped_samples(&self, rate: SampleRate) -> bool {
        self.samples
            .windows(2)
            .any(|window| rate.missing_samples(window[0].timestamp, window[1].timestamp) > 0)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.samples.len() * Self::SAMPLE_SIZE);
        for sample in self.samples.iter().copied() {
            bytes.extend_from_slice(AdcQueueSampleWire::from(sample).as_bytes());
        }
        bytes
    }
}

/// Parsed AdcQueue sample with converted units
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object, name = "AdcQueueSample"))]
pub struct AdcQueueSample {
    /// When the sample was taken, on the clock of the PD timestamps.
    pub timestamp: DeviceTime,
    pub vbus: ElectricPotential,
    pub ibus: ElectricCurrent,
    pub power: Power,
    pub cc1: ElectricPotential,
    pub cc2: ElectricPotential,
    pub vdp: ElectricPotential,
    pub vdm: ElectricPotential,
}

impl AdcQueueSample {
    /// Convert a raw sample using the units for the configured graph rate.
    pub fn from_raw(raw: AdcQueueSampleRaw, rate: SampleRate) -> Self {
        let vbus = ElectricPotential::new::<microvolt>(f64::from(raw.vbus_uv));
        let ibus = ElectricCurrent::new::<microampere>(f64::from(raw.ibus_ua));
        let auxiliary_voltage_lsb = rate.auxiliary_voltage_lsb();

        Self {
            timestamp: raw.timestamp,
            vbus,
            ibus,
            power: vbus * ibus,
            cc1: auxiliary_voltage_lsb * f64::from(raw.cc1_raw),
            cc2: auxiliary_voltage_lsb * f64::from(raw.cc2_raw),
            vdp: auxiliary_voltage_lsb * f64::from(raw.vdp_raw),
            vdm: auxiliary_voltage_lsb * f64::from(raw.vdm_raw),
        }
    }
}

/// Complete AdcQueue response containing multiple buffered samples
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object, name = "AdcQueueData"))]
pub struct AdcQueueData {
    pub rate: SampleRate,
    pub samples: Vec<AdcQueueSample>,
}

impl AdcQueueData {
    /// Parse AdcQueue payload using the explicitly configured graph rate.
    pub fn from_bytes_with_rate(bytes: &[u8], rate: SampleRate) -> Result<Self, crate::error::KMError> {
        Ok(AdcQueueRawData::from_bytes(bytes)?.decode(rate))
    }

    /// Device times of the first and last sample.
    pub fn time_range(&self) -> Option<(DeviceTime, DeviceTime)> {
        self.samples
            .first()
            .zip(self.samples.last())
            .map(|(first, last)| (first.timestamp, last.timestamp))
    }

    /// Check for dropped samples using the configured graph rate.
    pub fn has_dropped_samples(&self) -> bool {
        self.samples
            .windows(2)
            .any(|window| self.rate.missing_samples(window[0].timestamp, window[1].timestamp) > 0)
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl AdcQueueRawData {
    #[getter]
    fn samples(&self) -> Vec<AdcQueueSampleRaw> {
        self.samples.clone()
    }

    #[pyo3(name = "time_range")]
    fn py_time_range(&self) -> Option<(u32, u32)> {
        self.time_range()
            .map(|(first, last)| (first.as_millis(), last.as_millis()))
    }

    #[pyo3(name = "has_dropped_samples")]
    fn py_has_dropped_samples(&self, rate_index: u16) -> pyo3::PyResult<bool> {
        let rate = SampleRate::try_from(rate_index).map_err(|_| {
            pyo3::exceptions::PyValueError::new_err(format!("Invalid graph sample rate index: {rate_index}"))
        })?;
        Ok(self.has_dropped_samples(rate))
    }

    /// Decode auxiliary-line counts using an explicitly known graph rate.
    #[pyo3(name = "decode")]
    fn py_decode(&self, rate_index: u16) -> pyo3::PyResult<AdcQueueData> {
        let rate = SampleRate::try_from(rate_index).map_err(|_| {
            pyo3::exceptions::PyValueError::new_err(format!("Invalid graph sample rate index: {rate_index}"))
        })?;
        Ok(self.decode(rate))
    }

    fn __repr__(&self) -> String {
        format!("AdcQueueRawData({} samples)", self.samples.len())
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl AdcQueueData {
    #[getter]
    fn rate_index(&self) -> u16 {
        self.rate as u16
    }

    #[getter]
    fn samples(&self) -> Vec<AdcQueueSample> {
        self.samples.clone()
    }

    #[pyo3(name = "time_range")]
    fn py_time_range(&self) -> Option<(u32, u32)> {
        self.time_range()
            .map(|(first, last)| (first.as_millis(), last.as_millis()))
    }

    #[pyo3(name = "has_dropped_samples")]
    fn py_has_dropped_samples(&self) -> bool {
        self.has_dropped_samples()
    }

    fn __repr__(&self) -> String {
        format!("AdcQueueData({} samples)", self.samples.len())
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl AdcQueueSample {
    /// Device time in milliseconds.
    #[getter]
    fn timestamp(&self) -> u32 {
        self.timestamp.as_millis()
    }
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
    fn cc1_v(&self) -> f64 {
        self.cc1.get::<volt>()
    }
    #[getter]
    fn cc2_v(&self) -> f64 {
        self.cc2.get::<volt>()
    }
    #[getter]
    fn vdp_v(&self) -> f64 {
        self.vdp.get::<volt>()
    }
    #[getter]
    fn vdm_v(&self) -> f64 {
        self.vdm.get::<volt>()
    }

    fn __repr__(&self) -> String {
        format!(
            "AdcQueueSample(t={}ms, vbus={:.3}V, ibus={:.3}A, power={:.3}W)",
            self.timestamp.as_millis(),
            self.vbus.get::<volt>(),
            self.ibus.get::<ampere>(),
            self.power.get::<watt>()
        )
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }
}
