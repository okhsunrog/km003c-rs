use bytes::Bytes;
use uom::si::electric_current::milliampere;
use uom::si::electric_potential::millivolt;
use uom::si::f64::{ElectricCurrent, ElectricPotential};
use zerocopy::byteorder::little_endian::{I16, U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::constants::*;
use crate::device_time::DeviceTime;
use crate::error::KMError;

#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

#[cfg(feature = "python")]
use uom::si::{electric_current::ampere, electric_potential::volt};

/// PD measurement block (12 bytes).
///
/// The device uses this exact layout both as a standalone/chained PD status
/// payload and as the preamble of a PD event stream.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C)]
pub struct PdStatusRaw {
    pub timestamp_ms: U32,
    pub vbus_mv: U16,
    pub ibus_ma: I16, // Signed! Negative = power flowing from male to female port
    pub cc1_mv: U16,
    pub cc2_mv: U16,
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object))]
pub struct PdStatus {
    /// When the block was measured.
    pub timestamp: DeviceTime,
    pub vbus: ElectricPotential,
    pub ibus: ElectricCurrent,
    pub cc1: ElectricPotential,
    pub cc2: ElectricPotential,
}

impl From<PdStatusRaw> for PdStatus {
    fn from(raw: PdStatusRaw) -> Self {
        Self {
            timestamp: DeviceTime::from_millis(raw.timestamp_ms.get()),
            vbus: ElectricPotential::new::<millivolt>(f64::from(raw.vbus_mv.get())),
            ibus: ElectricCurrent::new::<milliampere>(f64::from(raw.ibus_ma.get())),
            cc1: ElectricPotential::new::<millivolt>(f64::from(raw.cc1_mv.get())),
            cc2: ElectricPotential::new::<millivolt>(f64::from(raw.cc2_mv.get())),
        }
    }
}

impl From<PdStatus> for PdStatusRaw {
    fn from(status: PdStatus) -> Self {
        // Rounding, not truncation, so a value that survived a float round trip
        // re-encodes to the integer it came from.
        Self {
            timestamp_ms: U32::new(status.timestamp.as_millis()),
            vbus_mv: U16::new(status.vbus.get::<millivolt>().round() as u16),
            ibus_ma: I16::new(status.ibus.get::<milliampere>().round() as i16),
            cc1_mv: U16::new(status.cc1.get::<millivolt>().round() as u16),
            cc2_mv: U16::new(status.cc2.get::<millivolt>().round() as u16),
        }
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl PdStatus {
    #[getter]
    /// Device time in milliseconds.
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
    fn cc1_v(&self) -> f64 {
        self.cc1.get::<volt>()
    }
    #[getter]
    fn cc2_v(&self) -> f64 {
        self.cc2.get::<volt>()
    }

    fn __repr__(&self) -> String {
        format!(
            "PdStatus(timestamp={}ms, vbus={:.3}V, ibus={:.3}A)",
            self.timestamp.as_millis(),
            self.vbus.get::<volt>(),
            self.ibus.get::<ampere>()
        )
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }
}

/// The CC line the meter found active when a connection changed: the high
/// nibble of a status record's code, set by the firmware's orientation check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum CcLine {
    Cc1,
    Cc2,
}

impl CcLine {
    /// The line a code's high nibble names, if it is 1 or 2.
    pub const fn from_nibble(nibble: u8) -> Option<Self> {
        match nibble {
            1 => Some(Self::Cc1),
            2 => Some(Self::Cc2),
            _ => None,
        }
    }

    /// 1 for CC1, 2 for CC2.
    pub const fn number(self) -> u8 {
        match self {
            Self::Cc1 => 1,
            Self::Cc2 => 2,
        }
    }
}

impl std::fmt::Display for CcLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CC{}", self.number())
    }
}

/// The start-of-packet ordered set a PD message travelled with, which names
/// its recipient: the port partner (SOP) or a cable plug (SOP', SOP'').
///
/// The meter records it as an index 0-4, in the order of its receiver's
/// ordered-set table (V1.9.9 `0x525f8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum Sop {
    Sop,
    SopPrime,
    SopDoublePrime,
    DebugPrime,
    DebugDoublePrime,
    /// An index the receiver does not produce.
    Unknown(u8),
}

impl Sop {
    /// The ordered set the meter's index names.
    pub const fn from_index(index: u8) -> Self {
        match index {
            0 => Self::Sop,
            1 => Self::SopPrime,
            2 => Self::SopDoublePrime,
            3 => Self::DebugPrime,
            4 => Self::DebugDoublePrime,
            other => Self::Unknown(other),
        }
    }

    /// The index the meter records.
    pub const fn index(self) -> u8 {
        match self {
            Self::Sop => 0,
            Self::SopPrime => 1,
            Self::SopDoublePrime => 2,
            Self::DebugPrime => 3,
            Self::DebugDoublePrime => 4,
            Self::Unknown(index) => index,
        }
    }

    /// Whether the message is addressed to the port partner, not a cable plug.
    pub const fn is_port(self) -> bool {
        matches!(self, Self::Sop)
    }
}

impl std::fmt::Display for Sop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sop => f.write_str("SOP"),
            Self::SopPrime => f.write_str("SOP'"),
            Self::SopDoublePrime => f.write_str("SOP''"),
            Self::DebugPrime => f.write_str("SOP'_Debug"),
            Self::DebugDoublePrime => f.write_str("SOP''_Debug"),
            Self::Unknown(index) => write!(f, "SOP#{index}"),
        }
    }
}

/// A receive failure the meter's PD decoder reported: the high nibble of a
/// status record with event 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum PdReceiveError {
    /// The captured bit stream had an unusable length.
    BadCaptureLength,
    /// A preamble bit time was out of range.
    PreambleTiming,
    /// No SOP* ordered set was found.
    NoSop,
    /// An ordered set matched no known SOP*, Hard Reset or Cable Reset.
    UnknownOrderedSet,
    /// A non-data 4b5b symbol other than EOP appeared inside the message.
    InvalidSymbol,
    CrcMismatch,
    /// The message length disagreed with its header.
    BadLength,
    /// The capture ended before the message did.
    OutOfSamples,
}

impl PdReceiveError {
    /// The error a status record's high nibble names, 1 to 8.
    pub const fn from_nibble(nibble: u8) -> Option<Self> {
        Some(match nibble {
            1 => Self::BadCaptureLength,
            2 => Self::PreambleTiming,
            3 => Self::NoSop,
            4 => Self::UnknownOrderedSet,
            5 => Self::InvalidSymbol,
            6 => Self::CrcMismatch,
            7 => Self::BadLength,
            8 => Self::OutOfSamples,
            _ => return None,
        })
    }

    /// The nibble the firmware writes for this error.
    pub const fn nibble(self) -> u8 {
        match self {
            Self::BadCaptureLength => 1,
            Self::PreambleTiming => 2,
            Self::NoSop => 3,
            Self::UnknownOrderedSet => 4,
            Self::InvalidSymbol => 5,
            Self::CrcMismatch => 6,
            Self::BadLength => 7,
            Self::OutOfSamples => 8,
        }
    }
}

impl std::fmt::Display for PdReceiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::BadCaptureLength => "bad capture length",
            Self::PreambleTiming => "preamble bit time out of range",
            Self::NoSop => "no SOP* found",
            Self::UnknownOrderedSet => "unknown ordered set",
            Self::InvalidSymbol => "invalid symbol before EOP",
            Self::CrcMismatch => "CRC mismatch",
            Self::BadLength => "bad message length",
            Self::OutOfSamples => "ran out of samples",
        })
    }
}

/// A PD link event from a status record: a reset signal, a retried
/// transmission or a failed reception. Whether the meter sent a reset or saw it
/// on the bus is the `sent_by_meter` field of its [`PdEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub enum PdLinkEvent {
    /// Event 4.
    HardReset,
    /// Event 5.
    CableReset,
    /// Code 0x96: a message the meter sent got no GoodCRC, so it sends again.
    TransmitRetry,
    /// Event 6 with the error in the high nibble.
    ReceiveError(PdReceiveError),
}

impl PdLinkEvent {
    /// The link event a status record's code names, if any.
    pub const fn from_code(code: u8) -> Option<Self> {
        match (code & 0x0F, code >> 4) {
            (PD_EVENT_CODE_HARD_RESET, 0) => Some(Self::HardReset),
            (PD_EVENT_CODE_CABLE_RESET, 0) => Some(Self::CableReset),
            (PD_EVENT_CODE_ERROR, PD_EVENT_ERROR_TRANSMIT_RETRY) => Some(Self::TransmitRetry),
            (PD_EVENT_CODE_ERROR, nibble) => match PdReceiveError::from_nibble(nibble) {
                Some(error) => Some(Self::ReceiveError(error)),
                None => None,
            },
            _ => None,
        }
    }

    /// The status record code for this event.
    pub const fn code(self) -> u8 {
        match self {
            Self::HardReset => PD_EVENT_CODE_HARD_RESET,
            Self::CableReset => PD_EVENT_CODE_CABLE_RESET,
            Self::TransmitRetry => PD_EVENT_ERROR_TRANSMIT_RETRY << 4 | PD_EVENT_CODE_ERROR,
            Self::ReceiveError(error) => error.nibble() << 4 | PD_EVENT_CODE_ERROR,
        }
    }

    /// A short name, such as `Hard Reset` or `Receive error: CRC mismatch`.
    pub fn title(self) -> String {
        match self {
            Self::HardReset => "Hard Reset".to_string(),
            Self::CableReset => "Cable Reset".to_string(),
            Self::TransmitRetry => "Transmit retry".to_string(),
            Self::ReceiveError(error) => format!("Receive error: {error}"),
        }
    }
}

/// Event data types that can appear in PD stream
#[derive(Debug, Clone, PartialEq)]
pub enum PdEventData {
    /// The meter saw a connection, with the active CC line.
    Connect {
        cc: CcLine,
    },
    /// The meter saw a disconnection, with the CC line that was active.
    Disconnect {
        cc: CcLine,
    },
    /// A reset, retry or receive error.
    Link(PdLinkEvent),
    /// A status record whose code is not one of the known events.
    UnknownStatus {
        code: u8,
        raw: Vec<u8>,
    },
    PdMessage {
        sop: Sop,
        wire_data: Vec<u8>,
    },
}

#[cfg(feature = "python")]
impl<'py> pyo3::IntoPyObject<'py> for PdEventData {
    type Target = pyo3::types::PyDict;
    type Output = pyo3::Bound<'py, Self::Target>;
    type Error = pyo3::PyErr;

    fn into_pyobject(self, py: pyo3::Python<'py>) -> Result<Self::Output, Self::Error> {
        use pyo3::types::{PyDict, PyDictMethods};

        let dict = PyDict::new(py);
        match self {
            Self::Connect { cc } => {
                let inner = PyDict::new(py);
                inner.set_item("cc", cc.number())?;
                dict.set_item("Connect", inner)?;
            }
            Self::Disconnect { cc } => {
                let inner = PyDict::new(py);
                inner.set_item("cc", cc.number())?;
                dict.set_item("Disconnect", inner)?;
            }
            Self::Link(event) => {
                let inner = PyDict::new(py);
                inner.set_item("code", event.code())?;
                inner.set_item("title", event.title())?;
                dict.set_item("Link", inner)?;
            }
            Self::UnknownStatus { code, raw } => {
                let inner = PyDict::new(py);
                inner.set_item("code", code)?;
                inner.set_item("raw", raw)?;
                dict.set_item("UnknownStatus", inner)?;
            }
            Self::PdMessage { sop, wire_data } => {
                let inner = PyDict::new(py);
                inner.set_item("sop", sop.index())?;
                inner.set_item("wire_data", wire_data)?;
                dict.set_item("PdMessage", inner)?;
            }
        }
        Ok(dict)
    }
}

/// Timestamped PD event
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object, name = "PdEvent"))]
pub struct PdEvent {
    /// When the meter recorded the event.
    pub timestamp: DeviceTime,
    /// Bit 6 of the record's flag: the meter sent this message or reset
    /// itself, or generated this status record, rather than receiving it from
    /// the bus.
    pub sent_by_meter: bool,
    pub data: PdEventData,
}

/// Complete PD event stream with preamble and events
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object, name = "PdEventStream"))]
pub struct PdEventStream {
    /// Measurements captured immediately before the event records.
    pub preamble: PdStatus,
    pub events: Vec<PdEvent>,
}

impl PdEventStream {
    /// Parse PD event stream from bytes
    /// Expected format: 12-byte preamble + repeated (6-byte header + wire data) events
    pub fn from_bytes(bytes: Bytes) -> Result<Self, KMError> {
        if bytes.len() < PD_STATUS_SIZE {
            return Err(KMError::InvalidPacket(format!(
                "PD event stream too short for preamble: need {}, got {}",
                PD_STATUS_SIZE,
                bytes.len()
            )));
        }

        // Parse preamble
        let preamble_raw = PdStatusRaw::ref_from_bytes(&bytes[..PD_STATUS_SIZE])
            .map_err(|_| KMError::InvalidPacket("Failed to parse PD preamble".to_string()))?;
        let preamble = PdStatus::from(*preamble_raw);

        let mut events = Vec::new();
        let mut offset = PD_STATUS_SIZE;

        // Parse events
        while offset < bytes.len() {
            if bytes.len() - offset < PD_EVENT_HEADER_SIZE {
                return Err(KMError::InvalidPacket(format!(
                    "Incomplete PD event header at offset {}: need {}, got {}",
                    offset,
                    PD_EVENT_HEADER_SIZE,
                    bytes.len() - offset
                )));
            }

            let size_flag = bytes[offset];

            // Status record: [flag][u32 timestamp][code]. The code's low nibble
            // is the event, its high nibble the CC line of a connection change.
            if size_flag & PD_EVENT_MESSAGE_FLAG == 0 && size_flag & PD_EVENT_SIZE_MASK == PD_EVENT_SIZE_OFFSET {
                let record = &bytes[offset..offset + PD_EVENT_HEADER_SIZE];
                let timestamp_ms = u32::from_le_bytes([record[1], record[2], record[3], record[4]]);
                let code = record[5];
                let data = match (
                    code & 0x0F,
                    CcLine::from_nibble(code >> 4),
                    PdLinkEvent::from_code(code),
                ) {
                    (PD_EVENT_CODE_CONNECT, Some(cc), _) => PdEventData::Connect { cc },
                    (PD_EVENT_CODE_DISCONNECT, Some(cc), _) => PdEventData::Disconnect { cc },
                    (_, _, Some(event)) => PdEventData::Link(event),
                    _ => PdEventData::UnknownStatus {
                        code,
                        raw: record.to_vec(),
                    },
                };
                events.push(PdEvent {
                    timestamp: DeviceTime::from_millis(timestamp_ms),
                    sent_by_meter: size_flag & PD_EVENT_SENT_BY_METER_FLAG != 0,
                    data,
                });
                offset += PD_EVENT_HEADER_SIZE;
                continue;
            }

            let timestamp = u32::from_le_bytes([
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
            ]);
            let sop = Sop::from_index(bytes[offset + 5]);

            // Calculate wire data length: wire_len = (size_flag & mask) - offset
            let encoded_size = size_flag & PD_EVENT_SIZE_MASK;
            let wire_len = encoded_size.checked_sub(PD_EVENT_SIZE_OFFSET).ok_or_else(|| {
                KMError::InvalidPacket(format!(
                    "Invalid PD event size at offset {}: encoded size {} is below {}",
                    offset, encoded_size, PD_EVENT_SIZE_OFFSET
                ))
            })? as usize;

            offset += PD_EVENT_HEADER_SIZE;

            if bytes.len() - offset < wire_len {
                return Err(KMError::InvalidPacket(format!(
                    "Insufficient bytes for wire data: expected {}, got {}",
                    wire_len,
                    bytes.len() - offset
                )));
            }

            let wire_data = if wire_len > 0 {
                bytes.slice(offset..offset + wire_len).to_vec()
            } else {
                Vec::new()
            };
            offset += wire_len;

            let data = PdEventData::PdMessage { sop, wire_data };

            events.push(PdEvent {
                timestamp: DeviceTime::from_millis(timestamp),
                sent_by_meter: size_flag & PD_EVENT_SENT_BY_METER_FLAG != 0,
                data,
            });
        }

        Ok(Self { preamble, events })
    }

    /// Helper: get all PD messages, ignoring connection events
    pub fn pd_messages(&self) -> impl Iterator<Item = (DeviceTime, Sop, &[u8])> {
        self.events.iter().filter_map(|e| match &e.data {
            PdEventData::PdMessage { sop, wire_data } => Some((e.timestamp, *sop, wire_data.as_slice())),
            _ => None,
        })
    }

    /// Helper: get connection state changes
    pub fn connection_events(&self) -> impl Iterator<Item = (DeviceTime, bool)> {
        self.events.iter().filter_map(|e| match &e.data {
            PdEventData::Connect { .. } => Some((e.timestamp, true)),
            PdEventData::Disconnect { .. } => Some((e.timestamp, false)),
            _ => None,
        })
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl PdEvent {
    #[getter]
    /// Device time in milliseconds.
    fn timestamp(&self) -> u32 {
        self.timestamp.as_millis()
    }

    #[getter]
    fn sent_by_meter(&self) -> bool {
        self.sent_by_meter
    }

    #[getter]
    fn data(&self) -> PdEventData {
        self.data.clone()
    }

    fn __repr__(&self) -> String {
        match &self.data {
            PdEventData::Connect { cc } => format!(
                "PdEvent(timestamp={}ms, type=connect, cc={cc})",
                self.timestamp.as_millis()
            ),
            PdEventData::Disconnect { cc } => format!(
                "PdEvent(timestamp={}ms, type=disconnect, cc={cc})",
                self.timestamp.as_millis()
            ),
            PdEventData::Link(event) => format!(
                "PdEvent(timestamp={}ms, type=link, event={}, sent_by_meter={})",
                self.timestamp.as_millis(),
                event.title(),
                self.sent_by_meter
            ),
            PdEventData::UnknownStatus { code, raw } => format!(
                "PdEvent(timestamp={}ms, type=unknown_status, code={code:#04x}, raw={raw:02X?})",
                self.timestamp.as_millis()
            ),
            PdEventData::PdMessage { sop, wire_data } => format!(
                "PdEvent(timestamp={}, type=pd_message, sop={}, {} bytes)",
                self.timestamp.as_millis(),
                sop,
                wire_data.len()
            ),
        }
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl PdEventStream {
    #[getter]
    fn preamble(&self) -> PdStatus {
        self.preamble
    }

    #[getter]
    fn events(&self) -> Vec<PdEvent> {
        self.events.clone()
    }

    fn __repr__(&self) -> String {
        format!(
            "PdEventStream(preamble={}, {} events)",
            self.preamble.__repr__(),
            self.events.len()
        )
    }

    fn __str__(&self) -> String {
        self.__repr__()
    }
}
