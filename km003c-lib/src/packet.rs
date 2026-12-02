#![allow(unused_parens)]

use crate::constants::*;
use crate::error::KMError;
use bytes::Bytes;
use modular_bitfield::prelude::*;
use num_enum::{FromPrimitive, IntoPrimitive};

#[bitfield(bytes = 4)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CtrlHeader {
    pub packet_type: B7,
    /// Reserved flag bit in the first byte, purpose unknown.
    /// IMPORTANT: This is NOT an indicator that an "extended header" is present.
    pub reserved_flag: bool,
    pub id: u8,
    #[skip]
    unused: bool,
    pub attribute: B15,
}

#[bitfield(bytes = 4)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DataHeader {
    pub packet_type: B7,
    /// Reserved flag bit in the first byte, purpose unknown.
    /// IMPORTANT: This is NOT an indicator that an "extended header" is present.
    /// As per protocol research, PutData (0x41) packets always include a 4-byte
    /// extended header regardless of this bit.
    pub reserved_flag: bool,
    pub id: u8,
    #[skip]
    unused: B6,
    pub obj_count_words: B10,
}

/// Header used by StreamingAuth, whose final two bytes are a raw result value.
#[bitfield(bytes = 4)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct StreamingAuthHeader {
    pub packet_type: B7,
    pub reserved_flag: bool,
    pub id: u8,
    pub attribute: u16,
}

#[bitfield(bytes = 4)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ExtendedHeader {
    pub attribute: B15,
    pub next: bool,
    pub chunk: B6,
    pub size: B10,
}

/// KM003C protocol packet types.
///
/// Values < 0x40 are control packet types, >= 0x40 are data packet types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntoPrimitive, FromPrimitive)]
#[repr(u8)]
pub enum PacketType {
    // 0 is reserved
    // less than 0x40 is ctrl type
    Sync = 0x01,
    Connect = 0x02,
    Disconnect = 0x03,
    Reset = 0x04,
    Accept = 0x05,
    Rejected = 0x06,
    Finished = 0x07,
    JumpAprom = 0x08,
    JumpDfu = 0x09,
    GetStatus = 0x0A,
    Error = 0x0B,
    GetData = 0x0C,
    GetFile = 0x0D,
    StartGraph = 0x0E, // Start AdcQueue streaming with rate selector
    StopGraph = 0x0F,  // Stop AdcQueue streaming
    /// Sets a session flag and flushes the buffered PD events; capture itself
    /// runs regardless.
    EnablePdMonitor = 0x10,
    /// Clears the flag set by EnablePdMonitor.
    DisablePdMonitor = 0x11,

    // Authentication commands
    MemoryRead = 0x44,    // 68 - Read memory; response header flags its encoding
    StreamingAuth = 0x4C, // 76 - Authenticate for AdcQueue streaming

    // Error responses
    NotReadable = 0x27, // Memory address not accessible

    // >= 0x40 is data type
    Head = 64,
    PutData = 65,
    #[num_enum(catch_all)]
    Unknown(u8),
}

impl PacketType {
    pub fn is_ctrl_type(&self) -> bool {
        let value: u8 = (*self).into();
        value < 0x40
    }
}

/// Identity of a framed packet, read without parsing its body.
///
/// Correlating a response to a request only needs the first two header bytes.
/// Going through [`RawPacket::try_from`] for that would copy the whole transfer
/// and allocate a `Vec` per logical packet, which is wasteful in a polling
/// loop that runs hundreds of times per second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketPeek {
    pub packet_type: PacketType,
    pub id: u8,
}

impl PacketPeek {
    /// Read the packet type and transaction ID from a framed transfer.
    ///
    /// Returns `None` when the transfer is too short to contain a header.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let header: &[u8; MAIN_HEADER_SIZE] = bytes.first_chunk()?;
        Some(Self {
            // The top bit of byte 0 is the reserved flag, not part of the type.
            packet_type: PacketType::from_primitive(header[0] & 0x7F),
            id: header[1],
        })
    }

    /// Whether this transfer uses the control header layout.
    pub fn is_ctrl(&self) -> bool {
        self.packet_type.is_ctrl_type()
    }
}

// Python support for PacketType
#[cfg(feature = "python")]
impl<'py> pyo3::IntoPyObject<'py> for PacketType {
    type Target = pyo3::PyAny;
    type Output = pyo3::Bound<'py, Self::Target>;
    type Error = pyo3::PyErr;

    fn into_pyobject(self, py: pyo3::Python<'py>) -> Result<Self::Output, <Self as pyo3::IntoPyObject<'py>>::Error> {
        // Convert to u8 value for Python
        let value: u8 = self.into();
        Ok(value.into_pyobject(py).unwrap().into_any())
    }
}

/// Attribute values used in command headers and extended headers.
///
/// These values specify the type of data or command being sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntoPrimitive, FromPrimitive)]
#[repr(u16)]
pub enum Attribute {
    None = 0,
    Adc = 0x1,
    AdcQueue = 0x2,
    Settings = 0x8,
    /// PD protocol data. Response is either 12-byte PdStatus (measurements only)
    /// or longer PdEventStream (12-byte preamble + PD wire events).
    PdPacket = 0x10,
    /// Internal USB PD state-machine trace queues.
    PdTrace = 0x20,

    /// Offline recording metadata.
    LogMetadata = 0x200,

    #[num_enum(catch_all)]
    Unknown(u16),
}

// Python support for Attribute
#[cfg(feature = "python")]
impl<'py> pyo3::IntoPyObject<'py> for Attribute {
    type Target = pyo3::PyAny;
    type Output = pyo3::Bound<'py, Self::Target>;
    type Error = pyo3::PyErr;

    fn into_pyobject(self, py: pyo3::Python<'py>) -> Result<Self::Output, Self::Error> {
        // Convert to u16 value for Python
        let value: u16 = self.into();
        Ok(value.into_pyobject(py).unwrap().into_any())
    }
}

/// Set of attributes for use in request masks.
/// Can represent single or multiple attributes combined with bitwise OR.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "python", derive(pyo3::IntoPyObject))]
pub struct AttributeSet {
    mask: u16,
}

impl AttributeSet {
    /// Bits actually carried by the 15-bit wire attribute field.
    const WIRE_MASK: u16 = 0x7FFF;

    pub const fn empty() -> Self {
        Self { mask: 0 }
    }

    /// Build a set from a raw wire mask.
    ///
    /// The header field is 15 bits wide, so bit 15 is dropped rather than
    /// silently lost later during serialization.
    pub const fn from_raw(mask: u16) -> Self {
        Self {
            mask: mask & Self::WIRE_MASK,
        }
    }

    pub fn single(attr: Attribute) -> Self {
        Self::from_raw(attr.into())
    }

    pub fn from_attributes<I>(attrs: I) -> Self
    where
        I: IntoIterator<Item = Attribute>,
    {
        Self::from_raw(
            attrs
                .into_iter()
                .map(|a| {
                    let val: u16 = a.into();
                    val
                })
                .fold(0, |acc, x| acc | x),
        )
    }

    pub fn with(mut self, attr: Attribute) -> Self {
        let val: u16 = attr.into();
        self.mask = (self.mask | val) & Self::WIRE_MASK;
        self
    }

    pub fn contains(&self, attr: Attribute) -> bool {
        let val: u16 = attr.into();
        self.mask & val != 0
    }

    /// Check if any of the given attributes are present
    pub fn contains_any<I>(&self, attrs: I) -> bool
    where
        I: IntoIterator<Item = Attribute>,
    {
        attrs.into_iter().any(|a| self.contains(a))
    }

    /// Check if all of the given attributes are present
    pub fn contains_all<I>(&self, attrs: I) -> bool
    where
        I: IntoIterator<Item = Attribute>,
    {
        attrs.into_iter().all(|a| self.contains(a))
    }

    /// Remove an attribute from the set
    pub fn without(mut self, attr: Attribute) -> Self {
        let val: u16 = attr.into();
        self.mask &= !val;
        self
    }

    /// Iterate over all attributes in the set
    ///
    /// The wire field is 15 bits wide, so bit 15 is never part of a set.
    pub fn iter(&self) -> impl Iterator<Item = Attribute> + '_ {
        (0..15).filter_map(move |bit| {
            let value = 1u16 << bit;
            if self.mask & value != 0 {
                Some(Attribute::from_primitive(value))
            } else {
                None
            }
        })
    }

    pub fn to_vec(&self) -> Vec<Attribute> {
        self.iter().collect()
    }

    pub const fn raw(&self) -> u16 {
        self.mask
    }

    pub fn is_empty(&self) -> bool {
        self.mask == 0
    }

    pub fn len(&self) -> usize {
        self.mask.count_ones() as usize
    }
}

impl From<Attribute> for AttributeSet {
    fn from(attr: Attribute) -> Self {
        Self::single(attr)
    }
}

impl FromIterator<Attribute> for AttributeSet {
    fn from_iter<I: IntoIterator<Item = Attribute>>(iter: I) -> Self {
        Self::from_attributes(iter)
    }
}

/// Represents a single logical packet within a PutData response.
/// PutData packets can contain multiple chained logical packets,
/// each with its own extended header and payload.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "python",
    pyo3::pyclass(get_all, skip_from_py_object, name = "LogicalPacket")
)]
pub struct LogicalPacket {
    pub attribute: Attribute,
    pub next: bool,
    pub chunk: u8,
    pub size: u16,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RawPacket {
    Ctrl {
        header: CtrlHeader,
        payload: Vec<u8>,
    },
    SimpleData {
        header: DataHeader,
        payload: Vec<u8>,
    },
    Data {
        header: DataHeader,
        logical_packets: Vec<LogicalPacket>,
    },
}

impl RawPacket {
    pub fn id(&self) -> u8 {
        match self {
            RawPacket::Ctrl { header, .. } => header.id(),
            RawPacket::SimpleData { header, .. } => header.id(),
            RawPacket::Data { header, .. } => header.id(),
        }
    }

    pub fn packet_type(&self) -> PacketType {
        match self {
            RawPacket::Ctrl { header, .. } => PacketType::from_primitive(header.packet_type()),
            RawPacket::SimpleData { header, .. } => PacketType::from_primitive(header.packet_type()),
            RawPacket::Data { header, .. } => PacketType::from_primitive(header.packet_type()),
        }
    }

    /// Get the attribute for control packets
    pub fn get_attribute(&self) -> Option<Attribute> {
        match self {
            RawPacket::Ctrl { header, .. } => Some(Attribute::from_primitive(header.attribute())),
            _ => None,
        }
    }

    /// Get the attribute set for control packets (for GetData requests)
    pub fn get_attribute_set(&self) -> Option<AttributeSet> {
        match self {
            RawPacket::Ctrl { header, .. } => Some(AttributeSet::from_raw(header.attribute())),
            _ => None,
        }
    }

    /// Get logical packets for Data variant
    pub fn logical_packets(&self) -> Option<&[LogicalPacket]> {
        match self {
            RawPacket::Data { logical_packets, .. } => Some(logical_packets),
            _ => None,
        }
    }

    /// Validate that response attributes match the request mask
    ///
    /// Returns Ok(()) if all response attributes were requested in the mask,
    /// or Err if there's a mismatch.
    pub fn validate_correlation(&self, request_set: AttributeSet) -> Result<(), KMError> {
        match self {
            RawPacket::Data { logical_packets, .. } => {
                // Check each logical packet's attribute
                for lp in logical_packets {
                    if !request_set.contains(lp.attribute) {
                        let expected: Vec<u16> = request_set.iter().map(|a| a.into()).collect();
                        let actual: Vec<u16> = logical_packets.iter().map(|lp| lp.attribute.into()).collect();

                        return Err(KMError::AttributeMismatch { expected, actual });
                    }
                }

                Ok(())
            }
            _ => Ok(()), // Non-data packets don't need validation
        }
    }

    /// Check if this is an empty PutData response (no logical packets)
    pub fn is_empty_response(&self) -> bool {
        matches!(self, RawPacket::Data { logical_packets, .. } if logical_packets.is_empty())
    }
}

impl TryFrom<Bytes> for RawPacket {
    type Error = KMError;

    fn try_from(mut bytes: Bytes) -> Result<Self, Self::Error> {
        // Check minimum length first to prevent panic in split_to
        if bytes.len() < MAIN_HEADER_SIZE {
            return Err(KMError::Truncated {
                what: "packet header",
                expected: MAIN_HEADER_SIZE,
                actual: bytes.len(),
            });
        }

        // the first byte contains packet type (7 bits) + header flag bit
        let first_byte = bytes[0]; // Safe now that we know len >= 4
        // Extract only the packet type (lower 7 bits), ignoring the header flag bit
        let package_type_byte = first_byte & 0x7F;
        let is_ctrl_packet = PacketType::from_primitive(package_type_byte).is_ctrl_type();

        let header_bytes: [u8; 4] = bytes
            .split_to(4) // Safe now - we know there are at least 4 bytes
            .as_ref()
            .try_into()
            .unwrap(); // Safe to unwrap since we know the slice is exactly 4 bytes
        let mut payload = bytes;

        if is_ctrl_packet {
            let header = CtrlHeader::from_bytes(header_bytes);
            Ok(RawPacket::Ctrl {
                header,
                payload: payload.to_vec(),
            })
        } else {
            let header = DataHeader::from_bytes(header_bytes);
            let packet_type = PacketType::from_primitive(header.packet_type());

            // Only PutData packets have chained logical packets with extended headers
            if packet_type == PacketType::PutData {
                // The firmware's top-level count encoding can be zero even
                // when a valid logical packet follows (for example, a
                // 15-byte PdTrace response). Only the actual absence of bytes
                // means that PutData has no logical packets.
                if payload.is_empty() {
                    return Ok(RawPacket::Data {
                        header,
                        logical_packets: vec![],
                    });
                }

                if payload.len() < EXTENDED_HEADER_SIZE {
                    // Spec indicates all PutData (0x41) packets  must carry a 4-byte extended header.
                    // We currently fall back to SimpleData when payload < 4 for
                    // robustness against malformed frames.
                    return Ok(RawPacket::SimpleData {
                        header,
                        payload: payload.to_vec(),
                    });
                }

                // Parse chained logical packets
                let mut logical_packets = Vec::new();

                loop {
                    if payload.len() < EXTENDED_HEADER_SIZE {
                        return Err(KMError::Truncated {
                            what: "extended header",
                            expected: EXTENDED_HEADER_SIZE,
                            actual: payload.len(),
                        });
                    }

                    // Parse extended header
                    let ext_header_bytes = payload.split_to(4);
                    let ext_header_array: [u8; 4] = ext_header_bytes
                        .as_ref()
                        .try_into()
                        .map_err(|_| KMError::InvalidPacket("Failed to extract extended header bytes".to_string()))?;
                    let ext = ExtendedHeader::from_bytes(ext_header_array);

                    let has_next = ext.next();
                    let attribute = Attribute::from_primitive(ext.attribute());
                    // AdcQueue uses chunk as its sample count and size as bytes per sample.
                    let payload_size = if attribute == Attribute::PdTrace {
                        crate::pd_trace::payload_size(&payload)?
                    } else {
                        ext.size() as usize
                            * if attribute == Attribute::AdcQueue {
                                ext.chunk() as usize
                            } else {
                                1
                            }
                    };

                    // For AdcQueue, the size field indicates sample size (20 bytes),
                    // but the actual payload contains multiple samples.
                    // Take all remaining payload if this is the last logical packet.
                    let logical_payload = if !has_next && attribute == Attribute::AdcQueue {
                        // Last packet and AdcQueue: take all remaining bytes
                        let all = payload.clone();
                        payload = Bytes::new();
                        all
                    } else {
                        // Normal case: take exactly size bytes
                        if payload.len() < payload_size {
                            return Err(KMError::Truncated {
                                what: "logical packet payload",
                                expected: payload_size,
                                actual: payload.len(),
                            });
                        }
                        let chunk = payload.slice(..payload_size);
                        payload = payload.slice(payload_size..);
                        chunk
                    };

                    logical_packets.push(LogicalPacket {
                        attribute,
                        next: has_next,
                        chunk: ext.chunk(),
                        size: ext.size(),
                        payload: logical_payload.to_vec(),
                    });

                    // The firmware leaves `next` set on the last packet when the
                    // request named an attribute it doesn't serve, so a chain
                    // also ends where the bytes do.
                    if !has_next || payload.is_empty() {
                        break;
                    }
                }

                if logical_packets.is_empty() {
                    return Err(KMError::InvalidPacket(
                        "PutData packet must have at least one logical packet".to_string(),
                    ));
                }

                Ok(RawPacket::Data {
                    header,
                    logical_packets,
                })
            } else {
                Ok(RawPacket::SimpleData {
                    header,
                    payload: payload.to_vec(),
                })
            }
        }
    }
}

// Python support
#[cfg(feature = "python")]
impl<'py> pyo3::IntoPyObject<'py> for RawPacket {
    type Target = pyo3::PyAny;
    type Output = pyo3::Bound<'py, Self::Target>;
    type Error = pyo3::PyErr;

    fn into_pyobject(self, py: pyo3::Python<'py>) -> Result<Self::Output, Self::Error> {
        use pyo3::types::{PyDict, PyDictMethods, PyListMethods};

        let dict = PyDict::new(py);
        match self {
            RawPacket::Ctrl { header, payload } => {
                let inner = PyDict::new(py);
                let header_dict = PyDict::new(py);
                header_dict.set_item("packet_type", header.packet_type())?;
                header_dict.set_item("reserved_flag", header.reserved_flag())?;
                header_dict.set_item("id", header.id())?;
                header_dict.set_item("attribute", header.attribute())?;
                inner.set_item("header", header_dict)?;
                inner.set_item("payload", payload)?;
                dict.set_item("Ctrl", inner)?;
            }
            RawPacket::SimpleData { header, payload } => {
                let inner = PyDict::new(py);
                let header_dict = PyDict::new(py);
                header_dict.set_item("packet_type", header.packet_type())?;
                header_dict.set_item("reserved_flag", header.reserved_flag())?;
                header_dict.set_item("id", header.id())?;
                header_dict.set_item("obj_count_words", header.obj_count_words())?;
                inner.set_item("header", header_dict)?;
                inner.set_item("payload", payload)?;
                dict.set_item("SimpleData", inner)?;
            }
            RawPacket::Data {
                header,
                logical_packets,
            } => {
                let inner = PyDict::new(py);
                let header_dict = PyDict::new(py);
                header_dict.set_item("packet_type", header.packet_type())?;
                header_dict.set_item("reserved_flag", header.reserved_flag())?;
                header_dict.set_item("id", header.id())?;
                header_dict.set_item("obj_count_words", header.obj_count_words())?;
                inner.set_item("header", header_dict)?;
                // Convert LogicalPacket vec -> list of dicts for Python
                let lp_list = pyo3::types::PyList::empty(py);
                for lp in logical_packets {
                    let lp_dict = PyDict::new(py);
                    lp_dict.set_item("attribute", u16::from(lp.attribute))?;
                    lp_dict.set_item("next", lp.next)?;
                    lp_dict.set_item("chunk", lp.chunk)?;
                    lp_dict.set_item("size", lp.size)?;
                    lp_dict.set_item("payload", lp.payload)?;
                    lp_list.append(lp_dict)?;
                }
                inner.set_item("logical_packets", lp_list)?;
                dict.set_item("Data", inner)?;
            }
        }
        Ok(dict.into_any())
    }
}

/// Store a value in a header field that is narrower than its Rust type.
fn fit<T: Copy + Into<u64>, R, E>(
    field: &'static str,
    value: T,
    max: u64,
    set: impl FnOnce(T) -> Result<R, E>,
) -> Result<R, KMError> {
    set(value).map_err(|_| KMError::FieldOverflow {
        field,
        value: value.into(),
        max,
    })
}

impl RawPacket {
    /// Encode the packet, failing when a logical packet's attribute, chunk
    /// or size does not fit its extended-header field (15, 6 and 10 bits).
    pub fn to_bytes(&self) -> Result<Bytes, KMError> {
        let mut message = Vec::new();
        match self {
            RawPacket::Ctrl { header, payload } => {
                message.extend_from_slice(&header.into_bytes());
                message.extend_from_slice(payload);
            }
            RawPacket::SimpleData { header, payload } => {
                message.extend_from_slice(&header.into_bytes());
                message.extend_from_slice(payload);
            }
            RawPacket::Data {
                header,
                logical_packets,
            } => {
                message.extend_from_slice(&header.into_bytes());
                for logical_packet in logical_packets {
                    let ext = ExtendedHeader::new().with_next(logical_packet.next);
                    let ext = fit("attribute", u16::from(logical_packet.attribute), 0x7fff, |v| {
                        ext.with_attribute_checked(v)
                    })?;
                    let ext = fit("chunk", logical_packet.chunk, 0x3f, |v| ext.with_chunk_checked(v))?;
                    let ext = fit("size", logical_packet.size, 0x3ff, |v| ext.with_size_checked(v))?;
                    message.extend_from_slice(&ext.into_bytes());
                    message.extend_from_slice(&logical_packet.payload);
                }
            }
        }
        Ok(Bytes::from(message))
    }
}

impl From<RawPacket> for Bytes {
    /// # Panics
    ///
    /// When a hand-built logical packet's attribute, chunk or size exceeds its
    /// header field; [`RawPacket::to_bytes`] reports that as an error. Packets
    /// parsed from the device or produced by `Packet::to_raw_packet` always fit.
    fn from(packet: RawPacket) -> Self {
        packet
            .to_bytes()
            .expect("logical packet field exceeds its header width; use RawPacket::to_bytes")
    }
}
