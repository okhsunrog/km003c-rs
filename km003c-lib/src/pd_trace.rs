//! USB PD state-machine trace data exposed through attribute `0x0020`.

use num_enum::{FromPrimitive, IntoPrimitive};
use uom::si::f64::Time;
use uom::si::time::second;

use crate::error::KMError;

const TRACE_RECORD_SIZE: usize = 5;
const MAX_QUEUE_BYTES: usize = 200;

/// Type-C state codes of the KM003C firmware's connection state machine.
///
/// The order is the firmware's own name table: V1.9.9 looks a code up in 38
/// name pointers at image offset `0x69d10` (`0x1ce8c`), after `0xabb8` stores
/// it at `pd+0x23` and queues it. It follows ON Semiconductor's FUSB30x
/// `ConnectionState`, with monitor, cable, Lightning and resistance states
/// added; 0x25 is spelled "Cable Cross".
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive, IntoPrimitive)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[repr(u8)]
pub enum PdTypeCState {
    Disabled = 0x00,
    ErrorRecovery = 0x01,
    Unattached = 0x02,
    AttachWaitSink = 0x03,
    AttachedSink = 0x04,
    AttachWaitMonitor = 0x05,
    AttachWaitMonitorDefective = 0x06,
    AttachedMonitor = 0x07,
    AttachWaitCable = 0x08,
    AttachedCable = 0x09,
    AttachWaitLightningPlug = 0x0a,
    AttachedLightningPlug = 0x0b,
    TryResistance = 0x0c,
    AttachedResistance = 0x0d,
    CablePlugShortCircuit = 0x0e,
    AttachWaitSource = 0x0f,
    AttachedSource = 0x10,
    TrySource = 0x11,
    TryWaitSink = 0x12,
    TrySink = 0x13,
    TryWaitSource = 0x14,
    AudioAccessory = 0x15,
    DebugAccessorySource = 0x16,
    AttachWaitAccessory = 0x17,
    PoweredAccessory = 0x18,
    UnsupportedAccessory = 0x19,
    DelayUnattached = 0x1a,
    UnattachedSource = 0x1b,
    DebugAccessorySink = 0x1c,
    AttachWaitDebSink = 0x1d,
    AttachedDebSink = 0x1e,
    AttachWaitDebSource = 0x1f,
    AttachedDebSource = 0x20,
    TryDebSource = 0x21,
    TryWaitDebSink = 0x22,
    UnattachedDebSource = 0x23,
    IllegalCable = 0x24,
    CableCross = 0x25,
    #[num_enum(catch_all)]
    Unknown(u8),
}

/// Firmware protocol-engine trace codes confirmed in KM003C V1.9.9.
///
/// Most values in this queue are internal protocol-engine states whose names
/// are not present in the firmware. The two non-state markers below are
/// emitted directly by the receive path and have independently recoverable
/// semantics. All other values are preserved losslessly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromPrimitive, IntoPrimitive)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[repr(u8)]
pub enum PdProtocolTraceEventKind {
    /// The protocol engine was reset while the Type-C state detached.
    Disabled = 0x00,
    /// A received PD message or extended-message chunk was processed.
    ReceivedMessage = 0x82,
    /// The receive path queued a request for the next extended-message chunk.
    ExtendedChunkRequest = 0x83,
    #[num_enum(catch_all)]
    Unknown(u8),
}

/// One Type-C state transition with a one-second-resolution uptime timestamp.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object))]
pub struct PdTraceStateEvent {
    pub state: PdTypeCState,
    /// Device uptime when the transition was recorded.
    pub timestamp: Time,
}

/// One raw protocol/message event with a one-second-resolution timestamp.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object))]
pub struct PdTraceProtocolEvent {
    /// Typed firmware marker, or a losslessly preserved protocol-engine state.
    pub kind: PdProtocolTraceEventKind,
    /// Device uptime when the event was recorded.
    pub timestamp: Time,
}

/// Two trace queues returned by the KM003C USB PD state machine.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object))]
pub struct PdTrace {
    /// High-level USB PD state transitions.
    pub state_events: Vec<PdTraceStateEvent>,
    /// Protocol and message-processing events.
    pub protocol_events: Vec<PdTraceProtocolEvent>,
}

impl PdTrace {
    /// Parse the two length-prefixed event queues.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KMError> {
        let (state_records, offset) = parse_queue(bytes, 0, "state")?;
        let (protocol_records, offset) = parse_queue(bytes, offset, "protocol")?;

        if offset != bytes.len() {
            return Err(KMError::InvalidPacket(format!(
                "PD trace has {} trailing bytes",
                bytes.len() - offset
            )));
        }

        Ok(Self {
            state_events: state_records
                .into_iter()
                .map(|record| PdTraceStateEvent {
                    state: PdTypeCState::from_primitive(record.code),
                    timestamp: record.timestamp,
                })
                .collect(),
            protocol_events: protocol_records
                .into_iter()
                .map(|record| PdTraceProtocolEvent {
                    kind: PdProtocolTraceEventKind::from_primitive(record.code),
                    timestamp: record.timestamp,
                })
                .collect(),
        })
    }

    /// Serialize the trace using the firmware queue layout.
    pub fn to_bytes(&self) -> Result<Vec<u8>, KMError> {
        let mut bytes = Vec::new();
        append_queue(
            &mut bytes,
            self.state_events.iter().map(|event| TraceRecord {
                code: event.state.into(),
                timestamp: event.timestamp,
            }),
            "state",
        )?;
        append_queue(
            &mut bytes,
            self.protocol_events.iter().map(|event| TraceRecord {
                code: event.kind.into(),
                timestamp: event.timestamp,
            }),
            "protocol",
        )?;
        Ok(bytes)
    }

    /// Both queues as display entries in timestamp order.
    pub fn entries(&self) -> Vec<PdTraceEntry> {
        let states = self.state_events.iter().map(|event| {
            let code = u8::from(event.state);
            let (category, label) = match event.state {
                PdTypeCState::Unknown(_) => (PdTraceCategory::Unknown, format!("Unknown state 0x{code:02x}")),
                state => (PdTraceCategory::TypeCState, format!("{state:?} (0x{code:02x})")),
            };
            PdTraceEntry {
                timestamp_seconds: event.timestamp.get::<second>(),
                category,
                source: "Type-C state",
                label,
            }
        });
        let protocol = self.protocol_events.iter().map(|event| {
            let code = u8::from(event.kind);
            let (category, label) = match event.kind {
                PdProtocolTraceEventKind::Unknown(_) => {
                    (PdTraceCategory::Unknown, format!("Unknown state 0x{code:02x}"))
                }
                kind => (PdTraceCategory::ProtocolEvent, format!("{kind:?} (0x{code:02x})")),
            };
            PdTraceEntry {
                timestamp_seconds: event.timestamp.get::<second>(),
                category,
                source: "Protocol trace",
                label,
            }
        });
        let mut entries = states.chain(protocol).collect::<Vec<_>>();
        entries.sort_by(|left, right| left.timestamp_seconds.total_cmp(&right.timestamp_seconds));
        entries
    }
}

/// What a [`PdTraceEntry`] records, for colour coding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PdTraceCategory {
    TypeCState,
    ProtocolEvent,
    /// A code the firmware analysis has no name for.
    Unknown,
}

/// One firmware trace event described for display.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct PdTraceEntry {
    /// Device uptime, with one-second resolution.
    pub timestamp_seconds: f64,
    pub category: PdTraceCategory,
    /// The queue the event came from: `"Type-C state"` or `"Protocol trace"`.
    pub source: &'static str,
    /// The state or event name with its code, such as `AttachedSink (0x17)`.
    pub label: String,
}

impl PdTraceEntry {
    /// The entry on one line.
    pub fn summary(&self) -> String {
        format!(
            "[uptime {:>8.0}s] {}: {}",
            self.timestamp_seconds, self.source, self.label
        )
    }
}

pub(crate) fn payload_size(bytes: &[u8]) -> Result<usize, KMError> {
    let state_size = queue_size(bytes, 0, "state")?;
    let protocol_offset = 1 + state_size;
    let protocol_size = queue_size(bytes, protocol_offset, "protocol")?;
    Ok(protocol_offset + 1 + protocol_size)
}

fn queue_size(bytes: &[u8], offset: usize, name: &str) -> Result<usize, KMError> {
    let size = usize::from(*bytes.get(offset).ok_or_else(|| {
        KMError::InvalidPacket(format!(
            "PD trace is missing the {name} queue length at offset {offset}"
        ))
    })?);

    if size > MAX_QUEUE_BYTES {
        return Err(KMError::InvalidPacket(format!(
            "PD trace {name} queue is too large: {size} bytes, maximum is {MAX_QUEUE_BYTES}"
        )));
    }
    if !size.is_multiple_of(TRACE_RECORD_SIZE) {
        return Err(KMError::InvalidPacket(format!(
            "PD trace {name} queue length must be a multiple of {TRACE_RECORD_SIZE}, got {size}"
        )));
    }
    if bytes.len().saturating_sub(offset + 1) < size {
        return Err(KMError::InvalidPacket(format!(
            "PD trace {name} queue is truncated: expected {size} bytes, got {}",
            bytes.len().saturating_sub(offset + 1)
        )));
    }

    Ok(size)
}

#[derive(Clone, Copy)]
struct TraceRecord {
    code: u8,
    timestamp: Time,
}

fn parse_queue(bytes: &[u8], offset: usize, name: &str) -> Result<(Vec<TraceRecord>, usize), KMError> {
    let size = queue_size(bytes, offset, name)?;
    let start = offset + 1;
    let end = start + size;
    let events = bytes[start..end]
        .as_chunks::<TRACE_RECORD_SIZE>()
        .0
        .iter()
        .map(|record| TraceRecord {
            code: record[0],
            timestamp: Time::new::<second>(f64::from(u32::from_le_bytes([
                record[1], record[2], record[3], record[4],
            ]))),
        })
        .collect();
    Ok((events, end))
}

fn append_queue(
    bytes: &mut Vec<u8>,
    events: impl ExactSizeIterator<Item = TraceRecord>,
    name: &str,
) -> Result<(), KMError> {
    let size = events
        .len()
        .checked_mul(TRACE_RECORD_SIZE)
        .ok_or_else(|| KMError::InvalidPacket(format!("PD trace {name} queue length overflow")))?;
    if size > MAX_QUEUE_BYTES {
        return Err(KMError::InvalidPacket(format!(
            "PD trace {name} queue is too large: {size} bytes, maximum is {MAX_QUEUE_BYTES}"
        )));
    }

    bytes.push(size as u8);
    for event in events {
        bytes.push(event.code);
        bytes.extend_from_slice(&(event.timestamp.get::<second>() as u32).to_le_bytes());
    }
    Ok(())
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl PdTraceStateEvent {
    #[getter]
    fn state_code(&self) -> u8 {
        self.state.into()
    }

    #[getter]
    fn state_name(&self) -> String {
        format!("{:?}", self.state)
    }

    #[getter]
    fn timestamp_seconds(&self) -> f64 {
        self.timestamp.get::<second>()
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl PdTraceProtocolEvent {
    #[getter]
    fn code(&self) -> u8 {
        self.kind.into()
    }

    #[getter]
    fn event_name(&self) -> String {
        format!("{:?}", self.kind)
    }

    #[getter]
    fn timestamp_seconds(&self) -> f64 {
        self.timestamp.get::<second>()
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
impl PdTrace {
    #[getter]
    fn state_events(&self) -> Vec<PdTraceStateEvent> {
        self.state_events.clone()
    }

    #[getter]
    fn protocol_events(&self) -> Vec<PdTraceProtocolEvent> {
        self.protocol_events.clone()
    }
}
