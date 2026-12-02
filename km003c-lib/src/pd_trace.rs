//! USB PD state-machine trace data exposed through attribute `0x0020`.

use num_enum::{FromPrimitive, IntoPrimitive};

use crate::device_time::DeviceTime;
use crate::error::KMError;
use crate::firmware_version::FirmwareLayout;

const TRACE_RECORD_SIZE: usize = 5;
const MAX_QUEUE_BYTES: usize = 200;

/// Type-C state codes of the KM003C firmware's connection state machine.
///
/// The order is the firmware's own name table: V1.9.9 looks a code up in 38
/// name pointers at image offset `0x69d10` (`0x1ce8c`), after `0xabb8` stores
/// it at `pd+0x23` and queues it. It follows ON Semiconductor's FUSB30x
/// `ConnectionState`, with monitor, cable, Lightning and resistance states
/// added; 0x25 is spelled "Cable Cross". Firmware 2.0.7 keeps the order but
/// names 0x0A/0x0B AttachWaitTestPlug/AttachedTestPlug, see
/// [`PdTypeCState::firmware_name`].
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

impl PdTypeCState {
    /// The state's name as the firmware spells it in its name table.
    pub fn firmware_name(self, layout: FirmwareLayout) -> Option<String> {
        Some(match (self, layout) {
            (Self::AttachWaitLightningPlug, FirmwareLayout::V2) => "AttachWaitTestPlug".to_string(),
            (Self::AttachedLightningPlug, FirmwareLayout::V2) => "AttachedTestPlug".to_string(),
            (Self::CableCross, _) => "Cable Cross".to_string(),
            (Self::Unknown(_), _) => return None,
            (state, _) => format!("{state:?}"),
        })
    }
}

/// Protocol-queue codes whose meaning is known.
///
/// Most values in this queue are internal protocol-engine states whose names
/// are not present in the firmware. The receive path emits two markers
/// directly, whose codes changed between firmware generations; the
/// event keeps its raw code either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
pub enum PdProtocolTraceEventKind {
    /// The protocol engine was reset while the Type-C state detached (0x00).
    Disabled,
    /// A received PD message or extended-message chunk was processed
    /// (0x82 on firmware 1.x, 0x86 on 2.x).
    ReceivedMessage,
    /// The receive path queued a request for the next extended-message chunk
    /// (0x83 on firmware 1.x, 0x87 on 2.x).
    ExtendedChunkRequest,
    /// An internal protocol-engine state.
    State(u8),
}

impl PdProtocolTraceEventKind {
    /// The meaning of a protocol-queue code on the given firmware.
    pub const fn from_code(code: u8, layout: FirmwareLayout) -> Self {
        match (code, layout) {
            (0x00, _) => Self::Disabled,
            (0x82, FirmwareLayout::V1) | (0x86, FirmwareLayout::V2) => Self::ReceivedMessage,
            (0x83, FirmwareLayout::V1) | (0x87, FirmwareLayout::V2) => Self::ExtendedChunkRequest,
            (code, _) => Self::State(code),
        }
    }
}

/// One Type-C state transition.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object))]
pub struct PdTraceStateEvent {
    pub state: PdTypeCState,
    /// When the transition was recorded. Firmware 1.x stamps whole seconds,
    /// so its times are multiples of 1000 ms.
    pub timestamp: DeviceTime,
}

/// One protocol-queue event.
#[derive(Debug, Clone, Copy, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object))]
pub struct PdTraceProtocolEvent {
    /// The code as recorded.
    pub code: u8,
    /// What the code means on the firmware that recorded it.
    pub kind: PdProtocolTraceEventKind,
    /// When the event was recorded; whole seconds on firmware 1.x.
    pub timestamp: DeviceTime,
}

/// Two trace queues returned by the KM003C USB PD state machine.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Deserialize, serde::Serialize))]
#[cfg_attr(feature = "python", pyo3::pyclass(skip_from_py_object))]
pub struct PdTrace {
    /// The firmware generation the trace came from, which sets its timestamp
    /// unit and marker codes.
    pub layout: FirmwareLayout,
    /// High-level USB PD state transitions.
    pub state_events: Vec<PdTraceStateEvent>,
    /// Protocol and message-processing events.
    pub protocol_events: Vec<PdTraceProtocolEvent>,
}

impl PdTrace {
    /// Parse the two length-prefixed event queues recorded by the given
    /// firmware generation: 1.x stamps seconds, 2.x milliseconds.
    pub fn from_bytes(bytes: &[u8], layout: FirmwareLayout) -> Result<Self, KMError> {
        let (state_records, offset) = parse_queue(bytes, 0, layout)?;
        let (protocol_records, offset) = parse_queue(bytes, offset, layout)?;

        if offset != bytes.len() {
            return Err(KMError::TrailingBytes {
                what: "PD trace",
                count: bytes.len() - offset,
            });
        }

        Ok(Self {
            layout,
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
                    code: record.code,
                    kind: PdProtocolTraceEventKind::from_code(record.code, layout),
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
            self.layout,
        )?;
        append_queue(
            &mut bytes,
            self.protocol_events.iter().map(|event| TraceRecord {
                code: event.code,
                timestamp: event.timestamp,
            }),
            self.layout,
        )?;
        Ok(bytes)
    }

    /// Both queues as display entries in timestamp order.
    pub fn entries(&self) -> Vec<PdTraceEntry> {
        let states = self.state_events.iter().map(|event| {
            let code = u8::from(event.state);
            let (category, label) = match event.state.firmware_name(self.layout) {
                None => (PdTraceCategory::Unknown, format!("Unknown state 0x{code:02x}")),
                Some(name) => (PdTraceCategory::TypeCState, format!("{name} (0x{code:02x})")),
            };
            PdTraceEntry {
                timestamp: event.timestamp,
                layout: self.layout,
                category,
                source: "Type-C state",
                label,
            }
        });
        let protocol = self.protocol_events.iter().map(|event| {
            let code = event.code;
            let (category, label) = match event.kind {
                PdProtocolTraceEventKind::State(_) => (PdTraceCategory::Unknown, format!("Unknown state 0x{code:02x}")),
                kind => (PdTraceCategory::ProtocolEvent, format!("{kind:?} (0x{code:02x})")),
            };
            PdTraceEntry {
                timestamp: event.timestamp,
                layout: self.layout,
                category,
                source: "Protocol trace",
                label,
            }
        });
        let mut entries = states.chain(protocol).collect::<Vec<_>>();
        // Sorting by the raw clock misorders events across its 49.7-day wrap,
        // which one trace read never spans in practice.
        entries.sort_by_key(|entry| entry.timestamp.as_millis());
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
    /// Device time of the event; firmware 1.x stamps whole seconds.
    pub timestamp: DeviceTime,
    /// The firmware layout the trace was read with, which sets the stamp
    /// resolution.
    pub layout: FirmwareLayout,
    pub category: PdTraceCategory,
    /// The queue the event came from: `"Type-C state"` or `"Protocol trace"`.
    pub source: &'static str,
    /// The state or event name with its code, such as `AttachedSink (0x17)`.
    pub label: String,
}

impl PdTraceEntry {
    /// The time at the resolution the firmware stamps: `12 s` on 1.x,
    /// `12.345 s` on 2.x.
    pub fn time_label(&self) -> String {
        match self.layout {
            FirmwareLayout::V1 => format!("{} s", self.timestamp.as_millis() / 1000),
            FirmwareLayout::V2 => self.timestamp.to_string(),
        }
    }

    /// The entry on one line.
    pub fn summary(&self) -> String {
        format!("[uptime {}] {}: {}", self.time_label(), self.source, self.label)
    }
}

pub(crate) fn payload_size(bytes: &[u8]) -> Result<usize, KMError> {
    let state_size = queue_size(bytes, 0)?;
    let protocol_offset = 1 + state_size;
    let protocol_size = queue_size(bytes, protocol_offset)?;
    Ok(protocol_offset + 1 + protocol_size)
}

fn queue_size(bytes: &[u8], offset: usize) -> Result<usize, KMError> {
    let size = usize::from(*bytes.get(offset).ok_or_else(|| KMError::Truncated {
        what: "PD trace queue length",
        expected: offset + 1,
        actual: bytes.len(),
    })?);

    if size > MAX_QUEUE_BYTES {
        return Err(KMError::PdTraceQueueTooLarge {
            size,
            max: MAX_QUEUE_BYTES,
        });
    }
    if !size.is_multiple_of(TRACE_RECORD_SIZE) {
        return Err(KMError::NotAMultiple {
            what: "PD trace queue",
            unit: TRACE_RECORD_SIZE,
            actual: size,
        });
    }
    if bytes.len().saturating_sub(offset + 1) < size {
        return Err(KMError::Truncated {
            what: "PD trace queue",
            expected: size,
            actual: bytes.len().saturating_sub(offset + 1),
        });
    }

    Ok(size)
}

#[derive(Clone, Copy)]
struct TraceRecord {
    code: u8,
    timestamp: DeviceTime,
}

/// The device time a recorded stamp stands for.
fn stamp_to_time(stamp: u32, layout: FirmwareLayout) -> DeviceTime {
    match layout {
        FirmwareLayout::V1 => DeviceTime::from_millis(stamp.wrapping_mul(1000)),
        FirmwareLayout::V2 => DeviceTime::from_millis(stamp),
    }
}

/// The stamp the firmware records for a device time.
fn time_to_stamp(time: DeviceTime, layout: FirmwareLayout) -> u32 {
    match layout {
        FirmwareLayout::V1 => time.as_millis() / 1000,
        FirmwareLayout::V2 => time.as_millis(),
    }
}

fn parse_queue(bytes: &[u8], offset: usize, layout: FirmwareLayout) -> Result<(Vec<TraceRecord>, usize), KMError> {
    let size = queue_size(bytes, offset)?;
    let start = offset + 1;
    let end = start + size;
    let events = bytes[start..end]
        .as_chunks::<TRACE_RECORD_SIZE>()
        .0
        .iter()
        .map(|record| TraceRecord {
            code: record[0],
            timestamp: stamp_to_time(u32::from_le_bytes([record[1], record[2], record[3], record[4]]), layout),
        })
        .collect();
    Ok((events, end))
}

fn append_queue(
    bytes: &mut Vec<u8>,
    events: impl ExactSizeIterator<Item = TraceRecord>,
    layout: FirmwareLayout,
) -> Result<(), KMError> {
    let size = events
        .len()
        .checked_mul(TRACE_RECORD_SIZE)
        .ok_or(KMError::PdTraceQueueTooLarge {
            size: usize::MAX,
            max: MAX_QUEUE_BYTES,
        })?;
    if size > MAX_QUEUE_BYTES {
        return Err(KMError::PdTraceQueueTooLarge {
            size,
            max: MAX_QUEUE_BYTES,
        });
    }

    bytes.push(size as u8);
    for event in events {
        bytes.push(event.code);
        bytes.extend_from_slice(&time_to_stamp(event.timestamp, layout).to_le_bytes());
    }
    Ok(())
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
#[allow(clippy::trivially_copy_pass_by_ref, reason = "pyo3 methods take &self")]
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
        self.timestamp.as_seconds()
    }
}

#[cfg(feature = "python")]
#[pyo3::pymethods]
#[allow(clippy::trivially_copy_pass_by_ref, reason = "pyo3 methods take &self")]
impl PdTraceProtocolEvent {
    #[getter(code)]
    fn py_code(&self) -> u8 {
        self.code
    }

    #[getter]
    fn event_name(&self) -> String {
        format!("{:?}", self.kind)
    }

    #[getter]
    fn timestamp_seconds(&self) -> f64 {
        self.timestamp.as_seconds()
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
