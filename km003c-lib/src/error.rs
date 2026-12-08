use std::io;
use thiserror::Error;

/// Why a memory read's confirmation or data was not accepted.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemoryReadError {
    #[error("{size} bytes exceed the firmware's {max}-byte read limit")]
    TooLarge { size: u32, max: u32 },
    #[error("the address range overflows")]
    AddressOverflow,
    #[error("an empty transfer arrived")]
    EmptyTransfer,
    #[error("the response is {actual} bytes, expected {expected}")]
    WrongSize { expected: usize, actual: usize },
    #[error("a plaintext response this long may contain encrypted blocks; read in smaller pieces")]
    PlaintextTooLong,
    #[error("the confirmation is not a MemoryRead reply to this request")]
    NotAConfirmation,
    #[error(
        "the confirmation echoed 0x{address:08X} and {size} bytes, expected 0x{expected_address:08X} and {expected_size}"
    )]
    EchoMismatch {
        address: u32,
        size: u32,
        expected_address: u32,
        expected_size: u32,
    },
    #[error("the confirmation's magic is 0x{0:08X}")]
    BadMagic(u32),
    #[error("the confirmation's CRC is 0x{actual:08X}, expected 0x{expected:08X}")]
    CrcMismatch { expected: u32, actual: u32 },
}

/// The primary error type for the `km003c-rs` library.
#[derive(Error, Debug)]
pub enum KMError {
    #[error("USB device not found. Is the POWER-Z KM003C connected?")]
    DeviceNotFound,

    #[error("{0} KM003C meters are attached; choose one by its USB serial number")]
    SeveralDevices(usize),

    #[error("the KM003C is in its bootloader (DFU), as during a firmware update; finish or repeat the update")]
    InBootloader,

    #[error("USB error: {0}")]
    Usb(#[from] nusb::Error),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Timeout during USB operation: {0}")]
    Timeout(#[from] crate::runtime::Elapsed),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Invalid packet: {0}")]
    InvalidPacket(String),

    /// A payload or packet ended before its layout did.
    #[error("{what} is truncated: needs {expected} bytes, got {actual}")]
    Truncated {
        what: &'static str,
        expected: usize,
        actual: usize,
    },

    /// A payload with a fixed size had another.
    #[error("{what} must be {expected} bytes, got {actual}")]
    WrongLength {
        what: &'static str,
        expected: usize,
        actual: usize,
    },

    /// A payload made of fixed-size records had a partial record.
    #[error("{what} length must be a multiple of {unit}, got {actual}")]
    NotAMultiple {
        what: &'static str,
        unit: usize,
        actual: usize,
    },

    /// The meter answered a command with Reject.
    #[error("{command} was rejected by the meter")]
    Rejected { command: &'static str },

    /// A setting change outside what the meter offers.
    #[error("{setting} cannot be set to {value}")]
    InvalidSetting { setting: &'static str, value: String },

    /// The meter refused a memory read of this address.
    #[error("memory at 0x{address:08X} is not readable")]
    NotReadable { address: u32 },

    /// The meter answered with something other than the expected reply.
    #[error("expected {expected}, got {got}")]
    UnexpectedResponse { expected: &'static str, got: String },

    /// A data response lacked the requested attribute.
    #[error("the response has no {attribute:?} payload")]
    MissingPayload { attribute: crate::packet::Attribute },

    /// A value does not fit the header field that carries it.
    #[error("{field} {value} does not fit its header field (maximum {max})")]
    FieldOverflow { field: &'static str, value: u64, max: u64 },

    /// Memory cannot be read while AdcQueue streaming is active: ciphertext
    /// and stream data would interleave.
    #[error("memory cannot be read while AdcQueue streaming is active; stop it first")]
    StreamingActive,

    #[error("memory read failed: {0}")]
    MemoryRead(#[from] MemoryReadError),

    /// StreamingAuth succeeded without enabling AdcQueue streaming.
    #[error("StreamingAuth did not enable AdcQueue streaming")]
    AdcQueueNotEnabled,

    /// StreamingAuth granted another level than the operation needs.
    #[error("authentication granted level {actual}, expected {expected}")]
    AuthLevel { expected: u8, actual: u8 },

    /// No reply with the request's transaction ID arrived in time.
    #[error("no reply to the request arrived in time")]
    ResponseTimeout,

    /// A PD event record whose size field is below the record header.
    #[error("PD event record at offset {offset} has size {encoded}, below the header size")]
    InvalidPdEventSize { offset: usize, encoded: u8 },

    /// A PdTrace queue longer than the firmware's 40-record ring.
    #[error("PD trace queue of {size} bytes exceeds {max}")]
    PdTraceQueueTooLarge { size: usize, max: usize },

    /// Bytes left after a payload that should have ended.
    #[error("{what} has {count} trailing bytes")]
    TrailingBytes { what: &'static str, count: usize },

    /// An offline log's last sample disagrees with its catalog entry by more
    /// than one sample interval can explain: the bytes belong to another log.
    #[error("offline log totals do not match its catalog entry: {detail}")]
    OfflineLogMismatch { detail: String },

    /// The operation needs the vendor interface and its initialization.
    #[error("{operation} requires the vendor interface (full mode)")]
    RequiresFullMode { operation: &'static str },

    #[error("Attribute mismatch: expected {expected:?}, got {actual:?}")]
    AttributeMismatch { expected: Vec<u16>, actual: Vec<u16> },

    #[error("Serialization is not supported for {packet}")]
    UnsupportedSerialization { packet: &'static str },
}
