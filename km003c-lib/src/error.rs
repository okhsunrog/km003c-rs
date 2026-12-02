use std::array::TryFromSliceError;
use std::io;
use thiserror::Error;

/// The primary error type for the `km003c-rs` library.
#[derive(Error, Debug)]
pub enum KMError {
    #[error("USB device not found. Is the POWER-Z KM003C connected?")]
    DeviceNotFound,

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

    /// The operation needs the vendor interface and its initialization.
    #[error("{operation} requires the vendor interface (full mode)")]
    RequiresFullMode { operation: &'static str },

    #[error("Attribute mismatch: expected {expected:?}, got {actual:?}")]
    AttributeMismatch { expected: Vec<u16>, actual: Vec<u16> },

    #[error("Serialization is not supported for {packet}")]
    UnsupportedSerialization { packet: &'static str },
}

impl From<TryFromSliceError> for KMError {
    fn from(_: TryFromSliceError) -> Self {
        KMError::InvalidPacket("Failed to convert slice to array".to_string())
    }
}
