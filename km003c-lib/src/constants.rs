// Protocol constants for KM003C

/// Size of main packet header (4 bytes)
pub const MAIN_HEADER_SIZE: usize = 4;

/// Size of extended header in logical packets (4 bytes)
pub const EXTENDED_HEADER_SIZE: usize = 4;

/// Size of the PD measurement block used for status and event preambles.
pub const PD_STATUS_SIZE: usize = 12;

/// Size of PD event header (6 bytes)
pub const PD_EVENT_HEADER_SIZE: usize = 6;

/// Size of ADC data payload (44 bytes)
pub const ADC_DATA_SIZE: usize = 44;

/// Minimum size for a valid packet (header only)
pub const MIN_PACKET_SIZE: usize = MAIN_HEADER_SIZE;

/// Set in the first byte of a PD event record that carries a PD message.
///
/// Records without it whose size bits read 5 (no wire bytes) are 6-byte status
/// records: `[flag][u32 timestamp][code]`. The firmware writes 0x45 as their
/// first byte, or 0x05 from some paths.
pub const PD_EVENT_MESSAGE_FLAG: u8 = 0x80;

/// Low nibble of a status record's code for a connection.
pub const PD_EVENT_CODE_CONNECT: u8 = 0x1;

/// Low nibble of a status record's code for a disconnection.
pub const PD_EVENT_CODE_DISCONNECT: u8 = 0x2;

/// Mask for extracting wire length from PD event size_flag
pub const PD_EVENT_SIZE_MASK: u8 = 0x3F;

/// Offset to subtract from masked size to get wire length
pub const PD_EVENT_SIZE_OFFSET: u8 = 5;
