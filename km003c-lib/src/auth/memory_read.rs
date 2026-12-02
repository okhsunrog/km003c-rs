//! MemoryRead (0x44) requests and confirmations.

use super::*;

/// Build MemoryRead encrypted payload (32 bytes)
///
/// # Arguments
/// * `address` - Memory address to read from
/// * `size` - Number of bytes to read
///
/// # Returns
/// 32-byte AES-encrypted payload
pub fn build_memory_read_payload(address: u32, size: u32) -> [u8; 32] {
    // Build 32-byte plaintext
    let mut plaintext = [0xFFu8; 32];

    // Bytes 0-3: Address (little-endian)
    plaintext[0..4].copy_from_slice(&address.to_le_bytes());

    // Bytes 4-7: Size (little-endian)
    plaintext[4..8].copy_from_slice(&size.to_le_bytes());

    // Bytes 8-11: Magic (0xFFFFFFFF)
    plaintext[8..12].copy_from_slice(&0xFFFFFFFFu32.to_le_bytes());

    // Bytes 12-15: CRC32 of bytes 0-11
    let crc = crc32fast::hash(&plaintext[0..12]);
    plaintext[12..16].copy_from_slice(&crc.to_le_bytes());

    // Bytes 16-31: Already 0xFF from initialization

    // Encrypt with AES-128-ECB
    aes_ecb_encrypt(&plaintext, &MEMORY_READ_KEY)
}

/// Decrypt and validate a 32-byte MemoryRead request payload.
pub fn parse_memory_read_payload(ciphertext: &[u8]) -> Option<(u32, u32)> {
    let plaintext = decrypt_memory_read_response(ciphertext)?;
    if plaintext.len() != 32 {
        return None;
    }

    let address = u32::from_le_bytes(plaintext[0..4].try_into().ok()?);
    let size = u32::from_le_bytes(plaintext[4..8].try_into().ok()?);
    let magic = u32::from_le_bytes(plaintext[8..12].try_into().ok()?);
    let checksum = u32::from_le_bytes(plaintext[12..16].try_into().ok()?);
    if magic != u32::MAX || checksum != crc32fast::hash(&plaintext[..12]) || plaintext[16..] != [0xFF; 16] {
        return None;
    }

    Some((address, size))
}

/// Size of the confirmation body the device echoes for a MemoryRead request.
pub const MEMORY_READ_CONFIRMATION_SIZE: usize = 16;

/// Fields echoed by the device in a MemoryRead confirmation body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryReadConfirmation {
    pub address: u32,
    pub size: u32,
    pub magic: u32,
    pub checksum: u32,
    /// CRC-32 recomputed over the first 12 bytes of the body.
    pub expected_checksum: u32,
}

impl MemoryReadConfirmation {
    /// Decode the 16-byte confirmation body that follows the packet header.
    pub fn from_bytes(body: &[u8]) -> Option<Self> {
        let body: &[u8; MEMORY_READ_CONFIRMATION_SIZE] = body.first_chunk()?;
        let word = |range: std::ops::Range<usize>| {
            u32::from_le_bytes(body[range].try_into().expect("fixed-size confirmation field"))
        };

        Some(Self {
            address: word(0..4),
            size: word(4..8),
            magic: word(8..12),
            checksum: word(12..16),
            expected_checksum: crc32fast::hash(&body[..12]),
        })
    }

    /// Whether the magic word and the CRC-32 both match.
    pub fn is_intact(&self) -> bool {
        self.magic == u32::MAX && self.checksum == self.expected_checksum
    }
}

/// Decode a MemoryRead confirmation body into its echoed address and size.
///
/// Returns `None` when the body is truncated, the magic word is wrong, or the
/// CRC-32 does not match.
pub fn parse_memory_read_confirmation(body: &[u8]) -> Option<(u32, u32)> {
    let confirmation = MemoryReadConfirmation::from_bytes(body)?;
    confirmation
        .is_intact()
        .then_some((confirmation.address, confirmation.size))
}

/// Build a MemoryRead (0x44) request packet
///
/// The wire layout lives in [`crate::message::Packet::to_raw_packet`]; this is
/// a convenience wrapper for callers that want the finished bytes.
///
/// # Arguments
/// * `address` - Memory address to read from
/// * `size` - Number of bytes to read
/// * `tid` - Transaction ID
///
/// # Returns
/// 36-byte packet: 4-byte header + 32-byte AES-encrypted payload
pub fn build_memory_read_packet(address: u32, size: u32, tid: u8) -> Vec<u8> {
    serialize_infallible(crate::message::Packet::MemoryRead { address, size }, tid)
}

/// Decrypt an unframed MemoryRead response payload
///
/// The response payload is AES-encrypted with MEMORY_READ_KEY.
/// Useful for protocol research and manual memory reads.
/// Only pass ciphertext here. Live callers should use [`crate::KM003C::read_memory_block`],
/// which checks each response's encoding and avoids firmware 2.0.5's mixed large replies.
pub fn decrypt_memory_read_response(ciphertext: &[u8]) -> Option<Vec<u8>> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(AES_BLOCK_SIZE) {
        return None;
    }

    // Decrypt in 16-byte blocks
    let cipher = Aes128::new((&*MEMORY_READ_KEY).into());
    let mut output = ciphertext.to_vec();

    for block in output.chunks_mut(AES_BLOCK_SIZE) {
        if block.len() == AES_BLOCK_SIZE {
            decrypt_aes_block(&cipher, block);
        }
    }

    Some(output)
}
