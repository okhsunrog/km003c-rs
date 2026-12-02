//! StreamingAuth (0x4C) requests and responses.

use super::*;

/// Build StreamingAuth encrypted payload (32 bytes)
///
/// # Arguments
/// * `credential` - 12-byte device or calibration credential
///
/// # Returns
/// 32-byte AES-encrypted payload
pub fn build_streaming_auth_payload(credential: &AuthCredential) -> [u8; 32] {
    // Build 32-byte plaintext
    let mut plaintext = [0u8; 32];

    // Bytes 0-7: Timestamp (milliseconds since epoch)
    let timestamp = crate::runtime::SystemTime::now()
        .duration_since(crate::runtime::SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    plaintext[0..8].copy_from_slice(&timestamp.to_le_bytes());

    // Bytes 8-19: device or calibration authentication credential
    plaintext[8..20].copy_from_slice(credential.as_bytes());

    // Bytes 20-31: Random padding
    let random_bytes: [u8; 12] = rand::random();
    plaintext[20..32].copy_from_slice(&random_bytes);

    // Encrypt with AES-128-ECB
    aes_ecb_encrypt(&plaintext, &STREAMING_AUTH_KEY_ENC)
}

/// Decrypt a host-to-device StreamingAuth request and extract its credential.
pub fn parse_streaming_auth_request_payload(ciphertext: &[u8]) -> Option<AuthCredential> {
    let encrypted: [u8; STREAMING_AUTH_PAYLOAD_SIZE] = ciphertext.try_into().ok()?;
    let plaintext = aes_ecb_decrypt(&encrypted, &STREAMING_AUTH_KEY_ENC);
    Some(AuthCredential::from_bytes(plaintext[8..20].try_into().ok()?))
}

/// Encrypt a StreamingAuth payload (for serializing responses)
///
/// # Arguments
/// * `plaintext` - 32-byte plaintext payload
///
/// # Returns
/// 32-byte AES-encrypted payload
pub fn encrypt_streaming_auth_response_payload(plaintext: &[u8; 32]) -> [u8; 32] {
    aes_ecb_encrypt(plaintext, &STREAMING_AUTH_KEY_DEC)
}

/// Build a StreamingAuth (0x4C) request packet
///
/// The wire layout lives in [`crate::message::Packet::to_raw_packet`]; this is
/// a convenience wrapper for callers that want the finished bytes.
///
/// # Arguments
/// * `credential` - 12-byte device or calibration credential
/// * `tid` - Transaction ID
///
/// # Returns
/// 36-byte packet: 4-byte header + 32-byte AES-encrypted payload
pub fn build_streaming_auth_packet(credential: &AuthCredential, tid: u8) -> Vec<u8> {
    serialize_infallible(
        crate::message::Packet::StreamingAuth {
            credential: credential.clone(),
        },
        tid,
    )
}

/// Serialize a packet whose `to_raw_packet` conversion cannot fail.
pub(crate) fn serialize_infallible(packet: crate::message::Packet, tid: u8) -> Vec<u8> {
    let raw = packet
        .to_raw_packet(tid)
        .expect("auth command packets are always serializable");
    bytes::Bytes::from(raw).to_vec()
}

/// Parse StreamingAuth (0x4C) response from full packet
///
/// # Arguments
/// * `response` - Raw response bytes (at least 36 bytes: 4-byte header + 32-byte payload)
///
/// # Returns
/// Parsed authentication result
pub fn parse_streaming_auth_response(response: &[u8]) -> Option<StreamingAuthResult> {
    if response.len() < STREAMING_AUTH_HEADER_SIZE + STREAMING_AUTH_PAYLOAD_SIZE {
        return None;
    }

    let (header_bytes, payload) = response.split_at(STREAMING_AUTH_HEADER_SIZE);
    let header = StreamingAuthHeader::from_bytes(header_bytes.try_into().ok()?);
    parse_streaming_auth_response_parts(header, payload)
}

pub(crate) fn parse_streaming_auth_response_parts(
    header: StreamingAuthHeader,
    payload: &[u8],
) -> Option<StreamingAuthResult> {
    if header.packet_type() != u8::from(PacketType::StreamingAuth)
        || header.reserved_flag()
        || header.id() != STREAMING_AUTH_RESPONSE_ID
        || header.attribute() & STREAMING_AUTH_RESULT_FLAG == 0
    {
        return None;
    }

    parse_streaming_auth_response_payload(payload, header.attribute())
}

/// Parse and decrypt a StreamingAuth response payload with its raw response attribute.
pub fn parse_streaming_auth_response_payload(payload: &[u8], attribute: u16) -> Option<StreamingAuthResult> {
    let encrypted: [u8; STREAMING_AUTH_PAYLOAD_SIZE] = payload.get(..STREAMING_AUTH_PAYLOAD_SIZE)?.try_into().ok()?;
    let decrypted = aes_ecb_decrypt(&encrypted, &STREAMING_AUTH_KEY_DEC);
    let auth_level = ((attribute & STREAMING_AUTH_LEVEL_MASK) >> STREAMING_AUTH_LEVEL_SHIFT) as u8;

    Some(StreamingAuthResult {
        success: auth_level != 0,
        attribute,
        auth_level,
        decrypted_payload: decrypted,
    })
}
