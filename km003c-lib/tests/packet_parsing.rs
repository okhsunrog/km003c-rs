//! Tests for basic packet parsing functionality

mod common;

use common::*;

#[test]
fn test_parse_packet_02010000() {
    let hex_data = "02010000";
    let bytes = hex_to_bytes(hex_data);

    assert_eq!(
        RawPacket::try_from(bytes).expect("Failed to parse packet"),
        RawPacket::Ctrl {
            header: CtrlHeader::new()
                .with_packet_type(2)
                .with_reserved_flag(false)
                .with_id(1)
                .with_attribute(0),
            payload: Bytes::new().to_vec(),
        },
        "Parsed packet does not match expected packet"
    );
}

#[test]
fn test_parse_packet_40010001() {
    let hex_data = "40010001AABBCCDD"; // 4 words = 4 bytes payload (assuming 1 word = 1 byte for payload length calculation)
    let bytes = hex_to_bytes(hex_data);

    assert_eq!(
        RawPacket::try_from(bytes).expect("Failed to parse packet"),
        RawPacket::SimpleData {
            header: DataHeader::new()
                .with_packet_type(64)
                .with_reserved_flag(false)
                .with_id(1)
                .with_obj_count_words(4),
            payload: Bytes::from_static(&[0xAA, 0xBB, 0xCC, 0xDD]).to_vec(),
        },
        "Parsed data packet does not match expected data packet"
    );
}

/// The meter's confirmation of a MemoryRead for the hardware ID: type 0x44
/// with bit 7 set and a data header counting four words, the request's
/// address, size, 0xFFFFFFFF and CRC.
#[test]
fn parses_memory_read_confirmation() {
    let packet =
        RawPacket::try_from(hex_to_bytes("c4050101500401400c000000ffffffff74b2334f")).expect("Failed to parse packet");

    assert_eq!(packet.packet_type(), PacketType::MemoryRead);
    assert_eq!(packet.id(), 5);
    let RawPacket::SimpleData { header, payload } = &packet else {
        panic!("expected a data packet without logical packets, got {packet:?}");
    };
    assert!(header.reserved_flag());
    assert_eq!(header.obj_count_words(), 4);
    assert_eq!(payload[..4], 0x4001_0450_u32.to_le_bytes(), "hardware ID address");
    assert_eq!(payload[4..8], 12_u32.to_le_bytes(), "hardware ID size");
}
