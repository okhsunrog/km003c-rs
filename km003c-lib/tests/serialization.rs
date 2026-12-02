//! Tests for packet serialization functionality

mod common;

use common::*;
use km003c_lib::{AdcQueueData, SampleRate};

#[test]
fn test_rawpacket_to_bytes_ctrl() {
    // Test direct conversion of Ctrl packet to bytes
    let raw_packet = RawPacket::Ctrl {
        header: CtrlHeader::new()
            .with_packet_type(2)
            .with_reserved_flag(false)
            .with_id(1)
            .with_attribute(0),
        payload: Bytes::new(),
    };

    let bytes = Bytes::from(raw_packet);
    let expected_bytes = [0x02, 0x01, 0x00, 0x00];

    assert_eq!(
        bytes.as_ref(),
        &expected_bytes,
        "Ctrl packet should convert to [02, 01, 00, 00], got {:02x?}",
        bytes.as_ref()
    );
}

#[test]
fn test_pd_monitor_commands_use_documented_wire_parameters() {
    let enable = Bytes::from(Packet::EnablePdMonitor.to_raw_packet(3).unwrap());
    let disable = Bytes::from(Packet::DisablePdMonitor.to_raw_packet(4).unwrap());

    assert_eq!(enable.as_ref(), &[0x10, 0x03, 0x02, 0x00]);
    assert_eq!(disable.as_ref(), &[0x11, 0x04, 0x00, 0x00]);
}

#[test]
fn auth_requests_use_their_special_wire_headers() {
    let memory = Bytes::from(
        Packet::MemoryRead {
            address: 0x420,
            size: 64,
        }
        .to_raw_packet(2)
        .unwrap(),
    );
    let hardware_id = km003c_lib::auth::HardwareId::from_bytes([
        0x30, 0x37, 0x31, 0x4b, 0x42, 0x50, 0x0d, 0xff, 0x11, 0x0a, 0xff, 0xff,
    ]);
    let streaming_auth = Bytes::from(
        Packet::StreamingAuth {
            credential: (&hardware_id).into(),
        }
        .to_raw_packet(6)
        .unwrap(),
    );

    assert_eq!(&memory[..4], &[0x44, 0x02, 0x01, 0x01]);
    assert_eq!(&streaming_auth[..4], &[0x4c, 0x06, 0x00, 0x02]);
}

#[test]
fn pd_monitor_commands_round_trip_through_the_parser() {
    // Regression: these two commands serialized but parsed back as Generic,
    // so captures of the library's own traffic were left unclassified.
    for (command, bytes) in [
        (Packet::EnablePdMonitor, [0x10, 0x03, 0x02, 0x00]),
        (Packet::DisablePdMonitor, [0x11, 0x04, 0x00, 0x00]),
    ] {
        let parsed = Packet::try_from(RawPacket::try_from(Bytes::from(bytes.to_vec())).unwrap()).unwrap();
        assert_eq!(parsed, command, "{bytes:02x?} must parse back into {command:?}");
    }
}

#[test]
fn start_graph_round_trips_every_documented_rate() {
    for rate in [
        SampleRate::Sps2,
        SampleRate::Sps10,
        SampleRate::Sps50,
        SampleRate::Sps1000,
    ] {
        let bytes = Bytes::from(Packet::StartGraph { rate }.to_raw_packet(7).unwrap());
        let parsed = Packet::try_from(RawPacket::try_from(bytes).unwrap()).unwrap();

        assert_eq!(parsed, Packet::StartGraph { rate });
    }
}

#[test]
fn start_graph_with_an_unknown_rate_index_stays_generic() {
    // Byte 2 holds the rate index shifted left by one unused bit, so 0x40
    // decodes to index 32, which is not one of the four documented rates.
    let parsed = Packet::try_from(RawPacket::try_from(Bytes::from(vec![0x0e, 0x07, 0x40, 0x00])).unwrap()).unwrap();

    assert!(
        matches!(parsed, Packet::Generic(_)),
        "an unknown rate index must be preserved verbatim, got {parsed:?}"
    );
}

#[test]
fn test_unsupported_semantic_payload_is_not_silently_dropped() {
    let packet = Packet::DataResponse {
        payloads: vec![PayloadData::AdcQueue(AdcQueueData {
            rate: SampleRate::Sps50,
            samples: Vec::new(),
        })],
    };

    assert!(matches!(
        packet.to_raw_packet(0),
        Err(KMError::UnsupportedSerialization { packet: "AdcQueue" })
    ));
}

#[test]
fn semantic_adc_response_uses_recorded_header_encoding() {
    let recorded = Bytes::from(REAL_ADC_RESPONSE.to_vec());
    let packet = Packet::try_from(RawPacket::try_from(recorded.clone()).unwrap()).unwrap();

    let serialized = Bytes::from(packet.to_raw_packet(0).unwrap());

    assert_eq!(&serialized[..8], &recorded[..8]);
    assert_eq!(
        serialized, recorded,
        "semantic ADC parsing must preserve every wire field"
    );
    assert_eq!(serialized[0], 0x41, "PutData does not set the reserved bit");
    assert_eq!(&serialized[2..4], &[0x80, 0x02], "recorded ADC obj_count is 10 words");
}

#[test]
fn adc_rate_lives_in_the_low_bits_of_the_cc2_average_on_firmware_1() {
    // Payload bytes 36-37 are a constant; on firmware 1.x bytes 38-39 hold the
    // CC2 average in millivolts with the AdcQueue rate index in their low bits.
    let mut recorded = REAL_ADC_RESPONSE.to_vec();
    recorded[8 + 36] = 0xfe;
    let cc2_with_rate = 0x0ab4_u16 | 0b10;
    recorded[8 + 38..8 + 40].copy_from_slice(&cc2_with_rate.to_le_bytes());

    let raw = RawPacket::try_from(Bytes::from(recorded.clone())).unwrap();
    let packet = Packet::from_raw_with_context(raw, firmware_1_9_9()).unwrap();
    let adc = packet.get_adc().unwrap();
    assert_eq!(adc.sample_rate, km003c_lib::SampleRate::Sps50);
    assert_eq!(adc.reserved_36 & 0xff, 0xfe);
    let km003c_lib::adc::AdcReplyTail::V1 { cc2_average, .. } = adc.tail else {
        panic!("expected the 1.x tail");
    };
    assert_eq!(
        cc2_average.get::<uom::si::electric_potential::millivolt>(),
        f64::from(0x0ab4)
    );

    let serialized = Bytes::from(packet.to_raw_packet(0).unwrap());
    assert_eq!(serialized.as_ref(), recorded);
}

#[test]
fn test_rawpacket_to_bytes_simple_data() {
    // Test direct conversion of SimpleData packet to bytes
    let payload = Bytes::from_static(&[0xAA, 0xBB, 0xCC, 0xDD]).to_vec();
    let raw_packet = RawPacket::SimpleData {
        header: DataHeader::new()
            .with_packet_type(64)
            .with_reserved_flag(false)
            .with_id(1)
            .with_obj_count_words(4),
        payload: payload.into(),
    };

    let bytes = Bytes::from(raw_packet);
    let expected_bytes = [0x40, 0x01, 0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD];

    assert_eq!(
        bytes.as_ref(),
        &expected_bytes,
        "SimpleData packet should convert to [40, 01, 00, 01, AA, BB, CC, DD], got {:02x?}",
        bytes.as_ref()
    );
}

#[test]
fn test_rawpacket_to_bytes_data_with_logical_packet() {
    // Test direct conversion of Data packet with logical packet to bytes
    let payload = Bytes::from_static(&[0xAA, 0xBB, 0xCC, 0xDD]).to_vec();

    let logical_packet = LogicalPacket {
        attribute: Attribute::Adc,
        next: false,
        chunk: 0,
        size: 4,
        payload: payload.into(),
    };

    let raw_packet = RawPacket::Data {
        header: DataHeader::new()
            .with_packet_type(65)
            .with_reserved_flag(true)
            .with_id(12)
            .with_obj_count_words(2), // (4 ext header + 4 payload) / 4 = 2
        logical_packets: vec![logical_packet],
    };

    let bytes = Bytes::from(raw_packet);

    // Verify total length (4 byte header + 4 byte ext header + 4 byte payload = 12 bytes)
    assert_eq!(bytes.len(), 12, "Data packet should be 12 bytes total");

    // Parse back and verify structure and fields
    let parsed = RawPacket::try_from(bytes.clone()).expect("Failed to parse generated bytes");
    match parsed {
        RawPacket::Data {
            header,
            logical_packets,
        } => {
            assert_eq!(header.packet_type(), 65);
            assert_eq!(logical_packets.len(), 1);
            let lp = &logical_packets[0];
            assert!(!lp.next);
            assert_eq!(lp.attribute, Attribute::Adc);
            assert_eq!(lp.size, 4);
            assert_eq!(&lp.payload[..], &[0xAA, 0xBB, 0xCC, 0xDD]);
        }
        _ => panic!("Expected Data after parsing serialized bytes"),
    }
}

#[test]
fn test_rawpacket_to_bytes_ctrl_with_payload() {
    // Test Ctrl packet with non-empty payload
    let payload = Bytes::from_static(&[0x12, 0x34]).to_vec();
    let raw_packet = RawPacket::Ctrl {
        header: CtrlHeader::new()
            .with_packet_type(5)
            .with_reserved_flag(true)
            .with_id(7)
            .with_attribute(0x123),
        payload: payload.into(),
    };

    let bytes = Bytes::from(raw_packet.clone());

    // Verify the structure by doing a round-trip conversion
    let original_bytes = bytes.clone();
    let parsed_packet = RawPacket::try_from(original_bytes).expect("Failed to parse generated bytes");

    // Verify the parsed packet matches our original
    match parsed_packet {
        RawPacket::Ctrl {
            header,
            payload: parsed_payload,
        } => {
            assert_eq!(header.packet_type(), 5, "Packet type should be 5");
            assert!(header.reserved_flag(), "Reserved flag should be true");
            assert_eq!(header.id(), 7, "ID should be 7");
            assert_eq!(header.attribute(), 0x123, "Attribute should be 0x123");
            assert_eq!(&parsed_payload[..], &[0x12, 0x34], "Payload should match");
        }
        _ => panic!("Expected Ctrl packet"),
    }

    // Verify total length (4 byte header + 2 byte payload = 6 bytes)
    assert_eq!(bytes.len(), 6, "Total packet should be 6 bytes");

    // Verify payload is correctly appended
    assert_eq!(&bytes[4..], &[0x12, 0x34], "Payload should be correctly appended");
}

#[test]
fn test_rawpacket_to_bytes_empty_payload() {
    // Test edge case with empty payloads for both packet types
    let ctrl_packet = RawPacket::Ctrl {
        header: CtrlHeader::new()
            .with_packet_type(12)
            .with_reserved_flag(false)
            .with_id(0)
            .with_attribute(1),
        payload: Bytes::new(),
    };

    let data_packet = RawPacket::SimpleData {
        header: DataHeader::new()
            .with_packet_type(64)
            .with_reserved_flag(false)
            .with_id(0)
            .with_obj_count_words(0),
        payload: Bytes::new(),
    };

    let ctrl_bytes = Bytes::from(ctrl_packet);
    let data_bytes = Bytes::from(data_packet);

    assert_eq!(ctrl_bytes.len(), 4, "Ctrl packet with empty payload should be 4 bytes");
    assert_eq!(data_bytes.len(), 4, "Data packet with empty payload should be 4 bytes");
}

#[test]
fn test_rawpacket_to_bytes_large_payload() {
    // Test with a larger payload to ensure the trait handles size correctly
    let large_payload: Vec<u8> = (0..=255u8).collect();
    let raw_packet = RawPacket::SimpleData {
        header: DataHeader::new()
            .with_packet_type(65)
            .with_reserved_flag(true)
            .with_id(42)
            .with_obj_count_words(64), // 256 bytes = 64 words (assuming 4 bytes per word)
        payload: Bytes::from(large_payload.clone()),
    };

    let bytes = Bytes::from(raw_packet);

    // Verify total length (4 byte header + 256 byte payload = 260 bytes)
    assert_eq!(bytes.len(), 260, "Large payload packet should be 260 bytes total");

    // Verify payload is correctly appended
    assert_eq!(
        &bytes[4..],
        &large_payload,
        "Payload should be correctly appended after header"
    );
}

#[test]
fn oversized_payloads_fail_to_serialize_instead_of_panicking() {
    use km003c_lib::error::KMError;

    let unknown = Packet::DataResponse {
        payloads: vec![PayloadData::Unknown {
            attribute: Attribute::Unknown(0x80),
            data: vec![0; 1100].into(),
        }],
    };
    assert!(matches!(
        unknown.to_raw_packet(1),
        Err(KMError::FieldOverflow {
            field: "logical packet size",
            ..
        })
    ));

    let many = Packet::DataResponse {
        payloads: (0..300)
            .map(|_| PayloadData::Unknown {
                attribute: Attribute::Unknown(0x80),
                data: vec![0; 16].into(),
            })
            .collect(),
    };
    assert!(matches!(
        many.to_raw_packet(1),
        Err(KMError::FieldOverflow {
            field: "PutData word count",
            ..
        })
    ));

    let hand_built = RawPacket::Data {
        header: DataHeader::new().with_packet_type(PacketType::PutData.into()),
        logical_packets: vec![LogicalPacket {
            attribute: Attribute::Unknown(0x80),
            next: false,
            chunk: 0,
            size: 1100,
            payload: vec![0; 4].into(),
        }],
    };
    assert!(matches!(
        hand_built.to_bytes(),
        Err(KMError::FieldOverflow { field: "size", .. })
    ));
}

#[test]
fn streaming_auth_responses_round_trip_as_data_packets() {
    let mut payload = [0u8; 32];
    payload[..8].copy_from_slice(&1234u64.to_le_bytes());
    let response = Packet::StreamingAuthResponse(km003c_lib::StreamingAuthResult {
        success: true,
        attribute: 0x0203,
        auth_level: 1,
        decrypted_payload: payload,
    });
    let raw = response.clone().to_raw_packet(0).unwrap();
    let reparsed = RawPacket::try_from(Bytes::from(raw.clone())).unwrap();
    assert_eq!(reparsed, raw, "the raw packet survives its own encoding");
}

#[test]
fn adc_queue_samples_serialize_with_their_count_in_chunk() {
    let mut bytes = vec![0u8; 40];
    bytes[0..4].copy_from_slice(&100u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&101u32.to_le_bytes());
    let queue = km003c_lib::AdcQueueRawData::from_bytes(&bytes).unwrap();
    let packet = Packet::DataResponse {
        payloads: vec![
            PayloadData::AdcQueueRaw(queue.clone()),
            PayloadData::Unknown {
                attribute: Attribute::Unknown(0x80),
                data: vec![1, 2, 3, 4].into(),
            },
        ],
    };
    let raw = packet.to_raw_packet(5).unwrap();
    let logical = raw.logical_packets().unwrap();
    assert_eq!((logical[0].chunk, logical[0].size), (2, 20));

    // Not the last logical packet, so the parser must rely on chunk × size.
    let reparsed = Packet::try_from(RawPacket::try_from(Bytes::from(raw)).unwrap()).unwrap();
    assert_eq!(reparsed.get_adc_queue_raw(), Some(&queue));
    assert!(reparsed.has_payload(Attribute::Unknown(0x80)));
}
