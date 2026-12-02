//! Tests for ADC data handling functionality

mod common;

use common::*;
use uom::si::electric_current::ampere;
use uom::si::electric_potential::volt;
use uom::si::power::watt;
use uom::si::thermodynamic_temperature::degree_celsius;

#[test]
fn test_adc() {
    let bytes_data = hex_to_bytes(EXTENDED_ADC_DATA);
    let packet = RawPacket::try_from(bytes_data).unwrap();

    // Should be a Data packet with logical packets
    assert!(matches!(packet.packet_type(), PacketType::PutData));

    let logical_packets = packet.logical_packets().expect("Should have logical packets");
    assert_eq!(logical_packets.len(), 1);

    let lp = &logical_packets[0];
    assert_eq!(lp.attribute, Attribute::Adc);
    assert_eq!(lp.size, 44);
    assert!(!lp.next);

    // Check reserved flag
    let reserved_flag = match &packet {
        RawPacket::Ctrl { header, .. } => header.reserved_flag(),
        RawPacket::SimpleData { header, .. } => header.reserved_flag(),
        RawPacket::Data { header, .. } => header.reserved_flag(),
    };
    assert!(!reserved_flag);
}

#[test]
fn test_adc_data_packet() {
    let bytes_data = hex_to_bytes(EXTENDED_ADC_DATA);

    // Parse as RawPacket
    let raw_packet = RawPacket::try_from(bytes_data).unwrap();

    // Convert to high-level Packet
    let packet = Packet::from_raw_with_context(raw_packet, firmware_1_9_9()).unwrap();

    // Check if it's a DataResponse with ADC
    match packet {
        Packet::DataResponse { payloads } => {
            assert_eq!(payloads.len(), 1);
            match &payloads[0] {
                PayloadData::Adc(adc) => {
                    // Check some values
                    assert!(adc.vbus.get::<volt>() > 0.0);
                    assert!(adc.ibus.get::<ampere>() > 0.0);
                    assert!(adc.power.get::<watt>() > 0.0);

                    // Check sample rate
                    assert_eq!(adc.sample_rate, SampleRate::Sps2);
                }
                _ => panic!("Expected ADC payload"),
            }
        }
        _ => panic!("Expected DataResponse packet, got {:?}", packet),
    }
}

#[test]
fn test_adc_request_generation() {
    // Test that GetData with ADC attribute generates the correct request bytes
    let packet = Packet::GetData {
        attributes: AttributeSet::single(Attribute::Adc),
    };
    let raw_packet = packet.to_raw_packet(0).unwrap();

    // Convert to bytes manually to verify the exact output
    let header_bytes = match &raw_packet {
        RawPacket::Ctrl { header, .. } => header.into_bytes(),
        _ => panic!("Expected Ctrl packet"),
    };

    let expected_bytes = [0x0c, 0x00, 0x02, 0x00];
    assert_eq!(
        header_bytes, expected_bytes,
        "ADC request should generate [0c, 00, 02, 00], got {:02x?}",
        header_bytes
    );

    // Also verify packet structure
    match raw_packet {
        RawPacket::Ctrl { header, payload } => {
            assert_eq!(header.packet_type(), 12); // CMD_GET_DATA
            assert!(!header.reserved_flag());
            assert_eq!(header.id(), 0);
            assert_eq!(header.attribute(), 1); // ATT_ADC
            assert_eq!(payload.len(), 0);
        }
        _ => panic!("Expected Ctrl packet"),
    }
}

#[test]
fn test_adc_response_parsing_real_data() {
    let bytes = Bytes::from(REAL_ADC_RESPONSE.to_vec());

    // Parse as RawPacket
    let raw_packet = RawPacket::try_from(bytes).expect("Failed to parse raw packet");

    // Verify raw packet structure
    match &raw_packet {
        RawPacket::Data {
            header,
            logical_packets,
        } => {
            assert_eq!(header.packet_type(), 65); // PutData
            assert_eq!(logical_packets.len(), 1);

            let lp = &logical_packets[0];
            assert_eq!(lp.attribute, Attribute::Adc);
            assert_eq!(lp.size, 44);
            assert_eq!(lp.payload.len(), 44);
        }
        _ => panic!("Expected Data packet"),
    }

    // Convert to high-level Packet
    let packet = Packet::from_raw_with_context(raw_packet, firmware_1_9_9()).expect("Failed to parse packet");

    // Verify it's parsed as ADC data
    match packet {
        Packet::DataResponse { payloads } => {
            assert_eq!(payloads.len(), 1);
            match &payloads[0] {
                PayloadData::Adc(adc_data) => {
                    // Test main measurements (with floating point tolerance)
                    assert!(
                        (adc_data.vbus.get::<volt>() - 5.054).abs() < 0.001,
                        "Voltage should be ~5.054V, got {}",
                        adc_data.vbus.get::<volt>()
                    );
                    assert!(
                        (adc_data.ibus.get::<ampere>() - (-0.090)).abs() < 0.001,
                        "Current should be ~-0.090A, got {}",
                        adc_data.ibus.get::<ampere>()
                    );
                    assert!(
                        (adc_data.power.get::<watt>() - (-0.457)).abs() < 0.001,
                        "Power should be ~-0.457W, got {}",
                        adc_data.power.get::<watt>()
                    );
                    // Temperature LSB is 1/128 °C; expected value from this sample is ~25.57 °C
                    let temperature = adc_data.temperature.expect("measured at this rate");
                    assert!(
                        (temperature.get::<degree_celsius>() - 25.5703125).abs() < 0.02,
                        "Temperature should be ~25.57°C, got {}",
                        temperature.get::<degree_celsius>()
                    );

                    // Test absolute value methods
                    assert!(
                        (adc_data.current_abs().get::<ampere>() - 0.090).abs() < 0.001,
                        "Absolute current should be ~0.090A, got {}",
                        adc_data.current_abs().get::<ampere>()
                    );
                    assert!(
                        (adc_data.power_abs().get::<watt>() - 0.457).abs() < 0.001,
                        "Absolute power should be ~0.457W, got {}",
                        adc_data.power_abs().get::<watt>()
                    );

                    // Bytes 38-39 are 0x0002: a 0 mV CC2 average (matching the
                    // instantaneous CC2) with rate index 2 in the low bits.
                    assert_eq!(adc_data.sample_rate, SampleRate::Sps50);
                    let km003c_lib::adc::AdcReplyTail::V1 { cc2_average, .. } = adc_data.tail else {
                        panic!("firmware 1.9.9 sends the 1.x tail");
                    };
                    assert_eq!(cc2_average.get::<volt>(), 0.0);
                    assert_eq!(adc_data.reserved_36, 0x8000);

                    // Test USB data lines (should be ~0.000V)
                    assert!(
                        adc_data.vdp.get::<volt>().abs() < 0.001,
                        "D+ should be ~0.000V, got {}",
                        adc_data.vdp.get::<volt>()
                    );
                    assert!(
                        adc_data.vdm.get::<volt>().abs() < 0.001,
                        "D- should be ~0.000V, got {}",
                        adc_data.vdm.get::<volt>()
                    );

                    // Test USB CC lines
                    assert!(
                        (adc_data.cc1.get::<volt>() - 0.423).abs() < 0.001,
                        "CC1 should be ~0.423V, got {}",
                        adc_data.cc1.get::<volt>()
                    );
                    assert!(
                        (adc_data.cc2.get::<volt>() - 0.001).abs() < 0.001,
                        "CC2 should be ~0.001V, got {}",
                        adc_data.cc2.get::<volt>()
                    );
                }
                _ => panic!("Expected ADC payload"),
            }
        }
        _ => panic!("Expected DataResponse packet, got {:?}", packet),
    }
}

#[test]
fn test_adc_request_generation_with_new_trait() {
    // Enhanced version of test_adc_request_generation using the new trait
    let packet = Packet::GetData {
        attributes: AttributeSet::single(Attribute::Adc),
    };
    let raw_packet = packet.to_raw_packet(0).unwrap();

    // Use the new trait to convert to bytes
    let bytes = Bytes::from(raw_packet.clone());
    let expected_bytes = [0x0c, 0x00, 0x02, 0x00];

    assert_eq!(
        bytes.as_ref(),
        &expected_bytes,
        "ADC request should generate [0c, 00, 02, 00] using new trait, got {:02x?}",
        bytes.as_ref()
    );

    // Verify we can round-trip it
    let parsed_packet = RawPacket::try_from(bytes).expect("Failed to parse generated bytes");
    assert_eq!(parsed_packet, raw_packet, "Round-trip should preserve packet structure");
}

/// Asked for an attribute it doesn't serve alongside one it does, the firmware
/// answers with the served attribute and leaves its `next` bit set.
#[test]
fn accepts_dangling_next_on_last_logical_packet() {
    let mut bytes = REAL_ADC_RESPONSE.to_vec();
    bytes[5] |= 0x80; // `next` is bit 15 of the extended header

    let raw_packet = RawPacket::try_from(Bytes::from(bytes.clone())).expect("dangling next parses");
    let logical_packets = raw_packet.logical_packets().expect("logical packets");
    assert_eq!(logical_packets.len(), 1);
    assert_eq!(logical_packets[0].attribute, Attribute::Adc);
    assert!(logical_packets[0].next, "the bit is kept as received");

    // The bit survives a round trip, so the packet re-encodes byte for byte.
    assert_eq!(Bytes::from(raw_packet.clone()).as_ref(), bytes.as_slice());

    let Packet::DataResponse { payloads } = Packet::try_from(raw_packet).expect("packet") else {
        panic!("expected a data response");
    };
    assert!(matches!(payloads.as_slice(), [PayloadData::Adc(_)]));
}

/// At 1000 SPS the firmware reports raw temperature -32768: no reading.
#[test]
fn temperature_not_measured_is_none_and_round_trips() {
    let mut bytes = REAL_ADC_RESPONSE.to_vec();
    bytes[32..34].copy_from_slice(&i16::MIN.to_le_bytes()); // temp_raw, payload offset 24

    let raw_packet = RawPacket::try_from(Bytes::from(bytes.clone())).expect("raw packet");
    let Packet::DataResponse { payloads } = Packet::try_from(raw_packet).expect("packet") else {
        panic!("expected a data response");
    };
    let [PayloadData::Adc(adc)] = payloads.as_slice() else {
        panic!("expected one ADC payload");
    };
    assert_eq!(adc.temperature, None);
    assert_eq!(adc.temperature_label(), "n/a");

    let encoded = km003c_lib::adc::AdcDataRaw::from(*adc);
    assert_eq!(encoded.temp_raw.get(), i16::MIN);
}

/// The tail of an ADC reply read from a meter on firmware 2.0.7 at 1000 SPS:
/// byte 38 holds only the rate, byte 39 a sensor value, byte 42 0xFF.
#[test]
fn firmware_2_replies_have_no_averages_in_the_tail() {
    let mut bytes = REAL_ADC_RESPONSE.to_vec();
    bytes[8 + 38..8 + 44].copy_from_slice(&[0x03, 0xf0, 0x00, 0x00, 0xff, 0x0c]);

    let raw_packet = RawPacket::try_from(Bytes::from(bytes.clone())).unwrap();
    let packet = Packet::from_raw_with_context(raw_packet, firmware_2_0_7()).unwrap();
    let adc = packet.get_adc().unwrap();
    assert_eq!(adc.sample_rate, SampleRate::Sps1000);
    assert_eq!(
        adc.tail,
        km003c_lib::adc::AdcReplyTail::V2 {
            i2c_0x19: 0xf0,
            capacity_permille: 0,
            reserved_42: [0xff, 0x0c],
        }
    );
    assert_eq!(Bytes::from(packet.to_raw_packet(0).unwrap()).as_ref(), bytes);
}
