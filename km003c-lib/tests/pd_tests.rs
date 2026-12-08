use bytes::Bytes;
use km003c_lib::{CcLine, Packet, PayloadData, PdEventData, PdEventStream, RawPacket};
use uom::si::electric_current::milliampere;
use uom::si::electric_potential::volt;

#[cfg(feature = "usbpd")]
use km003c_lib::usbpd::protocol_layer::message::Payload;
#[cfg(feature = "usbpd")]
use km003c_lib::usbpd::protocol_layer::message::data::Data;
#[cfg(feature = "usbpd")]
use km003c_lib::usbpd::protocol_layer::message::data::request::PowerSource;
#[cfg(feature = "usbpd")]
use km003c_lib::usbpd::protocol_layer::message::extended::Extended;
#[cfg(feature = "usbpd")]
use km003c_lib::{DecodedPdEvent, PdChunkState, PdEvent, PdSessionDecoder};

fn parse_pd_events(frame: &str) -> km003c_lib::PdEventStream {
    let raw = RawPacket::try_from(Bytes::from(hex::decode(frame).unwrap())).unwrap();
    Packet::try_from(raw).unwrap().get_pd_events().unwrap().clone()
}

fn assert_milliseconds(timestamp: km003c_lib::DeviceTime, expected: u32) {
    assert_eq!(timestamp.as_millis(), expected);
}

fn parse_pd_status(frame: &str) -> km003c_lib::PdStatus {
    let raw = RawPacket::try_from(Bytes::from(hex::decode(frame).unwrap())).unwrap();
    *Packet::try_from(raw).unwrap().get_pd_status().unwrap()
}

#[test]
fn parses_recorded_standalone_pd_status_timestamp() {
    // Source: usb_master_dataset.parquet, orig_with_pd.13, frame 150.
    let status = parse_pd_status("411c820010000003d6e7120003000000a50c7d00");

    assert_milliseconds(status.timestamp, 1_238_998);
    assert_eq!(status.ibus.get::<milliampere>(), 0.0);
}

#[test]
fn parses_recorded_chained_pd_status_timestamp() {
    // Source: usb_master_dataset.parquet, orig_with_pd.13, frame 166.
    let raw = RawPacket::try_from(Bytes::from(
        hex::decode("412082030180000bc1100000160000009a10000010000000fe1000006e000000dd0f837ed8041b0310038b7e008078004d004c001000000376e8120003000000a50c7b00").unwrap(),
    ))
    .unwrap();
    let Packet::DataResponse { payloads } = Packet::try_from(raw).unwrap() else {
        panic!("expected data response");
    };
    let status = payloads
        .iter()
        .find_map(|payload| match payload {
            PayloadData::PdStatus(status) => Some(status),
            _ => None,
        })
        .unwrap();

    assert_milliseconds(status.timestamp, 1_239_158);
    assert_eq!(status.ibus.get::<milliampere>(), 0.0);
}

#[test]
fn parses_recorded_pd_message_stream() {
    // Source: usb_master_dataset.parquet, orig_with_pd.13, frame 714.
    let frame = "41a90205100000168bfa1200de130000750602009f80fa120000a1632c9101082cd102002cc103002cb10400454106003c21dcc08781fa12000041028b85fa1200008210dc7003238786fa1200002101878afa120000a305878afa1200004104";
    let stream = parse_pd_events(frame);

    assert_milliseconds(stream.preamble.timestamp, 1_243_787);
    assert_eq!(stream.preamble.vbus.get::<volt>(), 5.086);
    assert_eq!(stream.events.len(), 6);

    let expected = [
        (1_243_776, "a1632c9101082cd102002cc103002cb10400454106003c21dcc0"),
        (1_243_777, "4102"),
        (1_243_781, "8210dc700323"),
        (1_243_782, "2101"),
        (1_243_786, "a305"),
        (1_243_786, "4104"),
    ];

    for (event, (timestamp, wire_hex)) in stream.events.iter().zip(expected) {
        assert_milliseconds(event.timestamp, timestamp);
        assert_eq!(
            event.data,
            PdEventData::PdMessage {
                sop: km003c_lib::Sop::from_index(0),
                wire_data: hex::decode(wire_hex).unwrap().into(),
            }
        );
    }
}

#[test]
fn connection_events_on_cc1_carry_code_1x() {
    // Source: usb_master_dataset.parquet, orig_with_pd.13, frames 666 and 1298.
    // The preamble shows CC1 pulled up (0x0674 = 1652 mV) at the connection.
    let connect = parse_pd_events("419dc20010008004def81200000000007406020045d4f8120011");
    let disconnect = parse_pd_events("413bc20010008004eb0d1300f1130000a80c7f0045cc0d130012");

    assert_milliseconds(connect.events[0].timestamp, 1_243_348);
    assert_eq!(connect.events[0].data, PdEventData::Connect { cc: CcLine::Cc1 });
    assert_milliseconds(disconnect.events[0].timestamp, 1_248_716);
    assert_eq!(disconnect.events[0].data, PdEventData::Disconnect { cc: CcLine::Cc1 });
}

#[test]
fn connection_events_on_cc2_carry_code_2x() {
    // Source: usb_master_dataset.parquet, pd_epr0.9, frame 887; CC2 at 1568 mV.
    let connect = parse_pd_events("4194c20010008004fba90100030000000000200645efa9010021");

    assert_milliseconds(connect.events[0].timestamp, 109_039);
    assert_eq!(connect.events[0].data, PdEventData::Connect { cc: CcLine::Cc2 });
}

#[test]
fn status_records_carry_a_full_32_bit_timestamp() {
    // A phone connected to a KM003C (firmware 2.0.7) that had been running for
    // 9.4 hours: preamble at 33 765 560 ms, then `45 b6 38 03 02 11`. Bytes 1-4
    // are one u32; reading only three of them gave 211 124 ms.
    let bytes = hex::decode("b838030200000000bb06000045b638030211").unwrap();
    let stream = PdEventStream::from_bytes(bytes.into()).unwrap();

    assert_milliseconds(stream.preamble.timestamp, 33_765_560);
    assert_milliseconds(stream.events[0].timestamp, 33_765_558);
    assert_eq!(stream.events[0].data, PdEventData::Connect { cc: CcLine::Cc1 });
}

#[test]
fn status_records_without_the_0x40_flag_are_still_status_records() {
    // The firmware writes 0x05 instead of 0x45 as the first byte on some paths.
    let mut bytes = vec![0; 12];
    bytes.extend([0x05, 0x10, 0x27, 0x00, 0x00, 0x22]);
    let stream = PdEventStream::from_bytes(bytes.into()).unwrap();

    assert_milliseconds(stream.events[0].timestamp, 10_000);
    assert_eq!(stream.events[0].data, PdEventData::Disconnect { cc: CcLine::Cc2 });
}

#[test]
fn rejects_incomplete_event_header() {
    let mut payload = vec![0; km003c_lib::constants::PD_STATUS_SIZE];
    payload.push(0x87);

    let error = PdEventStream::from_bytes(Bytes::from(payload)).unwrap_err();
    assert!(matches!(
        error,
        km003c_lib::error::KMError::Truncated {
            what: "PD event record header",
            expected: 6,
            actual: 1
        }
    ));
}

#[test]
fn rejects_event_size_smaller_than_protocol_offset() {
    let mut payload = vec![0; km003c_lib::constants::PD_STATUS_SIZE];
    payload.extend_from_slice(&[0x04, 0, 0, 0, 0, 0]);

    let error = PdEventStream::from_bytes(Bytes::from(payload)).unwrap_err();
    assert!(matches!(
        error,
        km003c_lib::error::KMError::InvalidPdEventSize { offset: 12, encoded: 4 }
    ));
}

#[cfg(feature = "usbpd")]
#[test]
fn semantically_decodes_recorded_pd_negotiation_with_source_state() {
    // Source: usb_master_dataset.parquet, orig_with_pd.13, frame 714.
    let stream = parse_pd_events(
        "41a90205100000168bfa1200de130000750602009f80fa120000a1632c9101082cd102002cc103002cb10400454106003c21dcc08781fa12000041028b85fa1200008210dc7003238786fa1200002101878afa120000a305878afa1200004104",
    );
    let mut decoder = PdSessionDecoder::new();

    let DecodedPdEvent::Message(source_caps) = decoder.decode_event(&stream.events[0]) else {
        panic!("expected SourceCapabilities message");
    };
    assert!(matches!(
        source_caps.message.payload,
        Some(Payload::Data(Data::SourceCapabilities(_)))
    ));
    assert!(decoder.source_capabilities().is_some());

    let DecodedPdEvent::Message(request) = decoder.decode_event(&stream.events[2]) else {
        panic!("expected Request message");
    };
    assert!(matches!(
        request.message.payload,
        Some(Payload::Data(Data::Request(
            PowerSource::FixedVariableSupply(_) | PowerSource::Battery(_) | PowerSource::Pps(_) | PowerSource::Avs(_)
        )))
    ));
}

#[cfg(feature = "usbpd")]
#[test]
fn connection_events_reset_semantic_decoder_state() {
    let stream = parse_pd_events(
        "41a90205100000168bfa1200de130000750602009f80fa120000a1632c9101082cd102002cc103002cb10400454106003c21dcc08781fa12000041028b85fa1200008210dc7003238786fa1200002101878afa120000a305878afa1200004104",
    );
    let mut decoder = PdSessionDecoder::new();
    decoder.decode_event(&stream.events[0]);
    assert!(decoder.source_capabilities().is_some());

    let connect = PdEvent {
        timestamp: km003c_lib::DeviceTime::from_millis(1_250_000),
        sent_by_meter: false,
        data: PdEventData::Connect { cc: CcLine::Cc1 },
    };
    assert!(matches!(decoder.decode_event(&connect), DecodedPdEvent::Connect { .. }));
    assert!(decoder.source_capabilities().is_none());

    decoder.decode_event(&stream.events[0]);
    assert!(decoder.source_capabilities().is_some());
    let disconnect = PdEvent {
        timestamp: km003c_lib::DeviceTime::from_millis(1_250_001),
        sent_by_meter: false,
        data: PdEventData::Disconnect { cc: CcLine::Cc1 },
    };
    assert!(matches!(
        decoder.decode_event(&disconnect),
        DecodedPdEvent::Disconnect { .. }
    ));
    assert!(decoder.source_capabilities().is_none());
}

#[cfg(feature = "usbpd")]
#[test]
fn assembles_recorded_chunked_epr_source_capabilities() {
    // Captured EPR Source Capabilities split into two USB PD extended-message chunks.
    let chunks = [
        vec![
            0xB1, 0xFD, 0x28, 0x80, 0x2C, 0x91, 0x91, 0x0A, 0x2C, 0xD1, 0x12, 0x00, 0x2C, 0xC1, 0x13, 0x00, 0x2C, 0xB1,
            0x14, 0x00, 0xF4, 0x41, 0x16, 0x00, 0x64, 0x32, 0xA4, 0xC9, 0x00, 0x00,
        ],
        vec![
            0xB1, 0xCF, 0x28, 0x88, 0x00, 0x00, 0xF4, 0xC1, 0x18, 0x00, 0xF4, 0x41, 0x1B, 0x00, 0xF4, 0x01, 0x1F, 0x00,
        ],
    ];
    let mut decoder = PdSessionDecoder::new();

    let first = PdEvent {
        timestamp: km003c_lib::DeviceTime::from_millis(1),
        sent_by_meter: false,
        data: PdEventData::PdMessage {
            sop: km003c_lib::Sop::from_index(0),
            wire_data: chunks[0].clone().into(),
        },
    };
    let DecodedPdEvent::Chunk(status) = decoder.decode_event(&first) else {
        panic!("expected pending chunk status");
    };
    assert_eq!(
        status.state,
        PdChunkState::Pending {
            received_chunk: 0,
            next_chunk: 1,
        }
    );

    let second = PdEvent {
        timestamp: km003c_lib::DeviceTime::from_millis(2),
        sent_by_meter: false,
        data: PdEventData::PdMessage {
            sop: km003c_lib::Sop::from_index(0),
            wire_data: chunks[1].clone().into(),
        },
    };
    let DecodedPdEvent::Message(message) = decoder.decode_event(&second) else {
        panic!("expected assembled EPR SourceCapabilities");
    };
    let Some(Payload::Extended(Extended::EprSourceCapabilities(pdos))) = message.message.payload else {
        panic!("expected EPR SourceCapabilities payload");
    };
    assert_eq!(pdos.len(), 10);
}

#[cfg(feature = "usbpd")]
#[test]
fn reports_short_wire_messages_without_panicking() {
    let event = PdEvent {
        timestamp: km003c_lib::DeviceTime::from_millis(1),
        sent_by_meter: false,
        data: PdEventData::PdMessage {
            sop: km003c_lib::Sop::from_index(0),
            wire_data: vec![0x01].into(),
        },
    };
    let mut decoder = PdSessionDecoder::new();

    let DecodedPdEvent::Error(failure) = decoder.decode_event(&event) else {
        panic!("expected decode failure");
    };
    assert!(failure.error.to_string().contains("expected 2"));
    assert_eq!(failure.wire_data, vec![0x01]);
}

/// Records from `km003c cable` in eMarker mode, where the meter queries the
/// cable itself: its Discover Identity and GoodCRC carry flag 0xC0, the cable's
/// GoodCRC and ACK 0x80. Source: emarker-raw capture, poll 1094.
const EMARKER_RECORDS: &str = concat!(
    "36addb0047110000d00c4206",                                 // preamble
    "cb9cdb0000018f1001a000ff",                                 // meter: Discover Identity on SOP'
    "879ddb0000018101",                                         // cable: GoodCRC
    "9b9edb0000018f5141a000ffc220001c0000000010030d0843200845", // cable: Discover Identity ACK
    "c79fdb0000014100",                                         // meter: GoodCRC
);

#[test]
fn marks_records_the_meter_sent() {
    let stream = PdEventStream::from_bytes(Bytes::from(hex::decode(EMARKER_RECORDS).unwrap())).unwrap();
    let sent: Vec<bool> = stream.events.iter().map(|event| event.sent_by_meter).collect();
    assert_eq!(sent, [true, false, false, true]);
    assert!(stream.events.iter().all(|event| matches!(
        event.data,
        PdEventData::PdMessage {
            sop: km003c_lib::Sop::SopPrime,
            ..
        }
    )));
}

#[cfg(feature = "usbpd")]
#[test]
fn log_names_the_meter_as_sender() {
    let stream = PdEventStream::from_bytes(Bytes::from(hex::decode(EMARKER_RECORDS).unwrap())).unwrap();
    let mut logger = km003c_lib::PdLogger::new();
    let summaries: Vec<String> = stream
        .events
        .iter()
        .map(|event| logger.log_event(event).summary())
        .collect();
    assert!(
        summaries[0].contains("SOP' (sent by meter): Vendor_Defined"),
        "{}",
        summaries[0]
    );
    assert!(summaries[1].contains("SOP': GoodCRC"), "{}", summaries[1]);
    assert!(
        summaries[3].contains("SOP' (sent by meter): GoodCRC"),
        "{}",
        summaries[3]
    );
}

#[test]
fn parses_link_status_records() {
    use km003c_lib::{PdLinkEvent, PdReceiveError};

    let records = [
        "000000000000000000000000", // preamble
        "451000000004",             // meter sent Hard Reset
        "051100000004",             // Hard Reset received
        "051200000005",             // Cable Reset received
        "451300000096",             // meter retries a transmission
        "051400000066",             // CRC mismatch
        "051500000036",             // no SOP* found
        "0516000000a6",             // unknown error nibble: kept as a raw status
        "4545d4000022",             // recorded disconnect on CC2
    ]
    .concat();
    let stream = PdEventStream::from_bytes(Bytes::from(hex::decode(records).unwrap())).unwrap();
    let events: Vec<(bool, &PdEventData)> = stream
        .events
        .iter()
        .map(|event| (event.sent_by_meter, &event.data))
        .collect();
    assert_eq!(
        events,
        [
            (true, &PdEventData::Link(PdLinkEvent::HardReset)),
            (false, &PdEventData::Link(PdLinkEvent::HardReset)),
            (false, &PdEventData::Link(PdLinkEvent::CableReset)),
            (true, &PdEventData::Link(PdLinkEvent::TransmitRetry)),
            (
                false,
                &PdEventData::Link(PdLinkEvent::ReceiveError(PdReceiveError::CrcMismatch))
            ),
            (
                false,
                &PdEventData::Link(PdLinkEvent::ReceiveError(PdReceiveError::NoSop))
            ),
            (
                false,
                &PdEventData::UnknownStatus {
                    code: 0xa6,
                    raw: hex::decode("0516000000a6").unwrap().into()
                }
            ),
            (true, &PdEventData::Disconnect { cc: CcLine::Cc2 }),
        ]
    );
    assert_milliseconds(stream.events[7].timestamp, 54_341);
    for event in [
        PdLinkEvent::HardReset,
        PdLinkEvent::CableReset,
        PdLinkEvent::TransmitRetry,
        PdLinkEvent::ReceiveError(PdReceiveError::OutOfSamples),
    ] {
        assert_eq!(PdLinkEvent::from_code(event.code()), Some(event));
    }
}

#[cfg(feature = "usbpd")]
#[test]
fn hard_reset_clears_the_contract_but_cable_reset_does_not() {
    use km003c_lib::PdLinkEvent;

    let stream = parse_pd_events(
        "41a90205100000168bfa1200de130000750602009f80fa120000a1632c9101082cd102002cc103002cb10400454106003c21dcc08781fa12000041028b85fa1200008210dc7003238786fa1200002101878afa120000a305878afa1200004104",
    );
    let link = |event| PdEvent {
        timestamp: km003c_lib::DeviceTime::from_millis(1_250_000),
        sent_by_meter: false,
        data: PdEventData::Link(event),
    };
    let mut decoder = PdSessionDecoder::new();
    decoder.decode_event(&stream.events[0]);
    assert!(matches!(
        decoder.decode_event(&link(PdLinkEvent::CableReset)),
        DecodedPdEvent::Link {
            event: PdLinkEvent::CableReset,
            sent_by_meter: false,
            ..
        }
    ));
    assert!(decoder.source_capabilities().is_some());

    decoder.decode_event(&link(PdLinkEvent::HardReset));
    assert!(decoder.source_capabilities().is_none());

    let entry = km003c_lib::PdLogger::new().log_event(&link(PdLinkEvent::HardReset));
    assert_eq!(entry.category, km003c_lib::PdLogCategory::Reset);
    assert_eq!(entry.summary(), "[1250.000s] ** HARD RESET **");
}

#[test]
fn pd_records_share_the_packet_buffer() {
    // Preamble, then a GoodCRC (2 wire bytes) and an unknown status record.
    let mut frame = vec![0; 12];
    frame.extend([0x80 | (5 + 2), 0x10, 0, 0, 0, 0, 0x41, 0x02]);
    frame.extend([0x45, 0x20, 0, 0, 0, 0x02]);
    let bytes = Bytes::from(frame);
    let range = bytes.as_ptr_range();

    let stream = PdEventStream::from_bytes(bytes.clone()).unwrap();

    let PdEventData::PdMessage { wire_data, .. } = &stream.events[0].data else {
        panic!("expected a PD message");
    };
    assert_eq!(wire_data, &[0x41, 0x02][..]);
    assert!(range.contains(&wire_data.as_ptr()), "the message is sliced, not copied");
    let PdEventData::UnknownStatus { raw, .. } = &stream.events[1].data else {
        panic!("expected an unknown status record");
    };
    assert!(range.contains(&raw.as_ptr()), "the record is sliced, not copied");
}

/// Firmware 2.0.7 logs frames with a bad CRC as ordinary PD records, so a
/// noisy bus can deliver any bytes. These two once panicked the decoder:
/// an extended message ending before its extended header, and an EPR_Mode
/// with an undefined action.
#[cfg(feature = "usbpd")]
#[test]
fn corrupted_pd_frames_are_logged_without_panicking() {
    use km003c_lib::{DeviceTime, Sop, Timeline};
    let events: Vec<PdEvent> = [(10, "46e2"), (20, "aa18d6355169"), (30, ""), (40, "46")]
        .into_iter()
        .map(|(ms, wire)| PdEvent {
            timestamp: DeviceTime::from_millis(ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: Sop::Sop,
                wire_data: hex::decode(wire).unwrap().into(),
            },
        })
        .collect();
    let mut timeline = Timeline::default();
    timeline.push_pd_events(&events, km003c_lib::runtime::Instant::now());
    assert_eq!(timeline.pd_entries().len(), events.len());
    for entry in timeline.pd_entries() {
        let _ = entry.value.summary();
    }
}
