use std::io::Cursor;

use super::*;
use crate::marker::MarkerKind;
use crate::packet::Attribute;
use crate::packet::{DataHeader, LogicalPacket, PacketType, RawPacket};

fn metadata() -> CaptureMetadata {
    CaptureMetadata {
        model: "KM003C".into(),
        firmware: "2.0.7".into(),
        hardware: "2.1".into(),
        software: "test".into(),
        started_unix_ms: 1_764_000_000_000,
        title: Some("UGREEN 500W ↔ DPS-150P".into()),
        ..CaptureMetadata::default()
    }
}

fn frame(id: u8, payloads: &[(Attribute, u8, Vec<u8>)]) -> Bytes {
    let count = payloads.len();
    let logical_packets = payloads
        .iter()
        .enumerate()
        .map(|(index, (attribute, chunk, payload))| LogicalPacket {
            attribute: *attribute,
            next: index + 1 < count,
            chunk: *chunk,
            size: if *attribute == Attribute::AdcQueue {
                20
            } else {
                u16::try_from(payload.len()).unwrap()
            },
            payload: Bytes::from(payload.clone()),
        })
        .collect();
    RawPacket::Data {
        header: DataHeader::new()
            .with_packet_type(PacketType::PutData.into())
            .with_id(id),
        logical_packets,
    }
    .to_bytes()
    .unwrap()
}

/// A PdPacket payload: the status block at `time_ms`, then a GoodCRC the
/// meter received at `time_ms`.
fn pd_payload(time_ms: u32) -> Vec<u8> {
    let mut payload = time_ms.to_le_bytes().to_vec();
    payload.extend([0x88, 0x13, 0x00, 0x00, 0x20, 0x03, 0x00, 0x00]); // 5 V, 0 A, 0.8 V, 0 V
    payload.extend([0x80 | 7]);
    payload.extend(time_ms.to_le_bytes());
    payload.extend([0x00, 0x41, 0x02]);
    payload
}

fn adc_payload(first_ms: u32, count: u32) -> Vec<u8> {
    let samples = (0..count)
        .map(|index| AdcQueueSampleRaw {
            timestamp: DeviceTime::from_millis(first_ms + index),
            vbus_uv: 5_000_000 + i32::try_from(index).unwrap(),
            ibus_ua: -1_000 * i32::try_from(index).unwrap(),
            cc1_raw: 8_000,
            cc2_raw: 3,
            vdp_raw: 600,
            vdm_raw: 590,
        })
        .collect();
    crate::adcqueue::AdcQueueRawData { samples }.to_bytes()
}

/// A PdTrace payload with one Type-C state record and no protocol records.
const TRACE: [u8; 7] = [5, 0x0f, 0x10, 0, 0, 0, 0];

fn write(frames: &[Bytes], keep_raw: bool) -> Vec<u8> {
    let mut writer = CaptureWriter::new(Cursor::new(Vec::new()), &metadata(), keep_raw).unwrap();
    for frame in frames {
        writer.record(frame, SampleRate::Sps1000).unwrap();
    }
    writer.finish().unwrap().into_inner()
}

#[test]
fn a_capture_reads_back_what_was_recorded() {
    let frames = [
        frame(
            1,
            &[
                (Attribute::PdPacket, 0, pd_payload(1_000)),
                (Attribute::AdcQueue, 3, adc_payload(998, 3)),
            ],
        ),
        frame(
            2,
            &[
                (Attribute::AdcQueue, 2, adc_payload(1_001, 2)),
                (Attribute::PdTrace, 0, TRACE.to_vec()),
            ],
        ),
        // A trace read that found nothing is left out.
        frame(4, &[(Attribute::PdTrace, 0, vec![0, 0])]),
        // A status block without events goes to the status columns only.
        frame(3, &[(Attribute::PdPacket, 0, pd_payload(1_004)[..12].to_vec())]),
    ];
    let capture = Capture::read(&write(&frames, false)).unwrap();

    assert_eq!(capture.metadata, metadata());
    assert!(!capture.truncated);
    assert_eq!(capture.pd_packets.len(), 1);
    assert_eq!(capture.pd_packets[0].time_ms, 1_000);
    assert_eq!(capture.pd_packets[0].payload, &pd_payload(1_000)[..]);
    let events = capture.pd_events().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(capture.pd_statuses.len(), 2);
    assert_eq!(capture.pd_statuses[0].timestamp.as_millis(), 1_000);
    assert_eq!(capture.pd_statuses[1].timestamp.as_millis(), 1_004);
    assert!(
        (capture.pd_statuses[1]
            .vbus
            .get::<crate::uom::si::electric_potential::volt>()
            - 5.0)
            .abs()
            < 1e-9
    );

    // Both polls' samples end up in one block, losslessly.
    assert_eq!(capture.adc_blocks.len(), 1);
    assert_eq!(capture.adc_blocks[0].rate, SampleRate::Sps1000);
    let mut expected = adc_payload(998, 3);
    expected.extend(adc_payload(1_001, 2));
    assert_eq!(
        crate::adcqueue::AdcQueueRawData {
            samples: capture.adc_blocks[0].samples.clone()
        }
        .to_bytes(),
        expected
    );
    assert_eq!(capture.measurements().len(), 5);
    assert_eq!(capture.time_range_ms(), Some((998, 1_004)));
    assert_eq!(capture.pd_traces.len(), 1);
    assert_eq!(capture.pd_traces[0].payload, &TRACE[..]);
    assert!(capture.raw_responses.is_empty());
}

#[test]
fn responses_that_do_not_parse_are_kept_whole_and_the_capture_goes_on() {
    let garbage = Bytes::from_static(&[0x41, 0x01]);
    let unrecorded = frame(3, &[(Attribute::Settings, 0, vec![1, 2, 3, 4])]);
    let good = frame(4, &[(Attribute::PdPacket, 0, pd_payload(5))]);
    let capture = Capture::read(&write(&[garbage.clone(), unrecorded.clone(), good.clone()], false)).unwrap();

    assert_eq!(capture.raw_responses.len(), 2);
    assert_eq!(capture.raw_responses[0].frame, garbage);
    assert!(capture.raw_responses[0].reason.is_some());
    assert_eq!(capture.raw_responses[1].frame, unrecorded);
    assert!(capture.raw_responses[1].reason.as_deref().unwrap().contains("Settings"));
    assert_eq!(capture.pd_packets.len(), 1);

    let kept = Capture::read(&write(std::slice::from_ref(&good), true)).unwrap();
    assert_eq!(kept.raw_responses.len(), 1);
    assert_eq!(kept.raw_responses[0].frame, good);
    assert_eq!(kept.raw_responses[0].reason, None);
}

#[test]
fn a_capture_cut_short_reads_up_to_its_last_block() {
    let mut writer = CaptureWriter::new(Cursor::new(Vec::new()), &metadata(), false).unwrap();
    // A full block, then a PD packet that only sits in the open chunk.
    let samples = adc_payload(0, 40);
    for start in (0..BLOCK).step_by(40) {
        let payload = adc_payload(start, 40);
        writer
            .record(&frame(1, &[(Attribute::AdcQueue, 40, payload)]), SampleRate::Sps1000)
            .unwrap();
    }
    let _ = samples;
    writer
        .record(
            &frame(2, &[(Attribute::PdPacket, 0, pd_payload(20_000))]),
            SampleRate::Sps1000,
        )
        .unwrap();
    writer
        .record(
            &frame(3, &[(Attribute::AdcQueue, 1, adc_payload(20_001, 1))]),
            SampleRate::Sps1000,
        )
        .unwrap();
    // The program stops here: no finish, so no summary or footer.
    let bytes = writer.into_partial();

    let capture = Capture::read(&bytes).unwrap();
    assert!(capture.truncated);
    assert_eq!(capture.adc_sample_count(), usize::try_from(BLOCK).unwrap());
    // Cutting into the last chunk loses only that chunk.
    let cut = Capture::read(&bytes[..bytes.len() - 7]).unwrap();
    assert!(cut.truncated);
    assert_eq!(cut.adc_sample_count(), usize::try_from(BLOCK).unwrap());
}

const BLOCK: u32 = 10_000;

#[test]
fn the_clock_extends_past_its_wrap() {
    let mut clock = ClockExtender::default();
    assert_eq!(clock.current(), 0);
    assert_eq!(
        clock.extend(DeviceTime::from_millis(u32::MAX - 5)),
        u64::from(u32::MAX - 5)
    );
    assert_eq!(clock.extend(DeviceTime::from_millis(3)), (1 << 32) + 3);
    // A small step back (a repeat) is not a wrap.
    assert_eq!(clock.extend(DeviceTime::from_millis(1)), (1 << 32) + 1);
}

#[test]
fn other_files_are_refused() {
    assert!(Capture::read(b"not an mcap file").is_err());

    let mut other = mcap::WriteOptions::new()
        .profile("ros2")
        .compression(None)
        .create(Cursor::new(Vec::new()))
        .unwrap();
    other.finish().unwrap();
    let bytes = other.into_inner().into_inner();
    assert!(matches!(Capture::read(&bytes), Err(CaptureError::NotACapture(_))));
}

#[test]
fn a_capture_kept_in_memory_slices_and_saves_like_a_recorded_one() {
    let frames = [
        frame(
            1,
            &[
                (Attribute::PdPacket, 0, pd_payload(1_000)),
                (Attribute::AdcQueue, 3, adc_payload(998, 3)),
            ],
        ),
        frame(
            2,
            &[
                (Attribute::PdPacket, 0, pd_payload(1_004)[..12].to_vec()),
                (Attribute::AdcQueue, 3, adc_payload(1_001, 3)),
            ],
        ),
        frame(3, &[(Attribute::PdPacket, 0, pd_payload(1_010))]),
        Bytes::from_static(&[0x41, 0x01]),
    ];
    let mut memory = Capture {
        metadata: metadata(),
        ..Capture::default()
    };
    for frame in &frames {
        memory.push_frame(frame, SampleRate::Sps1000, false);
    }
    // Recorded through the writer, the same frames read back the same.
    let recorded = Capture::read(&write(&frames, false)).unwrap();
    assert_eq!(memory.pd_packets, recorded.pd_packets);
    assert_eq!(memory.pd_statuses, recorded.pd_statuses);
    assert_eq!(memory.adc_blocks, recorded.adc_blocks);
    assert_eq!(memory.raw_responses.len(), 1);

    let slice = memory.slice(&(1_000..=1_004));
    assert_eq!(slice.pd_packets.len(), 1);
    assert_eq!(slice.pd_statuses.len(), 2);
    assert_eq!(slice.adc_sample_count(), 4);

    let mut writer = CaptureWriter::new(Cursor::new(Vec::new()), &slice.metadata, false).unwrap();
    writer.write_capture(&slice).unwrap();
    let saved = Capture::read(&writer.finish().unwrap().into_inner()).unwrap();
    // The host's time of its own first sample, 2 ms after the whole's.
    let started_at = |started_unix_ms| CaptureMetadata {
        started_unix_ms,
        ..metadata()
    };
    let whole = metadata().started_unix_ms;
    assert_eq!(saved.metadata, started_at(whole + 2));
    assert_eq!(saved.pd_packets, slice.pd_packets);
    assert_eq!(saved.pd_statuses, slice.pd_statuses);
    assert_eq!(saved.adc_blocks, slice.adc_blocks);

    // Without samples, that of its first status block; an unknown time
    // stays unknown, and nothing kept has none of its own.
    assert_eq!(memory.slice(&(1_005..=1_010)).metadata, started_at(whole + 12));
    assert_eq!(memory.slice(&(5_000..=6_000)).metadata, metadata());
    let mut unknown = memory.clone();
    unknown.metadata.started_unix_ms = 0;
    assert_eq!(unknown.slice(&(1_000..=1_004)).metadata.started_unix_ms, 0);

    memory.trim_before(1_002);
    assert_eq!(memory.metadata, started_at(whole + 4));
    assert_eq!(memory.pd_statuses.len(), 2);
    assert_eq!(memory.adc_sample_count(), 2);
    assert_eq!(memory.pd_packets.len(), 1);
}

/// A file with one AdcQueue block that declares `count` rows over columns of
/// `values` equal values each.
fn crafted(count: u32, values: usize) -> Vec<u8> {
    let column = |value: u32| -> Bytes {
        pco::standalone::simple_compress(&vec![value; values], &pco::ChunkConfig::default())
            .unwrap()
            .into()
    };
    let small = |value: u16| -> Bytes {
        pco::standalone::simple_compress(&vec![value; values], &pco::ChunkConfig::default())
            .unwrap()
            .into()
    };
    let wide = |value: i32| -> Bytes {
        pco::standalone::simple_compress(&vec![value; values], &pco::ChunkConfig::default())
            .unwrap()
            .into()
    };
    let block = super::schema::AdcQueueBlock {
        rate_index: 3,
        count,
        time_ms: column(1),
        vbus_uv: wide(5_000_000),
        ibus_ua: wide(0),
        cc1: small(0),
        cc2: small(0),
        dp: small(0),
        dm: small(0),
    };
    let mut writer = CaptureWriter::new(Cursor::new(Vec::new()), &metadata(), false).unwrap();
    writer.write_adc_message(&block).unwrap();
    writer.finish().unwrap().into_inner()
}

#[test]
fn a_small_file_cannot_expand_past_the_limit() {
    // Four billion rows, some 80 GB decoded, declared in a file of a few
    // kilobytes, most of them the schema text: refused before anything is
    // allocated for them.
    let bomb = crafted(u32::MAX, 4);
    assert!(bomb.len() < 16 * 1024, "{} bytes", bomb.len());
    assert!(matches!(
        Capture::read(&bomb),
        Err(CaptureError::TooLarge { limit }) if limit == ReadLimits::DEFAULT.max_rows
    ));
}

#[test]
fn a_column_holding_more_values_than_its_rows_is_corrupt() {
    // The block claims 5 rows; its columns hold a million values, which
    // are not decoded past the 5.
    let file = crafted(5, 1_000_000);
    let error = Capture::read(&file).unwrap_err();
    assert!(
        matches!(&error, CaptureError::Corrupt { detail, .. } if detail.contains("more values than its 5 rows")),
        "{error}"
    );
    assert!(Capture::read(&crafted(5, 5)).is_ok());
}

#[test]
fn a_stricter_limit_refuses_a_longer_capture() {
    let file = write(&[frame(1, &[(Attribute::AdcQueue, 0, adc_payload(1_000, 40))])], false);
    let rows = Capture::read(&file).unwrap().adc_sample_count();
    assert!(rows > 10);
    assert!(Capture::read_with_limits(&file, ReadLimits { max_rows: rows }).is_ok());
    assert!(matches!(
        Capture::read_with_limits(&file, ReadLimits { max_rows: rows - 1 }),
        Err(CaptureError::TooLarge { .. })
    ));
}

#[test]
fn markers_read_back_at_the_meter_time_they_were_added() {
    let mut writer = CaptureWriter::new(Cursor::new(Vec::new()), &metadata(), false).unwrap();
    let marker = |kind, text: &str| crate::marker::Marker {
        kind,
        text: text.into(),
        unix_ms: 1_764_000_000_500,
    };
    writer
        .record(
            &frame(1, &[(Attribute::AdcQueue, 3, adc_payload(998, 3))]),
            SampleRate::Sps1000,
        )
        .unwrap();
    assert_eq!(
        writer.mark(&marker(MarkerKind::Note, "phone plugged in")).unwrap(),
        1_000
    );
    writer
        .record(
            &frame(2, &[(Attribute::PdPacket, 0, pd_payload(1_500))]),
            SampleRate::Sps1000,
        )
        .unwrap();
    writer.mark(&marker(MarkerKind::Disconnected, "gone")).unwrap();
    // A recording cut short keeps what was marked before it stopped.
    let partial = writer.into_partial();
    let capture = Capture::read(&partial).unwrap();
    assert!(capture.truncated);
    assert_eq!(
        capture.markers,
        [
            CapturedMarker {
                time_ms: 1_000,
                marker: marker(MarkerKind::Note, "phone plugged in")
            },
            CapturedMarker {
                time_ms: 1_500,
                marker: marker(MarkerKind::Disconnected, "gone")
            },
        ]
    );
    assert_eq!(capture.adc_sample_count(), 3);

    // Saved again, as a slice is, they come along.
    let mut copy = CaptureWriter::new(Cursor::new(Vec::new()), &metadata(), false).unwrap();
    copy.write_capture(&capture.slice(&(1_200..=2_000))).unwrap();
    let copy = Capture::read(&copy.finish().unwrap().into_inner()).unwrap();
    assert_eq!(copy.markers.len(), 1);
    assert_eq!(copy.markers[0].marker.kind, MarkerKind::Disconnected);
    assert_eq!(MarkerKind::from_name("from a newer writer"), MarkerKind::Note);
}

/// A recording that lost the meter at meter time `before` + 4 and got it
/// back `away` later reading `after` on its clock.
fn reconnected_recording(before: u32, away: std::time::Duration, after: u32) -> Capture {
    let mut writer = CaptureWriter::new(Cursor::new(Vec::new()), &metadata(), false).unwrap();
    let poll = |writer: &mut CaptureWriter<_>, id, time| {
        writer
            .record(
                &frame(
                    id,
                    &[
                        (Attribute::PdPacket, 0, pd_payload(time)),
                        (Attribute::AdcQueue, 5, adc_payload(time, 5)),
                    ],
                ),
                SampleRate::Sps1000,
            )
            .unwrap();
    };
    poll(&mut writer, 1, before);
    writer
        .mark(&crate::marker::Marker {
            kind: MarkerKind::Disconnected,
            text: "gone".into(),
            unix_ms: 0,
        })
        .unwrap();
    writer.reconnected(away).unwrap();
    poll(&mut writer, 2, after);
    writer
        .mark(&crate::marker::Marker {
            kind: MarkerKind::Reconnected,
            text: "back".into(),
            unix_ms: 0,
        })
        .unwrap();
    poll(&mut writer, 3, after + 5);
    Capture::read(&writer.finish().unwrap().into_inner()).unwrap()
}

#[test]
fn a_clock_that_started_over_while_the_meter_was_away_is_told_apart() {
    let capture = reconnected_recording(600_000, std::time::Duration::from_secs(30), 1_200);
    // The capture's times keep increasing, from where the old clock would
    // have been.
    let times: Vec<_> = capture.pd_packets.iter().map(|packet| packet.time_ms).collect();
    assert_eq!(times, [600_000, 630_004, 630_009]);
    assert_eq!(
        capture.clock_restarts,
        [ClockRestart {
            statuses: 1,
            samples: 5,
            pd_packets: 1,
            pd_traces: 0,
            markers: 1,
            away_ms: 30_000,
            offset_ms: 630_004 - 1_200,
        }]
    );
    assert_eq!(capture.markers[0].time_ms, 600_004);
    assert_eq!(capture.markers[1].time_ms, 630_004 + 4);
    // The measurements keep the time away as a gap, not integrated.
    let measurements = capture.measurements();
    assert_eq!(measurements.len(), 15);
    let resumed = measurements[5];
    assert_eq!(resumed.elapsed_us, 4_000 + 30_000_000);
    assert_eq!(resumed.gap_duration_us, 30_000_000);
    assert!(!resumed.interpolated);

    // The timeline keeps the time away on its axis.
    #[cfg(feature = "usbpd")]
    {
        let timeline = crate::Timeline::from_capture(&capture).unwrap();
        let samples: Vec<_> = timeline.samples().iter().map(|sample| sample.time_ms).collect();
        assert!(samples.windows(2).all(|pair| pair[0] < pair[1]), "{samples:?}");
        assert_eq!(timeline.epoch(), 1);
        let first_after = timeline.samples()[5].time_ms;
        assert_eq!(first_after - samples[4], 30_000);
        let pd: Vec<_> = timeline.pd_entries().iter().map(|entry| entry.time_ms).collect();
        assert_eq!(pd, [600_000, first_after, first_after + 5]);
        let markers: Vec<_> = timeline.markers().iter().map(|marker| marker.time_ms).collect();
        assert_eq!(markers, [600_004, first_after + 4]);
    }
}

#[test]
fn a_clock_that_went_on_needs_no_restart() {
    let capture = reconnected_recording(600_000, std::time::Duration::from_secs(30), 630_050);
    assert!(capture.clock_restarts.is_empty());
    let times: Vec<_> = capture.pd_packets.iter().map(|packet| packet.time_ms).collect();
    assert_eq!(times, [600_000, 630_050, 630_055]);
    // The gap shows in the measurements as any gap does.
    let resumed = capture.measurements()[5];
    assert_eq!(resumed.gap_duration_us, 30_045_000);
    assert_eq!(resumed.missing_samples, 30_045);
}

fn marked(time_ms: u64, text: &str) -> CapturedMarker {
    CapturedMarker {
        time_ms,
        marker: Marker {
            kind: MarkerKind::Note,
            text: text.into(),
            unix_ms: 1_797_000_000_000 + time_ms,
        },
    }
}

/// A message as stored: its topic, time, number and bytes.
type Stored = (String, u64, u32, Vec<u8>);

/// Every message of a file but the markers, and its metadata.
fn stored(bytes: &[u8]) -> (Vec<Stored>, Vec<mcap::records::Metadata>) {
    use mcap::records::Record;
    let mut topics = std::collections::HashMap::new();
    let (mut messages, mut metadata) = (Vec::new(), Vec::new());
    for record in mcap::read::ChunkFlattener::new(bytes).unwrap() {
        match record.unwrap() {
            Record::Channel(channel) => {
                topics.insert(channel.id, channel.topic);
            }
            Record::Metadata(record) => metadata.push(record),
            Record::Message { header, data } if topics[&header.channel_id] != TOPIC_MARKER => {
                messages.push((
                    topics[&header.channel_id].clone(),
                    header.log_time,
                    header.sequence,
                    data.to_vec(),
                ));
            }
            _ => {}
        }
    }
    (messages, metadata)
}

/// Recorded before captures had markers.
const WITHOUT_MARKERS: &[u8] = include_bytes!("../../../km003c-share/tests/fixtures/phone-live.km003c");

#[test]
fn markers_are_replaced_and_everything_else_stays_as_the_meter_sent_it() {
    let whole = Capture::read(WITHOUT_MARKERS).unwrap();
    assert!(whole.markers.is_empty());
    let (first, _) = whole.time_range_ms().unwrap();
    let marks = [marked(first + 2_000, "later"), marked(first + 1_000, "sooner")];
    let added = replace_markers(WITHOUT_MARKERS, &marks).unwrap();
    assert_eq!(stored(&added), stored(WITHOUT_MARKERS));
    let read = Capture::read(&added).unwrap();
    assert_eq!(read.markers, [marks[1].clone(), marks[0].clone()], "in time order");
    assert_eq!(read.pd_events().unwrap(), whole.pd_events().unwrap());

    // One named anew, one gone.
    let changed = replace_markers(&added, &[marked(first + 1_000, "named anew")]).unwrap();
    assert_eq!(stored(&changed), stored(WITHOUT_MARKERS));
    assert_eq!(
        Capture::read(&changed).unwrap().markers,
        [marked(first + 1_000, "named anew")]
    );
    let none = replace_markers(&changed, &[]).unwrap();
    assert_eq!(Capture::read(&none).unwrap(), whole);

    assert!(replace_markers(b"elapsed_us,sample_index", &[]).is_err());
}

#[test]
fn a_capture_cut_short_comes_out_complete_with_its_markers() {
    let mut writer = CaptureWriter::new(Cursor::new(Vec::new()), &metadata(), false).unwrap();
    let samples = frame(1, &[(Attribute::AdcQueue, 3, adc_payload(998, 3))]);
    writer.record(&samples, SampleRate::Sps1000).unwrap();
    writer.mark(&marked(0, "before").marker).unwrap();
    let partial = writer.into_partial();
    let whole = Capture::read(&partial).unwrap();
    assert!(whole.truncated);
    let named = replace_markers(&partial, &[marked(1_000, "after")]).unwrap();
    let named = Capture::read(&named).unwrap();
    assert!(!named.truncated);
    assert_eq!(named.markers, [marked(1_000, "after")]);
    assert_eq!(named.adc_blocks, whole.adc_blocks);
}

#[test]
fn a_marker_named_late_is_read_in_its_place() {
    let mut writer = CaptureWriter::new(Cursor::new(Vec::new()), &metadata(), false).unwrap();
    let at = |ms| frame(1, &[(Attribute::PdPacket, 0, pd_payload(ms))]);
    writer.record(&at(1_000), SampleRate::Sps50).unwrap();
    let moment = writer.latest_ms();
    writer.record(&at(2_000), SampleRate::Sps50).unwrap();
    writer.mark(&marked(0, "second").marker).unwrap();
    writer.mark_at(moment, &marked(0, "first").marker).unwrap();
    let capture = Capture::read(&writer.finish().unwrap().into_inner()).unwrap();
    let told: Vec<_> = capture
        .markers
        .iter()
        .map(|marker| (marker.time_ms, marker.marker.text.as_str()))
        .collect();
    assert_eq!(told, [(1_000, "first"), (2_000, "second")]);
}

#[test]
fn metadata_reads_from_the_start_of_a_file() {
    let whole = Capture::read(WITHOUT_MARKERS).unwrap().metadata;
    let start = &WITHOUT_MARKERS[..WITHOUT_MARKERS.len().min(8 * 1024)];
    assert_eq!(CaptureMetadata::read_start(start), Some(whole));
    let marked = replace_markers(WITHOUT_MARKERS, &[marked(1, "mark")]).unwrap();
    assert!(CaptureMetadata::read_start(&marked[..8 * 1024]).is_some());
    assert_eq!(CaptureMetadata::read_start(b"elapsed_us,"), None);
    assert_eq!(CaptureMetadata::read_start(&start[..100]), None);
}

/// A time on the timeline is the file's own, also after the meter's clock
/// started over, whatever comes first then: what is placed at it lands there.
#[cfg(feature = "usbpd")]
#[test]
fn the_timeline_of_a_capture_is_in_its_own_time() {
    let mut capture = reconnected_recording(600_000, std::time::Duration::from_secs(30), 1_200);
    // Only a late status block of the second clock: the samples come first.
    let restart = capture.clock_restarts[0];
    let late = capture.pd_statuses.pop().unwrap();
    capture.pd_statuses.truncate(restart.statuses);
    capture.pd_statuses.push(late);
    capture.pd_packets.truncate(restart.pd_packets);
    let timeline = crate::Timeline::from_capture(&capture).unwrap();
    let axis: Vec<_> = timeline.samples().iter().map(|sample| sample.time_ms).collect();
    let mut expected: Vec<_> = (600_000..600_005).collect();
    expected.extend(630_004..630_014);
    assert_eq!(axis, expected);
    let markers: Vec<_> = timeline.markers().iter().map(|marker| marker.time_ms).collect();
    assert_eq!(
        markers,
        capture.markers.iter().map(|marker| marker.time_ms).collect::<Vec<_>>()
    );
}

#[test]
fn a_battery_is_kept_with_what_it_told() {
    use crate::battery::{BatteryReading, BatterySource, BatteryStatus};
    let source = BatterySource {
        device: "Pixel 11 Pro XL".into(),
        method: "adb".into(),
        full_charge_uah: Some(5_265_000),
        design_charge_uah: None,
        cycles: Some(2),
    };
    let full = BatteryReading {
        level_percent: Some(21),
        voltage_uv: Some(3_742_187),
        current_ua: Some(-110_937),
        charge_uah: Some(1_082_500),
        temperature_mc: Some(29_800),
        skin_temperature_mc: Some(33_654),
        status: BatteryStatus::Discharging,
        unix_ms: 1_798_550_534_181,
    };
    // A device that tells little, and a freezing one.
    let little = BatteryReading {
        level_percent: Some(0),
        temperature_mc: Some(-5_000),
        ..BatteryReading::default()
    };
    let mut writer = CaptureWriter::new(Cursor::new(Vec::new()), &metadata(), false).unwrap();
    let at = |ms| frame(1, &[(Attribute::PdPacket, 0, pd_payload(ms))]);
    writer.record(&at(1_000), SampleRate::Sps50).unwrap();
    writer.battery_source(&source).unwrap();
    assert_eq!(writer.battery(&full).unwrap(), 1_000);
    writer.record(&at(2_000), SampleRate::Sps50).unwrap();
    writer.battery(&little).unwrap();
    let bytes = writer.finish().unwrap().into_inner();
    let capture = Capture::read(&bytes).unwrap();
    let told: Vec<_> = capture.battery.iter().map(|b| (b.time_ms, b.reading)).collect();
    assert_eq!(told, [(1_000, full), (2_000, little)]);
    assert_eq!(capture.battery_source.as_ref(), Some(&source));

    // Marks added later leave it alone, and a part takes its own.
    let marked = Capture::read(&replace_markers(&bytes, &[marked(1_500, "mark")]).unwrap()).unwrap();
    assert_eq!(marked.battery, capture.battery);
    let part = capture.slice(&(1_500..=2_500));
    let mut copy = CaptureWriter::new(Cursor::new(Vec::new()), &part.metadata, false).unwrap();
    copy.write_capture(&part).unwrap();
    let copy = Capture::read(&copy.finish().unwrap().into_inner()).unwrap();
    assert_eq!(copy.battery, capture.battery[1..]);
    assert_eq!(copy.battery_source, Some(source));

    // Captures without one have no channel for it.
    let plain = write(&[at(1_000)], false);
    let channel = |bytes: &[u8]| String::from_utf8_lossy(bytes).contains("km003c.capture.v1.BatteryReading");
    assert!(channel(&bytes) && !channel(&plain));
}
