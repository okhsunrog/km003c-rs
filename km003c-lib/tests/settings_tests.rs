use bytes::Bytes;
use km003c_lib::uom::si::electric_current::milliampere;
use km003c_lib::uom::si::ratio::percent;
use km003c_lib::uom::si::time::second;
use km003c_lib::{Packet, PayloadData, RawPacket, Settings};

fn captured_settings() -> Vec<u8> {
    hex::decode(concat!(
        "610150f800000000102741ff00000000",
        "fffffffffffffffffffffffffaffffff",
        "fafffffffafffffffafffffffaffffff",
        "ed4a0f00ed4a0f00ed4a0f00ed4a0f00",
        "ed4a0f00ed4a0f00ed4a0f00ed4a0f00",
        "ed4a0f00ed4a0f005e000000268bb83a",
        "43000000000000000000000000000000",
        "504f5745522d5a000000000000000000",
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "207d05d2"
    ))
    .unwrap()
}

#[test]
fn parses_confirmed_fields_from_captured_settings() {
    let captured = captured_settings();
    let settings = Settings::from_bytes(&captured).unwrap();

    assert_eq!(settings.settings_a_flags(), 0xf850_0161);
    assert_eq!(settings.language(), km003c_lib::Language::English);
    assert!(!settings.is_uncalibrated());
    assert_eq!(settings.brightness().get::<percent>(), 44.0);
    assert_eq!(settings.auto_dim_timeout(), None);
    assert_eq!(settings.screen_saver_timeout(), None);
    assert_eq!(settings.theme(), km003c_lib::ThemeColor::Blue);
    assert_eq!(settings.record_interval().get::<second>(), 10.0);
    assert_eq!(settings.record_start_threshold().get::<milliampere>(), 0.0);
    assert_eq!(settings.record_stop_threshold().get::<milliampere>(), 0.0);
    assert_eq!(settings.record_max_samples(), 10_000);
    assert_eq!(settings.record_file_letter(), 'A');
    assert_eq!(settings.record_data_offset(), 0);

    assert_eq!(settings.settings_b_flags(), 0x43);
    assert_eq!(settings.screen_orientation(), km003c_lib::ScreenOrientation::Left);
    assert_eq!(
        settings.described()[..2],
        [("Language", "English".to_string()), ("Brightness", "44 %".to_string())]
    );
    assert_eq!(settings.saved_sample_rate(), km003c_lib::SampleRate::Sps2);
    assert!(settings.auto_rotate());
    assert_eq!(settings.selected_main_page(), 1);
    assert_eq!(settings.device_name(), Some("POWER-Z"));
    assert_eq!(settings.to_bytes().as_slice(), captured);
}

#[test]
fn settings_semantic_packet_round_trips_losslessly() {
    let settings = Settings::from_bytes(&captured_settings()).unwrap();
    let raw = Packet::DataResponse {
        payloads: vec![PayloadData::Settings(settings.clone())],
    }
    .to_raw_packet(7)
    .unwrap();
    let reparsed = Packet::try_from(RawPacket::try_from(Bytes::from(raw)).unwrap()).unwrap();

    assert_eq!(reparsed.get_settings(), Some(&settings));
}

#[test]
fn reports_checksums_without_rejecting_live_settings() {
    let settings = Settings::from_bytes(&captured_settings()).unwrap();
    assert!(settings.settings_a_checksum_matches());
    assert!(settings.settings_b_checksum_matches());
    assert_eq!(settings.clock_base_unix_seconds(), None);

    // Firmware 2.x stores the clock base at 0x10 after StreamingAuth without
    // updating the CRC; the reply must still parse.
    let mut live = captured_settings();
    live[0x10..0x14].copy_from_slice(&0x6b0f_897d_u32.to_le_bytes());
    let settings = Settings::from_bytes(&live).unwrap();
    assert!(!settings.settings_a_checksum_matches());
    assert!(settings.settings_b_checksum_matches());
    assert_eq!(settings.clock_base_unix_seconds(), Some(0x6b0f_897d));
    assert_eq!(settings.to_bytes().as_slice(), live);

    let mut settings_b_corrupted = captured_settings();
    settings_b_corrupted[0x70] ^= 1;
    assert!(
        !Settings::from_bytes(&settings_b_corrupted)
            .unwrap()
            .settings_b_checksum_matches()
    );
}

#[test]
fn setting_changes_become_set_data_frames_as_meters_take_them() {
    use km003c_lib::message::Command;
    use km003c_lib::{ScreenOrientation, SettingChange, ThemeColor, setting_operations};

    // The layout of open-powerz's frames, sent to meters with firmware 2.0.6
    // and 2.0.7, here for operation 0x14 (orientation) = 2.
    let frame = bytes::Bytes::from(
        Command::SetData {
            operations: setting_operations(&[SettingChange::ScreenOrientation(ScreenOrientation::Down)]).unwrap(),
        }
        .to_raw_packet(1)
        .unwrap(),
    );
    assert_eq!(
        frame.as_ref(),
        [0x48, 0x01, 0xC0, 0x00, 0x14, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00]
    );

    // Changes in settings-A end with saving it; the orientation saves itself.
    assert_eq!(
        setting_operations(&[SettingChange::Brightness(50), SettingChange::DimAfter(Some(30))])
            .unwrap()
            .as_slice(),
        [(0x03, 50), (0x04, 2), (0x7FFF, 0x1234)]
    );
    assert_eq!(
        setting_operations(&[SettingChange::ScreenOrientation(ScreenOrientation::Down)])
            .unwrap()
            .as_slice(),
        [(0x14, 2)]
    );
    assert_eq!(
        setting_operations(&[
            SettingChange::Theme(ThemeColor::Cyan),
            SettingChange::ScreenSaverAfter(None)
        ])
        .unwrap()
        .as_slice(),
        [(0x07, 6), (0x05, 0), (0x7FFF, 0x1234)]
    );
    // Nothing the meter's menu would not offer.
    for change in [
        SettingChange::Brightness(5),
        SettingChange::Brightness(101),
        SettingChange::DimAfter(Some(20)),
        SettingChange::ScreenSaverAfter(Some(15)),
        SettingChange::Theme(ThemeColor::Unnamed),
    ] {
        assert!(setting_operations(&[change]).is_err(), "{change:?}");
    }
}

#[test]
fn choices_turn_back_into_the_changes_they_stand_for() {
    use km003c_lib::{Choice, Language, ScreenOrientation, SettingChange, ThemeColor};
    assert_eq!(
        SettingChange::chosen(Choice::Language, 1),
        Some(SettingChange::Language(Language::English))
    );
    assert_eq!(
        SettingChange::chosen(Choice::Brightness, 60),
        Some(SettingChange::Brightness(60))
    );
    assert_eq!(
        SettingChange::chosen(Choice::Brightness, 5),
        None,
        "the menu starts at 10 %"
    );
    assert_eq!(
        SettingChange::chosen(Choice::DimAfter, 0),
        Some(SettingChange::DimAfter(None))
    );
    assert_eq!(
        SettingChange::chosen(Choice::ScreenSaverAfter, 3),
        Some(SettingChange::ScreenSaverAfter(Some(120)))
    );
    assert_eq!(
        SettingChange::chosen(Choice::Theme, 6),
        Some(SettingChange::Theme(ThemeColor::Cyan))
    );
    assert_eq!(SettingChange::chosen(Choice::Theme, 7), None);
    assert_eq!(
        SettingChange::chosen(Choice::ScreenOrientation, 1),
        Some(SettingChange::ScreenOrientation(ScreenOrientation::Right))
    );
}

#[test]
fn a_captured_meter_reads_as_choices_that_round_trip() {
    use km003c_lib::{Choice, SettingChange};
    let settings = Settings::from_bytes(&captured_settings()).unwrap();
    let choices = settings.choices();
    assert_eq!(
        SettingChange::chosen(Choice::Language, choices.language),
        Some(SettingChange::Language(settings.language()))
    );
    if let Some(theme) = choices.theme {
        assert_eq!(
            SettingChange::chosen(Choice::Theme, theme),
            Some(SettingChange::Theme(settings.theme()))
        );
    }
    assert_eq!(
        SettingChange::chosen(Choice::ScreenOrientation, choices.screen_orientation),
        Some(SettingChange::ScreenOrientation(settings.screen_orientation()))
    );
    assert!((10..=100).contains(&choices.brightness_percent));
}
