#![cfg(all(target_arch = "wasm32", feature = "browser"))]

use km003c_lib::uom::si::electric_charge::microampere_hour;
use km003c_lib::uom::si::energy::microwatt_hour;
use km003c_lib::uom::si::f64::{ElectricCharge, Energy, Time};
use km003c_lib::uom::si::time::{millisecond, second};
use km003c_lib::{
    LogMetadata, OfflineExport, OfflineLog, OfflineRecordingView, RecordingFormat, RecordingMetadata,
    runtime::UnloadGuard,
};
use std::{path::PathBuf, sync::Arc, time::Duration};
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen(inline_js = "
export function unloadIsBlocked() {
    return !window.dispatchEvent(new Event('beforeunload', {cancelable: true}));
}
let originalClick;
let downloads = 0;
export function interceptDownloads() {
    downloads = 0;
    originalClick = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = () => { downloads++; };
}
export function downloadCount() { return downloads; }
export function restoreDownloads() { HTMLAnchorElement.prototype.click = originalClick; }
")]
extern "C" {
    #[wasm_bindgen(js_name = unloadIsBlocked)]
    fn unload_is_blocked() -> bool;
    #[wasm_bindgen(js_name = interceptDownloads)]
    fn intercept_downloads();
    #[wasm_bindgen(js_name = downloadCount)]
    fn download_count() -> u32;
    #[wasm_bindgen(js_name = restoreDownloads)]
    fn restore_downloads();
}

#[wasm_bindgen_test]
fn independent_operations_keep_navigation_protected_until_the_last_guard_drops() {
    assert!(!unload_is_blocked());
    let recording = UnloadGuard::new();
    let firmware = UnloadGuard::new();
    assert!(unload_is_blocked());
    drop(firmware);
    assert!(unload_is_blocked());
    drop(recording);
    assert!(!unload_is_blocked());
}

/// A recording of one sample, as read from a KM003C.
fn stored_recording() -> Arc<OfflineRecordingView> {
    let sample = [
        0x81, 0x49, 0x4c, 0x00, 0x21, 0xf0, 0xe2, 0xff, 0x56, 0xeb, 0xff, 0xff, 0xb9, 0x98, 0xff, 0xff,
    ];
    let metadata = LogMetadata {
        filename_raw: *b"A01.d\0\0\0\0\0\0\0\0\0\0\0",
        completion_marker: km003c_lib::offline::LOG_METADATA_FINISHED,
        sample_count: 1,
        interval: Time::new::<millisecond>(10_000.0),
        max_samples: 10_000,
        reserved_0x16: 0,
        recorded_duration: Time::new::<second>(0.0),
        final_charge: ElectricCharge::new::<microampere_hour>(-5_290.0),
        final_energy: Energy::new::<microwatt_hour>(-26_439.0),
        data_offset: 0,
        reserved_0x28: [0; 4],
        checksum: 0,
    };
    Arc::new(OfflineRecordingView::new(
        OfflineLog::from_bytes(metadata, &sample).unwrap(),
    ))
}

#[wasm_bindgen_test(async)]
async fn an_export_keeps_navigation_protected_until_it_downloads() {
    assert!(!unload_is_blocked());
    intercept_downloads();
    let export = OfflineExport::start(
        PathBuf::from("A01.csv"),
        RecordingFormat::Csv,
        RecordingMetadata::new("KM003C", "test", "test"),
        stored_recording(),
    )
    .unwrap();
    assert!(unload_is_blocked());
    let firmware = UnloadGuard::new();
    drop(firmware);
    assert!(unload_is_blocked());
    // The export is asynchronous. Dropping the frontend handle must not
    // release its guard before the download has been initiated.
    drop(export);
    assert!(unload_is_blocked());
    for _ in 0..100 {
        km003c_lib::runtime::sleep(Duration::from_millis(1)).await;
        if download_count() != 0 {
            break;
        }
    }
    assert_eq!(download_count(), 1);
    assert!(!unload_is_blocked());
    restore_downloads();
}
