#![cfg(target_arch = "wasm32")]

use km003c_lib::runtime::UnloadGuard;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

#[wasm_bindgen(inline_js = "
export function unloadIsBlocked() {
    return !window.dispatchEvent(new Event('beforeunload', {cancelable: true}));
}
")]
extern "C" {
    #[wasm_bindgen(js_name = unloadIsBlocked)]
    fn unload_is_blocked() -> bool;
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
