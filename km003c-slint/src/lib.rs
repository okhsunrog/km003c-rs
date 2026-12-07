//! Slint monitor for desktop and Android, and a browser capture viewer.
//!
//! The device session from km003c-lib runs on a Tokio runtime. Its samples go
//! through the shared [`km003c_lib::MeasurementAccumulator`] into lock-protected ring
//! buffers, which `slint-realtime-plot` renders on the GPU each frame.
//! Recording, offline export, the PD contract and the preferences come from
//! km003c-lib as well, so they behave as in the egui app.

slint::include_modules!();

mod capture_view;
#[cfg(target_arch = "wasm32")]
mod web;

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(not(target_arch = "wasm32"))]
pub use native::main;
#[cfg(not(target_arch = "wasm32"))]
mod backend;
#[cfg(not(target_arch = "wasm32"))]
mod dynamic_colors;
#[cfg(not(target_arch = "wasm32"))]
mod files;
#[cfg(not(target_arch = "wasm32"))]
mod pd;

/// Ring capacity per chart: 4.4 minutes at 1000 SPS, 87 minutes at 50 SPS.
const CAPACITY: usize = 1 << 18;

// The plot texture is sRGB, so shader colors are linear.
fn plot_color(color: slint::Color, visible: bool) -> [f32; 4] {
    let linear = |v: u8| {
        let v = f32::from(v) / 255.0;
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    [
        linear(color.red()),
        linear(color.green()),
        linear(color.blue()),
        if visible { 1.0 } else { 0.0 },
    ]
}
