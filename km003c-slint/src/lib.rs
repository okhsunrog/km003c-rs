//! Slint monitor for desktop, Android and the browser.
//!
//! The device session from km003c-lib runs on a Tokio runtime. Its samples
//! and PD events go into a [`km003c_lib::Timeline`] on the UI thread, the same
//! kind of document an opened capture is, and `slint-realtime-plot` draws its
//! series on the GPU each frame. Recording, offline export, the PD contract,
//! firmware updates and the preferences come from km003c-lib as well, so the
//! app only shows them.

slint::include_modules!();

mod about;
mod chart;
mod firmware;
mod live;
mod preferences;
mod share;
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
mod scale;

/// Frames the chart's GPU buffer holds: 4.4 minutes at 1000 SPS.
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
