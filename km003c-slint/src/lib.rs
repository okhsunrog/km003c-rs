//! Slint monitor for desktop, Android and the browser.
//!
//! The device session from km003c-lib runs on a Tokio runtime. Its samples
//! and PD events go into a [`km003c_lib::Timeline`] on the UI thread, the same
//! kind of document an opened capture is, and `slint-realtime-plot` draws its
//! series on the GPU each frame. Recording, offline export, the PD contract,
//! firmware updates and the preferences come from km003c-lib as well, so the
//! app only shows them.

// On Android `thread_local!` expands to the OS's keys, and clippy then asks
// for a `const` initializer that every one of them already has.
#![cfg_attr(target_os = "android", allow(clippy::missing_const_for_thread_local))]

slint::include_modules!();

mod about;
mod chart;
mod firmware;
mod live;
mod preferences;
mod recordings;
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

/// Whether FemtoVG draws the interface: in the browser, and on a desktop
/// built with `desktop-femtovg` alone. Skia does everywhere else.
const FEMTOVG: bool = cfg!(target_arch = "wasm32") || (cfg!(feature = "desktop-femtovg") && !cfg!(feature = "desktop"));

/// A series' colour for the plot shader. Skia samples the plot's sRGB
/// texture with the sRGB decode, so the shader writes linear colours.
/// FemtoVG shows a texture's bytes as they are, so under it the plot is a
/// plain RGBA texture and the colours stay as the palette gives them;
/// written linear, they came out much darker.
fn plot_color(color: slint::Color, visible: bool) -> [f32; 4] {
    let linear = |v: u8| {
        let v = f32::from(v) / 255.0;
        if FEMTOVG {
            v
        } else if v <= 0.04045 {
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
