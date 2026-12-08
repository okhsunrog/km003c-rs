//! The interface size: the system's scale factor times the user's zoom.
//!
//! The app sets the window's scale factor itself, through the same event a
//! platform sends when the scale changes. The platform still sends its own
//! when the window moves to another monitor, or on Android when the window
//! is created again; a timer notices the window's factor is no longer ours,
//! takes it as the new system factor and applies the zoom on top again.
//! The browser has its own zoom (Ctrl +/−), so the web app leaves it alone.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Duration;

use slint::ComponentHandle;
use slint::platform::WindowEvent;

use crate::{App, AppSettings};

/// The zooms the Settings slider offers, as fractions.
pub const MIN: f32 = 0.8;
pub const MAX: f32 = 1.5;

/// How often the window's factor is compared with ours.
const CHECK: Duration = Duration::from_millis(250);

struct Scale {
    system: Cell<f32>,
    /// The factor last given to the window; NaN before the first.
    applied: Cell<f32>,
    zoom: Cell<f32>,
}

/// Keep the window at the system's factor times `zoom`, and follow the
/// Settings slider and the keyboard shortcuts.
pub fn install(app: &App, zoom: f32) -> slint::Timer {
    let scale = Rc::new(Scale {
        system: Cell::new(1.),
        applied: Cell::new(f32::NAN),
        zoom: Cell::new(clamp(zoom)),
    });
    app.global::<AppSettings>().set_ui_scale(percent(scale.zoom.get()));
    {
        let weak = app.as_weak();
        let scale = scale.clone();
        app.global::<AppSettings>().on_ui_scale_changed(move |percent| {
            let Some(app) = weak.upgrade() else { return };
            scale.zoom.set(clamp(percent / 100.));
            app.global::<AppSettings>()
                .set_ui_scale(self::percent(scale.zoom.get()));
            apply(&app, &scale);
        });
    }
    let timer = slint::Timer::default();
    let weak = app.as_weak();
    timer.start(slint::TimerMode::Repeated, CHECK, move || {
        let Some(app) = weak.upgrade() else { return };
        let now = app.window().scale_factor();
        // Before the first time, and after the platform set its own factor,
        // the window's factor is the system's.
        let applied = scale.applied.get();
        if applied.is_nan() || (now - applied).abs() > 1e-4 {
            scale.system.set(now);
            apply(&app, &scale);
        }
    });
    timer
}

fn apply(app: &App, scale: &Scale) {
    let factor = scale.system.get() * scale.zoom.get();
    scale.applied.set(factor);
    let window = app.window();
    if (window.scale_factor() - factor).abs() > 1e-4 {
        // Zooming keeps the window as large as it is on the screen: a new
        // factor alone would keep its logical size and resize it.
        let size = window.size();
        window.dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor: factor });
        if size.width > 0 && size.height > 0 {
            // The layout takes the same pixels at the new factor; Android's
            // backend does not tell it so by itself.
            window.dispatch_event(WindowEvent::Resized {
                size: size.to_logical(factor),
            });
            window.set_size(size);
        }
    }
}

fn clamp(zoom: f32) -> f32 {
    if zoom.is_finite() { zoom.clamp(MIN, MAX) } else { 1. }
}

fn percent(zoom: f32) -> f32 {
    (zoom * 100.).round()
}
