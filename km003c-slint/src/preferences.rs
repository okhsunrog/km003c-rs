//! The preferences in the UI: applied at start, and stored whenever they
//! change, to a file on the desktop and Android and to localStorage in the
//! browser. What they hold is km003c-lib's [`Preferences`].

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use km003c_lib::{AppearanceTheme, Preferences, SampleRate};
use slint::ComponentHandle;

use crate::live::rate_index;
use crate::recordings::RecordAs;
use crate::{App, AppSettings, Chart, FilesTab, Meter, chart};

/// How often changed settings are stored: a pinch zoom must not write on
/// every frame.
const INTERVAL: Duration = Duration::from_secs(2);

/// Show `preferences` in the UI. The chart takes its own part in
/// [`chart::install`].
pub fn apply(app: &App, preferences: &Preferences) {
    let settings = app.global::<AppSettings>();
    settings.set_theme_index(match preferences.theme {
        AppearanceTheme::System => 0,
        AppearanceTheme::Light => 1,
        AppearanceTheme::Dark => 2,
    });
    settings.set_pd_hide_good_crc(preferences.pd_hide_good_crc);
    settings.set_pd_trace_enabled(preferences.pd_trace_enabled);
    settings.set_identify_in_captures(preferences.identify_in_captures);
    app.global::<Meter>()
        .set_rate_index(rate_index(preferences.sample_rate) as i32);
    if let Some(seconds) = preferences.time_window_seconds {
        app.global::<Chart>().set_time_window(seconds as f32);
    }
    app.global::<FilesTab>()
        .set_recording_format_index(record_index(preferences));
}

fn record_index(preferences: &Preferences) -> i32 {
    let record_as = if preferences.record_captures {
        RecordAs::Capture
    } else {
        RecordAs::Table(preferences.recording_format)
    };
    RecordAs::ALL.iter().position(|&r| r == record_as).unwrap_or(0) as i32
}

/// The UI's settings as preferences, keeping the fields it has no control
/// for from `saved`.
pub fn current(app: &App, chart: &chart::Shared, saved: &Preferences) -> Preferences {
    let mut preferences = saved.clone();
    let settings = app.global::<AppSettings>();
    preferences.theme = match settings.get_theme_index() {
        1 => AppearanceTheme::Light,
        2 => AppearanceTheme::Dark,
        _ => AppearanceTheme::System,
    };
    // The rate shown while a capture plays is the capture's.
    let meter = app.global::<Meter>();
    if meter.get_replay().is_empty()
        && let Some(&rate) = SampleRate::ALL.get(meter.get_rate_index().max(0) as usize)
    {
        preferences.sample_rate = rate;
    }
    preferences.time_window_seconds = Some(f64::from(app.global::<Chart>().get_time_window()));
    preferences.chart_series = chart.borrow().shown_series();
    (preferences.y_scale, preferences.y_ranges) = chart.borrow().y_scale();
    match RecordAs::at(app.global::<FilesTab>().get_recording_format_index()) {
        RecordAs::Capture => preferences.record_captures = true,
        RecordAs::Table(format) => {
            preferences.record_captures = false;
            preferences.recording_format = format;
        }
    }
    preferences.pd_hide_good_crc = settings.get_pd_hide_good_crc();
    preferences.pd_trace_enabled = settings.get_pd_trace_enabled();
    preferences.identify_in_captures = settings.get_identify_in_captures();
    // Percent in the UI; the web app leaves it at 100, as the browser zooms.
    preferences.ui_scale = settings.get_ui_scale() / 100.;
    preferences
}

/// Keeps the preferences stored: checks the UI every two seconds and hands
/// them to `store` when they changed. Keep it alive as long as the app runs;
/// [`Keeper::store_now`] stores them once more, as at exit.
pub struct Keeper {
    _timer: slint::Timer,
    check: Rc<dyn Fn()>,
}

impl Keeper {
    pub fn new(app: &App, chart: &chart::Shared, saved: Preferences, store: impl Fn(&Preferences) + 'static) -> Self {
        let saved = RefCell::new(saved);
        let weak = app.as_weak();
        let chart = chart.clone();
        let check: Rc<dyn Fn()> = Rc::new(move || {
            let Some(app) = weak.upgrade() else { return };
            let now = current(&app, &chart, &saved.borrow());
            if now != *saved.borrow() {
                store(&now);
                *saved.borrow_mut() = now;
            }
        });
        let timer = slint::Timer::default();
        {
            let check = check.clone();
            timer.start(slint::TimerMode::Repeated, INTERVAL, move || check());
        }
        Self { _timer: timer, check }
    }

    pub fn store_now(&self) {
        (self.check)();
    }
}
