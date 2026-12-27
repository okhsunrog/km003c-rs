//! The chart screen. The meter's data and an opened capture are the same kind
//! of [`Document`]: a [`Timeline`], its series reduced for zooming out, its
//! PD packets listed and its marks. The view follows the newest data of the meter and shows
//! a whole capture.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::ops::Range;
use std::rc::{Rc, Weak};
use std::sync::Arc;

use km003c_lib::bytes::Bytes;
use km003c_lib::capture::{Capture, CaptureMetadata};
use km003c_lib::pd_log::format_hex;
use km003c_lib::pd_tracks::{
    EntryFilter, Group, Lane, LinkPlace, PacketStairs, PdLinks, direction, entry_text, heading, sender, short_label,
    trace_text,
};
use km003c_lib::preferences::PlotScaleMode;
use km003c_lib::summary::Stats;
use km003c_lib::time_view::{TimeView, ZoomFocus};
use km003c_lib::{MeasurementSample, Metric, OfflineLogView, PdLogEntry, SampleRate, Sop, TableMetadata, Timeline};
use slint::{ComponentHandle, Model, ModelNotify, ModelRc, ModelTracker, SharedString, VecModel};
use slint_realtime_plot::{PlotBuffer, PlotConfig, PlotRenderer, PlotView};

use crate::{App, AppSettings, Axis, CAPACITY, Chart, CursorValue, DataColors, Packet, PacketMark, PacketOrigin, Tick};

mod axes;
mod document;
mod flags;
mod levels;
#[cfg(not(target_arch = "wasm32"))]
mod opening;
mod packets;
mod range;
mod render;
mod saving;
mod sharing;
mod view;

use axes::*;
use document::*;
use flags::*;
pub use flags::{Keep, live_mark, set_edit_live};
use levels::*;
#[cfg(not(target_arch = "wasm32"))]
pub use opening::*;
use packets::*;
use range::*;
pub use saving::{TABLE_FORMATS, set_saver};
pub use sharing::*;
pub use view::*;

/// The series the chart can show, in the order of its chips.
pub const SERIES: [Metric; 7] = [
    Metric::Voltage,
    Metric::Current,
    Metric::Power,
    Metric::Cc1,
    Metric::Cc2,
    Metric::DPlus,
    Metric::DMinus,
];
const N: usize = SERIES.len();

/// The series' names on the chart, as on their chips.
const SERIES_LABELS: [&str; N] = ["VBUS", "|IBUS|", "Power", "CC1", "CC2", "D+", "D−"];

/// The meter's data shown at most: the newest samples, with room left in the
/// GPU buffer for the gaps between them.
pub const LIVE_SAMPLES: usize = CAPACITY - CAPACITY / 8;

/// The longest span the view follows the meter with, in seconds.
const MAX_WINDOW: f64 = km003c_lib::Preferences::MAX_TIME_WINDOW_SECONDS;

/// How far the meter's responses kept in memory may reach before its oldest
/// sample, so trimming them runs now and then rather than on every response.
const LIVE_CAPTURE_SLACK_MS: u64 = 10_000;

pub type Shared = Rc<RefCell<State>>;

/// Show a capture that was opened; `keep` puts marks added to it back where
/// it came from.
fn open_capture(app: &App, state: &Shared, name: &str, mut doc: Document, truncated: bool, keep: Option<Keep>) {
    let ui = app.global::<Chart>();
    ui.set_panel_open(false);
    ui.set_status(if truncated {
        "This recording was cut short: up to its last ten seconds may be missing".into()
    } else {
        "".into()
    });
    ui.set_name(name.into());
    // One without its end may still be written to, and replacing it would
    // lose the rest.
    doc.keep = keep.filter(|_| !truncated);
    let doc = Rc::new(RefCell::new(doc));
    let mut s = state.borrow_mut();
    s.capture = Some(doc.clone());
    s.show(app, Some(doc));
}

/// Show a recording stored on the meter.
pub fn open_stored(app: &App, state: &Shared, name: &str, view: OfflineLogView, meter: TableMetadata) {
    open_capture(app, state, name, Document::stored(view, meter), false, None);
}

#[cfg(target_arch = "wasm32")]
pub fn load(app: &App, state: &Shared, name: &str, bytes: &[u8], keep: Option<Keep>) -> Result<(), String> {
    let (doc, truncated) = Document::decode(bytes, State::entry_filter(app))?;
    open_capture(app, state, name, doc, truncated, keep);
    Ok(())
}

/// Keep a response of the meter for saving a part of its data.
pub fn keep_live_frame(state: &Shared, frame: &Bytes, rate: SampleRate) {
    if let Some(doc) = &state.borrow().live {
        doc.borrow_mut().keep_frame(frame, rate);
    }
}

/// Set who the meter's data comes from, for the parts saved from it.
pub fn set_live_metadata(state: &Shared, metadata: CaptureMetadata) {
    if let Some(doc) = &state.borrow().live {
        doc.borrow_mut().set_metadata(metadata);
    }
}

/// Add data to the meter's document: `feed` pushes it into the timeline.
/// The packet list follows at once; the view, its axes and markers, at most
/// once a frame, as the meter sends data far more often than that.
pub fn feed_live(app: &App, state: &Shared, feed: impl FnOnce(&mut Timeline)) {
    let s = state.borrow_mut();
    let Some(doc) = s.live.clone() else { return };
    feed(doc.borrow_mut().timeline_mut());
    let changes = doc.borrow_mut().sync();
    if s.showing_live() {
        if let Some(list) = &s.list {
            list.apply(changes);
        }
        drop(s);
        refresh_soon(app, state);
    }
}

/// How long a live refresh waits for more data: about a frame.
const LIVE_REFRESH: std::time::Duration = std::time::Duration::from_millis(16);

thread_local! {
    static REFRESH_PENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Refresh the view once, a frame from now, however much data comes until
/// then.
fn refresh_soon(app: &App, state: &Shared) {
    if REFRESH_PENDING.replace(true) {
        return;
    }
    let weak = app.as_weak();
    let state = state.clone();
    slint::Timer::single_shot(LIVE_REFRESH, move || {
        REFRESH_PENDING.set(false);
        if let Some(app) = weak.upgrade() {
            let mut s = state.borrow_mut();
            if s.showing_live() {
                s.refresh(&app);
            }
        }
    });
}

/// Read the meter's document, as for its PD status.
pub fn with_live<R>(state: &Shared, read: impl FnOnce(&Timeline) -> R) -> Option<R> {
    let s = state.borrow();
    let doc = s.live.as_ref()?.borrow();
    Some(read(&doc.timeline))
}

/// Set up the chart screen; `live` holds the meter's data, if there is a
/// meter. The series shown and the axes' scale come from `preferences`.
pub fn install(app: &App, live: Option<Timeline>, preferences: &km003c_lib::Preferences) -> Shared {
    let shown = &preferences.chart_series;
    let state = Shared::default();
    {
        let mut s = state.borrow_mut();
        let filter = State::entry_filter(app);
        s.live = live.map(|timeline| Rc::new(RefCell::new(Document::new(timeline, filter))));
        // Earlier versions saved the signed current and power.
        let saved = |metric: Metric| match metric {
            Metric::SignedCurrent => Metric::Current,
            Metric::SignedPower => Metric::Power,
            other => other,
        };
        s.set_shown(app, SERIES.map(|metric| shown.iter().any(|&m| saved(m) == metric)));
        let ui = app.global::<Chart>();
        ui.set_marks(ModelRc::from(s.models.marks.clone()));
        ui.set_ticks(ModelRc::from(s.models.ticks.clone()));
        ui.set_axes(ModelRc::from(s.models.axes.clone()));
        ui.set_cursor_values(ModelRc::from(s.models.cursor_values.clone()));
        ui.set_selection_stats(ModelRc::from(s.models.selection_stats.clone()));
        for (unit, [lo, hi]) in &preferences.y_ranges {
            let unit = SERIES.iter().map(|metric| metric.unit()).find(|u| u == unit);
            if let Some(unit) = unit
                && lo.is_finite()
                && hi.is_finite()
                && lo < hi
            {
                s.y_ranges.insert(unit, [*lo as f32, *hi as f32]);
            }
        }
        s.y_scale = preferences.y_scale;
        ui.set_y_scale(y_scale_index(s.y_scale));
        let doc = s.live.clone();
        s.show(app, doc);
    }
    let ui = app.global::<Chart>();
    macro_rules! action {
        ($callback:ident, |$s:ident, $a:ident $(, $arg:ident)*| $body:block) => {{
            let state = state.clone();
            let weak = app.as_weak();
            ui.$callback(move |$($arg),*| {
                if let Some($a) = weak.upgrade() {
                    let mut $s = state.borrow_mut();
                    $body
                    $s.refresh(&$a);
                }
            });
        }};
    }
    action!(on_zoom, |s, app, x, y, mark, factor| {
        s.zoom(&app, x, y, mark, factor);
    });
    action!(on_pan, |s, app, fraction| {
        s.pan(&app, fraction);
    });
    action!(on_resize, |s, app, w, h| {
        if s.size == [w, h] {
            return;
        }
        s.size = [w.max(1.), h.max(1.)];
    });
    action!(on_pick, |s, app, i| {
        s.pick(&app, i as usize);
    });
    action!(on_clear_selection, |s, app| {
        s.selected = None;
    });
    action!(on_inspect, |s, app, position| {
        if let Some(row) = s.list.as_ref().and_then(|list| list.row(position as usize)) {
            s.select(&app, row, false);
        }
    });
    action!(on_toggle_detail, |s, app, position| {
        if let Some(list) = s.list.clone()
            && let Some(row) = list.row(position as usize)
        {
            let opening = list.toggle_detail(row);
            s.select(&app, row, opening);
        }
    });
    action!(on_all_packets, |s, app| {
        s.all_packets(&app);
    });
    action!(on_fit, |s, app| {
        s.fit();
    });
    action!(on_follow, |s, app| {
        s.view.live();
        s.focus = None;
    });
    action!(on_fit_group, |s, app| {
        if let Some([a, b]) = s.group {
            let margin = ((b - a) * 0.2).max(0.002);
            s.view.history = Some([a - margin, b + margin]);
            s.focus = None;
            s.all_packets(&app);
        }
    });
    action!(on_toggle_series, |s, app, index| {
        let mut shown = s.shown;
        if let Some(flag) = shown.get_mut(index as usize) {
            *flag = !*flag;
        }
        s.set_shown(&app, shown);
    });
    {
        let state = state.clone();
        ui.on_packets_text(move |position| {
            let list = state.borrow().list.clone();
            list.map(|list| list.text(usize::try_from(position).ok()))
                .unwrap_or_default()
                .into()
        });
    }
    action!(on_hover, |s, app, x| {
        s.hover_plot((0. ..=1.).contains(&x).then_some(x));
    });
    action!(on_hover_mark, |s, app, index, inside| {
        s.hover_mark(index as usize, inside);
    });
    action!(on_y_scale_selected, |s, app, index| {
        s.set_y_scale(&app, y_scale_at(index));
    });
    action!(on_zoom_axis, |s, app, index, y, factor| {
        s.zoom_axis(&app, index as usize, y, factor);
    });
    action!(on_pan_axis, |s, app, index, fraction| {
        s.pan_axis(&app, index as usize, fraction);
    });
    action!(on_select_range, |s, app, from, to| {
        if let Some(doc) = s.current().cloned() {
            let range = s.range(&doc.borrow(), f64::from(app.global::<Chart>().get_time_window()));
            let at = |fraction: f32| range[0] + f64::from(fraction.clamp(0., 1.)) * (range[1] - range[0]);
            let (a, b) = (at(from.min(to)), at(from.max(to)));
            s.selection = (b - a > 0.0005).then_some([a, b]);
        }
    });
    action!(on_clear_range, |s, app| {
        s.selection = None;
    });
    action!(on_zoom_range, |s, app| {
        if let Some(range) = s.selection {
            s.view.history = Some(range);
            s.focus = None;
        }
    });
    action!(on_save_as, |s, app, selected| {
        saving::ask(&app, &s, selected);
    });
    action!(on_save_confirm, |s, app| {
        saving::confirm(&app, &s);
    });
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_share_range(move || {
            if let Some(app) = weak.upgrade() {
                share_shown(&app, &state, true);
            }
        });
    }
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_share_all(move || {
            if let Some(app) = weak.upgrade() {
                share_shown(&app, &state, false);
            }
        });
    }
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_share_confirm(move || {
            if let Some(app) = weak.upgrade() {
                upload_pending(&app, &state);
            }
        });
    }
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_share_close(move || {
            if let Some(app) = weak.upgrade() {
                let mut s = state.borrow_mut();
                s.pending_share = None;
                s.share_terms = None;
                s.share_ticket += 1;
                show_share_step(&app, ShareStep::Closed, "");
                app.global::<Chart>().set_share_link("".into());
                app.global::<Chart>().set_share_delete_code("".into());
            }
        });
    }
    {
        let state = state.clone();
        let weak = app.as_weak();
        ui.on_open_link(move |link| {
            if let Some(app) = weak.upgrade() {
                open_link(&app, &state, &link, None);
            }
        });
    }
    action!(on_close, |s, app| {
        s.capture = None;
        let ui = app.global::<Chart>();
        ui.set_name("".into());
        ui.set_status("".into());
        ui.set_panel_open(false);
        let doc = s.live.clone();
        s.show(&app, doc);
    });
    install_flags(app, &state);
    ui.set_size_request(ui.get_size_request().wrapping_add(1));
    state
}

/// Show GoodCRC or not, in every document.
pub fn set_entry_filter(app: &App, state: &Shared) {
    let mut s = state.borrow_mut();
    let filter = State::entry_filter(app);
    for doc in [&s.live, &s.capture].into_iter().flatten() {
        doc.borrow_mut().set_filter(filter);
    }
    let doc = s.current().cloned();
    s.show(app, doc);
}

/// Forget the meter's data.
pub fn clear_live(app: &App, state: &Shared) {
    let mut s = state.borrow_mut();
    let Some(doc) = s.live.clone() else { return };
    doc.borrow_mut().clear();
    if s.showing_live() {
        s.show(app, Some(doc));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/negotiation.km003c");

    fn fixture() -> Document {
        Document::decode(FIXTURE, EntryFilter::default()).unwrap().0
    }

    #[test]
    fn expanded_packets_keep_their_identity_between_group_and_full_list() {
        let list = PacketList::new(Rc::new(RefCell::new(fixture())));
        assert_eq!(list.row_count(), 7);
        let (first, last) = (list.row(1).unwrap(), list.row(6).unwrap());
        list.toggle_detail(first);
        list.toggle_detail(last);
        list.set_group(Some(vec![first, last]));
        let request = list.row_data(0).unwrap();
        assert!(request.detail.contains("RDO:") && request.detail.contains("Raw:") && request.detail.contains("VBUS"));
        assert!(!list.row_data(1).unwrap().detail.is_empty());
        list.toggle_detail(first);
        list.set_group(None);
        assert!(list.row_data(1).unwrap().detail.is_empty());
        assert!(!list.row_data(6).unwrap().detail.is_empty());
    }

    #[test]
    fn overview_keeps_channel_extrema_at_their_original_times_and_breaks_at_a_gap() {
        let mut frames: Vec<_> = (0..BLOCK)
            .map(|i| Frame {
                time: i as f64 * 0.012,
                values: [0.4; N],
            })
            .collect();
        frames[7].values[0] = 0.98;
        frames[18].values[1] = 0.02;
        frames[40] = Frame::gap(frames[40].time);
        frames[90].values[6] = -1.;
        let mut overview = Vec::new();
        reduce(&frames, |f| overview.push(f));
        assert_eq!(
            overview.iter().map(|f| f.time).collect::<Vec<_>>(),
            [0, 7, 18, 40, 90, 127].map(|i| frames[i].time)
        );
        assert!(overview[3].is_gap());
    }

    #[test]
    fn coarser_levels_reach_the_newest_frame_and_drop_trimmed_ones() {
        let mut levels = Levels::default();
        let count = BLOCK * BLOCK * 3 + 5;
        for i in 0..count {
            levels.push(Frame {
                time: i as f64,
                values: [(i % 7) as f32; N],
            });
        }
        assert!(levels.0.len() >= 3);
        for l in 0..levels.0.len() {
            let span = levels.span(l);
            assert_eq!(span.get(0).time, 0.);
            assert_eq!(span.get(span.len() - 1).time, (count - 1) as f64, "level {l}");
            let times: Vec<_> = span.frames(0..span.len()).map(|f| f.time).collect();
            assert!(times.windows(2).all(|w| w[0] < w[1]), "level {l} is in time order");
        }
        let (level, _, visible) = levels.pick([0., count as f64]).unwrap();
        assert_eq!(level, 0, "{count} frames fit the buffer");
        assert_eq!(visible, 0..count);
        levels.trim_before(1000.);
        assert_eq!(levels.span(0).get(0).time, 1000.);
        assert!(levels.span(1).get(0).time >= 1000.);
    }

    #[test]
    fn live_rows_arrive_in_time_order_and_follow_the_filter() {
        let capture = km003c_lib::capture::Capture::read(FIXTURE).unwrap();
        let events: Vec<_> = capture.pd_streams().flat_map(|stream| stream.unwrap().events).collect();
        let full = fixture();
        let mut live = Document::new(Timeline::live(Default::default()), EntryFilter::default());
        let (a, b) = events.split_at(events.len() / 2);
        let now = km003c_lib::runtime::Instant::now();
        live.timeline_mut().push_pd_events(a, now);
        let [Change::Added(0, early)] = live.sync()[..] else {
            panic!("the first rows are added at the start");
        };
        live.timeline_mut().push_pd_events(b, now);
        assert_eq!(live.sync(), [Change::Added(early, full.rows.len() - early)]);
        assert_eq!(live.rows, full.rows);

        let mut with_crc = fixture();
        with_crc.set_filter(EntryFilter {
            good_crc: true,
            diagnostics: false,
        });
        assert!(with_crc.rows.len() > full.rows.len());
        let row = full.rows[3].1;
        assert_eq!(
            with_crc.position(row),
            with_crc.rows.iter().position(|(_, r)| *r == row)
        );
    }

    #[test]
    fn a_selected_part_holds_only_its_range() {
        let doc = fixture();
        let whole = doc.capture.adc_sample_count();
        let first_packet = doc.timeline.seconds(doc.timeline.pd_entries()[1].time_ms);
        let part = doc.part([first_packet - 0.5, first_packet + 0.5]).unwrap();
        assert!(part.adc_sample_count() > 0 && part.adc_sample_count() < whole);
        assert!(!part.pd_packets.is_empty());
        assert!(
            part.metadata
                .note
                .as_deref()
                .is_some_and(|note| note.contains("of the original"))
        );
        // The part reads back as a capture of its own.
        let sink = std::io::Cursor::new(Vec::new());
        let mut writer = km003c_lib::capture::CaptureWriter::new(sink, &part.metadata, false).unwrap();
        writer.write_capture(&part).unwrap();
        let bytes = writer.finish().unwrap().into_inner();
        let (again, truncated) = Document::decode(&bytes, EntryFilter::default()).unwrap();
        assert!(!truncated);
        assert_eq!(again.capture.adc_sample_count(), part.adc_sample_count());
    }

    /// The meter's data kept for saving parts starts when its first sample
    /// came, not when the meter connected or its metadata last changed.
    #[tokio::test]
    async fn live_data_starts_with_its_first_sample() {
        use km003c_lib::session::ReplayOptions;
        use km003c_lib::{Session, SessionEvent};
        let (session, mut events) = Session::replay(
            km003c_lib::capture::Capture::read(FIXTURE).unwrap(),
            ReplayOptions {
                speed: 1000.0,
                looped: false,
            },
        );
        session.set_frame_forwarding(true).unwrap();
        let mut frames = Vec::new();
        while frames.len() < 20 {
            match events.recv().await.unwrap() {
                SessionEvent::Frame { frame, rate } => frames.push((frame, rate)),
                SessionEvent::Disconnected { .. } => panic!("the replay ended early"),
                _ => {}
            }
        }
        let connected = |started_unix_ms| {
            let mut metadata = CaptureMetadata::new("KM003C", "2.0.7", "2.1");
            metadata.started_unix_ms = started_unix_ms;
            metadata
        };
        let started = |doc: &Document| doc.capture.metadata.started_unix_ms;
        let mut doc = Document::new(Timeline::default(), EntryFilter::default());
        doc.set_metadata(connected(1));
        assert_eq!(started(&doc), 1, "nothing kept yet");
        for (frame, rate) in &frames[..10] {
            doc.keep_frame(frame, *rate);
        }
        let first = started(&doc);
        assert!(first > 1_700_000_000_000, "{first}");
        // As when the user chooses to include the serial number meanwhile.
        doc.set_metadata(connected(2));
        assert_eq!(started(&doc), first);
        // Cleared, the data starts over with the next sample.
        doc.clear();
        doc.capture.metadata.started_unix_ms = 3;
        for (frame, rate) in &frames[10..] {
            doc.keep_frame(frame, *rate);
        }
        assert!(started(&doc) >= first);
    }

    #[test]
    fn a_recording_stored_on_the_meter_starts_at_zero_without_cc_lines() {
        use km003c_lib::uom::si::electric_charge::microampere_hour;
        use km003c_lib::uom::si::energy::microwatt_hour;
        use km003c_lib::uom::si::f64::{ElectricCharge, Energy, Time};
        use km003c_lib::uom::si::time::{millisecond, second};
        use km003c_lib::{LogMetadata, OfflineLog};
        // Three samples read from a KM003C, ten seconds apart.
        let bytes: Vec<u8> = [
            "81494c0021f0e2ff56ebffffb998ffff",
            "bcaa89006e25f2ff2dd5f8fff7fdd6ff",
            "cf2a8900947dfeffa1a2f3ffe04da8ff",
        ]
        .into_iter()
        .flat_map(|sample| {
            (0..sample.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&sample[i..i + 2], 16).unwrap())
        })
        .collect();
        let metadata = LogMetadata {
            filename_raw: *b"A01.d\0\0\0\0\0\0\0\0\0\0\0",
            completion_marker: km003c_lib::offline::LOG_METADATA_FINISHED,
            sample_count: 3,
            interval: Time::new::<millisecond>(10_000.0),
            max_samples: 10_000,
            reserved_0x16: 0,
            recorded_duration: Time::new::<second>(20.0),
            final_charge: ElectricCharge::new::<microampere_hour>(-810_335.0),
            final_energy: Energy::new::<microwatt_hour>(-5_747_232.0),
            data_offset: 0,
            reserved_0x28: [0; 4],
            checksum: 0,
        };
        let view = OfflineLogView::new(OfflineLog::from_bytes(metadata, &bytes).unwrap());
        let counted = view.samples[2].charge_uah - view.samples[0].charge_uah;
        let doc = Document::stored(view, TableMetadata::new("KM003C", "2.0.7", ""));
        assert_eq!(doc.full(), Some([0., 20.]));
        assert!(doc.rows.is_empty());
        // Its statistics come from the meter's own counters.
        assert_eq!(doc.samples_between([5., 15.]), 1..2);
        let range = doc.samples_between([-1., 30.]);
        assert_eq!(range, 0..3);
        assert!(doc.range_key(&range) != doc.range_key(&(0..2)));
        let stats = doc.stats(range).unwrap();
        assert_eq!(stats.charge_uah, counted);
        let frames = &doc.levels.0[0].frames;
        assert_eq!(frames.len(), 3);
        assert!(frames[1].values[0] > 4. && frames[1].values[1] >= 0.);
        assert!(frames[1].values[3].is_nan(), "the meter stores no CC lines");
        let mut shown = [false; N];
        shown[0] = true;
        let volts = axes(shown, &doc.extents, false)
            .into_iter()
            .find(|a| a.unit == "V")
            .unwrap();
        assert!(volts.range[1] >= 5.);
    }

    #[test]
    fn time_ticks_sit_at_round_times() {
        let labels = |range, width| time_ticks(range, width).into_iter().map(|(_, l)| l).collect::<Vec<_>>();
        assert_eq!(
            labels([-13.46, 16.54], 900.),
            ["-10 s", "-5 s", "0 s", "5 s", "10 s", "15 s"]
        );
        assert_eq!(
            labels([0.012, 0.0182], 880.),
            [
                "0.012 s", "0.013 s", "0.014 s", "0.015 s", "0.016 s", "0.017 s", "0.018 s"
            ]
        );
        assert_eq!(labels([0., 1020.], 880.), ["0:00", "5:00", "10:00", "15:00"]);
        assert_eq!(labels([-7_300., 30.], 440.), ["-2:00:00", "-1:00:00", "0:00"]);
        assert!(
            time_ticks([7971.37, 8001.37], 880.)
                .iter()
                .all(|(t, _)| t.fract() == 0.)
        );
    }

    #[test]
    fn rows_update_in_place() {
        let model = VecModel::from(vec![1, 2, 3]);
        update_rows(&model, vec![1, 5, 3, 4]);
        assert_eq!(model.iter().collect::<Vec<_>>(), [1, 5, 3, 4]);
        update_rows(&model, vec![1, 5]);
        assert_eq!(model.iter().collect::<Vec<_>>(), [1, 5]);
        update_rows(&model, Vec::new());
        assert_eq!(model.row_count(), 0);
    }

    #[test]
    fn axes_share_a_unit_and_take_round_steps() {
        assert_eq!(axis_range([0.1, 9.2], 1.), [0., 10.]);
        assert_eq!(axis_range([-0.003, 0.004], 0.1), [0., 0.1]);
        assert_eq!(axis_range([-1.4, 1.9], 0.1), [-2., 2.]);
        assert_eq!(axis_range([0., 20.3], 1.), [0., 24.]);
        assert_eq!(axis_range([f32::INFINITY, f32::NEG_INFINITY], 1.), [0., 1.]);
        assert_eq!(
            axis_labels("V", [0., 10.]),
            ["10.0 V", "7.5 V", "5.0 V", "2.5 V", "0.0 V"].map(SharedString::from)
        );
        assert_eq!(axis_labels("A", [-0.004, 3.996])[4], SharedString::from("0 A"));
        assert_eq!(
            axis_labels("A", [-2., 2.]),
            ["2 A", "1 A", "0 A", "-1 A", "-2 A"].map(SharedString::from)
        );
        let doc = fixture();
        let mut shown = [false; N];
        shown[0] = true;
        shown[3] = true;
        let axes = axes(shown, &doc.extents, false);
        let volts = axes.iter().find(|a| a.unit == "V").unwrap();
        assert_eq!(volts.series, [0, 3]);
        assert!(axes.iter().filter(|a| a.unit != "V").all(|a| a.series.is_empty()));
    }

    #[test]
    fn a_fitted_axis_hugs_the_data_in_view() {
        assert_eq!(fit_range([19.95, 20.05]), [19.9, 20.1]);
        let [lo, hi] = fit_range([5., 5.]);
        assert!(lo < 5. && hi > 5. && hi - lo < 0.1);
        assert_eq!(fit_range([f32::INFINITY, f32::NEG_INFINITY]), [0., 1.]);
        assert_eq!(fit_range([0.1, 2.5])[0], 0.);
        let doc = fixture();
        let full = doc.full().unwrap();
        let extents = doc.extents_in(full);
        assert_eq!(extents[0], doc.extents[0]);
        let none = doc.extents_in([full[1] + 10., full[1] + 20.]);
        assert!(none[0][0] > none[0][1], "no samples there");
    }

    #[test]
    fn the_cursor_reads_the_nearest_sample() {
        let empty = Document::new(Timeline::default(), EntryFilter::default());
        assert!(empty.frame_near(1.).is_none(), "nothing held yet");
        assert_eq!(empty.extents_in([0., 1.])[0], [f32::INFINITY, f32::NEG_INFINITY]);
        let doc = fixture();
        let frames = &doc.levels.0[0].frames;
        let sample = frames.iter().find(|f| !f.is_gap()).unwrap();
        let near = doc.frame_near(sample.time + 1e-4).unwrap();
        assert_eq!(near.time, sample.time);
        assert_eq!(near.values[0], sample.values[0]);
    }

    #[test]
    fn an_axis_set_by_hand_zooms_around_the_pointer() {
        assert_eq!(zoom_range([0., 8.], 0.5, 0.5), [2., 6.]);
        assert_eq!(zoom_range([0., 8.], 0., 0.5), [4., 8.]);
        assert_eq!(zoom_range([0., 8.], 1., 2.), [0., 16.]);
        assert_eq!(zoom_range([0., 1e-6], 0.5, 0.5), [0., 1e-6]);
        assert_eq!(pan_range([0., 8.], 0.25), [2., 10.]);
    }
}
