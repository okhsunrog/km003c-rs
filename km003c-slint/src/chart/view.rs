//! The chart's state: what is open and the span shown.

use super::*;
use crate::RangeStat;

#[derive(Default)]
pub struct State {
    /// The meter's data; absent in the browser.
    pub(super) live: Option<Rc<RefCell<Document>>>,
    pub(super) capture: Option<Rc<RefCell<Document>>>,
    pub(super) list: Option<Rc<PacketList>>,
    pub(super) view: TimeView,
    pub(super) size: [f32; 2],
    pub(super) marks: Vec<Group>,
    /// The numbers of the marks whose flags show, left to right.
    pub(super) flags: Vec<u64>,
    /// The mark the dialog is about.
    pub(super) editing: Option<Editing>,
    /// Passes changes to a running recording's marks on to it.
    pub(super) edit_live: Option<EditLive>,
    pub(super) selected: Option<Row>,
    pub(super) group: Option<[f64; 2]>,
    // Pointer position, device time and last input of a continuous wheel gesture.
    pub(super) focus: Option<ZoomFocus>,
    pub(super) shown: [bool; N],
    /// A range of the shown data, in seconds.
    pub(super) selection: Option<[f64; 2]>,
    /// The samples of the selection whose statistics are shown.
    pub(super) summed: Option<RangeKey>,
    /// Saves files, as the platform does.
    pub(super) save: Option<saving::Saver>,
    /// Talks to the sharing service, as the platform does.
    pub(super) sharer: Option<Rc<dyn Sharer>>,
    /// The file being shared and its name, between asking and uploading.
    pub(super) pending_share: Option<(Vec<u8>, String)>,
    /// The terms version the service showed for it.
    pub(super) share_terms: Option<String>,
    /// Counts share requests and closings of the dialog: a reply from the
    /// service applies only to the request still shown.
    pub(super) share_ticket: u64,
    pub(super) models: Models,
    /// How the value axes follow the data.
    pub(super) y_scale: PlotScaleMode,
    /// The axes' ranges in [`PlotScaleMode::Manual`], by unit.
    pub(super) y_ranges: BTreeMap<&'static str, [f32; 2]>,
    /// Where the pointer is over the plot; the values there are shown.
    pub(super) cursor: Option<Pointer>,
}

/// What the pointer is over.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Pointer {
    /// The plot, at a fraction of its width.
    Plot(f32),
    /// A packet label, by its index among the marks, standing at a time in
    /// seconds: its guide is the cursor.
    Mark(usize, f64),
}

/// The models behind the chart's repeated elements. They are kept and
/// updated row by row: a new model would rebuild every element, and the
/// meter's data refreshes the chart many times a second, so a packet label
/// would lose the pointer's hover and a click between its press and release.
#[derive(Default)]
pub(super) struct Models {
    pub(super) marks: Rc<VecModel<PacketMark>>,
    pub(super) flags: Rc<VecModel<crate::Flag>>,
    pub(super) ticks: Rc<VecModel<Tick>>,
    pub(super) axes: Rc<VecModel<Axis>>,
    pub(super) cursor_values: Rc<VecModel<CursorValue>>,
    pub(super) selection_stats: Rc<VecModel<RangeStat>>,
}

/// Make `model` hold `rows`, changing only the rows that differ.
pub(super) fn update_rows<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    let kept = model.row_count().min(rows.len());
    for (index, row) in rows.iter().enumerate().take(kept) {
        if model.row_data(index).as_ref() != Some(row) {
            model.set_row_data(index, row.clone());
        }
    }
    while model.row_count() > rows.len() {
        model.remove(model.row_count() - 1);
    }
    for row in rows.into_iter().skip(kept) {
        model.push(row);
    }
}

impl State {
    pub(super) fn current(&self) -> Option<&Rc<RefCell<Document>>> {
        self.capture.as_ref().or(self.live.as_ref())
    }

    pub(super) fn showing_live(&self) -> bool {
        self.capture.is_none() && self.live.is_some()
    }

    pub(super) fn following(&self) -> bool {
        self.showing_live() && self.view.history.is_none()
    }

    pub(super) fn range(&self, doc: &Document, window: f64) -> [f64; 2] {
        let full = doc.full();
        match self.view.history {
            Some(range) => range,
            None if self.showing_live() => {
                // The newest sample, not the newest of anything: PD status
                // keeps arriving while the measurements are paused, and the
                // chart must hold still then.
                let last = doc.newest_sample().or(full.map(|f| f[1])).unwrap_or(0.);
                [last - window, last]
            }
            None => full.map_or([0., 1.], |[a, b]| [a, b.max(a + 0.002)]),
        }
    }

    /// The value axes for the data between the times of `range`, as the
    /// scale mode places them.
    pub(super) fn scales(&self, doc: &Document, range: [f64; 2]) -> Vec<AxisScale> {
        match self.y_scale {
            PlotScaleMode::Stable => axes(self.shown, &doc.extents, false),
            PlotScaleMode::Fit => axes(self.shown, &doc.extents_in(range), true),
            PlotScaleMode::Manual => {
                let mut axes = axes(self.shown, &doc.extents, false);
                for axis in &mut axes {
                    if let Some(&range) = self.y_ranges.get(axis.unit) {
                        axis.range = range;
                    }
                }
                axes
            }
        }
    }

    /// Show a document from the start: its whole capture, or the newest data
    /// of the meter.
    pub(super) fn show(&mut self, app: &App, doc: Option<Rc<RefCell<Document>>>) {
        self.view = TimeView::default();
        self.selected = None;
        self.group = None;
        self.focus = None;
        self.selection = None;
        self.marks.clear();
        let ui = app.global::<Chart>();
        if self.editing.take_if(|editing| !editing.live).is_some() {
            ui.set_mark_open(false);
        }
        ui.set_can_mark(doc.as_ref().is_some_and(|doc| doc.borrow().markable()));
        ui.set_placing(false);
        ui.set_selected_row(-1);
        ui.set_grouped(false);
        ui.set_waveform(Default::default());
        self.list = doc.map(|doc| Rc::new(PacketList::new(doc)));
        ui.set_packets(self.list.clone().map(ModelRc::from).unwrap_or_default());
        self.refresh(app);
    }

    pub(super) fn refresh(&mut self, app: &App) {
        let ui = app.global::<Chart>();
        ui.set_live(self.showing_live());
        ui.set_following(self.following());
        let Some(doc) = self.current().cloned() else {
            update_rows(&self.models.marks, Vec::new());
            update_rows(&self.models.flags, Vec::new());
            return;
        };
        let doc = doc.borrow();
        let range = self.range(&doc, f64::from(ui.get_time_window()));
        let span = range[1] - range[0];
        let (left, right, text) = match self.selection {
            Some([a, b]) => (
                ((a - range[0]) / span) as f32,
                ((b - range[0]) / span) as f32,
                format!("{a:.3}–{b:.3} s · {:.3} s selected", b - a),
            ),
            None => (-1., -1., String::new()),
        };
        ui.set_selection_left(left);
        ui.set_selection_right(right);
        ui.set_selection_text(text.into());
        self.show_range_stats(&doc);
        let ticks: Vec<Tick> = time_ticks(range, self.size[0])
            .into_iter()
            .map(|(time, label)| Tick {
                position: ((time - range[0]) / span) as f32,
                label: label.into(),
            })
            .collect();
        update_rows(&self.models.ticks, ticks);

        let scales: Vec<AxisScale> = self
            .scales(&doc, range)
            .into_iter()
            .filter(|axis| !axis.series.is_empty())
            .collect();
        // An axis whose labels did not change keeps its row: models compare
        // by identity, so a new one would rebuild the labels on every
        // refresh, many times a second while live.
        let axes: Vec<Axis> = scales
            .iter()
            .enumerate()
            .map(|(index, axis)| {
                let labels = axis_labels(axis.unit, axis.range);
                let series = axis.series[0] as i32;
                match self.models.axes.row_data(index) {
                    Some(row) if row.series == series && row.labels.iter().eq(labels.iter().cloned()) => row,
                    _ => Axis {
                        labels: ModelRc::new(VecModel::from(labels)),
                        series,
                    },
                }
            })
            .collect();
        update_rows(&self.models.axes, axes);
        self.show_cursor(app, &doc, range, &scales);

        let [width, height] = self.size;
        let timeline = &doc.timeline;
        let tracks = doc.tracks();
        let selected_time = self
            .selected
            .and_then(|row| doc.row_time(row))
            .map(|ms| timeline.seconds(ms));
        ui.set_selected_x(selected_time.map_or(-1., |t| ((t - range[0]) / span) as f32));
        let selected_index = match self.selected {
            Some(Row::Pd(n)) => timeline.pd_index(n),
            _ => None,
        };
        // The exchange of the selected packet, if it belongs to one.
        let selected_exchange = selected_index
            .and_then(|i| tracks.links.link(i))
            .filter(|link| link.place != LinkPlace::Through)
            .map(|link| link.exchange);
        ui.set_selected_exchange(selected_exchange.map_or(-1, |e| e as i32));
        let in_selected_exchange = |group: &Group| {
            selected_exchange.is_some_and(|exchange| {
                group.items.iter().any(|item| {
                    tracks
                        .links
                        .link(item.first)
                        .is_some_and(|link| link.exchange == exchange && link.place != LinkPlace::Through)
                })
            })
        };
        ui.set_selected_row(
            self.selected
                .and_then(|row| self.list.as_ref()?.position(row))
                .map_or(-1, |p| p as i32),
        );

        let x = |time| (((time - range[0]) / span) as f32 * width).clamp(0., width);
        let mut marks = Vec::new();
        self.marks.clear();
        // Each row occupies 22 logical pixels. Reserve at least half the plot for the curves.
        let row_count = ((height / 44.) as usize).clamp(2, 6);
        for (row_index, row) in tracks
            .stairs
            .rows(timeline, range, width, row_count)
            .into_iter()
            .enumerate()
        {
            let mut row = row.into_iter().peekable();
            while let Some(group) = row.next() {
                // Keep the final instant visible in the plot's last pixel column.
                let left = x(group.anchor_time).min((width - 1.).max(0.));
                let right = row.peek().map_or(width, |next| x(next.anchor_time));
                marks.push(PacketMark {
                    caption: group.caption.as_str().into(),
                    row: row_index as i32,
                    left,
                    right,
                    last_x: x(group.span[1]),
                    selected: selected_index.is_some_and(|i| group.items.iter().any(|item| item.first == i)),
                    linked: in_selected_exchange(&group),
                    origin: PacketOrigin::of_group(timeline, &group),
                });
                self.marks.push(group);
            }
        }
        update_rows(&self.models.marks, marks);
        self.show_flags(&doc, range);
        app.window().request_redraw();
    }

    /// Show what the selected range sums up to, if its samples changed.
    fn show_range_stats(&mut self, doc: &Document) {
        let samples = self.selection.map(|range| doc.samples_between(range));
        let summed = samples.as_ref().map(|samples| doc.range_key(samples));
        if summed == self.summed {
            return;
        }
        self.summed = summed;
        let stats = samples.and_then(|samples| doc.stats(samples));
        update_rows(
            &self.models.selection_stats,
            stats.as_ref().map(range_stats).unwrap_or_default(),
        );
    }

    pub(super) fn select(&mut self, app: &App, row: Row, reveal_in_list: bool) {
        let Some(doc) = self.current().cloned() else { return };
        let doc = doc.borrow();
        let Some(time) = doc.row_time(row).map(|ms| doc.timeline.seconds(ms)) else {
            return;
        };
        let ui = app.global::<Chart>();
        let [left, right] = self.range(&doc, f64::from(ui.get_time_window()));
        if !(left..=right).contains(&time) {
            let half = (right - left) / 2.;
            self.view.history = Some([time - half, time + half]);
            self.focus = None;
        }
        self.selected = Some(row);
        if reveal_in_list {
            ui.set_panel_open(true);
            if let Some(position) = self.list.as_ref().and_then(|list| list.position(row)) {
                ui.set_selected_row(position as i32);
            }
            ui.set_reveal_request(ui.get_reveal_request().wrapping_add(1));
        }
    }

    pub(super) fn pick(&mut self, app: &App, index: usize) {
        let (Some(group), Some(list), Some(doc)) = (self.marks.get(index), self.list.clone(), self.current().cloned())
        else {
            return;
        };
        let grouped = group.items.len() > 1;
        let span = group.span;
        let doc = doc.borrow();
        let t = &doc.timeline;
        let number = |i: usize| t.first_pd_number() + i as u64;
        let selected = group
            .items
            .iter()
            .map(|item| item.first)
            .find(|&i| t.seconds(t.pd_entries()[i].time_ms) == group.anchor_time)
            .unwrap_or(group.items[0].first);
        list.set_group(grouped.then(|| group.items.iter().map(|item| Row::Pd(number(item.first))).collect()));
        let selected = Row::Pd(number(selected));
        self.group = grouped.then_some(span);
        drop(doc);
        app.global::<Chart>().set_grouped(grouped);
        self.select(app, selected, true);
    }

    pub(super) fn all_packets(&mut self, app: &App) {
        let Some(list) = &self.list else { return };
        list.set_group(None);
        self.group = None;
        app.global::<Chart>().set_grouped(false);
        if let Some(row) = self.selected {
            self.select(app, row, true);
        }
    }

    pub(super) fn zoom(&mut self, app: &App, fraction: f32, y: f32, index: i32, factor: f32) {
        static ORIGIN: std::sync::OnceLock<km003c_lib::runtime::Instant> = std::sync::OnceLock::new();
        let Some(doc) = self.current().cloned() else { return };
        let doc = doc.borrow();
        let ui = app.global::<Chart>();
        let window = f64::from(ui.get_time_window());
        if self.following() {
            // Keep following: the newest data stays at the right edge.
            ui.set_time_window((window / f64::from(factor)).clamp(0.002, MAX_WINDOW) as f32);
            return;
        }
        let range = self.range(&doc, window);
        let span = range[1] - range[0];
        let pos = fraction * self.size[0];
        let now = ORIGIN
            .get_or_init(km003c_lib::runtime::Instant::now)
            .elapsed()
            .as_secs_f64();
        let time = ZoomFocus::anchor(&mut self.focus, [pos, y], now, || {
            usize::try_from(index)
                .ok()
                .and_then(|i| self.marks.get(i))
                .map_or(range[0] + f64::from(fraction) * span, |mark| mark.anchor_time)
        });
        let full = doc.full().unwrap_or([0., 1.]);
        self.view.zoom(
            range,
            ((time - range[0]) / span).clamp(0., 1.),
            f64::from(factor),
            ((full[1] - full[0]).max(1.) * 2.).max(window),
        );
    }

    pub(super) fn pan(&mut self, app: &App, fraction: f32) {
        let Some(doc) = self.current().cloned() else { return };
        let doc = doc.borrow();
        let ui = app.global::<Chart>();
        let range = self.range(&doc, f64::from(ui.get_time_window()));
        let [first, last] = doc.full().unwrap_or([0., 1.]);
        self.view.pan(range, f64::from(fraction), first, last);
        self.focus = None;
        // Panning to the newest data follows the meter again.
        if self.showing_live()
            && let Some([left, right]) = self.view.history
            && fraction > 0.
            && right >= last
        {
            ui.set_time_window((right - left).clamp(0.002, MAX_WINDOW) as f32);
            self.view.live();
        }
    }

    pub(super) fn fit(&mut self) {
        self.focus = None;
        if self.showing_live() {
            self.view.history = self
                .current()
                .and_then(|doc| doc.borrow().full())
                .map(|[a, b]| [a, b.max(a + 0.002)]);
        } else {
            self.view.live();
        }
    }

    pub(super) fn entry_filter(app: &App) -> EntryFilter {
        EntryFilter {
            good_crc: !app.global::<AppSettings>().get_pd_hide_good_crc(),
            diagnostics: false,
        }
    }

    pub(super) fn set_shown(&mut self, app: &App, shown: [bool; N]) {
        self.shown = shown;
        app.global::<Chart>()
            .set_shown(ModelRc::new(VecModel::from(shown.to_vec())));
    }

    /// The time and the values under the cursor, each with its height on
    /// the plot.
    fn show_cursor(&self, app: &App, doc: &Document, range: [f64; 2], scales: &[AxisScale]) {
        let ui = app.global::<Chart>();
        let span = range[1] - range[0];
        let frame = self.cursor.and_then(|pointer| {
            let (x, time) = match pointer {
                Pointer::Plot(x) => (x, range[0] + f64::from(x) * span),
                Pointer::Mark(_, time) => (((time - range[0]) / span) as f32, time),
            };
            Some((x, time, doc.frame_near(time)?))
        });
        ui.set_cursor_on_mark(matches!(self.cursor, Some(Pointer::Mark(..))));
        let Some((x, time, frame)) = frame.filter(|(x, ..)| (0. ..=1.).contains(x)) else {
            ui.set_cursor_x(-1.);
            update_rows(&self.models.cursor_values, Vec::new());
            return;
        };
        let mut values = Vec::new();
        for axis in scales {
            let [lo, hi] = axis.range;
            for &i in &axis.series {
                let value = frame.values[i];
                if !value.is_finite() {
                    continue;
                }
                values.push(CursorValue {
                    text: format!("{} {value:.3} {}", SERIES_LABELS[i], axis.unit).into(),
                    series: i as i32,
                    y: if hi > lo { 1. - (value - lo) / (hi - lo) } else { -1. },
                });
            }
        }
        values.sort_by_key(|value| value.series);
        ui.set_cursor_x(x);
        ui.set_cursor_time(format!("{:.3} s", if frame.time.is_finite() { frame.time } else { time }).into());
        update_rows(&self.models.cursor_values, values);
    }

    /// The pointer moved over the plot at `x`, a fraction of its width, or
    /// left it (`None`). Leaving the plot for a packet label keeps the
    /// label's cursor, whichever of the two hears of it first.
    pub(super) fn hover_plot(&mut self, x: Option<f32>) {
        match x {
            Some(x) => self.cursor = Some(Pointer::Plot(x)),
            None if matches!(self.cursor, Some(Pointer::Plot(_))) => self.cursor = None,
            None => {}
        }
    }

    /// The pointer entered or left the `index`th packet label: while it is
    /// over one, the cursor stands at the label's time, on its guide.
    pub(super) fn hover_mark(&mut self, index: usize, inside: bool) {
        if inside {
            if let Some(group) = self.marks.get(index) {
                self.cursor = Some(Pointer::Mark(index, group.anchor_time));
            }
        } else if matches!(self.cursor, Some(Pointer::Mark(i, _)) if i == index) {
            self.cursor = None;
        }
    }

    /// Choose how the value axes follow the data. Manual starts from the
    /// ranges shown.
    pub(super) fn set_y_scale(&mut self, app: &App, mode: PlotScaleMode) {
        if mode == PlotScaleMode::Manual && self.y_scale != PlotScaleMode::Manual {
            self.freeze_y_ranges(app);
        }
        self.y_scale = mode;
        app.global::<Chart>().set_y_scale(y_scale_index(mode));
    }

    /// Keep the ranges shown as the manual ones.
    fn freeze_y_ranges(&mut self, app: &App) {
        let Some(doc) = self.current().cloned() else { return };
        let doc = doc.borrow();
        let range = self.range(&doc, f64::from(app.global::<Chart>().get_time_window()));
        for axis in self.scales(&doc, range) {
            self.y_ranges.insert(axis.unit, axis.range);
        }
    }

    /// The unit of the `index`th axis shown.
    fn axis_unit(&self, index: usize) -> Option<&'static str> {
        let doc = self.current()?.borrow();
        axes(self.shown, &doc.extents, false)
            .into_iter()
            .filter(|axis| !axis.series.is_empty())
            .nth(index)
            .map(|axis| axis.unit)
    }

    /// Zoom the `index`th axis by `factor` around the value at `y`, a
    /// fraction of the plot's height from its top; the axes turn manual.
    pub(super) fn zoom_axis(&mut self, app: &App, index: usize, y: f32, factor: f32) {
        let Some(unit) = self.axis_unit(index) else { return };
        self.set_y_scale(app, PlotScaleMode::Manual);
        if let Some(range) = self.y_ranges.get_mut(unit) {
            *range = zoom_range(*range, y, factor);
        }
    }

    /// Move the `index`th axis by `fraction` of its span, as dragging it
    /// down moves the lines down; the axes turn manual.
    pub(super) fn pan_axis(&mut self, app: &App, index: usize, fraction: f32) {
        let Some(unit) = self.axis_unit(index) else { return };
        self.set_y_scale(app, PlotScaleMode::Manual);
        if let Some(range) = self.y_ranges.get_mut(unit) {
            *range = pan_range(*range, fraction);
        }
    }

    /// The scale mode and the manual ranges, for the preferences.
    pub fn y_scale(&self) -> (PlotScaleMode, BTreeMap<String, [f64; 2]>) {
        let ranges = self
            .y_ranges
            .iter()
            .map(|(unit, [lo, hi])| ((*unit).to_owned(), [f64::from(*lo), f64::from(*hi)]))
            .collect();
        (self.y_scale, ranges)
    }

    /// The series shown, for the preferences.
    pub fn shown_series(&self) -> Vec<Metric> {
        SERIES
            .iter()
            .zip(self.shown)
            .filter(|(_, shown)| *shown)
            .map(|(metric, _)| *metric)
            .collect()
    }
}

pub(super) const fn y_scale_index(mode: PlotScaleMode) -> i32 {
    match mode {
        PlotScaleMode::Stable => 0,
        PlotScaleMode::Fit => 1,
        PlotScaleMode::Manual => 2,
    }
}

pub(super) const fn y_scale_at(index: i32) -> PlotScaleMode {
    match index {
        1 => PlotScaleMode::Fit,
        2 => PlotScaleMode::Manual,
        _ => PlotScaleMode::Stable,
    }
}

/// `range` zoomed by `factor` around the value at `y`, a fraction of the
/// axis from its top; unchanged where it would become absurdly small or large.
pub(super) fn zoom_range([lo, hi]: [f32; 2], y: f32, factor: f32) -> [f32; 2] {
    let value = hi - y.clamp(0., 1.) * (hi - lo);
    let factor = factor.clamp(0.2, 5.);
    let zoomed = [value - (value - lo) * factor, value + (hi - value) * factor];
    if (1e-6..1e6).contains(&(zoomed[1] - zoomed[0])) {
        zoomed
    } else {
        [lo, hi]
    }
}

/// `range` moved by `fraction` of its span.
pub(super) fn pan_range([lo, hi]: [f32; 2], fraction: f32) -> [f32; 2] {
    let shift = fraction * (hi - lo);
    [lo + shift, hi + shift]
}
