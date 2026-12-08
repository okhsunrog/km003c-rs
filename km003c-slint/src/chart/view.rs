//! The chart's state: what is open and the span shown.

use super::*;

#[derive(Default)]
pub struct State {
    /// The meter's data; absent in the browser.
    pub(super) live: Option<Rc<RefCell<Document>>>,
    pub(super) capture: Option<Rc<RefCell<Document>>>,
    pub(super) list: Option<Rc<PacketList>>,
    pub(super) view: TimeView,
    pub(super) size: [f32; 2],
    pub(super) marks: Vec<Group>,
    pub(super) selected: Option<Row>,
    pub(super) group: Option<[f64; 2]>,
    // Pointer position, device time and last input of a continuous wheel gesture.
    pub(super) focus: Option<ZoomFocus>,
    pub(super) shown: [bool; N],
    /// A range of the shown data, in seconds.
    pub(super) selection: Option<[f64; 2]>,
    /// Saves a part of the shown data, as the platform does: a file dialog,
    /// the recordings folder or a browser download.
    pub(super) save: Option<Saver>,
    /// Talks to the sharing service, as the platform does.
    pub(super) sharer: Option<Rc<dyn Sharer>>,
    /// The file being shared and its name, between asking and uploading.
    pub(super) pending_share: Option<(Vec<u8>, String)>,
    /// The terms version the service showed for it.
    pub(super) share_terms: Option<String>,
    pub(super) models: Models,
}

/// The models behind the chart's repeated elements. They are kept and
/// updated row by row: a new model would rebuild every element, and the
/// meter's data refreshes the chart many times a second, so a packet label
/// would lose the pointer's hover and a click between its press and release.
#[derive(Default)]
pub(super) struct Models {
    pub(super) marks: Rc<VecModel<PacketMark>>,
    pub(super) ticks: Rc<VecModel<Tick>>,
    pub(super) axes: Rc<VecModel<Axis>>,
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
        let ticks: Vec<Tick> = time_ticks(range, self.size[0])
            .into_iter()
            .map(|(time, label)| Tick {
                position: ((time - range[0]) / span) as f32,
                label: label.into(),
            })
            .collect();
        update_rows(&self.models.ticks, ticks);

        let axes: Vec<Axis> = doc
            .axes(self.shown)
            .into_iter()
            .filter(|axis| !axis.series.is_empty())
            .map(|axis| Axis {
                labels: ModelRc::new(VecModel::from(axis_labels(axis.unit, axis.range))),
                series: axis.series[0] as i32,
            })
            .collect();
        update_rows(&self.models.axes, axes);

        let [width, height] = self.size;
        let timeline = &doc.timeline;
        let selected_time = self
            .selected
            .and_then(|row| doc.row_time(row))
            .map(|ms| timeline.seconds(ms));
        ui.set_cursor(selected_time.map_or(-1., |t| ((t - range[0]) / span) as f32));
        let selected_index = match self.selected {
            Some(Row::Pd(n)) => timeline.pd_index(n),
            _ => None,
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
        for (row_index, row) in doc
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
                    origin: PacketOrigin::of_group(timeline, &group),
                });
                self.marks.push(group);
            }
        }
        update_rows(&self.models.marks, marks);
        app.window().request_redraw();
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

    /// The series shown, for the preferences. The browser keeps none yet.
    #[cfg_attr(target_arch = "wasm32", allow(dead_code))]
    pub fn shown_series(&self) -> Vec<Metric> {
        SERIES
            .iter()
            .zip(self.shown)
            .filter(|(_, shown)| *shown)
            .map(|(metric, _)| *metric)
            .collect()
    }
}
