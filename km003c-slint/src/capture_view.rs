//! Offline recording viewer. The file clock drives both the waveform and the packet overlay.

use km003c_lib::runtime::Instant;
use std::cell::RefCell;
use std::collections::HashSet;
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use km003c_lib::capture::Capture;
use km003c_lib::pd_log::format_hex;
use km003c_lib::pd_tracks::{EntryFilter, Group, Lane, PacketStairs, heading, sender, short_label};
use km003c_lib::time_view::{TimeView, ZoomFocus};
use km003c_lib::{Metric, PdLogEntry, Sop, Timeline};
use slint::{ComponentHandle, Model, ModelNotify, ModelRc, ModelTracker, VecModel};
use slint_realtime_plot::{PlotBuffer, PlotConfig, PlotRenderer, PlotView};

use crate::{App, CAPACITY, CapturePacket, CaptureView, PacketMark, PacketOrigin};

impl PacketOrigin {
    fn of(entry: &PdLogEntry) -> Self {
        if matches!(entry.sop, Some(Sop::SopPrime | Sop::SopDoublePrime)) {
            return Self::Cable;
        }
        match sender(entry) {
            Lane::Source => Self::Source,
            Lane::Sink => Self::Sink,
            _ => Self::Neutral,
        }
    }

    fn of_group(timeline: &Timeline, group: &Group) -> Self {
        let mut origins = group
            .items
            .iter()
            .map(|item| Self::of(&timeline.pd_entries()[item.first].value));
        let first = origins.next().unwrap_or(Self::Neutral);
        if origins.all(|origin| origin == first) {
            first
        } else {
            Self::Neutral
        }
    }
}

#[derive(Clone, Copy)]
struct Frame {
    time: f64,
    values: [f32; 2],
}

struct Document {
    stairs: PacketStairs,
    packet_indices: Arc<[usize]>,
    full: [f64; 2],
    maxima: [f32; 2],
    // Coarser levels let arbitrarily long captures fit the GPU buffer. Zooming
    // selects the finest level that fits, including the original timestamps.
    levels: Vec<Vec<Frame>>,
}

impl Document {
    fn decode(bytes: &[u8], filter: EntryFilter) -> Result<(Self, bool), String> {
        let capture = Capture::read(bytes).map_err(|e| e.to_string())?;
        let timeline = Timeline::from_capture(&capture).map_err(|e| e.to_string())?;
        let mut frames = Vec::with_capacity(timeline.samples().len());
        let mut maxima = [0.0_f32; 2];
        for sample in timeline.samples() {
            let time = timeline.seconds(sample.time_ms);
            if sample.value.missing_samples > 0 {
                frames.push(Frame {
                    time,
                    values: [f32::NAN; 2],
                });
            }
            let values = [
                Metric::Voltage.value(&sample.value) as f32,
                Metric::Current.value(&sample.value) as f32,
            ];
            for (peak, value) in maxima.iter_mut().zip(values) {
                *peak = peak.max(value);
            }
            frames.push(Frame { time, values });
        }
        for peak in &mut maxima {
            let target = (*peak * 1.035).max(0.01);
            let unit = 10_f32.powf(target.log10().floor());
            let step = [1., 1.25, 1.5, 2., 2.5, 3., 4., 5., 6., 8., 10.]
                .into_iter()
                .find(|m| m * unit >= target)
                .unwrap_or(10.);
            *peak = step * unit;
        }
        for frame in &mut frames {
            for (value, peak) in frame.values.iter_mut().zip(maxima) {
                *value /= peak;
            }
        }
        let mut levels = vec![frames];
        while levels.last().unwrap().len() > CAPACITY {
            levels.push(reduce(levels.last().unwrap()));
        }
        let full = timeline.time_range_ms().map_or([0.0, 1.0], |r| {
            let start = timeline.seconds(*r.start());
            [start, timeline.seconds(*r.end()).max(start + 0.002)]
        });
        Ok((
            Self {
                packet_indices: timeline
                    .pd_entries()
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| filter.keeps(&entry.value))
                    .map(|(i, _)| i)
                    .collect(),
                stairs: PacketStairs::new(timeline, filter),
                full,
                maxima,
                levels,
            },
            capture.truncated,
        ))
    }
}

// Retain the first/last sample and the extrema of both curves in time order.
// Preserve a gap between retained samples whenever the original segment was broken.
fn reduce(frames: &[Frame]) -> Vec<Frame> {
    let mut reduced = Vec::new();
    for block in frames.chunks(32) {
        let valid = |f: &Frame| f.values[0].is_finite();
        let Some(first) = block.iter().position(valid) else {
            reduced.push(block[0]);
            continue;
        };
        let mut indices = [first; 6];
        for (i, frame) in block.iter().enumerate().filter(|(_, f)| valid(f)) {
            indices[1] = i;
            for ch in 0..2 {
                let slot = 2 + 2 * ch;
                if frame.values[ch] < block[indices[slot]].values[ch] {
                    indices[slot] = i;
                }
                if frame.values[ch] > block[indices[slot + 1]].values[ch] {
                    indices[slot + 1] = i;
                }
            }
        }
        indices.sort_unstable();
        let mut next = 0;
        for index in indices {
            if index < next {
                continue;
            }
            if let Some(gap) = block[next..index].iter().find(|f| !valid(f)) {
                reduced.push(*gap);
            }
            reduced.push(block[index]);
            next = index + 1;
        }
        if next < block.len() {
            reduced.push(block[next]);
        }
    }
    reduced
}

// The virtualized list formats only requested rows. Expansion follows packet identity
// even when the panel closes or switches between a group and the complete recording.
struct PacketList {
    doc: Arc<Document>,
    indices: RefCell<Arc<[usize]>>,
    expanded: RefCell<HashSet<usize>>,
    notify: ModelNotify,
}

impl PacketList {
    fn new(doc: Document) -> Self {
        Self {
            indices: RefCell::new(doc.packet_indices.clone()),
            doc: Arc::new(doc),
            expanded: Default::default(),
            notify: Default::default(),
        }
    }

    fn set_indices(&self, indices: Arc<[usize]>) {
        if !Arc::ptr_eq(&self.indices.borrow(), &indices) {
            self.indices.replace(indices);
            self.notify.reset();
        }
    }

    fn toggle_detail(&self, index: usize) -> bool {
        let Ok(row) = self.indices.borrow().binary_search(&index) else {
            return false;
        };
        let mut expanded = self.expanded.borrow_mut();
        let opening = expanded.insert(index);
        if !opening {
            expanded.remove(&index);
        }
        drop(expanded);
        self.notify.row_changed(row);
        opening
    }
}

impl Model for PacketList {
    type Data = CapturePacket;
    fn row_count(&self) -> usize {
        self.indices.borrow().len()
    }
    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
    fn row_data(&self, row: usize) -> Option<Self::Data> {
        let index = *self.indices.borrow().get(row)?;
        let t = self.doc.stairs.timeline();
        let packet = &t.pd_entries()[index];
        let request = self.doc.stairs.unsupported_request(index);
        Some(CapturePacket {
            index: index as i32,
            origin: PacketOrigin::of(&packet.value),
            time: format!("{:.3} s", t.seconds(packet.time_ms)).into(),
            sop: packet.value.sop.map(|s| s.to_string()).unwrap_or_default().into(),
            label: match request {
                Some(i) => format!("{} · {}", packet.value.title, short_label(&t.pd_entries()[i].value)),
                None => short_label(&packet.value),
            }
            .into(),
            detail: if self.expanded.borrow().contains(&index) {
                packet_detail(t, index, request).into()
            } else {
                Default::default()
            },
        })
    }
}

fn packet_detail(timeline: &Timeline, index: usize, request: Option<usize>) -> String {
    let packet = &timeline.pd_entries()[index];
    let mut lines = vec![heading(timeline.seconds(packet.time_ms), &packet.value)];
    if let Some(request) = request {
        let request = &timeline.pd_entries()[request];
        lines.push(format!(
            "In response to {} at {:.3} s (+{} ms)",
            short_label(&request.value),
            timeline.seconds(request.time_ms),
            packet.time_ms - request.time_ms
        ));
    }
    lines.extend(packet.value.details.iter().cloned());
    if !packet.value.details.is_empty() && (!packet.value.raw.is_empty() || !timeline.samples().is_empty()) {
        lines.push(String::new());
    }
    if !packet.value.raw.is_empty() {
        lines.push(format!("Raw: {}", format_hex(&packet.value.raw)));
    }
    if let Some(sample) = timeline.sample_near(packet.time_ms) {
        lines.push(format!(
            "At {:.3} s · VBUS {:.3} V · IBUS {:+.3} A",
            timeline.seconds(sample.time_ms),
            Metric::Voltage.value(&sample.value),
            Metric::SignedCurrent.value(&sample.value)
        ));
    }
    lines.join("\n")
}

#[derive(Default)]
pub struct Viewer {
    list: Option<Rc<PacketList>>,
    view: TimeView,
    size: [f32; 2],
    marks: Vec<Group>,
    selected: Option<usize>,
    group: Option<[f64; 2]>,
    // Pointer position, device time and last input of a continuous wheel gesture.
    focus: Option<ZoomFocus>,
}

pub type Shared = Rc<RefCell<Viewer>>;

impl Viewer {
    fn refresh(&mut self, app: &App) {
        let Some(doc) = self.list.as_ref().map(|list| &list.doc) else {
            return;
        };
        let range = self.view.history.unwrap_or(doc.full);
        let ui = app.global::<CaptureView>();
        let span = range[1] - range[0];
        let digits = if span < 0.01 {
            4
        } else if span < 0.1 {
            3
        } else {
            2
        };
        let ticks: Vec<slint::SharedString> = (0..=4)
            .map(|i| {
                let time = range[0] + f64::from(i) * span / 4.;
                format!("{time:.digits$} s").into()
            })
            .collect();
        ui.set_ticks(ModelRc::new(VecModel::from(ticks)));
        let [width, height] = self.size;
        let timeline = doc.stairs.timeline();
        let selected_time = self
            .selected
            .map(|i| timeline.seconds(timeline.pd_entries()[i].time_ms));
        ui.set_cursor(selected_time.map_or(-1., |t| ((t - range[0]) / (range[1] - range[0])) as f32));
        let x = |time| (((time - range[0]) / (range[1] - range[0])) as f32 * width).clamp(0., width);
        let mut marks = Vec::new();
        self.marks.clear();
        // Each row occupies 22 logical pixels. Reserve at least half the plot for the curves.
        let row_count = ((height / 44.) as usize).clamp(2, 6);
        let rows = doc.stairs.rows(range, width, row_count);
        for (row_index, row) in rows.into_iter().enumerate() {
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
                    selected: self
                        .selected
                        .is_some_and(|i| group.items.iter().any(|item| item.first == i)),
                    origin: PacketOrigin::of_group(timeline, &group),
                });
                self.marks.push(group);
            }
        }
        ui.set_marks(ModelRc::new(VecModel::from(marks)));
        app.window().request_redraw();
    }

    fn select(&mut self, app: &App, index: usize, reveal_in_list: bool) {
        let Some(list) = &self.list else { return };
        let Ok(row) = list.indices.borrow().binary_search(&index) else {
            return;
        };
        let timeline = list.doc.stairs.timeline();
        let time = timeline.seconds(timeline.pd_entries()[index].time_ms);
        if let Some([left, right]) = self.view.history
            && !(left..=right).contains(&time)
        {
            let half = (right - left) / 2.;
            self.view.history = Some([time - half, time + half]);
            self.focus = None;
        }
        self.selected = Some(index);
        let ui = app.global::<CaptureView>();
        ui.set_selected_row(row as i32);
        if reveal_in_list {
            ui.set_panel_open(true);
            ui.set_reveal_request(ui.get_reveal_request().wrapping_add(1));
        }
    }

    fn pick(&mut self, app: &App, index: usize) {
        let (Some(group), Some(list)) = (self.marks.get(index), &self.list) else {
            return;
        };
        let grouped = group.items.len() > 1;
        let timeline = list.doc.stairs.timeline();
        let selected = group
            .items
            .iter()
            .map(|item| item.first)
            .find(|&i| timeline.seconds(timeline.pd_entries()[i].time_ms) == group.anchor_time)
            .unwrap_or(group.items[0].first);
        list.set_indices(if grouped {
            group.items.iter().map(|item| item.first).collect()
        } else {
            list.doc.packet_indices.clone()
        });
        self.group = grouped.then_some(group.span);
        app.global::<CaptureView>().set_grouped(grouped);
        self.select(app, selected, true);
    }

    fn all_packets(&mut self, app: &App) {
        let Some(list) = &self.list else { return };
        list.set_indices(list.doc.packet_indices.clone());
        self.group = None;
        app.global::<CaptureView>().set_grouped(false);
        if let Some(index) = self.selected {
            self.select(app, index, true);
        }
    }

    fn zoom(&mut self, fraction: f32, y: f32, index: i32, factor: f32) {
        static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let Some(doc) = self.list.as_ref().map(|list| &list.doc) else {
            return;
        };
        let range = self.view.history.unwrap_or(doc.full);
        let span = range[1] - range[0];
        let pos = fraction * self.size[0];
        let now = ORIGIN.get_or_init(Instant::now).elapsed().as_secs_f64();
        let time = ZoomFocus::anchor(&mut self.focus, [pos, y], now, || {
            usize::try_from(index)
                .ok()
                .and_then(|i| self.marks.get(i))
                .map_or(range[0] + f64::from(fraction) * span, |mark| mark.anchor_time)
        });
        self.view.zoom(
            range,
            ((time - range[0]) / span).clamp(0., 1.),
            f64::from(factor),
            (doc.full[1] - doc.full[0]).max(1.) * 2.,
        );
    }
}

fn show(app: &App, viewer: &Shared, name: &str, doc: Document, truncated: bool) {
    let ui = app.global::<CaptureView>();
    let mut v = viewer.borrow_mut();
    *v = Viewer {
        size: v.size,
        ..Default::default()
    };
    ui.set_panel_open(false);
    ui.set_selected_row(-1);
    ui.set_grouped(false);
    ui.set_voltage_max(doc.maxima[0]);
    ui.set_current_max(doc.maxima[1]);
    ui.set_waveform(Default::default());
    ui.set_status(if truncated {
        "Recovered through the last complete capture block".into()
    } else {
        "".into()
    });
    let list = Rc::new(PacketList::new(doc));
    ui.set_packets(ModelRc::from(list.clone()));
    v.list = Some(list);
    ui.set_name(name.into());
    v.refresh(app);
}

#[cfg(target_arch = "wasm32")]
pub fn load(app: &App, viewer: &Shared, name: &str, bytes: &[u8]) -> Result<(), String> {
    let filter = EntryFilter {
        good_crc: !app.get_pd_hide_good_crc(),
        diagnostics: false,
    };
    let (doc, truncated) = Document::decode(bytes, filter)?;
    show(app, viewer, name, doc, truncated);
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub fn install(app: &App, path: Option<PathBuf>, runtime: &tokio::runtime::Handle) -> Shared {
    let viewer = Shared::default();
    let ui = app.global::<CaptureView>();
    ui.set_desktop(!cfg!(target_os = "android"));
    // File I/O and decoding run outside the event loop. Only the most recent
    // request may replace the displayed document.
    let generation = Rc::new(std::cell::Cell::new(0u64));
    let open = {
        let runtime = runtime.clone();
        let weak = app.as_weak();
        let viewer = viewer.clone();
        let generation = generation.clone();
        move |path: Option<PathBuf>| {
            let ticket = generation.get() + 1;
            generation.set(ticket);
            let generation = generation.clone();
            let weak = weak.clone();
            let viewer = viewer.clone();
            let Some(app) = weak.upgrade() else { return };
            let filter = EntryFilter {
                good_crc: !app.get_pd_hide_good_crc(),
                diagnostics: false,
            };
            let task = runtime.spawn_blocking(move || {
                #[cfg(not(target_os = "android"))]
                let path = path.or_else(|| {
                    rfd::FileDialog::new()
                        .add_filter("KM003C capture", &["km003c"])
                        .pick_file()
                });
                let path = path?;
                let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                let result = std::fs::read(path)
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| Document::decode(&bytes, filter));
                Some((name, result))
            });
            slint::spawn_local(async move {
                let (Ok(Some((name, result))), Some(app)) = (task.await, weak.upgrade()) else {
                    return;
                };
                if generation.get() != ticket {
                    return;
                }
                let ui = app.global::<CaptureView>();
                match result {
                    Ok((doc, truncated)) => show(&app, &viewer, &name, doc, truncated),
                    Err(error) => ui.set_status(format!("Could not open {name}: {error}").into()),
                }
            })
            .expect("called on the Slint event loop");
        }
    };
    if let Some(path) = path {
        open(Some(path));
    }
    ui.on_open(move || open(None));

    install_actions(app, viewer, move || generation.set(generation.get() + 1))
}

pub(super) fn install_actions(app: &App, viewer: Shared, invalidate: impl Fn() + 'static) -> Shared {
    let ui = app.global::<CaptureView>();
    macro_rules! action {
        ($callback:ident, |$v:ident, $a:ident $(, $arg:ident)*| $body:block) => {{
            let state = viewer.clone();
            let weak = app.as_weak();
            ui.$callback(move |$($arg),*| {
                if let Some($a) = weak.upgrade() {
                    let mut $v = state.borrow_mut();
                    $body
                    $v.refresh(&$a);
                }
            });
        }};
    }
    action!(on_zoom, |v, app, x, y, mark, factor| {
        v.zoom(x, y, mark, factor);
    });
    action!(on_pan, |v, app, fraction| {
        if let Some(doc) = v.list.as_ref().map(|list| &list.doc) {
            let full = doc.full;
            let range = v.view.history.unwrap_or(full);
            v.view.pan(range, f64::from(fraction), full[0], full[1]);
            v.focus = None;
        }
    });
    action!(on_resize, |v, app, w, h| {
        if v.size == [w, h] {
            return;
        }
        v.size = [w.max(1.), h.max(1.)];
    });
    action!(on_pick, |v, app, i| {
        v.pick(&app, i as usize);
    });
    action!(on_clear_selection, |v, app| {
        v.selected = None;
        app.global::<CaptureView>().set_selected_row(-1);
    });
    action!(on_inspect, |v, app, i| {
        v.select(&app, i as usize, false);
    });
    action!(on_toggle_detail, |v, app, i| {
        if let Some(list) = &v.list {
            let opening = list.toggle_detail(i as usize);
            v.select(&app, i as usize, opening);
        }
    });
    action!(on_all_packets, |v, app| {
        v.all_packets(&app);
    });
    action!(on_fit, |v, app| {
        v.view.live();
        v.focus = None;
    });
    action!(on_fit_group, |v, app| {
        if let Some([a, b]) = v.group {
            let margin = ((b - a) * 0.2).max(0.002);
            v.view.history = Some([a - margin, b + margin]);
            v.focus = None;
            v.all_packets(&app);
        }
    });
    action!(on_close, |v, app| {
        invalidate();
        *v = Viewer::default();
        let ui = app.global::<CaptureView>();
        ui.set_name("".into());
        ui.set_status("".into());
        ui.set_marks(ModelRc::default());
        ui.set_packets(ModelRc::default());
        ui.set_panel_open(false);
        ui.set_selected_row(-1);
        ui.set_grouped(false);
        ui.set_waveform(Default::default());
        app.set_tab(0);
    });
    viewer
}

pub struct Waveform {
    document: std::sync::Weak<Document>,
    renderer: PlotRenderer,
    buffer: PlotBuffer,
    loaded: Option<(usize, std::ops::Range<usize>)>,
}

impl Viewer {
    pub fn render(&self, app: &App, gpu: &slint::GraphicsAPI<'_>, cache: &mut Option<Waveform>) {
        let Some(doc) = self.list.as_ref().map(|list| &list.doc) else {
            *cache = None;
            return;
        };
        let slint::GraphicsAPI::WGPU31 { device, queue, .. } = gpu else {
            return;
        };
        let range = self.view.history.unwrap_or(doc.full);
        let (level, visible) = doc
            .levels
            .iter()
            .enumerate()
            .find_map(|(index, frames)| {
                let start = frames.partition_point(|f| f.time < range[0]).saturating_sub(1);
                let end = (frames.partition_point(|f| f.time <= range[1]) + 1).min(frames.len());
                (end - start <= CAPACITY).then_some((index, start..end))
            })
            .unwrap();
        let ui = app.global::<CaptureView>();
        if visible.len() < 2 || self.size.contains(&0.) {
            if cache.take().is_some() {
                ui.set_waveform(Default::default());
            }
            return;
        }
        if cache.as_ref().is_none_or(|c| !c.document.ptr_eq(&Arc::downgrade(doc))) {
            let capacity = doc.levels[0].len().clamp(2, CAPACITY);
            *cache = Some(Waveform {
                document: Arc::downgrade(doc),
                buffer: PlotBuffer::new(2, capacity),
                renderer: PlotRenderer::new(
                    device,
                    queue,
                    PlotConfig {
                        num_channels: 2,
                        capacity,
                        y_min: 0.,
                        y_max: 1.,
                        auto_range: false,
                        channel_colors: vec![[1.; 4]; 2],
                    },
                ),
                loaded: None,
            });
        }
        let wave = cache.as_mut().unwrap();
        let retained = wave
            .loaded
            .as_ref()
            .is_some_and(|(l, r)| *l == level && r.start <= visible.start && r.end >= visible.end);
        if !retained {
            let frames = &doc.levels[level];
            let start = if frames.len() <= wave.buffer.capacity {
                0
            } else {
                visible.start
            };
            let end = (start + wave.buffer.capacity).min(frames.len());
            let frames = &frames[start..end];
            wave.buffer.clear();
            let times: Vec<_> = frames.iter().map(|f| f.time).collect();
            let values: Vec<_> = frames.iter().flat_map(|f| f.values).collect();
            wave.buffer.push_timed_batch(&times, &values);
            wave.loaded = Some((level, start..end));
        }
        let scale = app.window().scale_factor();
        let colors = [
            (app.get_voltage_color(), ui.get_voltage()),
            (app.get_current_color(), ui.get_current()),
        ]
        .map(|(color, visible)| crate::plot_color(color, visible));
        wave.renderer.set_channel_colors(&colors);
        let result = wave.renderer.render_view(
            &wave.buffer,
            PlotView {
                width: (self.size[0] * scale).round() as u32,
                height: (self.size[1] * scale).round() as u32,
                visible_samples: visible.len() as u32,
                view_offset: (wave.loaded.as_ref().unwrap().1.end - visible.end) as u32,
                scale_factor: scale,
                x_range: Some(range),
                y_range: Some([0., 1.]),
            },
        );
        if result.rendered {
            match slint::Image::try_from(result.texture) {
                Ok(image) => ui.set_waveform(image),
                Err(e) => tracing::warn!("Could not wrap capture texture: {e:?}"),
            }
            app.window().request_redraw();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expanded_packets_keep_their_identity_between_group_and_full_list() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../km003c-egui/tests/fixtures/negotiation.km003c");
        let (doc, _) = Document::decode(
            &std::fs::read(path).unwrap(),
            EntryFilter {
                good_crc: false,
                diagnostics: false,
            },
        )
        .unwrap();
        let list = PacketList::new(doc);
        assert_eq!(list.row_count(), 7);
        let ids = list.doc.packet_indices.clone();
        let (first, last) = (ids[1], ids[6]);
        list.toggle_detail(first);
        list.toggle_detail(last);
        list.set_indices(Arc::from([first, last]));
        let request = list.row_data(0).unwrap();
        assert_eq!(request.index as usize, first);
        assert!(request.detail.contains("RDO:") && request.detail.contains("Raw:") && request.detail.contains("VBUS"));
        assert!(!list.row_data(1).unwrap().detail.is_empty());
        list.toggle_detail(first);
        list.set_indices(ids);
        assert!(list.row_data(1).unwrap().detail.is_empty());
        assert!(!list.row_data(6).unwrap().detail.is_empty());
    }

    #[test]
    fn overview_keeps_channel_extrema_at_their_original_times_and_breaks_at_a_gap() {
        let mut frames: Vec<_> = (0..64)
            .map(|i| Frame {
                time: f64::from(i) * 0.012,
                values: [0.4, 0.4],
            })
            .collect();
        frames[7].values[0] = 0.98;
        frames[18].values[1] = 0.02;
        frames[40].values = [f32::NAN; 2];
        let overview = reduce(&frames);
        assert_eq!(
            overview.iter().map(|f| f.time).collect::<Vec<_>>(),
            [0, 7, 18, 31, 32, 40, 63].map(|i| frames[i].time)
        );
        assert!(overview[5].values[0].is_nan());
    }
}
