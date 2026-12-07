//! Power negotiations and individual packets on the measurements' time axis.

use crate::timeline_view::{EntryFilter, heading, marker_color, short_label};
use crate::{PowerMonitorApp, readable_color};
use eframe::egui::{self, Align2, Color32, FontId, Rect, Stroke, Ui, pos2, vec2};
use km003c_lib::usbpd::PowerRole;
use km003c_lib::usbpd::protocol_layer::message::data::vendor_defined::{VdmCommand, VdmCommandType, VdmHeader};
use km003c_lib::usbpd::protocol_layer::message::header::DataMessageType;
use km003c_lib::usbpd::protocol_layer::message::header::{
    ControlMessageType, ExtendedMessageType, Header, MessageType,
};
use km003c_lib::{PdLogCategory, PdLogEntry, PdLogKind, Sop, Timeline};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    Exchange,
    Source,
    Sink,
    Other,
}

impl Lane {
    fn name(self) -> &'static str {
        match self {
            Self::Exchange => "PD",
            Self::Source => "Source",
            Self::Sink => "Sink",
            Self::Other => "Other",
        }
    }
}

fn sender(entry: &PdLogEntry) -> Lane {
    if entry.sop.is_some_and(Sop::is_port)
        && let Some(header) = entry.raw.get(..2).and_then(|bytes| Header::from_bytes(bytes).ok())
    {
        return match header.port_power_role() {
            PowerRole::Source => Lane::Source,
            PowerRole::Sink => Lane::Sink,
        };
    }
    Lane::Other
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Offer,
    Request,
    Accept,
    Declined,
    Ready,
    Other,
}

fn step(entry: &PdLogEntry) -> Step {
    use ControlMessageType::{Accept, NotSupported, PsRdy, Reject, Wait};
    match (sender(entry), entry.category, entry.kind) {
        (Lane::Source, PdLogCategory::SourceCaps, _)
        | (Lane::Source, _, PdLogKind::Message(MessageType::Extended(ExtendedMessageType::EprSourceCapabilities))) => {
            Step::Offer
        }
        (Lane::Sink, PdLogCategory::Request, _) => Step::Request,
        (Lane::Source, _, PdLogKind::Message(MessageType::Control(Accept))) => Step::Accept,
        (Lane::Source, _, PdLogKind::Message(MessageType::Control(Reject | Wait | NotSupported))) => Step::Declined,
        (Lane::Source, _, PdLogKind::Message(MessageType::Control(PsRdy))) => Step::Ready,
        _ => Step::Other,
    }
}

fn query(entry: &PdLogEntry) -> bool {
    matches!(entry.vdm, Some(VdmHeader::Structured(h)) if h.command_type() == VdmCommandType::InitiatorREQ && h.command() != VdmCommand::Attention)
        || entry.kind == PdLogKind::Message(MessageType::Control(ControlMessageType::GetSinkCap))
}

// SOP is checked by the caller. Bit 8 identifies the sending port role on
// SOP and distinguishes the cable plug from the port on SOP′/SOP″.
fn answers(request: &PdLogEntry, reply: &PdLogEntry) -> bool {
    let role = |e: &PdLogEntry| {
        Header::from_bytes(e.raw.get(..2)?)
            .ok()
            .map(|h| matches!(h.port_power_role(), PowerRole::Source))
    };
    if !matches!((role(request), role(reply)), (Some(a), Some(b)) if a != b) {
        return false;
    }
    if reply.kind == PdLogKind::Message(MessageType::Control(ControlMessageType::NotSupported)) {
        return true;
    }
    match (request.vdm, reply.vdm) {
        (Some(VdmHeader::Structured(a)), Some(VdmHeader::Structured(b))) => {
            b.command_type() != VdmCommandType::InitiatorREQ
                && a.command() == b.command()
                && a.standard_or_vid() == b.standard_or_vid()
                && a.object_position() == b.object_position()
        }
        _ => {
            request.kind == PdLogKind::Message(MessageType::Control(ControlMessageType::GetSinkCap))
                && reply.kind == PdLogKind::Message(MessageType::Data(DataMessageType::SinkCapabilities))
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Item {
    first: usize,
    last: usize,
    request: Option<usize>,
    accepted: Option<usize>,
}

impl Item {
    fn track_label(self, t: &Timeline, packets: bool) -> String {
        let label = self.label(t, packets);
        let entry = &t.pd_entries()[self.first].value;
        if let Some(sop) = entry.sop.filter(|sop| !sop.is_port()) {
            return format!("{sop} · {label}");
        }
        label
    }

    fn label(self, t: &Timeline, packets: bool) -> String {
        let entries = t.pd_entries();
        let Some(request) = self.request.filter(|_| !packets) else {
            let first = &entries[self.first].value;
            let last = &entries[self.last].value;
            if self.first != self.last && query(first) {
                let request = match first.vdm {
                    Some(VdmHeader::Structured(h)) => km003c_lib::pd_vdm::command_name(h.command()),
                    _ => first.title.clone(),
                };
                let answer = match last.vdm {
                    Some(VdmHeader::Structured(h)) => km003c_lib::pd_vdm::command_type_name(h.command_type()),
                    _ => &last.title,
                };
                let mut label = format!("{request} › {answer}");
                if let Some(identity) = &last.identity_label {
                    label.push('\n');
                    label.push_str(identity);
                }
                return label;
            }
            return short_label(first);
        };
        let mut members = vec![self.first, request, self.accepted.unwrap_or(self.last), self.last];
        members.dedup();
        let mut names: Vec<&str> = members
            .into_iter()
            .map(|i| &entries[i].value)
            .map(|e| {
                if e.category == PdLogCategory::SourceCaps {
                    "Caps"
                } else {
                    e.title.as_str()
                }
            })
            .collect();
        if self.request == Some(self.last) {
            names.push("no reply seen");
        } else if step(&entries[self.last].value) == Step::Accept {
            names.push("no PS_RDY seen");
        }
        let mut label = names.join(" › ");
        if let Some(detail) = entries[request].value.details.first() {
            label.push('\n');
            label.push_str(detail.strip_prefix("RDO: ").unwrap_or(detail));
        }
        label
    }
}

// Limit correlation across gaps in a partial capture. A whole four-step exchange
// can cross the viewport edge by at most three such gaps.
const MAX_STEP_MS: u64 = 1000;

fn items(t: &Timeline, range: [f64; 2], packets: bool, filter: EntryFilter) -> Vec<Item> {
    let start = t.time_ms_at(range[0]);
    let end = t.time_ms_at(range[1]);
    let pad = if packets { 0 } else { 3 * MAX_STEP_MS };
    let entries = t.pd_entries();
    let mut result: Vec<Item> = Vec::new();
    let mut pending: Option<usize> = None;
    // One outstanding discovery or Get_Sink_Cap per addressed partner.
    let mut queries: [Option<usize>; 3] = [None; 3];
    for i in t.pd_entries_in(&(start.saturating_sub(pad)..=end.saturating_add(pad))) {
        let entry = &entries[i].value;
        if !filter.keeps(entry) || (!packets && entry.is_good_crc()) {
            continue;
        }
        if !packets {
            if let Some(slot) = entry.sop.and_then(|sop| queries.get_mut(usize::from(sop.index()))) {
                if let Some(index) = slot.take() {
                    let item = &mut result[index];
                    let prev = &entries[item.first];
                    // Bound inference in a partial capture (sender response timers are tens of ms).
                    let timeout_ms = match prev.value.vdm {
                        Some(VdmHeader::Structured(h))
                            if matches!(h.command(), VdmCommand::EnterMode | VdmCommand::ExitMode) =>
                        {
                            50
                        }
                        Some(_) => 30,
                        None => 33,
                    };
                    if entries[i].time_ms.abs_diff(prev.time_ms) <= timeout_ms && answers(&prev.value, entry) {
                        item.last = i;
                        continue;
                    }
                }
                if query(entry) {
                    *slot = Some(result.len());
                }
            } else if entry.sop.is_none() && entry.category != PdLogCategory::Diagnostic {
                queries.fill(None);
            }
        }
        let current = step(entry);
        if let Some(index) = pending {
            let item = &mut result[index];
            let prev = &entries[item.last];
            let joins = matches!(
                (step(&prev.value), current),
                (Step::Offer, Step::Request)
                    | (Step::Request, Step::Accept | Step::Declined)
                    | (Step::Accept, Step::Ready)
            );
            if joins && (prev.time_ms..=prev.time_ms.saturating_add(MAX_STEP_MS)).contains(&entries[i].time_ms) {
                item.last = i;
                match current {
                    Step::Request => item.request = Some(i),
                    Step::Accept => item.accepted = Some(i),
                    _ => pending = None,
                }
                continue;
            }
        }
        // A cable conversation or a diagnostic record may interleave with SOP.
        if !packets && entry.sop.is_none_or(Sop::is_port) && entry.category != PdLogCategory::Diagnostic {
            pending = matches!(current, Step::Offer | Step::Request).then_some(result.len());
        }
        result.push(Item {
            first: i,
            last: i,
            request: (current == Step::Request).then_some(i),
            accepted: None,
        });
    }
    result.retain(|item| entries[item.last].time_ms >= start && entries[item.first].time_ms <= end);
    result
}

struct Chip {
    bucket: u64,
    items: Vec<Item>,
    anchor_time: f64,
    span: [f64; 2],
    caption: String,
    galley: Option<std::sync::Arc<egui::Galley>>,
    sender: Lane,
    horizontal: egui::Rangef,
    hit_rect: Rect,
}

impl Chip {
    fn new(bucket: u64, item: Item, sender: Lane) -> Self {
        Self {
            bucket,
            items: vec![item],
            sender,
            anchor_time: 0.0,
            span: [0.0; 2],
            caption: String::new(),
            galley: None,
            horizontal: egui::Rangef::NOTHING,
            hit_rect: Rect::NOTHING,
        }
    }

    fn paint(
        &mut self,
        ui: &mut Ui,
        key: &LayoutKey,
        top: f32,
        t: &Timeline,
        selected: Option<usize>,
    ) -> Option<egui::Response> {
        let grouped = self.items.len() > 1;
        let item = self.items[0];
        let second_line = !grouped && self.caption.contains('\n');
        let rect = Rect::from_min_max(
            pos2(self.horizontal.min, top),
            pos2(self.horizontal.max, top + if second_line { 30.0 } else { 17.0 }),
        );
        self.hit_rect = rect.intersect(ui.clip_rect());
        if !ui.is_rect_visible(rect) || rect.width() <= 0.0 {
            return None;
        }

        let id = ui.make_persistent_id(("pd_chip", key.packets, key.first_pd + item.first as u64));
        let response = ui.interact(rect, id, egui::Sense::click());
        response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, &self.caption));
        let picked = selected.is_some_and(|i| {
            if key.packets {
                return self.items.binary_search_by_key(&i, |mark| mark.first).is_ok();
            }
            self.items
                .iter()
                .any(|mark| mark.first == i || mark.last == i || mark.request == Some(i) || mark.accepted == Some(i))
        });
        let style = ui.style().interact_selectable(&response, picked);
        let fill = if key.packets {
            self.sender.tint(ui.visuals().dark_mode, style.weak_bg_fill)
        } else {
            style.weak_bg_fill
        };
        let stroke = if picked || response.hovered() || response.has_focus() {
            Stroke::new(1.3, style.fg_stroke.color)
        } else {
            Stroke::NONE
        };
        ui.painter().rect(rect, 3.0, fill, stroke, egui::StrokeKind::Inside);
        let color = if grouped {
            ui.visuals().text_color()
        } else {
            readable_color(ui, marker_color(&t.pd_entries()[item.last].value))
        };
        let x = |time| key.x(time).clamp(key.horizontal[0], key.horizontal[1]);
        let anchor = x(self.anchor_time);
        ui.painter()
            .hline(x(self.span[0])..=x(self.span[1]), top - 1.0, Stroke::new(1.0, color));
        ui.painter().circle_filled(pos2(anchor, top - 1.0), 1.8, color);

        let inset = 4.0_f32.min(rect.width() * 0.1);
        let text_rect = rect.shrink2(vec2(inset, 0.0));
        let galley = self.galley.get_or_insert_with(|| {
            let mut job = egui::text::LayoutJob::simple(
                self.caption.clone(),
                FontId::proportional(12.0),
                Color32::WHITE,
                text_rect.width(),
            );
            job.wrap.max_rows = if second_line { 2 } else { 1 };
            job.wrap.break_anywhere = true;
            // At sliver widths, show as many actual glyphs as fit.
            if text_rect.width() < 24.0 {
                job.wrap.overflow_character = None;
            }
            ui.fonts_mut(|fonts| fonts.layout_job(job))
        });
        let at = pos2(text_rect.left(), rect.center().y - galley.size().y * 0.5);
        ui.painter()
            .with_clip_rect(text_rect.intersect(ui.clip_rect()))
            .galley_with_override_text_color(at, galley.clone(), color);
        Some(response)
    }
}

impl Lane {
    fn tint(self, dark: bool, normal: Color32) -> Color32 {
        match (self, dark) {
            (Self::Source, true) => Color32::from_rgb(39, 58, 73),
            (Self::Sink, true) => Color32::from_rgb(68, 53, 42),
            (Self::Source, false) => Color32::from_rgb(211, 228, 240),
            (Self::Sink, false) => Color32::from_rgb(243, 224, 207),
            _ => normal,
        }
    }
}

pub(crate) fn sender_key(ui: &mut Ui) {
    ui.horizontal(|ui| {
        for lane in [Lane::Source, Lane::Sink] {
            let fill = lane.tint(ui.visuals().dark_mode, ui.visuals().panel_fill);
            ui.label(egui::RichText::new(format!(" {} ", lane.name())).background_color(fill));
        }
    });
}

#[derive(PartialEq)]
struct LayoutKey {
    packets: bool,
    overlay: bool,
    rows: usize,
    filter: EntryFilter,
    first_pd: u64,
    count: usize,
    origin: u64,
    range: [f64; 2],
    horizontal: [f32; 2],
    pixels_per_point: f32,
}

impl LayoutKey {
    fn x(&self, seconds: f64) -> f32 {
        let fraction = (seconds - self.range[0]) / (self.range[1] - self.range[0]);
        egui::lerp(self.horizontal[0]..=self.horizontal[1], fraction as f32)
    }
}

pub(crate) struct TrackLayout {
    key: LayoutKey,
    lanes: Vec<(Lane, Vec<Vec<Chip>>)>,
}

impl TrackLayout {
    /// The actual event under an annotation, including when its text had to be
    /// shifted away from an edge. Ordinary chart zoom still uses pointer time.
    pub(crate) fn zoom_time_at(&self, pos: egui::Pos2) -> Option<f64> {
        self.lanes
            .iter()
            .flat_map(|(_, rows)| rows.iter().flatten())
            .find(|chip| chip.hit_rect.contains(pos))
            .map(|chip| chip.anchor_time)
            .filter(|time| (self.key.range[0]..=self.key.range[1]).contains(time))
    }

    fn build(ui: &Ui, t: &Timeline, frame: Rect, key: LayoutKey) -> Self {
        // Nested, device-time-aligned intervals. A pan leaves them alone;
        // zooming in can only subdivide them. Width is independent of text.
        let ms_per_point = (key.range[1] - key.range[0]) * 1000.0 / f64::from(frame.width().max(1.0));
        let bucket_ms = 1_u64 << ((18.0 * ms_per_point).log2().floor() as u32).min(62);
        let pad = bucket_ms as f64 / 1000.0;
        let visible = items(t, [key.range[0] - pad, key.range[1] + pad], key.packets, key.filter);
        let lanes = if key.packets && !key.overlay {
            &[Lane::Source, Lane::Sink, Lane::Other][..]
        } else {
            &[Lane::Exchange][..]
        };
        let entries = t.pd_entries();
        let mut layout = Vec::new();
        for &lane in lanes {
            let mut rows = (0..key.rows).map(|_| Vec::<Chip>::new()).collect::<Vec<_>>();
            for &item in &visible {
                let origin = sender(&entries[item.first].value);
                if lane != Lane::Exchange && origin != lane {
                    continue;
                }
                // Absolute packet numbers survive panning, filtering and live ring eviction.
                let number = t.first_pd_number() + item.first as u64;
                let row = &mut rows[(number % key.rows as u64) as usize];
                let bucket = entries[item.first].time_ms / bucket_ms;
                if let Some(chip) = row.last_mut().filter(|chip| chip.bucket == bucket) {
                    chip.items.push(item);
                    if chip.sender != origin {
                        chip.sender = Lane::Other;
                    }
                } else {
                    row.push(Chip::new(bucket, item, origin));
                }
            }
            for row in &mut rows {
                row.retain_mut(|chip| {
                    let first = chip.items[0].first;
                    let last = chip.items.iter().map(|item| item.last).max().unwrap();
                    chip.span = [t.seconds(entries[first].time_ms), t.seconds(entries[last].time_ms)];
                    if chip.span[1] < key.range[0] - 1e-9 || chip.span[0] > key.range[1] + 1e-9 {
                        return false;
                    }
                    // Anchor to a real member, even for a pair with empty time between it.
                    let middle = chip.items[(chip.items.len() - 1) / 2].first;
                    chip.anchor_time = t.seconds(entries[middle].time_ms);
                    let in_view = key.range[0]..=key.range[1];
                    if !in_view.contains(&chip.anchor_time) {
                        // A group can straddle the viewport edge. Focus a visible member there.
                        if let Some(time) = chip
                            .items
                            .iter()
                            .flat_map(|item| [Some(item.first), item.request, item.accepted, Some(item.last)])
                            .flatten()
                            .map(|i| t.seconds(entries[i].time_ms))
                            .find(|time| in_view.contains(time))
                        {
                            chip.anchor_time = time;
                        }
                    }
                    chip.caption = if chip.items.len() == 1 {
                        chip.items[0].track_label(t, key.packets)
                    } else {
                        format!("×{}", chip.items.len())
                    };
                    true
                });
                // Give each label the space up to the midpoint to its neighbours.
                // Long captions are clipped in their own row and never displace a packet.
                let mut left = frame.left();
                for i in 0..row.len() {
                    let anchor = key.x(row[i].anchor_time).clamp(frame.left(), frame.right());
                    let right = row.get(i + 1).map_or(frame.right(), |next| {
                        let next_x = key.x(next.anchor_time).clamp(frame.left(), frame.right());
                        (anchor + next_x) * 0.5
                    });
                    let cell_width = (right - left).max(0.0);
                    let gap = 3.0_f32.min(cell_width * 0.2);
                    let natural = ui
                        .painter()
                        .layout_no_wrap(row[i].caption.clone(), FontId::proportional(12.0), Color32::WHITE)
                        .size()
                        .x
                        + 10.0;
                    let width = natural.min(320.0).min(cell_width - gap);
                    let start = (anchor - width * 0.5).max(left + gap * 0.5).min(right - width);
                    row[i].horizontal = egui::Rangef::new(start, start + width);
                    left = right;
                }
            }
            if lane != Lane::Other || rows.iter().any(|row| !row.is_empty()) {
                layout.push((lane, rows));
            }
        }
        Self { key, lanes: layout }
    }
}

impl PowerMonitorApp {
    fn open_track_item(&mut self, t: &Timeline, item: Item) {
        if self.pd_packets {
            self.pd_log_open = true;
        } else {
            let first = t.seconds(t.pd_entries()[item.first].time_ms);
            let last = t.seconds(t.pd_entries()[item.last].time_ms);
            let margin = ((last - first) * 0.15).max(0.002);
            self.time_view.history = Some([first - margin, last + margin]);
            self.pd_packets = true;
        }
        self.selected_pd = Some(t.first_pd_number() + item.request.unwrap_or(item.first) as u64);
        self.scroll_to_selected = true;
    }

    pub(crate) fn pd_track(&mut self, ui: &mut Ui, t: &Timeline, frame: Rect, range: [f64; 2]) {
        let key = LayoutKey {
            packets: self.pd_packets,
            overlay: self.pd_overlay,
            rows: if self.pd_overlay && self.pd_packets && frame.height() >= 280.0 {
                5
            } else if (!self.pd_overlay && self.pd_packets) || (self.pd_overlay && frame.height() < 130.0) {
                2
            } else {
                3
            },
            filter: self.entry_filter(),
            first_pd: t.first_pd_number(),
            count: t.pd_entries().len(),
            origin: t.origin_ms(),
            range,
            horizontal: [frame.left(), frame.right()],
            pixels_per_point: ui.ctx().pixels_per_point(),
        };
        let selected = self.selected_index(t);
        if self.track_layout.as_ref().is_none_or(|layout| layout.key != key) {
            self.track_layout = Some(TrackLayout::build(ui, t, frame, key));
        }
        let layout = self.track_layout.as_mut().unwrap();
        let mut clicked = None;
        let mut zoom_range = None;
        let key = &layout.key;
        for (lane, rows) in &mut layout.lanes {
            let h = if key.packets { 21.0 } else { 32.0 };
            let occupied = rows.iter().rposition(|row| !row.is_empty()).map_or(1, |r| r + 1);
            let height = 3.0 + h * if key.overlay { occupied } else { key.rows } as f32;
            let (bounds, _) = ui.allocate_exact_size(vec2(ui.available_width(), height), egui::Sense::hover());
            let track = Rect::from_min_max(pos2(frame.left(), bounds.top()), pos2(frame.right(), bounds.bottom()));
            self.pd_track_rect = Some(self.pd_track_rect.map_or(track, |rect| rect.union(track)));
            if !key.overlay {
                ui.painter().text(
                    pos2(frame.left() - 5.0, bounds.top() + 5.0),
                    Align2::RIGHT_TOP,
                    lane.name(),
                    FontId::proportional(12.0),
                    ui.visuals().text_color(),
                );
            }
            for (r, row) in rows.iter_mut().enumerate() {
                let top = bounds.top() + 3.0 + r as f32 * h;
                for chip in row {
                    let item = chip.items[0];
                    let entry = &t.pd_entries()[item.first];
                    let grouped = chip.items.len() > 1;
                    let Some(response) = chip.paint(ui, key, top, t, selected) else {
                        continue;
                    };
                    if grouped {
                        egui::Popup::menu(&response).show(|ui| {
                            if ui
                                .button(format!("Zoom to group · {:.3}–{:.3} s", chip.span[0], chip.span[1]))
                                .clicked()
                            {
                                let margin = ((chip.span[1] - chip.span[0]) * 0.2).max(0.002);
                                zoom_range = Some([chip.span[0] - margin, chip.span[1] + margin]);
                                ui.close();
                            }
                            let height = ui.spacing().interact_size.y;
                            egui::ScrollArea::vertical().max_height(240.0).show_rows(
                                ui,
                                height,
                                chip.items.len(),
                                |ui, visible| {
                                    for &mark in &chip.items[visible] {
                                        let e = &t.pd_entries()[mark.first];
                                        let label = mark.track_label(t, key.packets).replace('\n', " · ");
                                        if ui
                                            .button(format!("{:.3} s  {label}", t.seconds(e.time_ms)))
                                            .on_hover_text(heading(t.seconds(e.time_ms), &e.value))
                                            .clicked()
                                        {
                                            clicked = Some(mark);
                                            ui.close();
                                        }
                                    }
                                },
                            );
                        });
                    } else if response.clicked() {
                        clicked = Some(item);
                    }
                    response.on_hover_ui(|ui| {
                        if grouped {
                            ui.strong(format!(
                                "{} {} · {:.3}–{:.3} s",
                                chip.items.len(),
                                if key.packets { "packets" } else { "exchanges" },
                                chip.span[0],
                                chip.span[1]
                            ));
                            ui.weak("Click to inspect or zoom");
                        } else {
                            ui.strong(heading(t.seconds(entry.time_ms), &entry.value));
                            ui.label(&chip.caption);
                        }
                    });
                }
            }
        }
        if let Some(range) = zoom_range {
            self.time_view.history = Some(range);
        }
        if let Some(item) = clicked {
            self.open_track_item(t, item);
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::timeline_view::CaptureDocument;

    #[test]
    fn zoom_splits_a_burst_in_place_and_preserves_its_rows() {
        use km003c_lib::{DeviceTime, PdEvent, PdEventData, runtime::Instant};
        use std::sync::Arc;

        let (mut app, _tx) = crate::tests::test_app();
        let events: Vec<_> = std::iter::once(0)
            .chain(1000..1040)
            .map(|ms| PdEvent {
                timestamp: DeviceTime::from_millis(ms),
                sent_by_meter: false,
                data: PdEventData::PdMessage {
                    sop: Sop::Sop,
                    wire_data: hex::decode("8210dc700323").unwrap().into(),
                },
            })
            .collect();
        Arc::make_mut(&mut app.live).push_pd_events(&events, Instant::now());
        app.pd_packets = true;
        app.time_view.history = Some([0.0, 2.0]);
        let ctx = egui::Context::default();
        let draw = |app: &mut PowerMonitorApp, events, time| {
            ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(960., 720.))),
                    events,
                    time: Some(time),
                    ..Default::default()
                },
                |ui| app.render_ui(ui),
            )
            .drop_without_applying_deltas();
        };
        draw(&mut app, vec![], 0.0);
        draw(&mut app, vec![], 0.1);
        let rows = &app.track_layout.as_ref().unwrap().lanes[0].1;
        let (row, group) = rows
            .iter()
            .enumerate()
            .find_map(|(r, chips)| chips.iter().find(|chip| chip.items.len() > 1).map(|chip| (r, chip)))
            .unwrap();
        let pos = group.hit_rect.center();
        let time = group.anchor_time;
        let member = group
            .items
            .iter()
            .find(|item| app.live.seconds(app.live.pd_entries()[item.first].time_ms) == time)
            .unwrap()
            .first;
        let initial_x = app.track_layout.as_ref().unwrap().key.x(time);
        let initial_y = pos.y;
        let mut members = group.items.iter().map(|item| item.first).collect::<Vec<_>>();
        app.time_view.history = Some([0.125, 2.125]);
        draw(&mut app, vec![], 0.12);
        let panned = app.track_layout.as_ref().unwrap().lanes[0].1[row]
            .iter()
            .find(|chip| chip.items.iter().any(|item| item.first == member))
            .unwrap();
        assert_eq!(panned.items.iter().map(|item| item.first).collect::<Vec<_>>(), members);
        assert_eq!(panned.hit_rect.center().y, initial_y);
        app.time_view.history = Some([0.0, 2.0]);
        draw(&mut app, vec![], 0.15);
        let mut partial = false;
        for n in 0..10 {
            draw(
                &mut app,
                vec![egui::Event::PointerMoved(pos), egui::Event::Zoom(1.8)],
                0.2 + f64::from(n) * 0.08,
            );
            let layout = app.track_layout.as_ref().unwrap();
            let next = layout.lanes[0].1[row]
                .iter()
                .find(|chip| chip.items.iter().any(|item| item.first == member))
                .unwrap();
            assert!(
                next.items.iter().all(|item| members.contains(&item.first)),
                "zoom can only split this group"
            );
            members = next.items.iter().map(|item| item.first).collect();
            assert_eq!(next.hit_rect.center().y, initial_y);
            assert!(
                (layout.key.x(time) - initial_x).abs() < 0.1,
                "the original packet must stay under the zoom focus"
            );
            for chips in &layout.lanes[0].1 {
                assert!(
                    chips
                        .windows(2)
                        .all(|pair| pair[0].horizontal.max <= pair[1].horizontal.min)
                );
                partial |= chips
                    .iter()
                    .any(|chip| chip.items.len() == 1 && chip.horizontal.span() < 60.0);
            }
        }
        assert_eq!(members, [member]);
        assert!(
            partial,
            "show a partial packet caption before there is room for the complete request"
        );
    }

    #[test]
    fn interleaved_cable_traffic_retries_and_a_missing_reply() {
        use km003c_lib::{DeviceTime, PdEvent, PdEventData, runtime::Instant};

        let mut t = Timeline::default();
        let frames = [
            (0, Sop::Sop, "8210dc700323"),
            (1, Sop::SopPrime, "a305"),
            (2, Sop::Sop, "8210dc700323"),
            (3, Sop::Sop, "a305"),
            (4, Sop::SopPrime, "a607"),
            (5, Sop::Sop, "a607"),
            (6, Sop::Sop, "8210dc700323"),
            (2000, Sop::Sop, "a305"),
        ];
        let events = frames.map(|(ms, sop, hex)| PdEvent {
            timestamp: DeviceTime::from_millis(ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop,
                wire_data: hex::decode(hex).unwrap().into(),
            },
        });
        t.push_pd_events(&events, Instant::now());
        let overview = items(
            &t,
            [0., 2.],
            false,
            EntryFilter {
                good_crc: false,
                diagnostics: false,
            },
        );
        assert_eq!(
            overview.iter().map(|i| (i.first, i.last)).collect::<Vec<_>>(),
            [(0, 0), (1, 1), (2, 5), (4, 4), (6, 6), (7, 7)]
        );
        assert!(overview[0].label(&t, false).contains("no reply seen"));
        assert!(overview[2].label(&t, false).starts_with("Request › Accept › PS_RDY"));
        assert!(sender(&t.pd_entries()[1].value) == Lane::Other);
    }

    #[test]
    fn discovery_tracks_the_address_sender_and_command() {
        use km003c_lib::{DeviceTime, PdEvent, PdEventData, runtime::Instant};
        let frames = [
            (0, Sop::SopPrime, "8f1001a000ff"), // Query the cable
            (1, Sop::Sop, "8f1002a000ff"),      // Query the charger's SVIDs
            (2, Sop::Sop, "a105"),              // GoodCRC
            (3, Sop::SopPrime, "8f5141a000ff3e16001800010000b602e90c41480800"),
            (4, Sop::Sop, "b005"), // Charger: Not_Supported
            (6, Sop::Sop, "8800"), // Get_Sink_Cap
            (7, Sop::Sop, "b005"),
            (8, Sop::Sop, "8f1001a000ff"), // Mismatched command in ACK
            (9, Sop::Sop, "af1142a000ff"),
            (10, Sop::Sop, "8800"),
            (11, Sop::Sop, "9000"), // Same sender
            (12, Sop::Sop, "8800"),
            (100, Sop::Sop, "b005"), // Too late to infer a reply
        ];
        let mut t = Timeline::default();
        let events = frames.map(|(ms, sop, hex)| PdEvent {
            timestamp: DeviceTime::from_millis(ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop,
                wire_data: hex::decode(hex).unwrap().into(),
            },
        });
        t.push_pd_events(&events, Instant::now());
        let filter = EntryFilter {
            good_crc: false,
            diagnostics: false,
        };
        let exchanges = items(&t, [0., 0.2], false, filter);
        assert_eq!(
            exchanges.iter().map(|i| (i.first, i.last)).collect::<Vec<_>>(),
            [
                (0, 3),
                (1, 4),
                (5, 6),
                (7, 7),
                (8, 8),
                (9, 9),
                (10, 10),
                (11, 11),
                (12, 12)
            ]
        );
        assert!(
            exchanges[0]
                .label(&t, false)
                .starts_with("Discover Identity › ACK\nPassive cable")
        );
        assert_eq!(exchanges[1].label(&t, false), "Discover SVIDs › Not_Supported");
        assert_eq!(exchanges[2].label(&t, false), "Get_Sink_Cap › Not_Supported");
        let packets = items(&t, [0., 0.2], true, filter);
        assert!(
            packets[2]
                .label(&t, true)
                .contains("Discover Identity ACK · Passive cable")
        );
    }

    #[test]
    fn inspect_exchange_and_packets_across_viewport_edges() {
        let doc =
            CaptureDocument::read("example".into(), include_bytes!("../tests/fixtures/negotiation.km003c")).unwrap();
        let t = &doc.timeline;
        let (mut app, _tx) = crate::tests::test_app();
        let filter = app.entry_filter();
        let exchanges = items(t, [0.0, 30.0], false, filter);
        assert_eq!(exchanges.len(), 3);
        assert_eq!(
            exchanges[0].label(t, false),
            "Caps › Request › Accept › PS_RDY\nPDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A"
        );
        assert!(exchanges[1].label(t, false).starts_with("Request › Reject\n"));
        assert_eq!(exchanges[2].label(t, false), "Soft_Reset");
        let edge = items(t, [10.040, 10.060], false, filter);
        assert_eq!(edge[0].first, exchanges[0].first);
        app.open_track_item(t, edge[0]);
        assert!(app.pd_packets);
        let range = app.time_view.history.unwrap();
        let packets = items(t, range, true, filter);
        assert_eq!(packets.len(), 4);
        assert_eq!(
            packets
                .iter()
                .map(|p| sender(&t.pd_entries()[p.first].value).name())
                .collect::<Vec<_>>(),
            ["Source", "Sink", "Source", "Source"]
        );
        app.open_track_item(t, packets[2]);
        assert_eq!(app.time_view.history, Some(range));
        assert_eq!(app.selected_index(t), Some(packets[2].first));
        assert!(app.scroll_to_selected);
        assert!(
            items(
                t,
                range,
                true,
                EntryFilter {
                    good_crc: true,
                    ..filter
                }
            )
            .len()
                > packets.len()
        );
    }
}
