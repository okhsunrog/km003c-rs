//! Power negotiations and individual packets on the measurements' time axis.

use crate::timeline_view::{EntryFilter, heading, marker_color, short_label};
use crate::{PowerMonitorApp, readable_color};
use eframe::egui::{self, Align2, Button, Color32, FontId, Rect, Stroke, Ui, pos2, vec2};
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
    fn track_label(self, t: &Timeline, packets: bool, overlay: bool) -> String {
        let label = self.label(t, packets);
        let entry = &t.pd_entries()[self.first].value;
        if let Some(sop) = entry.sop {
            if !sop.is_port() {
                return format!("{sop} · {label}");
            }
            if packets && overlay {
                return format!("{} · {label}", sender(entry).name());
            }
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
    left: f32,
    width: f32,
    row: usize,
    items: Vec<Item>,
    marks: Vec<[f32; 2]>,
}

impl Chip {
    fn group(&mut self, item: Item) {
        self.items.push(item);
        // The count replaces the caption. Release its space for later events.
        self.width = self.width.min(100.0);
    }
}

#[derive(PartialEq)]
struct LayoutKey {
    packets: bool,
    overlay: bool,
    filter: EntryFilter,
    first_pd: u64,
    count: usize,
    origin: u64,
    range: [f64; 2],
    horizontal: [f32; 2],
    pixels_per_point: f32,
}

pub(crate) struct TrackLayout {
    key: LayoutKey,
    lanes: Vec<(Lane, Vec<Chip>)>,
}

impl TrackLayout {
    fn build(ui: &Ui, t: &Timeline, frame: Rect, key: LayoutKey) -> Self {
        let range = key.range;
        let x = |i: usize| {
            let seconds = t.seconds(t.pd_entries()[i].time_ms);
            egui::lerp(
                frame.x_range(),
                ((seconds - range[0]) / (range[1] - range[0])).clamp(0.0, 1.0) as f32,
            )
        };
        let visible = items(t, key.range, key.packets, key.filter);
        let lanes = if key.packets && !key.overlay {
            &[Lane::Source, Lane::Sink, Lane::Other][..]
        } else {
            &[Lane::Exchange][..]
        };
        let mut layout = Vec::new();
        for &lane in lanes {
            // Close labels stagger across two rows. If both are occupied,
            // one menu gives access to every event sharing that space.
            let mut chips: Vec<Chip> = Vec::new();
            let mut tails: [Option<usize>; 2] = [None; 2];
            for &item in &visible {
                if lane != Lane::Exchange && sender(&t.pd_entries()[item.first].value) != lane {
                    continue;
                }
                let anchor = x(item.first);
                if let [Some(top), Some(bottom)] = tails
                    && [top, bottom]
                        .iter()
                        .all(|&i| anchor < chips[i].left + chips[i].width + 4.0)
                {
                    chips[bottom].group(item);
                    continue;
                }
                let label = item.track_label(t, key.packets, key.overlay);
                let size = ui
                    .painter()
                    .layout_no_wrap(label, FontId::proportional(12.0), Color32::WHITE)
                    .size();
                let width = (size.x + 18.0).clamp(1.0, frame.width().clamp(1.0, 380.0));
                let left = anchor.min(frame.right() - width);
                let row = (0..2).find(|&r| tails[r].is_none_or(|i| chips[i].left + chips[i].width + 4.0 <= left));
                if let Some(row) = row {
                    tails[row] = Some(chips.len());
                    chips.push(Chip {
                        left,
                        width,
                        row,
                        items: vec![item],
                        marks: Vec::new(),
                    });
                } else {
                    chips[tails[1].unwrap()].group(item);
                }
            }
            if lane == Lane::Other && chips.is_empty() {
                continue;
            }
            for chip in &mut chips {
                for item in &chip.items {
                    let mark = [x(item.first), x(item.last)];
                    if chip
                        .marks
                        .last()
                        .is_none_or(|prev| mark[0] - prev[1] >= 1.0 || mark[1] > prev[1] + 1.0)
                    {
                        chip.marks.push(mark);
                    }
                }
            }
            layout.push((lane, chips));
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
        let mut clicked = None;
        for (lane, chips) in &self.track_layout.as_ref().unwrap().lanes {
            let h = if !self.pd_packets
                && chips.iter().any(|chip| {
                    let item = chip.items[0];
                    item.request.is_some() || t.pd_entries()[item.last].value.identity_label.is_some()
                }) {
                38.0
            } else {
                23.0
            };
            let (bounds, _) = ui.allocate_exact_size(
                vec2(
                    ui.available_width(),
                    6.0 + h * if chips.iter().any(|chip| chip.row == 1) {
                        2.0
                    } else {
                        1.0
                    },
                ),
                egui::Sense::hover(),
            );
            let track = Rect::from_min_max(pos2(frame.left(), bounds.top()), pos2(frame.right(), bounds.bottom()));
            self.pd_track_rect = Some(self.pd_track_rect.map_or(track, |rect| rect.union(track)));
            ui.painter().text(
                pos2(frame.left() - 5.0, bounds.top() + 7.0),
                Align2::RIGHT_TOP,
                lane.name(),
                FontId::proportional(12.0),
                ui.visuals().text_color(),
            );
            ui.painter().hline(
                frame.x_range(),
                bounds.top() + 2.0,
                ui.visuals().widgets.noninteractive.bg_stroke,
            );
            if chips.is_empty() && *lane == Lane::Exchange && !self.pd_overlay {
                ui.painter().text(
                    pos2(frame.left() + 4.0, bounds.center().y),
                    Align2::LEFT_CENTER,
                    "No exchanges in view",
                    FontId::proportional(12.0),
                    ui.visuals().weak_text_color(),
                );
            }
            for chip in chips {
                let item = chip.items[0];
                let entry = &t.pd_entries()[item.first];
                let color = readable_color(ui, marker_color(&t.pd_entries()[item.last].value));
                let top = bounds.top() + 6.0 + h * chip.row as f32;
                let height = if chip.items.len() > 1 { 21.0 } else { h - 2.0 };
                let rect = Rect::from_min_size(pos2(chip.left, top), vec2(chip.width, height));
                for &[from, to] in &chip.marks {
                    ui.painter()
                        .hline(from..=to, bounds.top() + 2.0, Stroke::new(2.0, color));
                    ui.painter().circle_filled(pos2(from, bounds.top() + 2.0), 2.0, color);
                }
                let label = item.track_label(t, self.pd_packets, self.pd_overlay);
                let grouped = chip.items.len() > 1;
                let caption = if grouped && chip.width < 80.0 {
                    format!("×{}", chip.items.len())
                } else if grouped {
                    format!(
                        "{} {}",
                        chip.items.len(),
                        if self.pd_packets { "packets" } else { "exchanges" }
                    )
                } else {
                    label
                };
                let picked = selected.is_some_and(|i| {
                    chip.items.iter().any(|mark| {
                        mark.first == i || mark.last == i || mark.request == Some(i) || mark.accepted == Some(i)
                    })
                });
                let mut job = egui::text::LayoutJob::simple(
                    caption,
                    FontId::proportional(12.0),
                    color,
                    (chip.width - 8.0).max(1.0),
                );
                job.wrap.max_rows = if h > 23.0 { 2 } else { 1 };
                let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
                let response = ui.place(rect, Button::new(galley).selected(picked));
                if grouped {
                    egui::Popup::menu(&response)
                        .id(ui.make_persistent_id((
                            "pd_cluster",
                            self.pd_packets,
                            t.first_pd_number() + item.first as u64,
                        )))
                        .show(|ui| {
                            let height = ui.spacing().interact_size.y;
                            egui::ScrollArea::vertical().max_height(240.0).show_rows(
                                ui,
                                height,
                                chip.items.len(),
                                |ui, rows| {
                                    for &mark in &chip.items[rows] {
                                        let time = t.seconds(t.pd_entries()[mark.first].time_ms);
                                        let label = mark
                                            .track_label(t, self.pd_packets, self.pd_overlay)
                                            .replace('\n', " · ");
                                        if ui.button(format!("{time:.3} s  {label}")).clicked() {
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
                    ui.strong(heading(t.seconds(entry.time_ms), &entry.value));
                    ui.label(item.track_label(t, self.pd_packets, self.pd_overlay));
                    ui.weak(if grouped {
                        "Choose an event"
                    } else if self.pd_packets {
                        "Show packet details"
                    } else {
                        "Zoom to packets"
                    });
                });
            }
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
