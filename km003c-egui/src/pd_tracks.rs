//! Power negotiations and individual packets on the measurements' time axis.

use crate::timeline_view::{EntryFilter, heading, marker_color};
use crate::{PowerMonitorApp, readable_color};
use eframe::egui::{self, Align2, Color32, FontId, Rect, Stroke, Ui, pos2, vec2};
use km003c_lib::Timeline;
use km003c_lib::pd_tracks::{Group, Item, Lane, caption_bounds, groups, overlay_rows};

struct Chip {
    group: Group,
    galley: Option<std::sync::Arc<egui::Galley>>,
    horizontal: egui::Rangef,
    hit_rect: Rect,
}

impl std::ops::Deref for Chip {
    type Target = Group;
    fn deref(&self) -> &Group {
        &self.group
    }
}

impl Chip {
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
                self.group.caption.clone(),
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

trait LaneTint {
    fn tint(self, dark: bool, normal: Color32) -> Color32;
}
impl LaneTint for Lane {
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
        let mut layout = Vec::new();
        for (lane, groups) in groups(
            t,
            key.range,
            frame.width(),
            key.rows,
            key.packets,
            key.overlay,
            key.filter,
        ) {
            let mut rows = Vec::new();
            for groups in groups {
                let mut row: Vec<_> = groups
                    .into_iter()
                    .map(|group| Chip {
                        group,
                        galley: None,
                        horizontal: egui::Rangef::NOTHING,
                        hit_rect: Rect::NOTHING,
                    })
                    .collect();
                // Give each label the space up to the midpoint to its neighbours.
                // Long captions are clipped in their own row and never displace a packet.
                let mut left = frame.left();
                for i in 0..row.len() {
                    let anchor = key.x(row[i].anchor_time).clamp(frame.left(), frame.right());
                    let right = row.get(i + 1).map_or(frame.right(), |next| {
                        let next_x = key.x(next.anchor_time).clamp(frame.left(), frame.right());
                        (anchor + next_x) * 0.5
                    });
                    let natural = ui
                        .painter()
                        .layout_no_wrap(row[i].caption.clone(), FontId::proportional(12.0), Color32::WHITE)
                        .size()
                        .x
                        + 10.0;
                    let [start, end] = caption_bounds(anchor, left, right, natural);
                    row[i].horizontal = egui::Rangef::new(start, end);
                    left = right;
                }
                rows.push(row);
            }
            layout.push((lane, rows));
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
            rows: if self.pd_overlay && self.pd_packets {
                overlay_rows(frame.height())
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
    use km003c_lib::{
        Sop,
        pd_tracks::{items, sender},
    };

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
        let stairs = km003c_lib::pd_tracks::PacketStairs::new(t.clone(), filter);
        assert_eq!(stairs.unsupported_request(4), Some(1));
        assert_eq!(stairs.unsupported_request(6), Some(5));
        assert_eq!(stairs.unsupported_request(10), None); // same sender
        assert_eq!(stairs.unsupported_request(12), None); // late reply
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
