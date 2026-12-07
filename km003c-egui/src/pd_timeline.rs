//! The bounded USB PD log and its selectable, optionally paused view.
use eframe::egui::{self, Align, Color32, FontId, TextEdit, TextStyle, text::LayoutJob};
use km003c_lib::bytes::Bytes;
use km003c_lib::pd_log::format_hex;
use km003c_lib::{DeviceTime, PdLogCategory, PdLogEntry, PdTraceCategory, PdTraceEntry};
use std::{collections::VecDeque, ops::Deref};

use crate::readable_color;

#[derive(Clone)]
pub struct PdLogRow {
    pub entry: PdLogEntry,
    pub first_timestamp: DeviceTime,
    pub count: u64,
    /// The record of the latest repeat of a grouped diagnostic.
    pub latest_raw: Option<Bytes>,
}

impl From<PdLogEntry> for PdLogRow {
    fn from(entry: PdLogEntry) -> Self {
        Self {
            first_timestamp: entry.timestamp,
            entry,
            count: 1,
            latest_raw: None,
        }
    }
}

impl Deref for PdLogRow {
    type Target = PdLogEntry;
    fn deref(&self) -> &Self::Target {
        &self.entry
    }
}

impl PdLogRow {
    pub fn summary(&self) -> String {
        if self.count == 1 {
            self.entry.summary()
        } else {
            format!(
                "{} · ×{} since {:.3}s",
                self.entry.summary(),
                self.count,
                self.first_timestamp.as_seconds()
            )
        }
    }
}

/// Errors and diagnostics repeating within this time join the earlier row.
const REPEAT_WINDOW_MS: u32 = 2_000;

/// Whether `entry` repeats the error or diagnostic in `row`: the same event,
/// with the same bytes for an error and the same flags byte for an unknown
/// status record, whose other bytes vary.
fn repeats(row: &PdLogRow, entry: &PdLogEntry) -> bool {
    let same_bytes = if entry.category == PdLogCategory::Diagnostic {
        row.raw.first() == entry.raw.first()
    } else {
        row.raw == entry.raw
    };
    row.kind == entry.kind
        && row.category == entry.category
        && row.sop == entry.sop
        && row.sent_by_meter == entry.sent_by_meter
        && same_bytes
        && entry
            .timestamp
            .since(row.timestamp)
            .is_some_and(|elapsed| elapsed <= REPEAT_WINDOW_MS)
}

pub fn push(log: &mut VecDeque<PdLogRow>, entry: PdLogEntry, capacity: usize) {
    if matches!(entry.category, PdLogCategory::Error | PdLogCategory::Diagnostic)
        && let Some(row) = log.iter_mut().rev().take(64).find(|row| repeats(row, &entry))
    {
        row.count += 1;
        row.entry.timestamp = entry.timestamp;
        if entry.category == PdLogCategory::Diagnostic {
            row.latest_raw = Some(entry.raw);
        }
        return;
    }
    log.push_back(entry.into());
    while log.len() > capacity {
        log.pop_front();
    }
}

enum TimelineEntry<'a> {
    Protocol(&'a PdLogRow),
    FirmwareTrace(&'a PdTraceEntry),
}

impl TimelineEntry<'_> {
    fn timestamp(&self) -> DeviceTime {
        match self {
            Self::Protocol(entry) => entry.timestamp,
            Self::FirmwareTrace(entry) => entry.timestamp,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TimelineFilter {
    pub protocol: bool,
    pub good_crc: bool,
    pub diagnostics: bool,
    pub trace: bool,
}

fn entries<'a>(
    protocol_log: &'a VecDeque<PdLogRow>,
    trace_log: &'a VecDeque<PdTraceEntry>,
    filter: TimelineFilter,
) -> Vec<TimelineEntry<'a>> {
    let mut timeline = Vec::with_capacity(protocol_log.len() + trace_log.len());
    if filter.protocol {
        timeline.extend(
            protocol_log
                .iter()
                .filter(|entry| {
                    (filter.good_crc || !entry.is_good_crc())
                        && (filter.diagnostics || entry.category != PdLogCategory::Diagnostic)
                })
                .map(TimelineEntry::Protocol),
        );
    }
    if filter.trace {
        timeline.extend(trace_log.iter().map(TimelineEntry::FirmwareTrace));
    }
    timeline.sort_by_key(|entry| entry.timestamp().as_millis());
    timeline
}

struct TimelineSnapshot {
    protocol: VecDeque<PdLogRow>,
    trace: VecDeque<PdTraceEntry>,
}

#[derive(PartialEq)]
struct DocumentStyle {
    filter: TimelineFilter,
    font: FontId,
    dark_mode: bool,
}

#[derive(Default)]
pub(super) struct TimelineView {
    snapshot: Option<TimelineSnapshot>,
    document: Option<(DocumentStyle, LayoutJob)>,
    reset_selection: bool,
    scroll_to_latest: bool,
}

impl TimelineView {
    pub fn is_paused(&self) -> bool {
        self.snapshot.is_some()
    }

    pub fn pause(&mut self, protocol: &VecDeque<PdLogRow>, trace: &VecDeque<PdTraceEntry>) {
        self.snapshot = Some(TimelineSnapshot {
            protocol: protocol.clone(),
            trace: trace.clone(),
        });
    }

    pub fn resume(&mut self, follow_latest: bool) {
        self.snapshot = None;
        self.document = None;
        self.reset_selection = true;
        self.scroll_to_latest = follow_latest;
    }

    pub fn invalidate_live(&mut self) {
        if !self.is_paused() {
            self.document = None;
        }
    }

    pub fn filters_changed(&mut self) {
        self.reset_selection = true;
    }

    pub fn scroll_to_latest(&mut self) {
        self.scroll_to_latest = true;
    }

    pub fn counts(&self, protocol: &VecDeque<PdLogRow>, trace: &VecDeque<PdTraceEntry>) -> (usize, usize) {
        self.snapshot
            .as_ref()
            .map_or((protocol.len(), trace.len()), |snapshot| {
                (snapshot.protocol.len(), snapshot.trace.len())
            })
    }

    pub fn document(
        &mut self,
        ui: &egui::Ui,
        protocol: &VecDeque<PdLogRow>,
        trace: &VecDeque<PdTraceEntry>,
        filter: TimelineFilter,
    ) -> &LayoutJob {
        let mut font = TextStyle::Monospace.resolve(ui.style());
        font.size = ui.text_style_height(&TextStyle::Monospace);
        let style = DocumentStyle {
            filter,
            font,
            dark_mode: ui.visuals().dark_mode,
        };
        if self.document.as_ref().is_none_or(|(current, _)| *current != style) {
            let (protocol, trace) = self
                .snapshot
                .as_ref()
                .map_or((protocol, trace), |snapshot| (&snapshot.protocol, &snapshot.trace));
            let document = format_document(ui, entries(protocol, trace, filter), &style.font);
            self.document = Some((style, document));
        }
        &self.document.as_ref().unwrap().1
    }

    pub fn show(
        &mut self,
        ui: &mut egui::Ui,
        protocol: &VecDeque<PdLogRow>,
        trace: &VecDeque<PdTraceEntry>,
        filter: TimelineFilter,
        follow_latest: bool,
        copy_all: bool,
    ) {
        let paused = self.is_paused();
        let reset_selection = std::mem::take(&mut self.reset_selection);
        let scroll_to_latest = std::mem::take(&mut self.scroll_to_latest);
        let document = self.document(ui, protocol, trace, filter);
        if copy_all && !document.text.is_empty() {
            ui.copy_text(document.text.clone());
        }

        let output = egui::ScrollArea::vertical()
            .id_salt("pd_timeline_scroll")
            .auto_shrink([false; 2])
            .stick_to_bottom(follow_latest && !paused)
            .show(ui, |ui| {
                let id = ui.make_persistent_id("pd_timeline_text");
                if reset_selection && let Some(mut state) = TextEdit::load_state(ui.ctx(), id) {
                    state.cursor.set_char_range(None);
                    TextEdit::store_state(ui.ctx(), id, state);
                }

                let mut text = document.text.as_str();
                let mut layouter = |ui: &egui::Ui, _: &dyn egui::TextBuffer, wrap_width| {
                    let mut job = document.clone();
                    job.wrap.max_width = wrap_width;
                    ui.fonts_mut(|fonts| fonts.layout_job(job))
                };
                let output = TextEdit::multiline(&mut text)
                    .id(id)
                    .layouter(&mut layouter)
                    .desired_rows(1)
                    .desired_width(f32::INFINITY)
                    .frame(egui::Frame::NONE)
                    .show(ui);

                if scroll_to_latest {
                    output.response.scroll_to_me(Some(Align::BOTTOM));
                }
                if output.response.dragged_by(egui::PointerButton::Primary) {
                    scroll_while_selecting(ui);
                }
                output
                    .cursor_range
                    .is_some_and(|range| output.response.has_focus() && !range.is_empty())
            });

        // A live entry can disappear from the ring buffer while it is selected.
        // Freeze the document as soon as the user starts selecting text.
        if output.inner && !paused {
            self.pause(protocol, trace);
            ui.ctx().request_repaint();
        }
    }
}

fn scroll_while_selecting(ui: &egui::Ui) {
    let clip = ui.clip_rect();
    let edge = 24.0_f32.min(clip.height() * 0.25);
    if edge <= 0.0 {
        return;
    }
    let delta = ui.input(|input| {
        let Some(pointer) = input.pointer.interact_pos() else {
            return 0.0;
        };
        let up = ((clip.top() + edge - pointer.y) / edge).clamp(0.0, 1.0);
        let down = ((pointer.y - clip.bottom() + edge) / edge).clamp(0.0, 1.0);
        (up - down) * 480.0 * input.stable_dt.min(1.0 / 30.0)
    });
    if delta != 0.0 {
        ui.scroll_with_delta_animation(egui::vec2(0.0, delta), egui::style::ScrollAnimation::none());
        ui.ctx().request_repaint();
    }
}

/// The colour of a protocol entry, for dark backgrounds; see
/// [`readable_color`] for light ones.
pub(crate) fn category_color(category: PdLogCategory) -> Color32 {
    match category {
        PdLogCategory::Connect => Color32::GREEN,
        PdLogCategory::Disconnect => Color32::RED,
        PdLogCategory::Reset => Color32::from_rgb(217, 70, 239),
        PdLogCategory::SourceCaps => Color32::from_rgb(100, 149, 237),
        PdLogCategory::Request => Color32::YELLOW,
        PdLogCategory::Diagnostic | PdLogCategory::Control => Color32::GRAY,
        PdLogCategory::Extended => Color32::from_rgb(255, 165, 0),
        PdLogCategory::Error => Color32::from_rgb(255, 80, 80),
    }
}

fn format_document(ui: &egui::Ui, timeline: Vec<TimelineEntry<'_>>, font: &FontId) -> LayoutJob {
    let mut document = LayoutJob::default();
    let mut append = |line: &str, color| {
        if !document.text.is_empty() {
            document.append("\n", 0.0, egui::TextFormat::simple(font.clone(), color));
        }
        document.append(line, 0.0, egui::TextFormat::simple(font.clone(), color));
    };
    for entry in timeline {
        match entry {
            TimelineEntry::Protocol(entry) => {
                let color = readable_color(ui, category_color(entry.category));
                append(&format!("[WIRE] {}", entry.summary()), color);
                for detail in &entry.details {
                    append(&format!("       {detail}"), color);
                }
                if let Some(raw) = &entry.latest_raw {
                    append(&format!("       Latest: {}", format_hex(raw)), color);
                }
            }
            TimelineEntry::FirmwareTrace(entry) => {
                let color = match entry.category {
                    PdTraceCategory::TypeCState => Color32::from_rgb(100, 200, 255),
                    PdTraceCategory::ProtocolEvent => readable_color(ui, Color32::LIGHT_GREEN),
                    _ => readable_color(ui, Color32::YELLOW),
                };
                append(&format!("[FW]   {}", entry.summary()), color);
            }
        }
    }
    document
}

#[cfg(test)]
mod tests {
    use super::*;
    use km003c_lib::Sop;
    use km003c_lib::pd_log::PdLogKind;
    use km003c_lib::usbpd::protocol_layer::message::header::{ControlMessageType, MessageType};
    #[test]
    fn pd_timeline_filters_and_orders_both_sources() {
        let wire = |kind: ControlMessageType, title: &str| PdLogEntry {
            timestamp: DeviceTime::from_millis(12_250),
            kind: PdLogKind::Message(MessageType::Control(kind)),
            category: PdLogCategory::Control,
            sop: Some(Sop::Sop),
            sent_by_meter: false,
            title: title.to_string(),
            header: None,
            details: Vec::new(),
            raw: Bytes::new(),
        };
        let protocol_log = VecDeque::from([
            wire(ControlMessageType::Accept, "Accept").into(),
            wire(ControlMessageType::GoodCRC, "GoodCRC").into(),
        ]);
        let trace = km003c_lib::PdTrace {
            layout: km003c_lib::FirmwareLayout::V1,
            state_events: vec![km003c_lib::PdTraceStateEvent {
                state: km003c_lib::PdTypeCState::AttachedSink,
                timestamp: km003c_lib::DeviceTime::from_millis(11_000),
            }],
            protocol_events: Vec::new(),
        };
        let trace_log = VecDeque::from(trace.entries());
        let all = TimelineFilter {
            protocol: true,
            good_crc: true,
            diagnostics: true,
            trace: true,
        };

        let combined = entries(&protocol_log, &trace_log, all);
        assert_eq!(combined.len(), 3);
        assert!(matches!(combined[0], TimelineEntry::FirmwareTrace(_)));
        assert!(matches!(combined[1], TimelineEntry::Protocol(_)));

        let protocol_only = entries(&protocol_log, &trace_log, TimelineFilter { trace: false, ..all });
        assert_eq!(protocol_only.len(), 2);
        assert!(matches!(protocol_only[0], TimelineEntry::Protocol(_)));

        let without_good_crc = entries(&protocol_log, &trace_log, TimelineFilter { good_crc: false, ..all });
        assert_eq!(without_good_crc.len(), 2);
        assert!(
            without_good_crc
                .iter()
                .all(|entry| !matches!(entry, TimelineEntry::Protocol(entry) if entry.is_good_crc()))
        );
    }

    fn diagnostic(time_ms: u32, raw: &[u8]) -> PdLogEntry {
        PdLogEntry {
            timestamp: DeviceTime::from_millis(time_ms),
            kind: PdLogKind::UnknownStatus { code: 0x02 },
            category: PdLogCategory::Diagnostic,
            sop: None,
            sent_by_meter: false,
            title: "Unknown status record 0x02".into(),
            header: None,
            details: vec![format!("Flags: {:02X}", raw[0]), format!("Raw: {}", format_hex(raw))],
            raw: Bytes::copy_from_slice(raw),
        }
    }

    #[test]
    fn paused_document_survives_live_buffer_eviction() {
        let mut view = TimelineView::default();
        let mut protocol = VecDeque::from([diagnostic(1_000, &[0x45, 0x01]).into()]);
        let trace = VecDeque::new();
        let filter = TimelineFilter {
            protocol: true,
            good_crc: true,
            diagnostics: true,
            trace: false,
        };

        let output = egui::Context::default().run_ui(Default::default(), |ui| {
            let original = view.document(ui, &protocol, &trace, filter).text.clone();
            assert!(original.contains("\n       Raw: 45 01"));
            view.pause(&protocol, &trace);

            push(&mut protocol, diagnostic(4_000, &[0x45, 0x02]), 1);
            view.invalidate_live();
            assert_eq!(view.document(ui, &protocol, &trace, filter).text, original);
            let hidden = TimelineFilter {
                diagnostics: false,
                ..filter
            };
            assert!(view.document(ui, &protocol, &trace, hidden).text.is_empty());
            assert_eq!(view.document(ui, &protocol, &trace, filter).text, original);

            view.resume(true);
            assert!(
                view.document(ui, &protocol, &trace, filter)
                    .text
                    .contains("\n       Raw: 45 02")
            );
        });
        // The frame's font atlas update has nowhere to go in a test.
        output.drop_without_applying_deltas();
    }
    #[test]
    fn errors_only_group_when_the_original_payload_matches() {
        let mut log = VecDeque::new();
        let error = |time_ms, raw: &[u8]| PdLogEntry {
            timestamp: DeviceTime::from_millis(time_ms),
            kind: PdLogKind::ParseError,
            category: PdLogCategory::Error,
            sop: Some(Sop::Sop),
            sent_by_meter: false,
            title: "Parse error".into(),
            header: None,
            details: vec![format!("Hex: {}", format_hex(raw))],
            raw: Bytes::copy_from_slice(raw),
        };
        push(&mut log, error(0, &[1, 2]), 10);
        push(&mut log, error(100, &[1, 2]), 10);
        push(&mut log, error(200, &[1, 3]), 10);
        push(&mut log, error(2_300, &[1, 3]), 10);
        assert_eq!(log.len(), 3, "a repeat after the window starts a new row");
        assert_eq!(log[0].count, 2);
        assert_eq!(log[1].raw, &[1, 3][..]);
    }

    #[test]
    fn repeated_diagnostics_keep_counts_time_span_and_distinct_raw_payloads() {
        let mut log = VecDeque::new();
        for i in 0..1000u32 {
            let [low, high, ..] = i.to_le_bytes();
            push(&mut log, diagnostic(i * 100, &[0x45, low, high, 0, 0, 0x02]), 100);
        }
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].count, 1000);
        assert_eq!(log[0].first_timestamp, DeviceTime::from_millis(0));
        assert_eq!(log[0].timestamp, DeviceTime::from_millis(99_900));
        assert_eq!(log[0].latest_raw.as_deref(), Some(&[0x45, 0xE7, 0x03, 0, 0, 0x02][..]));
        assert_eq!(log[0].raw, &[0x45, 0, 0, 0, 0, 0x02][..]);
        push(&mut log, diagnostic(100_000, &[0x80, 0x01, 0, 0, 0, 0x02]), 100);
        assert_eq!(log.len(), 2, "different raw payloads must not be lost");
    }
}
