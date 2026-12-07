//! Packet and exchange annotations on the device time axis, shared by the monitor UIs.

use crate::usbpd::PowerRole;
use crate::usbpd::protocol_layer::message::data::vendor_defined::{VdmCommand, VdmCommandType, VdmHeader};
use crate::usbpd::protocol_layer::message::header::DataMessageType;
use crate::usbpd::protocol_layer::message::header::{ControlMessageType, ExtendedMessageType, Header, MessageType};
use crate::{PdLogCategory, PdLogEntry, PdLogKind, Sop, Timeline};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Lane {
    Exchange,
    Source,
    Sink,
    Other,
}

impl Lane {
    pub fn name(self) -> &'static str {
        match self {
            Self::Exchange => "PD",
            Self::Source => "Source",
            Self::Sink => "Sink",
            Self::Other => "Other",
        }
    }
}

pub fn sender(entry: &PdLogEntry) -> Lane {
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
pub struct Item {
    pub first: usize,
    pub last: usize,
    pub request: Option<usize>,
    pub accepted: Option<usize>,
}

impl Item {
    pub fn track_label(self, t: &Timeline, packets: bool) -> String {
        let label = self.label(t, packets);
        let entry = &t.pd_entries()[self.first].value;
        if let Some(sop) = entry.sop.filter(|sop| !sop.is_port()) {
            return format!("{sop} · {label}");
        }
        label
    }

    pub fn label(self, t: &Timeline, packets: bool) -> String {
        let entries = t.pd_entries();
        let Some(request) = self.request.filter(|_| !packets) else {
            let first = &entries[self.first].value;
            let last = &entries[self.last].value;
            if self.first != self.last && query(first) {
                let request = match first.vdm {
                    Some(VdmHeader::Structured(h)) => crate::pd_vdm::command_name(h.command()),
                    _ => first.title.clone(),
                };
                let answer = match last.vdm {
                    Some(VdmHeader::Structured(h)) => crate::pd_vdm::command_type_name(h.command_type()),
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

pub fn items(t: &Timeline, range: [f64; 2], packets: bool, filter: EntryFilter) -> Vec<Item> {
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

/// Which PD entries get a row and a marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryFilter {
    pub good_crc: bool,
    pub diagnostics: bool,
}

impl EntryFilter {
    pub fn keeps(self, entry: &PdLogEntry) -> bool {
        (self.good_crc || !entry.is_good_crc()) && (self.diagnostics || entry.category != PdLogCategory::Diagnostic)
    }
}

/// A short label for a marker or a row: the message name, and the RDO for
/// a Request.
pub fn short_label(entry: &PdLogEntry) -> String {
    if let Some(header) = entry.vdm {
        use crate::usbpd::protocol_layer::message::data::vendor_defined::VdmHeader;
        let mut label = match header {
            VdmHeader::Structured(h) => format!(
                "{} {}",
                crate::pd_vdm::command_name(h.command()),
                crate::pd_vdm::command_type_name(h.command_type())
            ),
            VdmHeader::Unstructured(h) => format!("VDM · VID {:04X}", h.standard_or_vid()),
        };
        if let Some(identity) = &entry.identity_label {
            label.push_str(" · ");
            label.push_str(identity);
        }
        return label;
    }
    match entry.details.first() {
        Some(detail) if detail.starts_with("RDO: ") => format!("{} {}", entry.title, &detail[5..]),
        _ => entry.title.clone(),
    }
}

/// A message's heading on the timeline's own axis, such as
/// `20.004 s · SOP: Reject (ID=2, Source/Dfp)`.
pub fn heading(seconds: f64, entry: &PdLogEntry) -> String {
    let sop = entry.sop.map(|sop| format!("{sop}: ")).unwrap_or_default();
    let header = entry
        .header
        .as_ref()
        .map(|header| format!(" ({header})"))
        .unwrap_or_default();
    format!("{seconds:.3} s · {sop}{}{header}", entry.title)
}

pub struct Group {
    bucket: u64,
    pub items: Vec<Item>,
    pub anchor_time: f64,
    pub span: [f64; 2],
    pub caption: String,
    pub sender: Lane,
}

impl Group {
    fn new(bucket: u64, item: Item, sender: Lane) -> Self {
        Self {
            bucket,
            items: vec![item],
            sender,
            anchor_time: 0.0,
            span: [0.0; 2],
            caption: String::new(),
        }
    }
}

/// Group adjacent packets from the same row into nested device-time intervals.
pub fn groups(
    t: &Timeline,
    range: [f64; 2],
    width: f32,
    row_count: usize,
    packets: bool,
    overlay: bool,
    filter: EntryFilter,
) -> Vec<(Lane, Vec<Vec<Group>>)> {
    assert!(row_count > 0);
    // Nested, device-time-aligned intervals. A pan leaves them alone;
    // zooming in can only subdivide them. Width is independent of text.
    let ms_per_point = (range[1] - range[0]) * 1000.0 / f64::from(width.max(1.0));
    let bucket_ms = 1_u64 << ((18.0 * ms_per_point).log2().floor() as u32).min(62);
    let pad = bucket_ms as f64 / 1000.0;
    let visible = items(t, [range[0] - pad, range[1] + pad], packets, filter);
    let lanes = if packets && !overlay {
        &[Lane::Source, Lane::Sink, Lane::Other][..]
    } else {
        &[Lane::Exchange][..]
    };
    let entries = t.pd_entries();
    let mut layout = Vec::new();
    for &lane in lanes {
        let mut rows = (0..row_count).map(|_| Vec::<Group>::new()).collect::<Vec<_>>();
        for &item in &visible {
            let origin = sender(&entries[item.first].value);
            if lane != Lane::Exchange && origin != lane {
                continue;
            }
            // Absolute packet numbers survive panning, filtering and live ring eviction.
            let number = t.first_pd_number() + item.first as u64;
            let row = &mut rows[(number % row_count as u64) as usize];
            let bucket = entries[item.first].time_ms / bucket_ms;
            if let Some(chip) = row.last_mut().filter(|chip| chip.bucket == bucket) {
                chip.items.push(item);
                if chip.sender != origin {
                    chip.sender = Lane::Other;
                }
            } else {
                row.push(Group::new(bucket, item, origin));
            }
        }
        for row in &mut rows {
            row.retain_mut(|chip| {
                let first = chip.items[0].first;
                let last = chip.items.iter().map(|item| item.last).max().unwrap();
                chip.span = [t.seconds(entries[first].time_ms), t.seconds(entries[last].time_ms)];
                if chip.span[1] < range[0] - 1e-9 || chip.span[0] > range[1] + 1e-9 {
                    return false;
                }
                // Anchor to a real member, even for a pair with empty time between it.
                let middle = chip.items[(chip.items.len() - 1) / 2].first;
                chip.anchor_time = t.seconds(entries[middle].time_ms);
                let in_view = range[0]..=range[1];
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
                    chip.items[0].track_label(t, packets)
                } else {
                    format!("×{}", chip.items.len())
                };
                true
            });
        }
        if lane != Lane::Other || rows.iter().any(|row| !row.is_empty()) {
            layout.push((lane, rows));
        }
    }
    layout
}

pub fn overlay_rows(height: f32) -> usize {
    if height >= 280.0 {
        5
    } else if height < 130.0 {
        2
    } else {
        3
    }
}

/// Bounds for a centered caption inside its own cell between neighboring anchors.
pub fn caption_bounds(anchor: f32, left: f32, right: f32, natural: f32) -> [f32; 2] {
    let cell = (right - left).max(0.0);
    let gap = 3.0_f32.min(cell * 0.2);
    let width = natural.min(320.0).min(cell - gap);
    let start = (anchor - width * 0.5).max(left + gap * 0.5).min(right - width);
    [start, start + width]
}
