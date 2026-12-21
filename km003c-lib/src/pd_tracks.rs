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

/// Whether a message asks the other side for an answer: a structured VDM
/// REQ (but an Attention), a Get_* message, a swap, Soft_Reset or
/// Data_Reset. A Request is a step of a negotiation instead.
fn query(entry: &PdLogEntry) -> bool {
    use ControlMessageType as C;
    use ExtendedMessageType as E;
    match entry.kind {
        PdLogKind::Message(MessageType::Control(
            C::GetSourceCap
            | C::GetSinkCap
            | C::GetSourceCapExtended
            | C::GetStatus
            | C::GetPpsStatus
            | C::GetCountryCodes
            | C::GetSinkCapExtended
            | C::GetSourceInfo
            | C::GetRevision
            | C::DrSwap
            | C::PrSwap
            | C::VconnSwap
            | C::FrSwap
            | C::DataReset
            | C::SoftReset,
        ))
        | PdLogKind::Message(MessageType::Extended(E::GetManufacturerInfo | E::GetBatteryCap | E::GetBatteryStatus))
        | PdLogKind::Message(MessageType::Data(DataMessageType::GetCountryInfo)) => true,
        _ => matches!(entry.vdm, Some(VdmHeader::Structured(h))
            if h.command_type() == VdmCommandType::InitiatorREQ && h.command() != VdmCommand::Attention),
    }
}

/// Whether `reply` answers the query `request`, as the USB PD
/// specification allows: a VDM REQ with an ACK, NAK or BUSY for the same
/// command, a Get_* message with what it asks for, a swap with Accept,
/// Reject or Wait, Soft_Reset with Accept; and every query but Soft_Reset
/// with Not_Supported. The two must come from opposite ends: SOP's bit 8 is
/// the sender's power role, and on SOP' and SOP'' it tells the cable plug
/// from the port.
fn answers(request: &PdLogEntry, reply: &PdLogEntry) -> bool {
    use ControlMessageType as C;
    use ExtendedMessageType as E;
    let role = |e: &PdLogEntry| {
        Header::from_bytes(e.raw.get(..2)?)
            .ok()
            .map(|h| matches!(h.port_power_role(), PowerRole::Source))
    };
    if !matches!((role(request), role(reply)), (Some(a), Some(b)) if a != b) {
        return false;
    }
    let PdLogKind::Message(asked) = request.kind else {
        return false;
    };
    let PdLogKind::Message(answer) = reply.kind else {
        return false;
    };
    let control = |control| MessageType::Control(control);
    if answer == control(C::NotSupported) {
        return asked != control(C::SoftReset);
    }
    if let (Some(VdmHeader::Structured(a)), Some(VdmHeader::Structured(b))) = (request.vdm, reply.vdm) {
        return b.command_type() != VdmCommandType::InitiatorREQ
            && a.command() == b.command()
            && a.standard_or_vid() == b.standard_or_vid()
            && a.object_position() == b.object_position();
    }
    let expected: &[MessageType] = match asked {
        MessageType::Control(C::GetSourceCap) => &[
            MessageType::Data(DataMessageType::SourceCapabilities),
            MessageType::Control(C::Reject),
        ],
        MessageType::Control(C::GetSinkCap) => &[
            MessageType::Data(DataMessageType::SinkCapabilities),
            MessageType::Control(C::Reject),
        ],
        MessageType::Control(C::GetSourceCapExtended) => &[MessageType::Extended(E::SourceCapabilitiesExtended)],
        MessageType::Control(C::GetStatus) => &[MessageType::Extended(E::Status)],
        MessageType::Control(C::GetPpsStatus) => &[MessageType::Extended(E::PpsStatus)],
        MessageType::Control(C::GetCountryCodes) => &[MessageType::Extended(E::CountryCodes)],
        MessageType::Control(C::GetSinkCapExtended) => &[MessageType::Extended(E::SinkCapabilitiesExtended)],
        MessageType::Control(C::GetSourceInfo) => &[MessageType::Data(DataMessageType::SourceInfo)],
        MessageType::Control(C::GetRevision) => &[MessageType::Data(DataMessageType::Revision)],
        MessageType::Control(C::DrSwap | C::PrSwap | C::VconnSwap | C::FrSwap | C::DataReset) => &[
            MessageType::Control(C::Accept),
            MessageType::Control(C::Reject),
            MessageType::Control(C::Wait),
        ],
        MessageType::Control(C::SoftReset) => &[MessageType::Control(C::Accept)],
        MessageType::Extended(E::GetManufacturerInfo) => &[MessageType::Extended(E::ManufacturerInfo)],
        MessageType::Extended(E::GetBatteryCap) => &[MessageType::Extended(E::BatteryCapabilities)],
        MessageType::Extended(E::GetBatteryStatus) => &[MessageType::Data(DataMessageType::BatteryStatus)],
        MessageType::Data(DataMessageType::GetCountryInfo) => &[MessageType::Extended(E::CountryInfo)],
        _ => &[],
    };
    expected.contains(&answer)
}

/// How long a query waits for its answer before another message is no
/// longer taken for one: the sender's response timers are tens of
/// milliseconds, and a partial capture must not link across its gaps.
fn query_timeout_ms(request: &PdLogEntry) -> u64 {
    match request.vdm {
        Some(VdmHeader::Structured(h)) if matches!(h.command(), VdmCommand::EnterMode | VdmCommand::ExitMode) => 50,
        Some(_) => 30,
        None => 33,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Item {
    pub first: usize,
    pub last: usize,
    pub request: Option<usize>,
    pub accepted: Option<usize>,
    /// A reply in this exchange, by timeline index, that could also answer
    /// another message still waiting then, such as a Not_Supported after a
    /// Discover SVIDs REQ and a Request: `(reply, other)`.
    pub ambiguous: Option<(usize, usize)>,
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
    // Queries waiting for their answer, by item, oldest first: several can
    // wait at once, one from each end and on each SOP.
    let mut waiting: Vec<usize> = Vec::new();
    for i in t.pd_entries_in(&(start.saturating_sub(pad)..=end.saturating_add(pad))) {
        let entry = &entries[i].value;
        if !filter.keeps(entry) || (!packets && entry.is_good_crc()) {
            continue;
        }
        if !packets && entry.sop.is_none() && entry.category != PdLogCategory::Diagnostic {
            // A connection change or a reset: nothing is answered across it.
            waiting.clear();
        }
        let current = step(entry);
        // What this message may answer: the negotiation step it would
        // continue, and the queries it answers in time.
        let negotiation = pending.filter(|&index| {
            let prev = &entries[result[index].last];
            let joins = matches!(
                (step(&prev.value), current),
                (Step::Offer, Step::Request)
                    | (Step::Request, Step::Accept | Step::Declined)
                    | (Step::Accept, Step::Ready)
            );
            joins && (prev.time_ms..=prev.time_ms.saturating_add(MAX_STEP_MS)).contains(&entries[i].time_ms)
        });
        let mut candidates: Vec<(bool, usize, Option<usize>)> = Vec::new();
        if !packets {
            waiting.retain(|&index| {
                let asked = &entries[result[index].first];
                entries[i].time_ms.saturating_sub(asked.time_ms) <= query_timeout_ms(&asked.value)
            });
            for (slot, &index) in waiting.iter().enumerate() {
                let asked = &entries[result[index].first];
                if asked.value.sop == entry.sop && answers(&asked.value, entry) {
                    candidates.push((true, result[index].first, Some(slot)));
                }
            }
            if let Some(index) = negotiation {
                // Not_Supported is no answer to a Request, but a source may
                // send it anyway.
                let valid = !(current == Step::Declined
                    && entry.kind == PdLogKind::Message(MessageType::Control(ControlMessageType::NotSupported)));
                candidates.push((valid, result[index].last, None));
            }
        }
        // A valid answer first, then the latest message asked.
        candidates.sort_by_key(|&(valid, asked, _)| std::cmp::Reverse((valid, asked)));
        let other = candidates.get(1).map(|&(_, asked, _)| asked);
        if let Some(&(_, _, Some(slot))) = candidates.first() {
            let index = waiting.remove(slot);
            let item = &mut result[index];
            item.last = i;
            if let Some(other) = other {
                item.ambiguous = Some((i, other));
            }
            continue;
        }
        if let Some(index) = negotiation {
            let item = &mut result[index];
            item.last = i;
            if let Some(other) = other {
                item.ambiguous = Some((i, other));
            }
            match current {
                Step::Request => item.request = Some(i),
                Step::Accept => item.accepted = Some(i),
                _ => pending = None,
            }
            continue;
        }
        if !packets
            && entry.sop.is_some_and(Sop::is_port)
            && entry.kind == PdLogKind::Message(MessageType::Control(ControlMessageType::SoftReset))
        {
            // Soft_Reset abandons whatever was under way on SOP.
            pending = None;
            waiting.retain(|&index| entries[result[index].first].value.sop != entry.sop);
        }
        if !packets && query(entry) {
            waiting.push(result.len());
        } else if !packets && entry.sop.is_none_or(Sop::is_port) && entry.category != PdLogCategory::Diagnostic {
            // A cable conversation, a query or a diagnostic record may
            // interleave with a negotiation on SOP.
            pending = matches!(current, Step::Offer | Step::Request).then_some(result.len());
        }
        result.push(Item {
            first: i,
            last: i,
            request: (current == Step::Request).then_some(i),
            accepted: None,
            ambiguous: None,
        });
    }
    result.retain(|item| entries[item.last].time_ms >= start && entries[item.first].time_ms <= end);
    result
}

/// Which PD entries get a row and a marker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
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

/// The PD entry at `index` of `timeline` as text, the way the apps copy it:
/// its [`heading`], then its details and raw bytes indented.
pub fn entry_text(timeline: &Timeline, index: usize) -> Option<String> {
    let entry = timeline.pd_entries().get(index)?;
    let mut text = heading(timeline.seconds(entry.time_ms), &entry.value);
    text.push('\n');
    for detail in &entry.value.details {
        text.push_str(&format!("    {detail}\n"));
    }
    if !entry.value.raw.is_empty() {
        text.push_str(&format!("    Raw: {}\n", crate::pd_log::format_hex(&entry.value.raw)));
    }
    Some(text)
}

/// The firmware trace entry at `index` of `timeline` as one line of text.
pub fn trace_text(timeline: &Timeline, index: usize) -> Option<String> {
    let entry = timeline.trace_entries().get(index)?;
    Some(format!(
        "{:.3} s · FW {}: {}\n",
        timeline.seconds(entry.time_ms),
        entry.value.source,
        entry.value.label
    ))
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

/// Row assignments for the PD entries of a timeline. A cable exchange
/// immediately followed by a power offer shares its staircase with the
/// negotiation. Unmatched traffic uses a short idle gap as a visual separator.
/// Within a staircase, ties retain capture order and filtered packets take no space.
///
/// The rows refer to entries by index, so they hold for the timeline they were
/// built from until its PD entries change; build them again then.
#[derive(Default)]
pub struct PacketStairs {
    filter: EntryFilter,
    // (ordinal among visible members, total visible members) by timeline index.
    positions: Vec<(usize, usize)>,
    unsupported_requests: std::collections::BTreeMap<usize, usize>,
}

impl PacketStairs {
    pub fn new(t: &Timeline, filter: EntryFilter) -> Self {
        const IDLE_GAP_MS: u64 = 64;
        let entries = t.pd_entries();
        let mut positions = vec![(0, 0); entries.len()];
        let mut unsupported_requests = std::collections::BTreeMap::new();
        if let (Some(first), Some(last)) = (entries.front(), entries.back()) {
            let range = [t.seconds(first.time_ms), t.seconds(last.time_ms)];
            let mut exchanges = items(t, range, false, filter)
                .into_iter()
                .filter(|item| item.last > item.first)
                .peekable();
            let mut previous = None;
            let mut exchange_end: Option<usize> = None;
            let mut run = Vec::new();
            for (i, entry) in entries.iter().enumerate().filter(|(_, e)| filter.keeps(&e.value)) {
                let starts = exchanges.next_if(|item| item.first == i);
                let inside = exchange_end.is_some_and(|end| i <= end);
                let idle = previous.is_some_and(|ms| entry.time_ms.saturating_sub(ms) > IDLE_GAP_MS);
                // Interleaved SOP and cable exchanges share the chronological stack.
                // Keep a trailing GoodCRC with the message it acknowledges.
                let follows_cable = !idle
                    && exchange_end.is_some_and(|end| entries[end].value.sop.is_some_and(|s| !s.is_port()))
                    && step(&entry.value) == Step::Offer;
                if !inside
                    && !follows_cable
                    && (starts.is_some() || idle || (exchange_end.is_some() && !entry.value.is_good_crc()))
                {
                    Self::finish(&mut positions, &mut run);
                    exchange_end = None;
                }
                if let Some(item) = starts
                    && entries[item.last].value.kind
                        == PdLogKind::Message(MessageType::Control(ControlMessageType::NotSupported))
                {
                    unsupported_requests.insert(item.last, item.request.unwrap_or(item.first));
                }
                if let Some(last) = starts.map(|item| item.last).or(follows_cable.then_some(i)) {
                    exchange_end = Some(exchange_end.map_or(last, |end| end.max(last)));
                }
                run.push(i);
                previous = Some(entry.time_ms);
            }
            Self::finish(&mut positions, &mut run);
        }
        Self {
            filter,
            positions,
            unsupported_requests,
        }
    }

    fn finish(positions: &mut [(usize, usize)], run: &mut Vec<usize>) {
        let len = run.len();
        for (ordinal, index) in run.drain(..).enumerate() {
            positions[index] = (ordinal, len);
        }
    }

    /// Recorded request correlated with this Not_Supported reply, if known.
    pub fn unsupported_request(&self, reply: usize) -> Option<usize> {
        self.unsupported_requests.get(&reply).copied()
    }

    /// Compute visible groups. Row order is independent of zoom and pan.
    pub fn rows(&self, t: &Timeline, range: [f64; 2], width: f32, row_count: usize) -> Vec<Vec<Group>> {
        let mut layout = group_tracks(t, range, width, row_count, Display::AnchoredPackets, self.filter, |i| {
            // An entry added after the stairs were built takes the first row
            // until they are built again, rather than indexing past them.
            let (ordinal, len) = self.positions.get(i).copied().unwrap_or((0, 1));
            // Overflow stays in chronological order across rows, then left to right within a row.
            if len <= row_count {
                ordinal
            } else {
                row_count - 1 - (len - 1 - ordinal) * row_count / len
            }
        });
        layout.pop().expect("the packet overlay has one lane").1
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Display {
    Exchanges,
    PacketOverlay,
    AnchoredPackets,
    SenderLanes,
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
    let display = match (packets, overlay) {
        (false, _) => Display::Exchanges,
        (true, true) => Display::PacketOverlay,
        (true, false) => Display::SenderLanes,
    };
    group_tracks(t, range, width, row_count, display, filter, |i| {
        ((t.first_pd_number() + i as u64) % row_count as u64) as usize
    })
}

fn group_tracks(
    t: &Timeline,
    range: [f64; 2],
    width: f32,
    row_count: usize,
    display: Display,
    filter: EntryFilter,
    row_for: impl Fn(usize) -> usize,
) -> Vec<(Lane, Vec<Vec<Group>>)> {
    let packets = display != Display::Exchanges;
    assert!(row_count > 0);
    // Nested, device-time-aligned intervals. A pan leaves them alone;
    // zooming in can only subdivide them. Width is independent of text.
    let ms_per_point = (range[1] - range[0]) * 1000.0 / f64::from(width.max(1.0));
    let bucket_ms = 1_u64 << ((18.0 * ms_per_point).log2().floor() as u32).min(62);
    let pad = bucket_ms as f64 / 1000.0;
    let visible = items(t, [range[0] - pad, range[1] + pad], packets, filter);
    let lanes = if display == Display::SenderLanes {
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
            let row = &mut rows[row_for(item.first)];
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
                let anchor = if display == Display::AnchoredPackets {
                    first
                } else {
                    chip.items[(chip.items.len() - 1) / 2].first
                };
                chip.anchor_time = t.seconds(entries[anchor].time_ms);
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

/// Who sent a PD message to whom, as a short label for a packet list:
/// `SRC→SNK` and `SNK→SRC` between the ports, `→CBL` to a cable plug and
/// `CBL→` from it, `MTR→CBL` for what the meter's own eMarker module sent.
/// Empty for connection and link events.
pub fn direction(entry: &PdLogEntry) -> &'static str {
    let Some(sop) = entry.sop else { return "" };
    // Bit 8 is the port's power role on SOP, and on SOP′/SOP″ whether the
    // cable plug sent the message.
    let role_bit = entry
        .raw
        .get(..2)
        .and_then(|bytes| Header::from_bytes(bytes).ok())
        .map(|header| matches!(header.port_power_role(), PowerRole::Source));
    if sop.is_port() {
        return match role_bit {
            Some(true) => "SRC→SNK",
            Some(false) => "SNK→SRC",
            None => "",
        };
    }
    match (entry.sent_by_meter, role_bit) {
        (true, _) => "MTR→CBL",
        (false, Some(true)) => "CBL→",
        (false, Some(false)) => "→CBL",
        (false, None) => "",
    }
}

/// Where a message stands in the exchange it belongs to, for drawing the
/// bracket that joins an exchange's rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkPlace {
    First,
    Middle,
    Last,
    /// The only message of an exchange whose answer never came.
    Only,
    /// Another message listed between an exchange's first and last.
    Through,
}

/// How a PD message is linked to the others of its exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    /// The exchange, the same number for all of its messages.
    pub exchange: usize,
    pub place: LinkPlace,
    /// The message this one answers, by timeline index, and how many
    /// milliseconds later it came.
    pub reply_to: Option<(usize, u64)>,
    /// Another message, by timeline index, that this one may answer
    /// instead of `reply_to`: both were waiting for an answer when it came,
    /// and what it is does not tell which it answers.
    pub also: Option<usize>,
    /// The exchange ends here without the answer it needed.
    pub missing: Option<&'static str>,
}

/// The exchanges of a timeline's PD messages, as [`items`] finds them: a
/// power negotiation (Source_Capabilities, Request, Accept or Reject,
/// PS_RDY) and a query with its answer (Discover Identity, Get_Sink_Cap and
/// other VDM commands). Built once for the timeline; [`Self::link`] gives
/// each message's place.
#[derive(Debug, Default)]
pub struct PdLinks {
    links: Vec<Option<Link>>,
}

impl PdLinks {
    pub fn new(t: &Timeline, filter: EntryFilter) -> Self {
        let entries = t.pd_entries();
        let mut links = vec![None; entries.len()];
        let (Some(first), Some(last)) = (entries.front(), entries.back()) else {
            return Self { links };
        };
        let range = [t.seconds(first.time_ms), t.seconds(last.time_ms)];
        let mut spans = Vec::new();
        for item in items(t, range, false, filter) {
            let mut members = vec![item.first];
            members.extend(item.request);
            members.extend(item.accepted);
            members.push(item.last);
            members.sort_unstable();
            members.dedup();
            let last_entry = &entries[item.last].value;
            let missing = if item.request == Some(item.last) {
                Some("no reply seen")
            } else if step(last_entry) == Step::Accept {
                Some("no PS_RDY seen")
            } else if members.len() == 1 && query(last_entry) {
                Some("no reply seen")
            } else {
                None
            };
            if members.len() == 1 && missing.is_none() {
                continue;
            }
            let exchange = spans.len();
            let count = members.len();
            for (position, &index) in members.iter().enumerate() {
                let place = match (position, count) {
                    (_, 1) => LinkPlace::Only,
                    (0, _) => LinkPlace::First,
                    (p, n) if p + 1 == n => LinkPlace::Last,
                    _ => LinkPlace::Middle,
                };
                let reply_to = position.checked_sub(1).map(|previous| {
                    let previous = members[previous];
                    (
                        previous,
                        entries[index].time_ms.saturating_sub(entries[previous].time_ms),
                    )
                });
                links[index] = Some(Link {
                    exchange,
                    place,
                    reply_to,
                    also: item
                        .ambiguous
                        .and_then(|(reply, other)| (reply == index).then_some(other)),
                    missing: missing.filter(|_| position + 1 == count),
                });
            }
            spans.push((members[0], members[count - 1]));
        }
        // The rows listed inside an exchange carry its bracket on.
        for (exchange, (first, last)) in spans.into_iter().enumerate() {
            for index in first + 1..last {
                if links[index].is_none() && filter.keeps(&entries[index].value) {
                    links[index] = Some(Link {
                        exchange,
                        place: LinkPlace::Through,
                        reply_to: None,
                        also: None,
                        missing: None,
                    });
                }
            }
        }
        Self { links }
    }

    /// The link of the message at `index` of the timeline, if it belongs to
    /// an exchange or stands inside one.
    pub fn link(&self, index: usize) -> Option<Link> {
        self.links.get(index).copied().flatten()
    }

    /// What the message at `index` answers, with its delay: `+2 ms after
    /// Request PDO#2 …`, and when another message waiting then may be the
    /// one it answers, `+2 ms after Discover SVIDs REQ (or Request …)`.
    pub fn reply_text(&self, t: &Timeline, index: usize) -> Option<String> {
        let link = self.link(index)?;
        let (to, ms) = link.reply_to?;
        let entries = t.pd_entries();
        let mut text = format!("+{ms} ms after {}", short_label(&entries[to].value));
        if let Some(other) = link.also.and_then(|other| entries.get(other)) {
            text.push_str(&format!(" (or {})", short_label(&other.value)));
        }
        Some(text)
    }

    /// What the message at `index` answers and what never came after it, as
    /// a line of text: `+8 ms after Source_Capabilities; no PS_RDY seen`.
    pub fn note(&self, t: &Timeline, index: usize) -> Option<String> {
        let link = self.link(index)?;
        let reply = self.reply_text(t, index);
        match (reply, link.missing) {
            (Some(reply), Some(missing)) => Some(format!("{reply}; {missing}")),
            (Some(reply), None) => Some(reply),
            (None, Some(missing)) => Some(missing.to_owned()),
            (None, None) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceTime, PdEvent, PdEventData, runtime::Instant};

    #[test]
    fn stairs_built_before_new_entries_still_lay_them_out() {
        let message = |ms, wire: &str| PdEvent {
            timestamp: DeviceTime::from_millis(ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: Sop::Sop,
                wire_data: hex::decode(wire).unwrap().into(),
            },
        };
        let mut t = Timeline::default();
        t.push_pd_events(&[message(140, "8210dc700323")], Instant::now());
        let filter = EntryFilter {
            good_crc: false,
            diagnostics: false,
        };
        let stairs = PacketStairs::new(&t, filter);
        t.push_pd_events(&[message(142, "a305"), message(423, "a607")], Instant::now());
        // Before, the entries past the stairs indexed past their positions.
        let rows = stairs.rows(&t, [0., 1.], 1000., 6);
        let shown: usize = rows.iter().flatten().map(|group| group.items.len()).sum();
        assert!(shown >= 2, "{shown} items shown");
    }

    #[test]
    fn cable_discovery_and_adjacent_power_offer_share_a_staircase() {
        let events = [
            (128, Sop::SopPrime, "8f1001a000ff"),
            (130, Sop::SopPrime, "8f5141a000ff3e16001800010000b602e90c41480800"),
            (132, Sop::Sop, "a1612c9101082cd102002cc103002cb10400454106003c21dcc0"),
            (140, Sop::Sop, "8210dc700323"),
            (142, Sop::Sop, "a305"),
            (423, Sop::Sop, "a607"),
        ]
        .map(|(ms, sop, wire)| PdEvent {
            timestamp: DeviceTime::from_millis(ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop,
                wire_data: hex::decode(wire).unwrap().into(),
            },
        });
        let mut t = Timeline::default();
        t.push_pd_events(&events, Instant::now());
        let stairs = PacketStairs::new(
            &t,
            EntryFilter {
                good_crc: false,
                diagnostics: false,
            },
        );
        for range in [[0., 1.], [0., 0.02], [0.003, 0.02]] {
            for (index, row) in stairs.rows(&t, range, 1000., 6).iter().enumerate() {
                let time = t.seconds(u64::from(events[index].timestamp.as_millis()));
                if (range[0]..=range[1]).contains(&time) {
                    assert_eq!(row.len(), 1);
                    assert_eq!(row[0].items[0].first, index);
                    assert_eq!(row[0].anchor_time, time);
                }
            }
        }
        // At overview scale and reduced height, a group begins at its first packet.
        let rows = stairs.rows(&t, [0., 10.], 200., 2);
        assert_eq!(rows[0][0].items.len(), 3);
        assert_eq!(rows[0][0].anchor_time, rows[0][0].span[0]);
    }

    #[test]
    fn recorded_exchanges_descend_in_wire_order_at_every_zoom() {
        const HIDDEN: usize = usize::MAX;
        // The next request follows immediately. Tied timestamps retain wire order,
        // and the first PS_RDY is delayed well beyond the visual idle gap.
        let events = [
            (10, "8210dc700323"),
            (11, "4102"),
            (12, "a305"),
            (300, "a607"),
            (301, "8210dc700323"),
            (301, "a305"),
            (311, "a607"),
        ]
        .map(|(ms, wire)| PdEvent {
            timestamp: DeviceTime::from_millis(ms),
            sent_by_meter: false,
            data: PdEventData::PdMessage {
                sop: Sop::Sop,
                wire_data: hex::decode(wire).unwrap().into(),
            },
        });
        let mut timeline = Timeline::default();
        timeline.push_pd_events(&events, Instant::now());
        for (good_crc, row_count, expected) in [
            (false, 5, [0, HIDDEN, 1, 2, 0, 1, 2]),
            (true, 5, [0, 1, 2, 3, 0, 1, 2]),
            (true, 3, [0, 1, 2, 2, 0, 1, 2]),
            (false, 2, [0, HIDDEN, 1, 1, 0, 1, 1]),
        ] {
            let stairs = PacketStairs::new(
                &timeline,
                EntryFilter {
                    good_crc,
                    diagnostics: false,
                },
            );
            for range in [[-2., 2.], [-0.01, 0.32], [0.28, 0.302], [0.2905, 0.2915]] {
                let mut found = [HIDDEN; 7];
                for (row, groups) in stairs.rows(&timeline, range, 800., row_count).into_iter().enumerate() {
                    for item in groups.iter().flat_map(|group| &group.items) {
                        assert_eq!(row, expected[item.first]);
                        found[item.first] = row;
                    }
                }
                for (i, entry) in timeline.pd_entries().iter().enumerate() {
                    if (range[0]..=range[1]).contains(&timeline.seconds(entry.time_ms)) {
                        assert_eq!(found[i], expected[i]);
                    }
                }
            }
        }
    }

    fn timeline(events: &[(u32, Sop, &str)]) -> Timeline {
        let events: Vec<PdEvent> = events
            .iter()
            .map(|&(ms, sop, wire)| PdEvent {
                timestamp: DeviceTime::from_millis(ms),
                sent_by_meter: false,
                data: PdEventData::PdMessage {
                    sop,
                    wire_data: hex::decode(wire).unwrap().into(),
                },
            })
            .collect();
        let mut t = Timeline::default();
        t.push_pd_events(&events, Instant::now());
        t
    }

    #[test]
    fn exchanges_link_their_messages_with_the_delay_of_each_reply() {
        // Request, GoodCRC, Accept, a late PS_RDY; then a quick second round,
        // and a Request nothing answered.
        let t = timeline(&[
            (10, Sop::Sop, "8210dc700323"),
            (11, Sop::Sop, "4102"),
            (12, Sop::Sop, "a305"),
            (300, Sop::Sop, "a607"),
            (301, Sop::Sop, "8210dc700323"),
            (302, Sop::Sop, "a305"),
            (311, Sop::Sop, "a607"),
            (5000, Sop::Sop, "8210dc700323"),
        ]);
        let entries = t.pd_entries();
        assert_eq!(direction(&entries[0].value), "SNK→SRC");
        assert_eq!(direction(&entries[2].value), "SRC→SNK");
        for good_crc in [false, true] {
            let links = PdLinks::new(
                &t,
                EntryFilter {
                    good_crc,
                    diagnostics: false,
                },
            );
            let place = |i| links.link(i).map(|link| link.place);
            assert_eq!(place(0), Some(LinkPlace::First));
            assert_eq!(links.link(2).unwrap().reply_to, Some((0, 2)));
            assert_eq!(place(3), Some(LinkPlace::Last));
            assert_eq!(links.link(3).unwrap().reply_to, Some((2, 288)));
            assert_eq!(links.link(3).unwrap().exchange, links.link(0).unwrap().exchange);
            // A hidden GoodCRC carries nothing; a listed one carries the bracket on.
            assert_eq!(place(1), good_crc.then_some(LinkPlace::Through));
            assert_ne!(links.link(4).unwrap().exchange, links.link(0).unwrap().exchange);
            assert_eq!(
                links.note(&t, 2).unwrap(),
                format!("+2 ms after {}", short_label(&entries[0].value))
            );
            assert_eq!(place(7), Some(LinkPlace::Only));
            assert_eq!(links.link(7).unwrap().missing, Some("no reply seen"));
        }
    }

    /// A sink under Linux's tcpm on a charger (B1-tcpm-loop.km003c, meter
    /// time less 1 994 000 ms): Discover SVIDs is answered Not_Supported;
    /// later the sink asks Discover SVIDs again and sends a Request while
    /// the VDM still waits, and the source's Not_Supported answers the VDM,
    /// not the Request, which gets its Accept after it.
    fn tcpm_loop() -> Timeline {
        timeline(&[
            (355, Sop::Sop, "a1612c91910a2cd112002cc113002cb11400f44116006432a4c9"),
            (359, Sop::Sop, "8210dc700323"),
            (361, Sop::Sop, "a303"),
            (642, Sop::Sop, "a605"),
            (646, Sop::Sop, "8f1201a000ff"),
            (652, Sop::Sop, "af5741a800ffcf29c001000000000000097200000040"),
            (657, Sop::Sop, "8f1402a000ff"),
            (657, Sop::Sop, "a105"),
            (661, Sop::Sop, "b009"),
            (4285, Sop::Sop, "82162c840363"),
            (4286, Sop::Sop, "a30b"),
            (4330, Sop::Sop, "a60d"),
            (4334, Sop::Sop, "8f1802a000ff"),
            (4334, Sop::Sop, "a109"),
            (4336, Sop::Sop, "821a31840363"),
            (4336, Sop::Sop, "a10b"),
            (4338, Sop::Sop, "b00f"),
            (4338, Sop::Sop, "410e"),
            (4340, Sop::Sop, "a301"),
            (4344, Sop::Sop, "8d00"),
            (4355, Sop::Sop, "a601"),
            (4357, Sop::Sop, "a303"),
        ])
    }

    #[test]
    fn a_reply_answers_what_waits_for_it_and_says_when_it_may_answer_another() {
        let t = tcpm_loop();
        let links = PdLinks::new(&t, EntryFilter::default());
        let reply = |index| links.reply_text(&t, index);
        // The first Discover SVIDs, answered alone.
        assert_eq!(reply(8).as_deref(), Some("+4 ms after Discover SVIDs REQ"));
        assert_eq!(links.link(8).unwrap().reply_to, Some((6, 4)));
        // Not_Supported answers a VDM REQ, not a Request; both were waiting.
        let not_supported = links.link(16).unwrap();
        assert_eq!(not_supported.reply_to, Some((12, 4)));
        assert_eq!(not_supported.also, Some(14));
        assert_eq!(
            reply(16).as_deref(),
            Some("+4 ms after Discover SVIDs REQ (or Request PPS PDO#6 @ 9.00V / 2.45A)")
        );
        // The Request still gets its Accept.
        assert_eq!(links.link(18).unwrap().reply_to, Some((14, 4)));
        assert_eq!(links.link(18).unwrap().also, None);
        // Soft_Reset abandons the negotiation: the PS_RDY after it answers
        // nothing, and the Accept answers the Soft_Reset.
        assert_eq!(links.link(20).and_then(|link| link.reply_to), None);
        assert_eq!(reply(21).as_deref(), Some("+13 ms after Soft_Reset"));
        assert_eq!(links.link(18).unwrap().missing, Some("no PS_RDY seen"));
    }

    #[test]
    fn a_not_supported_with_only_a_request_waiting_declines_it() {
        let t = timeline(&[(10, Sop::Sop, "8210dc700323"), (12, Sop::Sop, "b00f")]);
        let links = PdLinks::new(&t, EntryFilter::default());
        assert_eq!(links.link(1).unwrap().reply_to, Some((0, 2)));
        assert_eq!(links.link(1).unwrap().also, None);
    }

    #[test]
    fn a_cable_query_links_to_its_answer() {
        let t = timeline(&[
            (128, Sop::SopPrime, "8f1001a000ff"),
            (130, Sop::SopPrime, "8f5141a000ff3e16001800010000b602e90c41480800"),
        ]);
        let entries = t.pd_entries();
        assert_eq!(direction(&entries[0].value), "→CBL");
        assert_eq!(direction(&entries[1].value), "CBL→");
        let links = PdLinks::new(&t, EntryFilter::default());
        assert_eq!(links.link(0).unwrap().place, LinkPlace::First);
        assert_eq!(links.link(1).unwrap().reply_to, Some((0, 2)));
    }
}
