//! The PD packets listed beside the chart.

use super::*;

impl PacketOrigin {
    pub(super) fn of(entry: &PdLogEntry) -> Self {
        if matches!(entry.sop, Some(Sop::SopPrime | Sop::SopDoublePrime)) {
            return Self::Cable;
        }
        match sender(entry) {
            Lane::Source => Self::Source,
            Lane::Sink => Self::Sink,
            _ => Self::Neutral,
        }
    }

    pub(super) fn of_group(timeline: &Timeline, group: &Group) -> Self {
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

pub(super) fn packet_detail(timeline: &Timeline, index: usize, request: Option<usize>) -> String {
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
            "At {:.3} s · VBUS {:.3} V · |IBUS| {:.3} A",
            timeline.seconds(sample.time_ms),
            Metric::Voltage.value(&sample.value),
            Metric::Current.value(&sample.value)
        ));
    }
    lines.join("\n")
}

// The virtualized list formats only requested rows. Expansion follows the
// entry even when the panel switches between a group and all packets.
pub(super) struct PacketList {
    pub(super) doc: Rc<RefCell<Document>>,
    pub(super) group: RefCell<Option<Vec<Row>>>,
    pub(super) expanded: RefCell<HashSet<Row>>,
    pub(super) notify: ModelNotify,
}

impl PacketList {
    pub(super) fn new(doc: Rc<RefCell<Document>>) -> Self {
        Self {
            doc,
            group: RefCell::default(),
            expanded: RefCell::default(),
            notify: ModelNotify::default(),
        }
    }

    pub(super) fn row(&self, position: usize) -> Option<Row> {
        match &*self.group.borrow() {
            Some(rows) => rows.get(position).copied(),
            None => self.doc.borrow().rows.get(position).map(|(_, row)| *row),
        }
    }

    pub(super) fn position(&self, row: Row) -> Option<usize> {
        match &*self.group.borrow() {
            Some(rows) => rows.iter().position(|r| *r == row),
            None => self.doc.borrow().position(row),
        }
    }

    pub(super) fn set_group(&self, group: Option<Vec<Row>>) {
        self.group.replace(group);
        self.notify.reset();
    }

    pub(super) fn apply(&self, changes: Vec<Change>) {
        if self.group.borrow().is_some() {
            return;
        }
        for change in changes {
            match change {
                Change::Added(at, count) => self.notify.row_added(at, count),
                Change::Reset => self.notify.reset(),
            }
        }
    }

    /// The packet at `position` as text, or every listed packet without one.
    pub(super) fn text(&self, position: Option<usize>) -> String {
        let rows: Vec<Row> = match position {
            Some(position) => self.row(position).into_iter().collect(),
            None => (0..self.row_count())
                .filter_map(|position| self.row(position))
                .collect(),
        };
        let doc = self.doc.borrow();
        let t = &doc.timeline;
        rows.into_iter()
            .filter_map(|row| match row {
                Row::Pd(n) => {
                    let index = t.pd_index(n)?;
                    let mut text = entry_text(t, index)?;
                    // The exchange it belongs to, after the heading.
                    if let Some(note) = doc.tracks().links.note(t, index) {
                        let heading_end = text.find('\n').map_or(text.len(), |i| i + 1);
                        text.insert_str(heading_end, &format!("    ({note})\n"));
                    }
                    Some(text)
                }
                Row::Trace(n) => trace_text(t, t.trace_index(n)?),
                Row::Mark(id) => Some(doc.mark(id)?.text(t)),
            })
            .collect()
    }

    pub(super) fn toggle_detail(&self, row: Row) -> bool {
        let mut expanded = self.expanded.borrow_mut();
        let opening = expanded.insert(row);
        if !opening {
            expanded.remove(&row);
        }
        drop(expanded);
        if let Some(position) = self.position(row) {
            self.notify.row_changed(position);
        }
        opening
    }
}

impl Model for PacketList {
    type Data = Packet;
    fn row_count(&self) -> usize {
        match &*self.group.borrow() {
            Some(rows) => rows.len(),
            None => self.doc.borrow().rows.len(),
        }
    }
    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }
    fn row_data(&self, position: usize) -> Option<Self::Data> {
        let row = self.row(position)?;
        let expanded = self.expanded.borrow().contains(&row);
        Some(self.doc.borrow().packet(row, expanded).unwrap_or(Packet {
            time: "—".into(),
            sop: SharedString::default(),
            direction: SharedString::default(),
            place: 0,
            exchange: -1,
            note: SharedString::default(),
            missing: false,
            label: "No longer held".into(),
            detail: SharedString::default(),
            origin: PacketOrigin::Neutral,
        }))
    }
}
