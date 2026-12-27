//! The marks of a recording, as flags on the chart: showing them, placing
//! them, naming and removing them, and keeping them in the recording's file.

use km003c_lib::capture::{CapturedMarker, replace_markers};
use km003c_lib::runtime::UnloadGuard;
use km003c_lib::{Marker, MarkerKind};

use super::*;
use crate::recordings::{LiveMark, MarkEdit};
use crate::{FilesTab, Flag};

/// A mark on the chart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Mark {
    /// Stays with it when others come and go; a running recording and the
    /// live chart know it by the same one.
    pub(super) id: u64,
    /// Where it lies on the timeline's axis.
    pub(super) time_ms: u64,
    pub(super) marker: Marker,
}

impl Mark {
    /// The recorder placed it, to explain a gap: it stays as it is.
    fn fixed(&self) -> bool {
        self.marker.kind != MarkerKind::Note
    }

    /// The mark as text, for the packet list.
    pub(super) fn text(&self, timeline: &Timeline) -> String {
        let mut text = format!("[{:.3}s] ** MARK ** {}\n", timeline.seconds(self.time_ms), self.label());
        for line in self.marker.text.trim().lines().skip(1) {
            text.push_str(&format!("    {line}\n"));
        }
        text
    }

    /// What it says, in short.
    pub(super) fn label(&self) -> String {
        let text = self.marker.text.trim();
        match self.marker.kind {
            MarkerKind::Note if text.is_empty() => "Mark".to_owned(),
            MarkerKind::Note => text.lines().next().unwrap_or_default().to_owned(),
            MarkerKind::Disconnected => "Meter went away".to_owned(),
            MarkerKind::Reconnected => format!("Meter {text}"),
        }
    }
}

/// A recording's file and the marks it is to have.
pub struct Marked {
    pub bytes: Arc<[u8]>,
    /// `None` while they are those in the file.
    pub marks: Option<Vec<CapturedMarker>>,
}

impl Marked {
    /// The file with these marks.
    pub fn into_bytes(self) -> Result<Arc<[u8]>, String> {
        match self.marks {
            Some(marks) => replace_markers(&self.bytes, &marks)
                .map(Arc::from)
                .map_err(|error| error.to_string()),
            None => Ok(self.bytes),
        }
    }
}

/// Hears how keeping a recording's marks went: with its new bytes.
pub type Marks = Box<dyn FnOnce(&App, Result<Arc<[u8]>, String>)>;
/// Keeps the marks of the recording shown where it was opened from: in its
/// file, or in the page.
pub type Keep = Arc<dyn Fn(&App, Marked, Marks) + Send + Sync>;
/// Passes a change to a mark on to the recording running.
pub type EditLive = Rc<dyn Fn(MarkEdit)>;

/// The mark the dialog is about.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Editing {
    /// On the live chart, or in the recording opened.
    pub(super) live: bool,
    mark: Target,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    /// One to place at this time of the axis.
    New(u64),
    Placed(u64),
}

impl Document {
    /// Take the marks of the timeline a recording was opened with.
    pub(super) fn take_marks(&mut self) {
        self.marks = (0..)
            .zip(self.timeline.markers())
            .map(|(id, timed)| Mark {
                id,
                time_ms: timed.time_ms,
                marker: timed.value.clone(),
            })
            .collect();
        self.list_marks();
    }

    /// Whether marks can be placed: a recording's, not on the meter's own
    /// log, which has no place for them.
    pub(super) fn markable(&self) -> bool {
        self.file.is_some()
    }

    /// Put the marks among the rows of the packet list.
    pub(super) fn list_marks(&mut self) -> Change {
        self.rows.retain(|(_, row)| !matches!(row, Row::Mark(_)));
        for mark in &self.marks {
            let at = self.rows.partition_point(|(time, _)| *time <= mark.time_ms);
            self.rows.insert(at, (mark.time_ms, Row::Mark(mark.id)));
        }
        Change::Reset
    }

    pub(super) fn mark(&self, id: u64) -> Option<&Mark> {
        self.marks.iter().find(|mark| mark.id == id)
    }

    /// Add a mark; it gets the next number.
    fn place_mark(&mut self, time_ms: u64, text: String) -> Change {
        let id = self.marks.iter().map(|mark| mark.id + 1).max().unwrap_or(0);
        let started = self.capture.metadata.started_unix_ms;
        let since = (self.timeline.seconds(time_ms) * 1000.0).round() as i64;
        let mark = Mark {
            id,
            time_ms,
            marker: Marker {
                kind: MarkerKind::Note,
                text,
                // When it happened, not when it was noticed.
                unix_ms: started.checked_add_signed(since).filter(|_| started > 0).unwrap_or(0),
            },
        };
        let at = self.marks.partition_point(|mark| mark.time_ms <= time_ms);
        self.marks.insert(at, mark);
        self.marks_changed()
    }

    /// Name a mark, or remove it without a text.
    fn edit_mark(&mut self, id: u64, text: Option<String>) -> Option<Change> {
        let index = self.marks.iter().position(|mark| mark.id == id && !mark.fixed())?;
        match text {
            Some(text) if self.marks[index].marker.text == text => return None,
            Some(text) => self.marks[index].marker.text = text,
            None => drop(self.marks.remove(index)),
        }
        Some(self.marks_changed())
    }

    fn marks_changed(&mut self) -> Change {
        self.marks_version += 1;
        self.list_marks()
    }

    /// Whether the marks differ from those in the file.
    fn marks_unkept(&self) -> bool {
        self.marks_version != self.marks_kept
    }

    /// The marks as a capture stores them.
    pub(super) fn captured_marks(&self) -> Vec<CapturedMarker> {
        self.marks
            .iter()
            .map(|mark| CapturedMarker {
                // The axis of a recording opened is its own time.
                time_ms: mark.time_ms,
                marker: mark.marker.clone(),
            })
            .collect()
    }

    /// The recording opened, with the marks it has now.
    pub(super) fn whole(&self) -> Option<Marked> {
        Some(Marked {
            bytes: self.file.clone()?,
            marks: self.marks_unkept().then(|| self.captured_marks()),
        })
    }

    /// The recording is being saved whole, its marks with it.
    pub(super) fn marks_saved(&mut self) {
        self.unsaved_marks = None;
    }

    /// Add a mark of the running recording at the newest data.
    fn mark_live(&mut self, id: u64, marker: Marker) -> Option<Change> {
        let latest = self.timeline.time_range_ms().map(|range| *range.end());
        let mark = Mark {
            id,
            time_ms: latest.unwrap_or(0),
            marker,
        };
        // It comes before the data that brought it, which is after a gap.
        if mark.marker.kind == MarkerKind::Reconnected || latest.is_none() {
            self.mark_to_come = Some(mark);
            return None;
        }
        self.marks.push(mark);
        Some(self.list_marks())
    }

    /// Place the mark that waited for newer data, once there is some.
    pub(super) fn place_mark_to_come(&mut self) -> Option<Change> {
        let latest = *self.timeline.time_range_ms()?.end();
        let mut mark = self.mark_to_come.take_if(|mark| latest > mark.time_ms)?;
        mark.time_ms = latest;
        self.marks.push(mark);
        Some(self.list_marks())
    }

    fn end_live_marks(&mut self) -> Change {
        self.marks.clear();
        self.mark_to_come = None;
        self.list_marks()
    }
}

impl State {
    fn edited(&self, live: bool) -> Option<Rc<RefCell<Document>>> {
        if live { self.live.clone() } else { self.capture.clone() }
    }

    /// Show a change to a document's marks, if it is the one shown.
    fn show_marks(&mut self, app: &App, doc: &Rc<RefCell<Document>>, change: Change) {
        if !self.current().is_some_and(|current| Rc::ptr_eq(current, doc)) {
            return;
        }
        if let Some(list) = &self.list {
            list.apply(vec![change]);
        }
        if let Some(Row::Mark(id)) = self.selected
            && doc.borrow().mark(id).is_none()
        {
            self.selected = None;
        }
        self.refresh(app);
    }

    /// The flags between the times of `range`, left to right.
    pub(super) fn show_flags(&mut self, doc: &Document, range: [f64; 2]) {
        let width = f64::from(self.size[0]);
        let span = range[1] - range[0];
        self.flags.clear();
        let mut flags: Vec<Flag> = Vec::new();
        for mark in &doc.marks {
            let time = doc.timeline.seconds(mark.time_ms);
            if !(range[0]..=range[1]).contains(&time) {
                continue;
            }
            // The last instant stays visible in the plot's last pixel column.
            let x = ((time - range[0]) / span * width).clamp(0., (width - 1.).max(0.)) as f32;
            if let Some(last) = flags.last_mut() {
                last.right = x;
            }
            flags.push(Flag {
                time: format!("{time:.3} s").into(),
                text: mark.label().into(),
                x,
                right: self.size[0],
                fixed: mark.fixed(),
                selected: self.selected == Some(Row::Mark(mark.id)),
            });
            self.flags.push(mark.id);
        }
        update_rows(&self.models.flags, flags);
    }
}

/// Open the dialog for a mark.
fn ask(app: &App, s: &mut State, editing: Editing, fresh: bool) {
    let Some(doc) = s.edited(editing.live) else { return };
    let doc = doc.borrow();
    let ui = app.global::<Chart>();
    let at = |time_ms| format!("{:.3} s", doc.timeline.seconds(time_ms));
    let (title, text, fixed, placed) = match editing.mark {
        Target::New(time_ms) => (format!("Mark at {}", at(time_ms)), String::new(), false, false),
        Target::Placed(id) => {
            let Some(mark) = doc.mark(id) else { return };
            let title = if mark.fixed() { mark.label() } else { "Mark".to_owned() };
            let text = if mark.fixed() {
                "Placed by the recorder, to explain the gap in the measurements.".to_owned()
            } else {
                mark.marker.text.clone()
            };
            (format!("{title} at {}", at(mark.time_ms)), text, mark.fixed(), true)
        }
    };
    ui.set_mark_title(title.into());
    ui.set_mark_text(text.into());
    ui.set_mark_fixed(fixed);
    ui.set_mark_placed(placed);
    ui.set_mark_fresh(fresh);
    ui.set_mark_open(true);
    s.editing = Some(editing);
}

/// The dialog was answered: with what the mark says, or to remove it.
fn answer(app: &App, state: &Shared, text: Option<String>) {
    app.global::<Chart>().set_mark_open(false);
    let mut s = state.borrow_mut();
    let Some(editing) = s.editing.take() else { return };
    let Some(doc) = s.edited(editing.live) else { return };
    let text = text.map(|text| text.trim().to_owned());
    if editing.live {
        // The recording hears of it even when nothing changed: a mark just
        // placed waits for its text, which may be none.
        if let (Target::Placed(id), Some(edit)) = (editing.mark, s.edit_live.clone()) {
            edit(match &text {
                Some(text) => MarkEdit::Text(id, text.clone()),
                None => MarkEdit::Remove(id),
            });
        }
    }
    let change = match (editing.mark, text) {
        (Target::New(time_ms), Some(text)) => Some(doc.borrow_mut().place_mark(time_ms, text)),
        (Target::New(_), None) => None,
        (Target::Placed(id), text) => doc.borrow_mut().edit_mark(id, text),
    };
    let Some(change) = change else { return };
    s.show_marks(app, &doc, change);
    drop(s);
    if !editing.live {
        keep(app, &doc);
    }
}

/// Keep the marks where the recording was opened from. One at a time, the
/// next with whatever changed meanwhile.
fn keep(app: &App, doc: &Rc<RefCell<Document>>) {
    let (keep, whole, version) = {
        let mut d = doc.borrow_mut();
        if d.keeping || !d.marks_unkept() {
            return;
        }
        let Some(whole) = d.whole() else { return };
        let Some(keep) = d.keep.clone() else {
            d.unsaved_marks = Some(UnloadGuard::new());
            let unfinished = if d.capture.truncated {
                "This recording is unfinished. "
            } else {
                ""
            };
            app.global::<Chart>().set_status(
                format!("{unfinished}The marks are in this window only until you save the recording with Save as…")
                    .into(),
            );
            return;
        };
        d.keeping = true;
        (keep, whole, d.marks_version)
    };
    let kept = doc.clone();
    let done: Marks = Box::new(move |app, result| {
        let mut d = kept.borrow_mut();
        d.keeping = false;
        match result {
            Ok(bytes) => {
                d.file = Some(bytes);
                d.marks_kept = version;
                drop(d);
                app.global::<FilesTab>().invoke_captures_refresh();
                self::keep(app, &kept);
            }
            Err(error) => {
                d.unsaved_marks = Some(UnloadGuard::new());
                app.global::<Chart>().set_status(
                    format!("Could not keep the marks in the recording: {error}. Save as… keeps them.").into(),
                );
            }
        }
    });
    keep(app, whole, done);
}

/// Wire the chart's marks.
pub(super) fn install_flags(app: &App, state: &Shared) {
    let ui = app.global::<Chart>();
    ui.set_flags(ModelRc::from(state.borrow().models.flags.clone()));
    {
        let (state, weak) = (state.clone(), app.as_weak());
        ui.on_place_mark(move |x, label| {
            let Some(app) = weak.upgrade() else { return };
            let mut s = state.borrow_mut();
            let Some(doc) = s.capture.clone().filter(|doc| doc.borrow().markable()) else {
                return;
            };
            let time_ms = {
                let doc = doc.borrow();
                let range = s.range(&doc, f64::from(app.global::<Chart>().get_time_window()));
                // On a packet's label it goes exactly to the packet.
                let time = usize::try_from(label)
                    .ok()
                    .and_then(|index| s.marks.get(index))
                    .map_or(range[0] + f64::from(x.clamp(0., 1.)) * (range[1] - range[0]), |group| {
                        group.anchor_time
                    });
                doc.timeline.time_ms_at(time)
            };
            let editing = Editing {
                live: false,
                mark: Target::New(time_ms),
            };
            ask(&app, &mut s, editing, true);
        });
    }
    {
        let (state, weak) = (state.clone(), app.as_weak());
        ui.on_pick_flag(move |index| {
            let Some(app) = weak.upgrade() else { return };
            let mut s = state.borrow_mut();
            let Some(&id) = usize::try_from(index).ok().and_then(|index| s.flags.get(index)) else {
                return;
            };
            let editing = Editing {
                live: s.showing_live(),
                mark: Target::Placed(id),
            };
            ask(&app, &mut s, editing, false);
        });
    }
    {
        let (state, weak) = (state.clone(), app.as_weak());
        ui.on_mark_save(move |text| {
            if let Some(app) = weak.upgrade() {
                answer(&app, &state, Some(text.into()));
            }
        });
    }
    {
        let (state, weak) = (state.clone(), app.as_weak());
        ui.on_mark_remove(move || {
            if let Some(app) = weak.upgrade() {
                answer(&app, &state, None);
            }
        });
    }
}

/// Set how changes to a running recording's marks reach it.
pub fn set_edit_live(state: &Shared, edit: impl Fn(MarkEdit) + 'static) {
    state.borrow_mut().edit_live = Some(Rc::new(edit));
}

/// Show what became of the running recording's marks on the live chart, and
/// ask what the user marked.
pub fn live_mark(app: &App, state: &Shared, mark: LiveMark) {
    let mut s = state.borrow_mut();
    let Some(doc) = s.live.clone() else { return };
    let (change, asked) = match mark {
        LiveMark::Added { id, marker, ask } => (doc.borrow_mut().mark_live(id, marker), ask.then_some(id)),
        LiveMark::Ended => {
            if s.editing.take_if(|editing| editing.live).is_some() {
                app.global::<Chart>().set_mark_open(false);
            }
            (Some(doc.borrow_mut().end_live_marks()), None)
        }
    };
    if let Some(change) = change {
        s.show_marks(app, &doc, change);
    }
    if let Some(id) = asked {
        let editing = Editing {
            live: true,
            mark: Target::Placed(id),
        };
        ask(app, &mut s, editing, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/negotiation.km003c");

    fn open(bytes: &[u8]) -> Document {
        Document::decode(bytes, EntryFilter::default()).unwrap().0
    }

    fn texts(doc: &Document) -> Vec<String> {
        doc.marks.iter().map(Mark::label).collect()
    }

    #[test]
    fn marks_go_into_the_recording_and_come_back_where_they_were() {
        let mut doc = open(FIXTURE);
        assert!(doc.markable() && doc.marks.is_empty());
        assert!(doc.whole().unwrap().marks.is_none(), "as opened, byte for byte");
        let at = |doc: &Document, seconds| doc.timeline.time_ms_at(seconds);
        let rows = doc.rows.len();
        let (late, early) = (at(&doc, 20.5), at(&doc, 9.25));
        doc.place_mark(late, "gave up".into());
        doc.place_mark(early, "phone plugged in".into());
        assert_eq!(texts(&doc), ["phone plugged in", "gave up"], "in time order");
        // Listed among the packets, in time order.
        assert_eq!(doc.rows.len(), rows + 2);
        assert!(doc.rows.is_sorted_by_key(|(time, _)| *time));
        // The date is the moment's, in the recording's time.
        let started = doc.capture.metadata.started_unix_ms;
        assert_eq!(doc.marks[0].marker.unix_ms, started + 9_250);

        let bytes = doc.whole().unwrap().into_bytes().unwrap();
        let mut again = open(&bytes);
        let places = |doc: &Document| -> Vec<_> {
            doc.marks
                .iter()
                .map(|mark| (mark.time_ms, mark.marker.clone()))
                .collect()
        };
        assert_eq!(places(&again), places(&doc));
        assert_eq!(again.capture.adc_sample_count(), doc.capture.adc_sample_count());

        // Named anew and removed; the same text changes nothing.
        let ids: Vec<_> = again.marks.iter().map(|mark| mark.id).collect();
        assert!(again.edit_mark(ids[0], Some("phone plugged in".into())).is_none());
        assert!(!again.marks_unkept());
        assert!(again.edit_mark(ids[0], Some("tablet plugged in".into())).is_some());
        assert!(again.edit_mark(ids[1], None).is_some());
        let changed = open(&again.whole().unwrap().into_bytes().unwrap());
        assert_eq!(texts(&changed), ["tablet plugged in"]);
    }

    #[test]
    fn a_part_takes_the_marks_in_it() {
        let mut doc = open(FIXTURE);
        for seconds in [5.0, 10.0, 15.0] {
            let at = doc.timeline.time_ms_at(seconds);
            doc.place_mark(at, format!("at {seconds}"));
        }
        let part = doc.part([9.0, 11.0]).unwrap();
        assert_eq!(part.markers.len(), 1);
        assert_eq!(part.markers[0].marker.text, "at 10");
        let mut bytes = std::io::Cursor::new(Vec::new());
        encode_to(&mut bytes, &part).unwrap();
        let part = open(&bytes.into_inner());
        assert_eq!(part.timeline.seconds(part.marks[0].time_ms), 1.0);
    }

    #[test]
    fn the_recorders_marks_stay_and_a_live_one_waits_for_the_data_after_a_gap() {
        let mut live = Document::new(Timeline::default(), EntryFilter::default());
        let push = |doc: &mut Document, from: u32| {
            let samples: Vec<_> = (0..10).map(|n| sample(from + n * 100)).collect();
            doc.timeline_mut().push_samples(&samples, SampleRate::Sps10);
            doc.sync()
        };
        push(&mut live, 1_000);
        let marker = |kind, text: &str| Marker::now(kind, text);
        live.mark_live(0, marker(MarkerKind::Note, "hot"));
        live.mark_live(1, marker(MarkerKind::Disconnected, "connection lost"));
        assert!(
            live.mark_live(2, marker(MarkerKind::Reconnected, "back after 30.0 s"))
                .is_none()
        );
        assert_eq!(texts(&live), ["hot", "Meter went away"]);
        assert_eq!(push(&mut live, 31_900)[0], Change::Reset);
        assert_eq!(texts(&live)[2], "Meter back after 30.0 s");
        assert!(live.marks[2].time_ms >= 31_900 && live.marks[1].time_ms == 1_900);

        assert!(live.edit_mark(1, None).is_none(), "it explains the gap");
        assert!(live.edit_mark(0, None).is_some());
        live.end_live_marks();
        assert!(live.marks.is_empty() && live.rows.is_empty());
    }

    fn sample(time_ms: u32) -> km003c_lib::AdcQueueSample {
        use km003c_lib::uom::si::f64::{ElectricCurrent, ElectricPotential};
        let (volts, amps) = (ElectricPotential::default(), ElectricCurrent::default());
        km003c_lib::AdcQueueSample {
            timestamp: km003c_lib::DeviceTime::from_millis(time_ms),
            vbus: volts,
            ibus: amps,
            power: volts * amps,
            cc1: volts,
            cc2: volts,
            vdp: volts,
            vdm: volts,
        }
    }
}
