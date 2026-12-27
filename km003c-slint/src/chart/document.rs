//! What the chart shows: a timeline, its reduced series, its PD packets and
//! its marks.

use km003c_lib::capture::CapturedMarker;

use super::*;

/// An entry in the packet list. Numbers stay valid while older entries drop
/// off a live timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Row {
    Pd(u64),
    Trace(u64),
    /// A mark, by its number.
    Mark(u64),
}

/// How the listed rows changed, for the list's views.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Change {
    Added(usize, usize),
    Reset,
}

/// The PD packets' markers on the chart and their exchanges.
pub(super) struct Tracks {
    pub(super) stairs: PacketStairs,
    pub(super) links: PdLinks,
}

pub struct Document {
    /// Shared with what saves it, which may take a while.
    pub(super) timeline: Arc<Timeline>,
    /// The file it was opened from, to save and share it as it is.
    pub(super) file: Option<Arc<[u8]>>,
    /// The responses behind the timeline, for saving a part of it.
    pub(super) capture: Capture,
    /// The timeline's epoch the kept responses belong to: after a restart
    /// of the meter's clock their times would overlap the new ones.
    pub(super) capture_epoch: u64,
    pub(super) filter: EntryFilter,
    /// The packet markers and the exchanges of the PD packets, built when
    /// first asked for after the packets changed: a burst of PD data builds
    /// them once, not once a batch.
    tracks: RefCell<Option<Arc<Tracks>>>,
    pub(super) levels: Levels,
    /// The lowest and highest value of every series.
    pub(super) extents: [[f32; 2]; N],
    /// The listed rows in time order, with their times.
    pub(super) rows: Vec<(u64, Row)>,
    pub(super) samples_seen: u64,
    pub(super) pd_seen: u64,
    pub(super) trace_seen: u64,
    /// Changes whenever the reduced levels do.
    pub(super) generation: u64,
    /// Different for every document, also one rebuilt in place by
    /// [`Self::clear`], so the GPU buffer knows its frames are another's.
    pub(super) instance: u64,
    /// A recording stored on the meter: its samples are here and in the
    /// levels, without a timeline or responses behind them.
    pub(super) stored: Option<(Arc<OfflineLogView>, TableMetadata)>,
    /// The marks, in time order.
    pub(super) marks: Vec<Mark>,
    /// One of a running recording that lies at the data still to come.
    pub(super) mark_to_come: Option<Mark>,
    /// Counts the changes to the marks, and up to which the file has them.
    pub(super) marks_version: u64,
    pub(super) marks_kept: u64,
    /// Keeps them where the recording was opened from, and whether it is
    /// at it.
    pub(super) keep: Option<Keep>,
    pub(super) keeping: bool,
    /// Has the browser ask before the page closes, while only it has them.
    pub(super) unsaved_marks: Option<km003c_lib::runtime::UnloadGuard>,
}

impl Document {
    pub fn new(timeline: Timeline, filter: EntryFilter) -> Self {
        let mut doc = Self {
            timeline: Arc::new(timeline),
            file: None,
            capture: Capture::default(),
            capture_epoch: 0,
            filter,
            tracks: RefCell::new(None),
            levels: Levels::default(),
            extents: [[f32::INFINITY, f32::NEG_INFINITY]; N],
            rows: Vec::new(),
            samples_seen: 0,
            pd_seen: 0,
            trace_seen: 0,
            generation: 0,
            instance: {
                static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            },
            stored: None,
            marks: Vec::new(),
            mark_to_come: None,
            marks_version: 0,
            marks_kept: 0,
            keep: None,
            keeping: false,
            unsaved_marks: None,
        };
        doc.sync();
        doc
    }

    /// A recording stored on the meter, on its own time axis from zero.
    pub fn stored(view: OfflineLogView, meter: TableMetadata) -> Self {
        let mut doc = Self::new(Timeline::default(), EntryFilter::default());
        for &sample in &view.samples {
            let frame = Frame::of_stored(sample.elapsed_seconds(), sample);
            note_extents(&mut doc.extents, &frame);
            doc.levels.push(frame);
        }
        doc.stored = Some((Arc::new(view), meter));
        doc
    }

    pub(super) fn decode(bytes: &[u8], filter: EntryFilter) -> Result<(Self, bool), String> {
        let capture = km003c_lib::capture::Capture::read(bytes).map_err(|e| e.to_string())?;
        let timeline = Timeline::from_capture(&capture).map_err(|e| e.to_string())?;
        let truncated = capture.truncated;
        let mut doc = Self::new(timeline, filter);
        doc.capture = capture;
        doc.file = Some(bytes.into());
        doc.take_marks();
        // Here, off the UI thread, rather than on the first frame.
        doc.tracks();
        Ok((doc, truncated))
    }

    /// Keep a response of the meter, dropping those the timeline no longer
    /// holds samples for.
    pub fn keep_frame(&mut self, frame: &Bytes, rate: SampleRate) {
        // After the meter's clock restarted, start the responses over: their
        // times would overlap those from before.
        if self.timeline.epoch() != self.capture_epoch {
            let metadata = std::mem::take(&mut self.capture.metadata);
            self.capture = Capture::default();
            self.capture.metadata = metadata;
            self.capture_epoch = self.timeline.epoch();
        }
        let holds = |capture: &Capture| (capture.adc_sample_count() > 0, !capture.pd_statuses.is_empty());
        let (had_samples, had_statuses) = holds(&self.capture);
        self.capture.push_frame(frame, rate, false);
        // The start time is that of the first sample kept, or of the first
        // status block until there is one: not of the connection, which may
        // be long before, as after the data was cleared.
        let (samples, statuses) = holds(&self.capture);
        if !had_samples && (samples || (!had_statuses && statuses)) {
            self.capture.metadata.started_unix_ms = unix_ms_now();
        }
        // The oldest sample shown, in the meter's time; samples from an
        // earlier epoch leave nothing to trim.
        let Some(first_sample) = self
            .timeline
            .samples()
            .front()
            .and_then(|s| self.timeline.device_ms(s.time_ms))
        else {
            return;
        };
        let first_kept = self
            .capture
            .pd_statuses
            .first()
            .map(|status| status.timestamp.as_millis());
        if first_kept.is_some_and(|first| u64::from(first) + LIVE_CAPTURE_SLACK_MS < first_sample) {
            self.capture.trim_before(first_sample);
        }
    }

    /// Who and what the meter's responses come from, for saved parts. The
    /// responses kept already keep their start time.
    pub fn set_metadata(&mut self, metadata: CaptureMetadata) {
        let started_unix_ms = self.capture.metadata.started_unix_ms;
        self.capture.metadata = metadata;
        if self.capture.adc_sample_count() > 0 || !self.capture.pd_statuses.is_empty() {
            self.capture.metadata.started_unix_ms = started_unix_ms;
        }
    }

    /// The responses between two times in seconds, as a capture of their own.
    pub(super) fn part(&self, [from, to]: [f64; 2]) -> Result<Capture, String> {
        // Cut by the meter's own clock, which then reads some times twice.
        if !self.capture.clock_restarts.is_empty() {
            return Err("The meter lost power in this recording: a part of it saves as a table only".into());
        }
        let t = &self.timeline;
        // The responses kept carry the meter's own times, of the current
        // epoch; a range reaching back before it starts where the epoch does.
        let start = t.device_ms(t.time_ms_at(from)).unwrap_or(0);
        let mut part = match t.device_ms(t.time_ms_at(to)) {
            Some(end) => self.capture.slice(&(start..=end)),
            // All of it before the current epoch: nothing kept.
            None => {
                let mut empty = Capture::default();
                empty.metadata = self.capture.metadata.clone();
                empty
            }
        };
        let marked = t.time_ms_at(from)..=t.time_ms_at(to);
        part.markers = self
            .marks
            .iter()
            .filter(|mark| marked.contains(&mark.time_ms))
            .filter_map(|mark| {
                Some(CapturedMarker {
                    time_ms: t.device_ms(mark.time_ms)?,
                    marker: mark.marker.clone(),
                })
            })
            .collect();
        part.metadata.note = Some(format!("{from:.3}–{to:.3} s of the original"));
        Ok(part)
    }

    pub fn timeline_mut(&mut self) -> &mut Timeline {
        Arc::make_mut(&mut self.timeline)
    }

    /// The time of the newest sample, in seconds.
    pub(super) fn newest_sample(&self) -> Option<f64> {
        Some(self.levels.0.first()?.frames.back()?.time)
    }

    /// The first and last time of anything held, in seconds.
    pub(super) fn full(&self) -> Option<[f64; 2]> {
        if self.stored.is_some() {
            let frames = &self.levels.0.first()?.frames;
            return Some([frames.front()?.time, frames.back()?.time]);
        }
        let t = &self.timeline;
        t.time_range_ms().map(|r| [t.seconds(*r.start()), t.seconds(*r.end())])
    }

    /// The samples between two times in seconds, by index.
    pub(super) fn samples_between(&self, [from, to]: [f64; 2]) -> Range<usize> {
        let Some((view, _)) = &self.stored else {
            let t = &self.timeline;
            return t.samples_in(&(t.time_ms_at(from)..=t.time_ms_at(to)));
        };
        let before = |time: f64| view.samples.partition_point(|sample| sample.elapsed_seconds() < time);
        let end = view.samples.partition_point(|sample| sample.elapsed_seconds() <= to);
        before(from).min(end)..end
    }

    /// What the samples at `range` sum up to.
    pub(super) fn stats(&self, range: Range<usize>) -> Option<Stats> {
        match &self.stored {
            Some((view, _)) => view.stats(range),
            None => self.timeline.stats(range),
        }
    }

    /// Which samples `range` holds, however the timeline is trimmed.
    pub(super) fn range_key(&self, range: &Range<usize>) -> RangeKey {
        let (first, held) = match &self.stored {
            Some((view, _)) => (0, view.samples.len()),
            None => (self.timeline.first_sample_number(), self.timeline.samples().len()),
        };
        (
            self.instance,
            first + range.start as u64,
            first + range.end as u64,
            range.end < held,
        )
    }

    /// Take in what was added to the timeline since the last call.
    pub(super) fn sync(&mut self) -> Vec<Change> {
        let mut changes: Vec<Change> = self.place_mark_to_come().into_iter().collect();
        let t = &self.timeline;
        let added = t.samples_added() - self.samples_seen;
        if added > 0 {
            let samples = t.samples();
            let new = usize::try_from(added).unwrap_or(usize::MAX).min(samples.len());
            for sample in samples.range(samples.len() - new..) {
                let time = t.seconds(sample.time_ms);
                if sample.value.missing_samples > 0 {
                    self.levels.push(Frame::gap(time));
                }
                let frame = Frame::of(time, &sample.value);
                note_extents(&mut self.extents, &frame);
                self.levels.push(frame);
            }
            self.samples_seen = t.samples_added();
            if let Some(front) = samples.front() {
                self.levels.trim_before(t.seconds(front.time_ms));
                if self.file.is_none() {
                    self.marks.retain(|mark| mark.time_ms >= front.time_ms);
                }
            }
            self.generation += 1;
        }

        let pd_end = t.first_pd_number() + t.pd_entries().len() as u64;
        let trace_end = t.first_trace_number() + t.trace_entries().len() as u64;
        if (pd_end, trace_end) == (self.pd_seen, self.trace_seen) {
            return changes;
        }
        let (first_pd, first_trace) = (t.first_pd_number(), t.first_trace_number());
        let before = self.rows.len();
        self.rows.retain(|(_, row)| match *row {
            Row::Pd(n) => n >= first_pd,
            Row::Trace(n) => n >= first_trace,
            Row::Mark(id) => self.marks.iter().any(|mark| mark.id == id),
        });
        if self.rows.len() != before {
            changes.push(Change::Reset);
        }
        let mut new: Vec<(u64, Row)> = (self.pd_seen.max(first_pd)..pd_end)
            .filter_map(|n| {
                let entry = &t.pd_entries()[t.pd_index(n)?];
                self.filter.keeps(&entry.value).then_some((entry.time_ms, Row::Pd(n)))
            })
            .collect();
        new.extend(
            (self.trace_seen.max(first_trace)..trace_end)
                .filter_map(|n| Some((t.trace_entries()[t.trace_index(n)?].time_ms, Row::Trace(n)))),
        );
        new.sort_by_key(|(time, _)| *time);
        if pd_end != self.pd_seen {
            self.tracks.take();
        }
        self.pd_seen = pd_end;
        self.trace_seen = trace_end;
        for (time, row) in new {
            let at = self.rows.partition_point(|(t, _)| *t <= time);
            self.rows.insert(at, (time, row));
            match changes.last_mut() {
                Some(Change::Added(start, count)) if *start + *count == at => *count += 1,
                _ => changes.push(Change::Added(at, 1)),
            }
        }
        changes
    }

    /// The packet markers and the exchanges, as of the timeline now.
    pub(super) fn tracks(&self) -> Arc<Tracks> {
        if let Some(tracks) = self.tracks.borrow().as_ref() {
            return tracks.clone();
        }
        let tracks = Arc::new(Tracks {
            stairs: PacketStairs::new(&self.timeline, self.filter),
            links: PdLinks::new(&self.timeline, self.filter),
        });
        *self.tracks.borrow_mut() = Some(tracks.clone());
        tracks
    }

    pub(super) fn set_filter(&mut self, filter: EntryFilter) {
        if filter != self.filter {
            self.filter = filter;
            self.tracks.take();
            self.rows.clear();
            self.pd_seen = 0;
            self.trace_seen = 0;
            self.sync();
            self.list_marks();
        }
    }

    /// Forget the data, keeping the decoder state of the meter.
    pub(super) fn clear(&mut self) {
        let filter = self.filter;
        let metadata = std::mem::take(&mut self.capture.metadata);
        let timeline = Arc::make_mut(&mut self.timeline);
        timeline.clear();
        *self = Self::new(std::mem::take(timeline), filter);
        self.capture.metadata = metadata;
    }

    pub(super) fn row_time(&self, row: Row) -> Option<u64> {
        let t = &self.timeline;
        Some(match row {
            Row::Pd(n) => t.pd_entries()[t.pd_index(n)?].time_ms,
            Row::Trace(n) => t.trace_entries()[t.trace_index(n)?].time_ms,
            Row::Mark(id) => self.mark(id)?.time_ms,
        })
    }

    pub(super) fn position(&self, row: Row) -> Option<usize> {
        let time = self.row_time(row)?;
        let start = self.rows.partition_point(|(t, _)| *t < time);
        self.rows[start..]
            .iter()
            .take_while(|(t, _)| *t == time)
            .position(|(_, r)| *r == row)
            .map(|i| start + i)
    }

    pub(super) fn packet(&self, row: Row, expanded: bool) -> Option<Packet> {
        let t = &self.timeline;
        match row {
            Row::Pd(n) => {
                let index = t.pd_index(n)?;
                let entry = &t.pd_entries()[index];
                let tracks = self.tracks();
                let request = tracks.stairs.unsupported_request(index);
                let link = tracks.links.link(index);
                let delay = link.and_then(|link| link.reply_to).map(|(_, ms)| format!("+{ms} ms"));
                let missing = link.and_then(|link| link.missing);
                let note = match (delay, missing) {
                    (Some(delay), Some(missing)) => format!("{delay} · {missing}"),
                    (Some(delay), None) => delay,
                    (None, Some(missing)) => missing.to_owned(),
                    (None, None) => String::new(),
                };
                Some(Packet {
                    origin: PacketOrigin::of(&entry.value),
                    time: format!("{:.3} s", t.seconds(entry.time_ms)).into(),
                    sop: entry.value.sop.map(|s| s.to_string()).unwrap_or_default().into(),
                    direction: direction(&entry.value).into(),
                    place: link.map_or(0, |link| place_index(link.place)),
                    // Rows inside an exchange carry its line but are not in it.
                    exchange: link
                        .filter(|link| link.place != LinkPlace::Through)
                        .map_or(-1, |link| link.exchange as i32),
                    note: note.into(),
                    missing: missing.is_some(),
                    label: match request {
                        Some(i) => format!("{} · {}", entry.value.title, short_label(&t.pd_entries()[i].value)),
                        None => short_label(&entry.value),
                    }
                    .into(),
                    detail: if expanded {
                        packet_detail(t, index, request).into()
                    } else {
                        SharedString::default()
                    },
                })
            }
            Row::Mark(id) => {
                let mark = self.mark(id)?;
                Some(Packet {
                    origin: PacketOrigin::Mark,
                    time: format!("{:.3} s", t.seconds(mark.time_ms)).into(),
                    sop: SharedString::default(),
                    direction: "MARK".into(),
                    place: 0,
                    exchange: -1,
                    note: SharedString::default(),
                    missing: false,
                    label: mark.label().into(),
                    detail: if expanded { mark.text(t) } else { String::new() }.into(),
                })
            }
            Row::Trace(n) => {
                let entry = &t.trace_entries()[t.trace_index(n)?];
                let seconds = t.seconds(entry.time_ms);
                Some(Packet {
                    origin: PacketOrigin::Neutral,
                    time: format!("{seconds:.3} s").into(),
                    sop: "FW".into(),
                    direction: "FW".into(),
                    place: 0,
                    exchange: -1,
                    note: SharedString::default(),
                    missing: false,
                    label: entry.value.label.as_str().into(),
                    detail: if expanded {
                        format!(
                            "{seconds:.3} s · firmware {}\n{}",
                            entry.value.source, entry.value.label
                        )
                        .into()
                    } else {
                        SharedString::default()
                    },
                })
            }
        }
    }

    /// The scale of every series: the range of its unit's axis. Hidden
    /// series share their unit's range too, so showing them is seamless.
    /// The lowest and highest value of every series between the times of
    /// `range`, read from a level coarse enough to be quick; the reduced
    /// levels keep every block's extremes.
    pub(super) fn extents_in(&self, range: [f64; 2]) -> [[f32; 2]; N] {
        let mut extents = [[f32::INFINITY, f32::NEG_INFINITY]; N];
        for l in 0..self.levels.0.len() {
            let span = self.levels.span(l);
            let start = span.partition_point(|f| f.time < range[0]);
            let end = span.partition_point(|f| f.time <= range[1]);
            if end - start <= 4096 || l + 1 == self.levels.0.len() {
                for frame in span.frames(start..end) {
                    note_extents(&mut extents, frame);
                }
                break;
            }
        }
        extents
    }

    /// The sample at full resolution nearest to `time`, in seconds; `None`
    /// over a gap or without samples.
    pub(super) fn frame_near(&self, time: f64) -> Option<Frame> {
        if self.levels.0.is_empty() {
            return None;
        }
        let span = self.levels.span(0);
        if span.len() == 0 {
            return None;
        }
        let after = span.partition_point(|f| f.time < time).min(span.len() - 1);
        let before = after.saturating_sub(1);
        let nearest = if (span.get(before).time - time).abs() <= (span.get(after).time - time).abs() {
            before
        } else {
            after
        };
        let frame = *span.get(nearest);
        (!frame.is_gap()).then_some(frame)
    }
}

/// The host's time in Unix milliseconds.
fn unix_ms_now() -> u64 {
    use km003c_lib::runtime::SystemTime;
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
}

/// Widen the lowest and highest value of every series to a frame's.
pub(super) fn note_extents(extents: &mut [[f32; 2]; N], frame: &Frame) {
    for (extent, value) in extents.iter_mut().zip(frame.values) {
        if value.is_finite() {
            *extent = [extent[0].min(value), extent[1].max(value)];
        }
    }
}

/// [`LinkPlace`] as the packet row's `place`.
fn place_index(place: LinkPlace) -> i32 {
    match place {
        LinkPlace::First => 1,
        LinkPlace::Middle => 2,
        LinkPlace::Last => 3,
        LinkPlace::Only => 4,
        LinkPlace::Through => 5,
    }
}
