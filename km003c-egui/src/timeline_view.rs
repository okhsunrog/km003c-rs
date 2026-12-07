//! The combined screen's PD side: markers on the charts, the message list
//! and the selected message's details, linked both ways. It draws a
//! [`Timeline`], the live one or an opened capture's.

use eframe::egui::{self, Color32};
#[cfg(not(target_arch = "wasm32"))]
use km003c_lib::capture::CAPTURE_EXTENSION;
use km003c_lib::capture::{Capture, CaptureMetadata};
use km003c_lib::pd_log::format_hex;
use km003c_lib::usbpd::protocol_layer::message::header::{ControlMessageType, MessageType};
use km003c_lib::{PdLogCategory, PdLogEntry, PdLogKind, PdTraceCategory, Timeline};

use super::*;

/// Markers drawn at most per chart; more are left out until zoomed in.
const MAX_MARKERS: usize = 400;

/// A picked capture file: its name and bytes, `None` when the dialog was
/// cancelled.
pub(crate) type PickedFile = Result<Option<(String, Vec<u8>)>, String>;

/// A capture opened for viewing.
pub(crate) struct CaptureDocument {
    pub(crate) name: String,
    pub(crate) metadata: CaptureMetadata,
    pub(crate) timeline: Arc<Timeline>,
    /// The capture as read, for saving a selected range.
    pub(crate) capture: Capture,
    pub(crate) truncated: bool,
}

impl CaptureDocument {
    pub(crate) fn read(name: String, bytes: &[u8]) -> Result<Self, String> {
        let capture = Capture::read(bytes).map_err(|error| error.to_string())?;
        let timeline = Timeline::from_capture(&capture).map_err(|error| error.to_string())?;
        Ok(Self {
            name,
            metadata: capture.metadata.clone(),
            timeline: Arc::new(timeline),
            truncated: capture.truncated,
            capture,
        })
    }

    /// Duration from the first to the last timestamp, in seconds.
    pub(crate) fn duration(&self) -> f64 {
        self.timeline
            .time_range_ms()
            .map_or(0.0, |range| (range.end() - range.start()) as f64 / 1000.0)
    }
}

/// Which PD entries get a row and a marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EntryFilter {
    pub(crate) good_crc: bool,
    pub(crate) diagnostics: bool,
}

impl EntryFilter {
    pub(crate) fn keeps(self, entry: &PdLogEntry) -> bool {
        (self.good_crc || !entry.is_good_crc()) && (self.diagnostics || entry.category != PdLogCategory::Diagnostic)
    }
}

/// The colour of an entry's category, for dark backgrounds; see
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

/// A marker's colour: Accept and PS_RDY green, Reject and Wait red, the rest
/// by category.
pub(crate) fn marker_color(entry: &PdLogEntry) -> Color32 {
    use ControlMessageType::{Accept, PsRdy, Reject, Wait};
    match entry.kind {
        PdLogKind::Message(MessageType::Control(Accept | PsRdy)) => Color32::from_rgb(80, 200, 120),
        PdLogKind::Message(MessageType::Control(Reject | Wait)) => Color32::from_rgb(255, 80, 80),
        _ => category_color(entry.category),
    }
}

/// A short label for a marker or a row: the message name, and the RDO for
/// a Request.
pub(crate) fn short_label(entry: &PdLogEntry) -> String {
    match entry.details.first() {
        Some(detail) if detail.starts_with("RDO: ") => format!("{} {}", entry.title, &detail[5..]),
        _ => entry.title.clone(),
    }
}

/// A message's heading on the timeline's own axis, such as
/// `20.004 s · SOP: Reject (ID=2, Source/Dfp)`.
pub(crate) fn heading(seconds: f64, entry: &PdLogEntry) -> String {
    let sop = entry.sop.map(|sop| format!("{sop}: ")).unwrap_or_default();
    let header = entry
        .header
        .as_ref()
        .map(|header| format!(" ({header})"))
        .unwrap_or_default();
    format!("{seconds:.3} s · {sop}{}{header}", entry.title)
}

/// How far the live capture may run ahead of the live timeline's samples
/// before it is trimmed to them.
const LIVE_CAPTURE_SLACK_MS: u64 = 10_000;

/// One row of the message list.
#[derive(Debug, Clone, Copy)]
enum Row {
    Pd(usize),
    Trace(usize),
}

/// The rows of a timeline in time order: the kept PD entries, and the
/// firmware trace when `trace` is on.
fn rows(timeline: &Timeline, filter: EntryFilter, trace: bool, within: Option<[f64; 2]>) -> Vec<Row> {
    let pd = timeline.pd_entries();
    let traces = timeline.trace_entries();
    let (pd_range, trace_range) = match within {
        Some([from, to]) => {
            let times = timeline.time_ms_at(from)..=timeline.time_ms_at(to);
            let traces_in = traces.partition_point(|entry| entry.time_ms < *times.start())
                ..traces.partition_point(|entry| entry.time_ms <= *times.end());
            (timeline.pd_entries_in(&times), traces_in)
        }
        None => (0..pd.len(), 0..traces.len()),
    };
    let mut rows: Vec<Row> = pd_range
        .filter(|&index| filter.keeps(&pd[index].value))
        .map(Row::Pd)
        .collect();
    if trace && !trace_range.is_empty() {
        rows.extend(trace_range.map(Row::Trace));
        let time = |row: &Row| match *row {
            Row::Pd(index) => pd[index].time_ms,
            Row::Trace(index) => traces[index].time_ms,
        };
        rows.sort_by_key(time);
    }
    rows
}

impl PowerMonitorApp {
    pub(crate) fn entry_filter(&self) -> EntryFilter {
        EntryFilter {
            good_crc: !self.pd_hide_good_crc,
            diagnostics: self.pd_show_diagnostics,
        }
    }

    /// The timeline the charts show: the live one, its paused copy, or an
    /// opened capture's; none for an offline recording.
    pub(crate) fn shown_timeline(&self) -> Option<Arc<Timeline>> {
        match self.plot_source {
            PlotSource::Live => Some(Arc::clone(self.paused_view.as_ref().unwrap_or(&self.live))),
            PlotSource::Capture => self
                .capture_view
                .as_ref()
                .map(|document| Arc::clone(&document.timeline)),
            PlotSource::Offline => None,
        }
    }

    /// The kept entry nearest the chart cursor, when it is close enough to
    /// point at: within 1.5 % of the visible span.
    pub(crate) fn entry_at(timeline: &Timeline, filter: EntryFilter, seconds: f64, range: [f64; 2]) -> Option<usize> {
        let index = timeline.pd_entry_near(timeline.time_ms_at(seconds), |entry| filter.keeps(entry))?;
        let distance = (timeline.seconds(timeline.pd_entries()[index].time_ms) - seconds).abs();
        (distance <= (range[1] - range[0]) * 0.015).then_some(index)
    }

    /// Select an entry and bring it into view.
    fn select_entry(&mut self, timeline: &Timeline, index: usize, range: [f64; 2]) {
        let time = timeline.seconds(timeline.pd_entries()[index].time_ms);
        let span = range[1] - range[0];
        if time < range[0] || time > range[1] {
            self.time_view.history = Some([time - span / 2.0, time + span / 2.0]);
        }
        self.selected_pd = Some(timeline.first_pd_number() + index as u64);
    }

    /// The selected entry's index in `timeline`, while it is still held.
    pub(crate) fn selected_index(&self, timeline: &Timeline) -> Option<usize> {
        self.selected_pd.and_then(|number| timeline.pd_index(number))
    }

    /// Draw the PD markers of the visible range on a chart.
    pub(crate) fn draw_markers(
        &self,
        plot_ui: &mut egui_plot::PlotUi<'_>,
        timeline: &Timeline,
        range: [f64; 2],
        hovered: Option<usize>,
        dark: bool,
    ) {
        if let Some([from, to]) = self.range_selection {
            let fill = if dark {
                Color32::from_rgba_unmultiplied(100, 149, 237, 40)
            } else {
                Color32::from_rgba_unmultiplied(70, 110, 200, 40)
            };
            plot_ui.span(
                egui_plot::Span::new("", from..=to)
                    .fill(fill)
                    .border_color(fill.gamma_multiply(3.0))
                    .border_width(1.0),
            );
        }
        let filter = self.entry_filter();
        let selected = self.selected_index(timeline);
        let entries = timeline.pd_entries();
        let visible = timeline.pd_entries_in(&(timeline.time_ms_at(range[0])..=timeline.time_ms_at(range[1])));
        for index in visible
            .filter(|&index| filter.keeps(&entries[index].value))
            .take(MAX_MARKERS)
        {
            let entry = &entries[index];
            let emphasized = Some(index) == selected || Some(index) == hovered;
            let mut color = marker_color(&entry.value);
            if !dark {
                color = color.gamma_multiply(0.75);
            }
            plot_ui.vline(
                egui_plot::VLine::new(short_label(&entry.value), timeline.seconds(entry.time_ms))
                    .color(if emphasized { color } else { color.gamma_multiply(0.55) })
                    .width(if emphasized { 2.5 } else { 1.0 }),
            );
        }
    }

    /// The panel below the charts: filters, the message list and the
    /// selected message's details.
    pub(crate) fn messages_panel(
        &mut self,
        ui: &mut egui::Ui,
        timeline: &Arc<Timeline>,
        range: [f64; 2],
        hovered: Option<usize>,
    ) {
        let live = self.plot_source == PlotSource::Live;
        let copy = self.messages_options(ui);
        let filter = self.entry_filter();
        if self.range_selection.is_some() {
            self.selection_bar(ui, timeline);
        }
        let rows = rows(timeline, filter, live && self.pd_trace_enabled, self.range_selection);
        if copy {
            ui.copy_text(Self::rows_text(timeline, &rows));
        }

        let selected = self.selected_index(timeline);
        let scroll_to = std::mem::take(&mut self.scroll_to_selected);
        let mut clicked = None;
        // Rows stay one line; the details column shows the rest.
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
        let height = ui.available_height();
        let row_height = ui
            .spacing()
            .interact_size
            .y
            .max(ui.text_style_height(&egui::TextStyle::Monospace));
        let entries = timeline.pd_entries();
        let traces = timeline.trace_entries();
        ui.columns(2, |columns| {
            let mut list = egui::ScrollArea::vertical()
                .id_salt("pd_messages")
                .auto_shrink([false; 2])
                .max_height(height)
                .stick_to_bottom(live && self.pd_auto_scroll && self.paused_view.is_none());
            let target = selected
                .filter(|_| scroll_to)
                .or(hovered.filter(|_| selected.is_none()))
                .and_then(|index| rows.iter().position(|row| matches!(row, Row::Pd(i) if *i == index)));
            if let Some(position) = target {
                let spacing = columns[0].spacing().item_spacing.y;
                list = list.vertical_scroll_offset((position as f32 * (row_height + spacing) - height / 3.0).max(0.0));
            }
            list.show_rows(&mut columns[0], row_height, rows.len(), |ui, visible| {
                if rows.is_empty() {
                    ui.weak("No messages match the filters.");
                }
                for &row in &rows[visible] {
                    match row {
                        Row::Pd(index) => {
                            let entry = &entries[index];
                            let text = egui::RichText::new(format!(
                                "{:>10.3}  {:<4} {}",
                                timeline.seconds(entry.time_ms),
                                entry.value.sop.map(|sop| sop.to_string()).unwrap_or_default(),
                                short_label(&entry.value)
                            ))
                            .monospace()
                            .color(readable_color(ui, marker_color(&entry.value)));
                            let text = if Some(index) == hovered { text.strong() } else { text };
                            if ui.selectable_label(Some(index) == selected, text).clicked() {
                                clicked = Some(index);
                            }
                        }
                        Row::Trace(index) => {
                            let entry = &traces[index];
                            let color = match entry.value.category {
                                PdTraceCategory::TypeCState => Color32::from_rgb(100, 200, 255),
                                PdTraceCategory::ProtocolEvent => Color32::LIGHT_GREEN,
                                _ => Color32::YELLOW,
                            };
                            ui.label(
                                egui::RichText::new(format!(
                                    "{:>10.3}  FW   {}: {}",
                                    timeline.seconds(entry.time_ms),
                                    entry.value.source,
                                    entry.value.label
                                ))
                                .monospace()
                                .color(readable_color(ui, color)),
                            );
                        }
                    }
                }
            });
            columns[1].style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            egui::ScrollArea::vertical()
                .id_salt("pd_details")
                .auto_shrink([false; 2])
                .max_height(height)
                .show(&mut columns[1], |ui| match selected.map(|index| &entries[index]) {
                    None => {
                        ui.weak("Select a message in the list or on the chart.");
                    }
                    Some(entry) => {
                        ui.strong(heading(timeline.seconds(entry.time_ms), &entry.value));
                        for detail in &entry.value.details {
                            ui.monospace(detail);
                        }
                        if !entry.value.raw.is_empty() {
                            ui.monospace(format!("Raw: {}", format_hex(&entry.value.raw)));
                        }
                        if let Some(sample) = timeline.sample_near(entry.time_ms) {
                            ui.separator();
                            ui.monospace(format!(
                                "At {:.3} s: VBUS {:.3} V, IBUS {:.3} A",
                                timeline.seconds(sample.time_ms),
                                sample.value.vbus_uv as f64 / 1e6,
                                sample.value.ibus_ua as f64 / 1e6
                            ));
                        }
                    }
                });
        });
        if let Some(index) = clicked {
            self.select_entry(timeline, index, range);
        }
    }

    /// The selected range, how much of the data it holds, and what to do
    /// with it.
    fn selection_bar(&mut self, ui: &mut egui::Ui, timeline: &Timeline) {
        let Some([from, to]) = self.range_selection else {
            return;
        };
        let times = timeline.time_ms_at(from)..=timeline.time_ms_at(to);
        let samples = timeline.samples_in(&times).len();
        let filter = self.entry_filter();
        let messages = timeline
            .pd_entries_in(&times)
            .filter(|&index| filter.keeps(&timeline.pd_entries()[index].value))
            .count();
        ui.horizontal_wrapped(|ui| {
            ui.strong(format!("Selection {from:.3}–{to:.3} s ({:.3} s)", to - from));
            ui.label(format!("{samples} samples · {messages} PD messages"));
            if ui.button("Zoom to selection").clicked() {
                let margin = (to - from) * 0.05;
                self.time_view.history = Some([from - margin, to + margin]);
            }
            if ui
                .add_enabled(self.shown_capture().is_some(), egui::Button::new("Save as capture…"))
                .on_hover_text("Save the selected range as a .km003c file")
                .clicked()
            {
                self.request_save_path(SaveTarget::Selection, "km003c-selection", "Save the selected range");
            }
            if ui.button("Clear").clicked() {
                self.range_selection = None;
            }
        });
        ui.separator();
    }

    /// The raw responses behind the shown timeline.
    pub(crate) fn shown_capture(&self) -> Option<&Capture> {
        match self.plot_source {
            PlotSource::Live => Some(&self.live_capture),
            PlotSource::Capture => self.capture_view.as_ref().map(|document| &document.capture),
            PlotSource::Offline => None,
        }
    }

    /// Keep a live response for saving a selected range, dropping what the
    /// live timeline no longer holds.
    pub(crate) fn keep_live_frame(&mut self, frame: &km003c_lib::bytes::Bytes, rate: SampleRate) {
        self.live_capture.push_frame(frame, rate, false);
        let Some(first_sample) = self
            .live
            .samples()
            .front()
            .map(|sample| sample.value.timestamp.as_millis())
        else {
            return;
        };
        let first_kept = self
            .live_capture
            .pd_statuses
            .first()
            .map(|status| status.timestamp.as_millis());
        if first_kept.is_some_and(|first| u64::from(first) + LIVE_CAPTURE_SLACK_MS < u64::from(first_sample)) {
            self.live_capture.trim_before(u64::from(first_sample));
        }
    }

    /// The selected range of the shown data, as a capture.
    pub(crate) fn selected_capture(&self) -> Option<Capture> {
        let [from, to] = self.range_selection?;
        let timeline = self.shown_timeline()?;
        let mut slice = self
            .shown_capture()?
            .slice(&(timeline.time_ms_at(from)..=timeline.time_ms_at(to)));
        slice.metadata.note = Some(format!("Selected {from:.3}–{to:.3} s"));
        Some(slice)
    }

    pub(crate) fn save_selection_to(&mut self, path: &std::path::Path) {
        let Some(slice) = self.selected_capture() else {
            self.capture_status = "Select a range on the charts first (Shift-drag)".to_string();
            return;
        };
        let result = (|| -> Result<(), String> {
            #[cfg(not(target_arch = "wasm32"))]
            let sink = std::io::BufWriter::new(std::fs::File::create(path).map_err(|error| error.to_string())?);
            #[cfg(target_arch = "wasm32")]
            let sink = std::io::Cursor::new(Vec::new());
            let mut writer = km003c_lib::capture::CaptureWriter::new(sink, &slice.metadata, false)
                .map_err(|error| error.to_string())?;
            writer.write_capture(&slice).map_err(|error| error.to_string())?;
            let sink = writer.finish().map_err(|error| error.to_string())?;
            #[cfg(not(target_arch = "wasm32"))]
            sink.into_inner()
                .map_err(|error| error.into_error().to_string())?
                .sync_all()
                .map_err(|error| error.to_string())?;
            #[cfg(target_arch = "wasm32")]
            {
                let bytes = sink.into_inner();
                let name = path.to_string_lossy().into_owned();
                wasm_bindgen_futures::spawn_local(async move {
                    if let Err(error) = km003c_lib::runtime::download(&name, &bytes).await {
                        tracing::warn!("selection download failed: {error}");
                    }
                });
            }
            Ok(())
        })();
        self.capture_status = match result {
            Ok(()) => format!(
                "Saved {} samples and {} PD packets to {}",
                slice.adc_sample_count(),
                slice.pd_packets.len(),
                path.display()
            ),
            Err(error) => format!("Saving {} failed: {error}", path.display()),
        };
    }

    /// The list's options; returns whether Copy was clicked.
    pub(crate) fn messages_options(&mut self, ui: &mut egui::Ui) -> bool {
        let live = self.plot_source == PlotSource::Live;
        let empty = self
            .shown_timeline()
            .is_none_or(|timeline| timeline.pd_entries().is_empty() && timeline.trace_entries().is_empty());
        let mut copy = false;
        ui.horizontal_wrapped(|ui| {
            if empty {
                ui.weak(if live {
                    "No PD messages yet"
                } else {
                    "No PD messages in this capture"
                })
                .on_hover_text("Reconnect the sink to observe a negotiation.");
            }
            ui.checkbox(&mut self.pd_hide_good_crc, "Hide GoodCRC");
            ui.checkbox(&mut self.pd_show_diagnostics, "Device diagnostics");
            if live {
                if ui.checkbox(&mut self.pd_trace_enabled, "Firmware trace").changed() && self.device_state.is_some() {
                    let _ = self.session.set_pd_trace_enabled(self.pd_trace_enabled);
                }
                if !empty {
                    ui.checkbox(&mut self.pd_auto_scroll, "Follow latest");
                }
            }
            if !empty {
                copy = ui
                    .button("Copy")
                    .on_hover_text("Copy the listed messages as text")
                    .clicked();
            }
            if self.range_selection.is_none() {
                ui.weak("Shift-drag on the charts to select a range");
            }
        });
        copy
    }

    /// The listed rows as text, one per line.
    fn rows_text(timeline: &Timeline, rows: &[Row]) -> String {
        let mut text = String::new();
        for &row in rows {
            match row {
                Row::Pd(index) => {
                    let entry = &timeline.pd_entries()[index];
                    text.push_str(&heading(timeline.seconds(entry.time_ms), &entry.value));
                    text.push('\n');
                    for detail in &entry.value.details {
                        text.push_str(&format!("    {detail}\n"));
                    }
                }
                Row::Trace(index) => {
                    let entry = &timeline.trace_entries()[index];
                    text.push_str(&format!(
                        "{:.3} s · FW {}: {}\n",
                        timeline.seconds(entry.time_ms),
                        entry.value.source,
                        entry.value.label
                    ));
                }
            }
        }
        text
    }

    /// A click on a chart selects the marker under the cursor.
    pub(crate) fn chart_clicked(&mut self, range: [f64; 2]) {
        let (Some(timeline), Some(cursor)) = (self.shown_timeline(), self.shared_cursor) else {
            return;
        };
        if let Some(index) = Self::entry_at(&timeline, self.entry_filter(), cursor, range) {
            self.selected_pd = Some(timeline.first_pd_number() + index as u64);
            self.scroll_to_selected = true;
        }
    }

    /// The sink, the CC and VBUS readings and the contract of the live
    /// meter, on one line.
    pub(crate) fn pd_status_line(&self, ui: &mut egui::Ui) {
        if self.device_state.is_none() {
            return;
        }
        let sink = match self.live.sink_attached() {
            Some(true) => "Sink attached",
            Some(false) => "No sink",
            None => "Sink: detecting…",
        };
        let readings = self.live.last_status().map_or_else(String::new, |status| {
            format!(
                " · CC1 {:.2} V · CC2 {:.2} V",
                status.cc1.get::<volt>(),
                status.cc2.get::<volt>()
            )
        });
        ui.horizontal(|ui| {
            ui.small(format!("{sink}{readings}"));
            crate::panels::contract_label(ui, &format!("Contract: {}", self.live.contract()));
        });
    }

    /// Ask for a capture file; it opens when [`Self::poll_capture_open`] sees it.
    pub(crate) fn open_capture(&mut self) {
        if self.capture_open.is_some() {
            return;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        #[cfg(not(target_arch = "wasm32"))]
        km003c_lib::runtime::spawn(async move {
            let picked = rfd::AsyncFileDialog::new()
                .add_filter("KM003C capture", &[CAPTURE_EXTENSION])
                .pick_file()
                .await;
            let result = match picked {
                None => Ok(None),
                Some(file) => std::fs::read(file.path())
                    .map(|bytes| Some((file.file_name(), bytes)))
                    .map_err(|error| error.to_string()),
            };
            let _ = tx.send(result);
        });
        #[cfg(target_arch = "wasm32")]
        wasm_bindgen_futures::spawn_local(async move {
            let _ = tx.send(browser::pick_capture().await);
        });
        self.capture_open = Some(rx);
    }

    pub(crate) fn poll_capture_open(&mut self) {
        let Some(rx) = &mut self.capture_open else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => return,
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => Ok(None),
        };
        self.capture_open = None;
        match result.and_then(|picked| {
            picked
                .map(|(name, bytes)| CaptureDocument::read(name, &bytes))
                .transpose()
        }) {
            Ok(Some(document)) => self.show_capture(document),
            Ok(None) => {}
            Err(error) => self.capture_status = format!("Cannot open the capture: {error}"),
        }
    }

    pub(crate) fn show_capture(&mut self, document: CaptureDocument) {
        let filter = self.entry_filter();
        self.capture_status = format!(
            "Opened {}: {} samples, {} PD messages{}",
            document.name,
            document.timeline.samples().len(),
            document
                .timeline
                .pd_entries()
                .iter()
                .filter(|entry| filter.keeps(&entry.value))
                .count(),
            if document.truncated { " (ends early)" } else { "" }
        );
        self.capture_view = Some(Arc::new(document));
        self.selected_pd = None;
        self.plot_source = PlotSource::Capture;
        self.reset_view();
        self.time_window = TimeWindow::All;
    }

    pub(crate) fn close_capture(&mut self) {
        self.capture_view = None;
        if self.plot_source == PlotSource::Capture {
            self.plot_source = PlotSource::Live;
            self.selected_pd = None;
            self.reset_view();
        }
    }

    /// The capture's name, meter and length, with Close.
    pub(crate) fn capture_header(&mut self, ui: &mut egui::Ui) {
        let Some(document) = &self.capture_view else {
            return;
        };
        let mut close = false;
        ui.horizontal_wrapped(|ui| {
            ui.strong(&document.name);
            let metadata = &document.metadata;
            ui.label(format!(
                "{} {} · {:.1} s{}",
                metadata.model,
                metadata.firmware,
                document.duration(),
                metadata
                    .title
                    .as_ref()
                    .map(|title| format!(" · {title}"))
                    .unwrap_or_default()
            ));
            if document.truncated {
                ui.colored_label(Color32::from_rgb(255, 165, 0), "ends early");
            }
            close = ui.button("Close").clicked();
        });
        if close {
            self.close_capture();
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod browser {
    use wasm_bindgen::prelude::*;
    use wasm_bindgen_futures::JsFuture;

    // The file input must open from the button's user activation.
    #[wasm_bindgen(inline_js = "
export function captureOpen() {
    return new Promise((resolve, reject) => {
        const input = document.createElement('input'); input.type = 'file'; input.accept = '.km003c';
        input.oncancel = () => resolve(null);
        input.onchange = async () => {
            try {
                const file = input.files[0];
                if (!file) return resolve(null);
                resolve([file.name, new Uint8Array(await file.arrayBuffer())]);
            } catch (e) { reject(e); }
        };
        input.click();
    });
}
")]
    extern "C" {
        #[wasm_bindgen(js_name = captureOpen)]
        fn open() -> js_sys::Promise;
    }

    pub(super) async fn pick_capture() -> Result<Option<(String, Vec<u8>)>, String> {
        let value = JsFuture::from(open())
            .await
            .map_err(|error| String::from(js_sys::Error::from(error).message()))?;
        if value.is_null() {
            return Ok(None);
        }
        let pair = js_sys::Array::from(&value);
        let name = pair.get(0).as_string().unwrap_or_else(|| "capture.km003c".into());
        Ok(Some((name, js_sys::Uint8Array::new(&pair.get(1)).to_vec())))
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    const SYNTHETIC: &[u8] = include_bytes!("../tests/fixtures/negotiation.km003c");
    const SHOWN: EntryFilter = EntryFilter {
        good_crc: false,
        diagnostics: false,
    };

    #[test]
    fn a_capture_opens_on_its_own_time_axis() {
        let document = CaptureDocument::read("negotiation.km003c".into(), SYNTHETIC).unwrap();
        let timeline = &document.timeline;
        assert_eq!(timeline.samples().len(), 30_000);
        assert!((document.duration() - 30.0).abs() < 0.01);
        let rows: Vec<_> = rows(timeline, SHOWN, false, None)
            .into_iter()
            .map(|row| match row {
                Row::Pd(index) => {
                    let entry = &timeline.pd_entries()[index];
                    (
                        format!("{:.3}", timeline.seconds(entry.time_ms)),
                        short_label(&entry.value),
                    )
                }
                Row::Trace(_) => unreachable!("no trace in a capture"),
            })
            .collect();
        assert_eq!(rows[0].0, "9.800");
        assert_eq!(rows[1].1, "Request PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A");
        assert_eq!(rows.len(), 7, "GoodCRC is left out");
        assert_eq!(
            super::rows(
                timeline,
                EntryFilter {
                    good_crc: true,
                    diagnostics: false
                },
                false,
                None
            )
            .len(),
            11
        );

        let reject = timeline
            .pd_entries()
            .iter()
            .position(|entry| entry.value.title == "Reject")
            .unwrap();
        assert_eq!(
            marker_color(&timeline.pd_entries()[reject].value),
            Color32::from_rgb(255, 80, 80)
        );
        assert!(heading(20.004, &timeline.pd_entries()[reject].value).starts_with("20.004 s · SOP: Reject"));
        // A cursor close to the Reject points at it; one far from any message does not.
        assert_eq!(
            PowerMonitorApp::entry_at(timeline, SHOWN, 20.1, [0.0, 30.0]),
            Some(reject)
        );
        assert_eq!(PowerMonitorApp::entry_at(timeline, SHOWN, 4.0, [0.0, 30.0]), None);
    }

    #[test]
    fn a_selected_range_filters_the_list_and_saves_as_a_capture() {
        let (mut app, _tx) = crate::tests::test_app();
        app.show_capture(CaptureDocument::read("negotiation.km003c".into(), SYNTHETIC).unwrap());
        let timeline = app.shown_timeline().unwrap();
        app.range_selection = Some([19.9, 20.1]);
        let listed = rows(&timeline, SHOWN, false, app.range_selection);
        assert_eq!(listed.len(), 2, "the Request and the Reject");

        let slice = app.selected_capture().unwrap();
        assert_eq!(slice.adc_sample_count(), 201);
        assert_eq!(slice.metadata.model, "KM003C");
        let path = std::env::temp_dir().join(format!("km003c-selection-{}.km003c", std::process::id()));
        app.save_selection_to(&path);
        let saved = Capture::read(&std::fs::read(&path).unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!(saved.adc_sample_count(), 201);
        assert_eq!(saved.pd_events().unwrap().len(), 2);
        assert!(saved.metadata.note.as_deref().unwrap().starts_with("Selected 19.900"));

        // Changing the source clears the selection.
        app.close_capture();
        assert!(app.range_selection.is_none());
    }
}
