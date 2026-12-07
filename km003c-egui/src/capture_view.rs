//! Viewing a `.km003c` capture: the chart with PD markers above, the
//! message list and the selected message's details below, linked both ways.

use eframe::egui::{self, Color32};
#[cfg(not(target_arch = "wasm32"))]
use km003c_lib::capture::CAPTURE_EXTENSION;
use km003c_lib::capture::{Capture, CaptureMetadata};
use km003c_lib::pd_log::format_hex;
use km003c_lib::usbpd::protocol_layer::message::header::{ControlMessageType, MessageType};
use km003c_lib::{PdLogEntry, PdLogKind, Timeline};

use super::*;
use crate::pd_timeline::category_color;

/// Markers drawn at most per chart; more are left out until zoomed in.
const MAX_MARKERS: usize = 400;

/// A picked capture file: its name and bytes, `None` when the dialog was
/// cancelled.
pub(crate) type PickedFile = Result<Option<(String, Vec<u8>)>, String>;

/// A capture opened for viewing.
pub(crate) struct CaptureDocument {
    pub(crate) name: String,
    pub(crate) metadata: CaptureMetadata,
    pub(crate) timeline: Timeline,
    /// Timeline time shown as zero on the chart.
    origin_ms: u64,
    pub(crate) truncated: bool,
}

impl CaptureDocument {
    pub(crate) fn read(name: String, bytes: &[u8]) -> Result<Self, String> {
        let capture = Capture::read(bytes).map_err(|error| error.to_string())?;
        let timeline = Timeline::from_capture(&capture).map_err(|error| error.to_string())?;
        let origin_ms = timeline.time_range_ms().map_or(0, |range| *range.start());
        Ok(Self {
            name,
            metadata: capture.metadata,
            timeline,
            origin_ms,
            truncated: capture.truncated,
        })
    }

    /// Chart seconds for a timeline time.
    pub(crate) fn seconds(&self, time_ms: u64) -> f64 {
        time_ms.saturating_sub(self.origin_ms) as f64 / 1000.0
    }

    /// Timeline time for chart seconds.
    fn time_ms(&self, seconds: f64) -> u64 {
        self.origin_ms + (seconds.max(0.0) * 1000.0).round() as u64
    }

    /// The timeline times a chart range covers.
    fn time_range(&self, range: [f64; 2]) -> std::ops::RangeInclusive<u64> {
        self.time_ms(range[0])..=self.time_ms(range[1])
    }

    /// Duration from the first to the last timestamp, in seconds.
    pub(crate) fn duration(&self) -> f64 {
        self.timeline
            .time_range_ms()
            .map_or(0.0, |range| (range.end() - range.start()) as f64 / 1000.0)
    }
}

/// Whether an entry gets a marker and a row: GoodCRC acknowledgements and
/// chunk progress are left out.
pub(crate) fn shown(entry: &PdLogEntry) -> bool {
    !entry.is_good_crc() && !matches!(entry.kind, PdLogKind::Chunk(_))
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

/// A message's heading on the capture's own time axis, such as
/// `20.004 s · SOP: Reject (ID=2, Source/Dfp)`.
pub(crate) fn capture_heading(seconds: f64, entry: &PdLogEntry) -> String {
    let sop = entry.sop.map(|sop| format!("{sop}: ")).unwrap_or_default();
    let header = entry
        .header
        .as_ref()
        .map(|header| format!(" ({header})"))
        .unwrap_or_default();
    format!("{seconds:.3} s · {sop}{}{header}", entry.title)
}

impl PowerMonitorApp {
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
        self.capture_status = format!(
            "Opened {}: {} samples, {} PD messages{}",
            document.name,
            document.timeline.samples().len(),
            document
                .timeline
                .pd_entries()
                .iter()
                .filter(|entry| shown(&entry.value))
                .count(),
            if document.truncated { " (ends early)" } else { "" }
        );
        self.capture_view = Some(Arc::new(document));
        self.capture_selected = None;
        self.plot_source = PlotSource::Capture;
        self.active_tab = AppTab::Charts;
        self.reset_view();
        self.time_window = TimeWindow::All;
    }

    pub(crate) fn close_capture(&mut self) {
        self.capture_view = None;
        self.capture_selected = None;
        if self.plot_source == PlotSource::Capture {
            self.plot_source = PlotSource::Live;
            self.reset_view();
        }
    }

    /// The shown entry nearest the chart cursor, when it is close enough to
    /// point at: within 1.5 % of the visible span.
    pub(crate) fn capture_entry_at(document: &CaptureDocument, seconds: f64, range: [f64; 2]) -> Option<usize> {
        let index = document.timeline.pd_entry_near(document.time_ms(seconds), shown)?;
        let distance = (document.seconds(document.timeline.pd_entries()[index].time_ms) - seconds).abs();
        (distance <= (range[1] - range[0]) * 0.015).then_some(index)
    }

    /// Select an entry and bring it to the middle of the chart.
    fn select_capture_entry(&mut self, index: usize, range: [f64; 2]) {
        let Some(document) = &self.capture_view else {
            return;
        };
        let time = document.seconds(document.timeline.pd_entries()[index].time_ms);
        let span = range[1] - range[0];
        if time < range[0] || time > range[1] {
            self.time_view.history = Some([time - span / 2.0, time + span / 2.0]);
        }
        self.capture_selected = Some(index);
    }

    /// Draw the PD markers of the visible range on a chart.
    pub(crate) fn draw_capture_markers(
        &self,
        plot_ui: &mut egui_plot::PlotUi<'_>,
        document: &CaptureDocument,
        range: [f64; 2],
        hovered: Option<usize>,
        dark: bool,
    ) {
        let entries = document.timeline.pd_entries();
        let visible = document.timeline.pd_entries_in(&document.time_range(range));
        for index in visible.filter(|&index| shown(&entries[index].value)).take(MAX_MARKERS) {
            let entry = &entries[index];
            let emphasized = Some(index) == self.capture_selected || Some(index) == hovered;
            let mut color = marker_color(&entry.value);
            if !dark {
                color = color.gamma_multiply(0.75);
            }
            plot_ui.vline(
                egui_plot::VLine::new(short_label(&entry.value), document.seconds(entry.time_ms))
                    .color(if emphasized { color } else { color.gamma_multiply(0.55) })
                    .width(if emphasized { 2.5 } else { 1.0 }),
            );
        }
    }

    /// The message list and the details of the selected message.
    pub(crate) fn capture_messages_panel(&mut self, ui: &mut egui::Ui, range: [f64; 2], hovered: Option<usize>) {
        let Some(document) = self.capture_view.clone() else {
            return;
        };
        let entries = document.timeline.pd_entries();
        let mut clicked = None;
        let scroll_to = std::mem::take(&mut self.capture_scroll_to_selected);
        // Rows stay one line; the details column shows the rest.
        ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
        let height = ui.available_height();
        ui.columns(2, |columns| {
            egui::ScrollArea::vertical()
                .id_salt("capture_messages")
                .auto_shrink([false; 2])
                .max_height(height)
                .show(&mut columns[0], |ui| {
                    if !entries.iter().any(|entry| shown(&entry.value)) {
                        ui.weak("No PD messages in this capture.");
                    }
                    for (index, entry) in entries.iter().enumerate().filter(|(_, entry)| shown(&entry.value)) {
                        let selected = Some(index) == self.capture_selected;
                        let text = egui::RichText::new(format!(
                            "{:>10.3}  {:<4} {}",
                            document.seconds(entry.time_ms),
                            entry.value.sop.map(|sop| sop.to_string()).unwrap_or_default(),
                            short_label(&entry.value)
                        ))
                        .monospace()
                        .color(readable_color(ui, marker_color(&entry.value)));
                        let text = if Some(index) == hovered { text.strong() } else { text };
                        let response = ui.selectable_label(selected, text);
                        if response.clicked() {
                            clicked = Some(index);
                        }
                        if (selected && scroll_to) || (Some(index) == hovered && self.capture_selected.is_none()) {
                            response.scroll_to_me(None);
                        }
                    }
                });
            columns[1].style_mut().wrap_mode = Some(egui::TextWrapMode::Wrap);
            egui::ScrollArea::vertical()
                .id_salt("capture_details")
                .auto_shrink([false; 2])
                .max_height(height)
                .show(&mut columns[1], |ui| {
                    match self.capture_selected.map(|index| &entries[index]) {
                        None => {
                            ui.weak("Select a message in the list or on the chart.");
                        }
                        Some(entry) => {
                            ui.strong(capture_heading(document.seconds(entry.time_ms), &entry.value));
                            for detail in &entry.value.details {
                                ui.monospace(detail);
                            }
                            if !entry.value.raw.is_empty() {
                                ui.monospace(format!("Raw: {}", format_hex(&entry.value.raw)));
                            }
                            if let Some(sample) = document.timeline.sample_near(entry.time_ms) {
                                ui.separator();
                                ui.monospace(format!(
                                    "At {:.3} s: VBUS {:.3} V, IBUS {:.3} A",
                                    document.seconds(sample.time_ms),
                                    sample.value.vbus_uv as f64 / 1e6,
                                    sample.value.ibus_ua as f64 / 1e6
                                ));
                            }
                        }
                    }
                });
        });
        if let Some(index) = clicked {
            self.select_capture_entry(index, range);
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

    /// A click on a chart selects the marker under the cursor.
    pub(crate) fn capture_chart_clicked(&mut self, range: [f64; 2]) {
        let (Some(document), Some(cursor)) = (self.capture_view.clone(), self.shared_cursor) else {
            return;
        };
        if let Some(index) = Self::capture_entry_at(&document, cursor, range) {
            self.capture_selected = Some(index);
            self.capture_scroll_to_selected = true;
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

    #[test]
    fn a_capture_opens_on_its_own_time_axis() {
        let document = CaptureDocument::read("negotiation.km003c".into(), SYNTHETIC).unwrap();
        assert_eq!(document.timeline.samples().len(), 30_000);
        assert!((document.duration() - 30.0).abs() < 0.01);
        let rows: Vec<_> = document
            .timeline
            .pd_entries()
            .iter()
            .filter(|entry| shown(&entry.value))
            .map(|entry| {
                (
                    format!("{:.3}", document.seconds(entry.time_ms)),
                    short_label(&entry.value),
                )
            })
            .collect();
        assert_eq!(rows[0].0, "9.800");
        assert_eq!(rows[1].1, "Request PDO#2 (Fixed 9V @ 3.0A (27W)) @ 2.2A");
        assert_eq!(rows.len(), 7, "GoodCRC is left out");

        let reject = document
            .timeline
            .pd_entries()
            .iter()
            .position(|entry| entry.value.title == "Reject")
            .unwrap();
        assert_eq!(
            marker_color(&document.timeline.pd_entries()[reject].value),
            Color32::from_rgb(255, 80, 80)
        );
        assert!(
            capture_heading(20.004, &document.timeline.pd_entries()[reject].value)
                .starts_with("20.004 s · SOP: Reject")
        );
        // A cursor close to the Reject points at it; one far from any message does not.
        assert_eq!(
            PowerMonitorApp::capture_entry_at(&document, 20.1, [0.0, 30.0]),
            Some(reject)
        );
        assert_eq!(PowerMonitorApp::capture_entry_at(&document, 4.0, [0.0, 30.0]), None);
    }
}
