//! The side panel's sections and the helpers they share.

use super::*;

/// `eframe::App::ui` below owns only the window layout; each section here owns
/// one block of the side panel, so neither grows into a single unreadable
/// function.
pub(crate) fn configure_appearance(ctx: &egui::Context, preferences: &Preferences) {
    ctx.set_theme(match preferences.theme {
        AppearanceTheme::System => egui::ThemePreference::System,
        AppearanceTheme::Light => egui::ThemePreference::Light,
        AppearanceTheme::Dark => egui::ThemePreference::Dark,
    });
    ctx.set_zoom_factor(preferences.ui_scale.clamp(1.0, 2.0));
    ctx.style_mut_of(egui::Theme::Dark, |style| {
        style.visuals.override_text_color = Some(egui::Color32::from_gray(220));
        style.visuals.weak_text_color = Some(egui::Color32::from_gray(180));
    });
}

/// Draw `text` in the current grid cell at a fixed two-line height.
///
/// The width is the cell's available width, which the grid already caps, and
/// the label does not report the unwrapped string width. A longer contract
/// stays two lines, with the rest on hover, so the sidebar neither grows
/// sideways nor pushes the sections below.
pub(crate) fn contract_label(ui: &mut egui::Ui, text: &str) -> egui::Response {
    const ROWS: usize = 2;
    let width = ui.available_width();
    let width = if width.is_finite() { width } else { 0.0 };
    let color = ui.visuals().text_color();
    let font_id = egui::TextStyle::Body.resolve(ui.style());
    let row_height = ui.text_style_height(&egui::TextStyle::Body);
    let mut job = egui::text::LayoutJob::simple(text.to_owned(), font_id, color, width);
    job.wrap.max_rows = ROWS;
    let galley = ui.fonts_mut(|fonts| fonts.layout_job(job));
    let show_full_text = galley.elided || galley.rect.width() > width + 1.0;
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, row_height * ROWS as f32), egui::Sense::hover());
    ui.painter_at(rect).galley(rect.left_top(), galley, color);
    if show_full_text {
        response.on_hover_text(text)
    } else {
        response
    }
}

pub(crate) fn readable_color(ui: &egui::Ui, dark: egui::Color32) -> egui::Color32 {
    if ui.visuals().dark_mode {
        return dark;
    }
    let [r, g, b, _] = dark.to_array();
    if r.max(g).max(b) <= 140 {
        return dark;
    }
    egui::Color32::from_rgb(
        (f32::from(r) * 0.45) as u8,
        (f32::from(g) * 0.45) as u8,
        (f32::from(b) * 0.45) as u8,
    )
}

impl PowerMonitorApp {
    pub(crate) fn header_bar(&mut self, ui: &mut egui::Ui) {
        let menu_width = (ui.available_width() - 16.0).min(260.0);
        ui.horizontal_wrapped(|ui| {
            ui.strong("KM003C");
            ui.menu_button("Device", |ui| {
                if ui.button("Settings & device info").clicked() {
                    self.settings_open = true;
                    ui.close();
                }
                if ui
                    .add_enabled(
                        !self.firmware.usb_busy && self.device_state.is_some(),
                        egui::Button::new("Disconnect"),
                    )
                    .clicked()
                {
                    self.disconnect_device();
                    ui.close();
                }
            });
            ui.menu_button("View", |ui| {
                ui.set_max_width(menu_width);
                ui.label("Theme");
                let previous = self.theme;
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.theme, AppearanceTheme::System, "System");
                    ui.selectable_value(&mut self.theme, AppearanceTheme::Light, "Light");
                    ui.selectable_value(&mut self.theme, AppearanceTheme::Dark, "Dark");
                });
                if self.theme != previous {
                    ui.ctx().set_theme(match self.theme {
                        AppearanceTheme::System => egui::ThemePreference::System,
                        AppearanceTheme::Light => egui::ThemePreference::Light,
                        AppearanceTheme::Dark => egui::ThemePreference::Dark,
                    });
                }
                ui.separator();
                ui.menu_button("Chart navigation", |ui| {
                    ui.set_max_width(220.0);
                    ui.label("Wheel scrolls a short window; Ctrl+wheel zooms time. Drag for history, double click to follow latest.");
                });
                ui.separator();
                ui.label("Interface scale");
                ui.horizontal_wrapped(|ui| {
                    for scale in [1.0, 1.25, 1.5, 1.75, 2.0] {
                        if ui
                            .selectable_label((self.ui_scale - scale).abs() < 0.01, format!("{:.0}%", scale * 100.0))
                            .clicked()
                        {
                            self.ui_scale = scale;
                            ui.ctx().set_zoom_factor(scale);
                        }
                    }
                });
            });
            if let Some(recorder) = &self.recorder {
                let summary = recorder.summary();
                ui.colored_label(
                    readable_color(ui, egui::Color32::LIGHT_RED),
                    format!("REC {:.1} s", summary.elapsed_us as f64 / 1_000_000.0),
                );
            }
        });
        let status_color = if self.streaming && self.last_sample_at.is_some_and(|at| at.elapsed().as_secs_f32() < 2.0) {
            readable_color(ui, egui::Color32::LIGHT_GREEN)
        } else {
            ui.visuals().text_color()
        };
        let status = if ui.ctx().content_rect().height() < 360.0 {
            self.last_sample_at
                .filter(|at| !self.streaming || at.elapsed().as_secs_f32() >= 2.0)
                .map(|at| format!("Last reading {:.1} s ago · {}", at.elapsed().as_secs_f32(), self.status))
        } else {
            None
        };
        let status = status.as_deref().unwrap_or(&self.status);
        ui.add(egui::Label::new(egui::RichText::new(status).color(status_color)).truncate())
            .on_hover_text(status);
    }

    pub(crate) fn device_info_section(&mut self, ui: &mut egui::Ui) {
        ui.heading("Device Info");
        ui.separator();

        {
            if let Some(state) = &self.device_state {
                egui::Grid::new("device_info_grid")
                    .num_columns(2)
                    .max_col_width((ui.available_width() - 110.0).max(100.0))
                    .spacing([10.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("Model:");
                        ui.label(&state.info.model);
                        ui.end_row();

                        ui.label("Firmware:");
                        ui.label(&state.info.fw_version);
                        ui.end_row();

                        ui.label("FW Date:");
                        ui.label(&state.info.fw_date);
                        ui.end_row();

                        ui.label("HW Version:");
                        ui.label(&state.info.hw_version);
                        ui.end_row();

                        ui.label("Mfg Date:");
                        ui.label(&state.info.mfg_date);
                        ui.end_row();

                        ui.label("Serial:");
                        ui.label(&state.info.serial_id);
                        ui.end_row();

                        ui.label("Hardware ID:");
                        ui.add(egui::Label::new(state.hardware_id.to_string()).wrap());
                        ui.end_row();

                        ui.label("Auth Level:");
                        ui.label(format!("{}", state.auth_level));
                        ui.end_row();

                        ui.label("AdcQueue:");
                        ui.colored_label(
                            if state.adcqueue_enabled {
                                readable_color(ui, egui::Color32::GREEN)
                            } else {
                                readable_color(ui, egui::Color32::RED)
                            },
                            if state.adcqueue_enabled { "Enabled" } else { "Disabled" },
                        );
                        ui.end_row();
                    });
            } else {
                ui.label("Not connected");
            }
        }
    }

    pub(crate) fn pd_status_section(&mut self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            if let Some(pd) = &self.pd_status {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(match self.pd.sink_attached() {
                        Some(true) => "Type-C sink attached",
                        Some(false) => "No Type-C sink",
                        None => "Detecting Type-C sink…",
                    });
                    ui.small(format!(
                        "CC1 {:.3} V   CC2 {:.3} V",
                        pd.cc1.get::<volt>(),
                        pd.cc2.get::<volt>()
                    ));
                });
                contract_label(ui, &format!("Contract: {}", self.pd.contract()));
            } else {
                ui.label("Connect a meter to inspect its USB PD negotiation.");
            }
        });
    }

    pub(crate) fn pd_timeline_filter(&self) -> TimelineFilter {
        TimelineFilter {
            protocol: self.pd_protocol_visible,
            good_crc: !self.pd_hide_good_crc,
            diagnostics: self.pd_show_diagnostics,
            trace: self.pd_trace_enabled,
        }
    }

    pub(crate) fn pd_timeline_controls_section(&mut self, ui: &mut egui::Ui, compact: bool) -> bool {
        let filter = self.pd_timeline_filter();
        let has_text = !self
            .pd_timeline
            .document(ui, &self.pd_log, &self.pd_trace_log, filter)
            .text
            .is_empty();
        let copy_all = ui
            .horizontal_wrapped(|ui| {
                let paused = self.pd_timeline.is_paused();
                if ui
                    .add_enabled(
                        paused || has_text,
                        egui::Button::new(if paused { "Resume" } else { "Pause" }),
                    )
                    .on_hover_text(if paused {
                        "Show the current USB PD log"
                    } else {
                        "Freeze the USB PD timeline while capture continues"
                    })
                    .clicked()
                {
                    if paused {
                        self.pd_timeline.resume(self.pd_auto_scroll);
                    } else {
                        self.pd_timeline.pause(&self.pd_log, &self.pd_trace_log);
                    }
                }

                let copy_all = ui
                    .add_enabled(has_text, egui::Button::new("Copy all"))
                    .on_hover_text("Copy all timeline entries shown by the current filters")
                    .clicked();

                if ui.checkbox(&mut self.pd_auto_scroll, "Follow latest").changed() && self.pd_auto_scroll && !paused {
                    self.pd_timeline.scroll_to_latest();
                }

                ui.menu_button(if compact { "Connection & filters" } else { "Filters" }, |ui| {
                    if compact {
                        ui.set_max_width((ui.ctx().content_rect().width() - 16.0).clamp(120.0, 360.0));
                        self.pd_status_section(ui);
                    }
                    ui.checkbox(&mut self.pd_protocol_visible, "Protocol messages");
                    ui.add_enabled(
                        self.pd_protocol_visible,
                        egui::Checkbox::new(&mut self.pd_hide_good_crc, "Hide GoodCRC"),
                    );
                    ui.checkbox(&mut self.pd_show_diagnostics, "Device diagnostics");
                    if ui.checkbox(&mut self.pd_trace_enabled, "Firmware trace").changed()
                        && self.device_state.is_some()
                    {
                        let _ = self.session.set_pd_trace_enabled(self.pd_trace_enabled);
                    }
                });
                if ui.button("Clear").clicked() {
                    self.clear_pd_log();
                }
                let (protocol, trace) = self.pd_timeline.counts(&self.pd_log, &self.pd_trace_log);
                ui.small(format!("{protocol} protocol · {trace} trace"));
                copy_all
            })
            .inner;
        if filter != self.pd_timeline_filter() {
            self.pd_timeline.filters_changed();
        }
        copy_all
    }

    pub(crate) fn recording_busy(&self) -> bool {
        self.recorder.is_some()
    }

    pub(crate) fn live_capture_section(&mut self, ui: &mut egui::Ui) {
        {
            ui.heading("Live Capture");
            ui.label("Record incoming measurements or export the retained plot buffer.");
            ui.separator();

            ui.add_enabled_ui(self.recorder.is_none(), |ui| {
                ui.horizontal(|ui| {
                    ui.label("Format:");
                    egui::ComboBox::from_id_salt("recording_format")
                        .selected_text(self.recording_format.label())
                        .show_ui(ui, |ui| {
                            for format in RecordingFormat::ALL {
                                ui.selectable_value(&mut self.recording_format, format, format.label());
                            }
                        });
                });
            });

            match &self.recorder {
                Some(recorder) if recorder.is_finishing() => {
                    ui.add_enabled(false, egui::Button::new("Finalizing..."));
                }
                Some(_) => {
                    if ui.button("Stop Recording").clicked() {
                        self.stop_recording();
                    }
                }
                None => {
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(self.streaming, egui::Button::new("Start Recording"))
                            .clicked()
                        {
                            self.start_recording();
                        }
                        if ui
                            .add_enabled(!self.data_points.is_empty(), egui::Button::new("Export Buffer"))
                            .clicked()
                        {
                            self.export_buffer();
                        }
                    });
                }
            }

            if let Some(recorder) = &self.recorder {
                let progress = recorder.summary();
                ui.label(format!("Samples: {}", progress.rows));
                ui.label(format!("Missing: {}", progress.missing_samples));
                ui.label(format!("Discarded: {}", progress.discarded_repeats));
                ui.label(format!("Completeness: {:.6}%", progress.completeness_percent()));
            } else if let Some(summary) = &self.last_recording {
                ui.label(format!("Last capture: {} samples", summary.rows));
                ui.label(format!("Missing: {}", summary.missing_samples));
                ui.label(format!("Discarded: {}", summary.discarded_repeats));
                ui.label(format!("Completeness: {:.6}%", summary.completeness_percent()));
            }
            ui.small(&self.recording_status);

            ui.separator();
            ui.label("Capture: PD traffic and samples as the meter sends them (.km003c).");
            match &self.capture {
                Some(capture) => {
                    let frames = capture.frames;
                    if ui.button("Stop Capture").clicked() {
                        self.stop_capture();
                    }
                    ui.label(format!("Responses: {frames}"));
                }
                None => {
                    if ui
                        .add_enabled(self.streaming, egui::Button::new("Record Capture"))
                        .clicked()
                    {
                        self.start_capture();
                    }
                }
            }
            if !self.capture_status.is_empty() {
                ui.small(&self.capture_status);
            }
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn choose_device(&mut self, force_chooser: bool) {
        let cached = (!force_chooser)
            .then(|| self.browser_devices.selected_device())
            .flatten();
        self.acquisition_requested = true;
        let window = web_sys::window().unwrap();
        if !window.is_secure_context()
            || !js_sys::Reflect::get(&window.navigator(), &"usb".into())
                .is_ok_and(|usb| !usb.is_null() && !usb.is_undefined())
        {
            self.status = "WebUSB needs desktop Chrome/Edge on HTTPS or localhost.".into();
            return;
        }
        let (tx, rx) = mpsc::unbounded_channel();
        self.chooser = Some(rx);
        self.connection_attempt_in_flight = true;
        self.reconnect_at = None;
        self.status = if cached.is_some() {
            "Opening the permitted KM003C…"
        } else {
            "Select KM003C in the browser permission dialog..."
        }
        .into();
        self.auto_connect_enabled = true;
        // No asynchronous work before request_device: preserve user activation.
        wasm_bindgen_futures::spawn_local(async move {
            let filters = [nusb::DeviceSelector::all().with_vid_pid(km003c_lib::device::VID, km003c_lib::device::PID)];
            let result = async {
                let info = if let Some(info) = cached {
                    info
                } else {
                    nusb::request_device(&filters)
                        .await
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| {
                            "No device selected: permission denied or dialog cancelled. Press Start to retry."
                                .to_string()
                        })?
                };
                let serial = info.serial_number().map(str::to_owned);
                let device = km003c_lib::runtime::timeout(Duration::from_secs(10), async { info.open().await })
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())?;
                Ok((device, serial))
            }
            .await;
            let _ = tx.send(result);
        });
    }

    pub(crate) fn pd_timeline_panel(&mut self, ui: &mut egui::Ui, copy_all: bool) {
        ui.strong("USB PD timeline");
        if self.pd_trace_enabled {
            ui.small("[FW] timestamps have one-second resolution; same-second ordering relative to [WIRE] events is approximate.");
        }
        ui.separator();

        let filter = self.pd_timeline_filter();
        self.pd_timeline.show(
            ui,
            &self.pd_log,
            &self.pd_trace_log,
            filter,
            self.pd_auto_scroll,
            copy_all,
        );
    }
}
