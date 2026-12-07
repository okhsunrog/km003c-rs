//! Measurement-first layout; all charts share a device-time viewport.
use super::*;
use crate::metric_color::MetricColor;

impl PowerMonitorApp {
    pub(super) fn measurement_cards(&self, ui: &mut egui::Ui) {
        let age = self.last_sample_at.map(|time| time.elapsed().as_secs_f32());
        let fresh = self.streaming && age.is_some_and(|age| age < 2.0);
        if !fresh && ui.ctx().content_rect().height() >= 360.0 {
            ui.small(age.map_or_else(
                || "Waiting for the first measurement".into(),
                |age| format!("Last reading · {age:.1} s ago"),
            ));
        }
        let readings = [
            ("Voltage", self.current_voltage, Metric::Voltage),
            ("Current (signed)", self.current_current, Metric::SignedCurrent),
            ("Power (signed)", self.current_power, Metric::SignedPower),
        ];
        let compact = ui.available_width() < 330.0;
        let draw = |ui: &mut egui::Ui, (label, value, metric): (&str, f64, Metric)| {
            let color = if age.is_some() {
                metric.color(ui.visuals().dark_mode)
            } else {
                ui.visuals().weak_text_color()
            };
            let value = if age.is_some() {
                format!("{value:.3}")
            } else {
                "—".into()
            };
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_min_width((ui.available_width() - 4.0).max(0.0));
                if compact {
                    ui.small(if metric == Metric::Voltage {
                        metric.unit().to_owned()
                    } else {
                        format!("{} ±", metric.unit())
                    })
                    .on_hover_text(label);
                } else {
                    ui.small(format!("{label} · {}", metric.unit()));
                }
                let size = (ui.available_width() / (value.len().max(6) as f32 * 0.62))
                    .clamp(10.0, if compact { 20.0 } else { 32.0 });
                ui.add(
                    egui::Label::new(egui::RichText::new(value).monospace().size(size).color(color))
                        .wrap_mode(egui::TextWrapMode::Extend),
                );
            });
        };
        ui.columns(3, |columns| {
            for (ui, reading) in columns.iter_mut().zip(readings) {
                draw(ui, reading);
            }
        });
    }

    pub(super) fn start_acquisition(&mut self) {
        self.acquisition_requested = true;
        if self.device_state.is_some() {
            match self.session.set_streaming(true) {
                Ok(()) => {
                    self.stream_command_pending = true;
                    if self.measurement_paused && self.plot_source == PlotSource::Live {
                        self.time_view.live();
                    }
                }
                Err(error) => self.status = error.to_string(),
            }
        } else {
            #[cfg(not(target_arch = "wasm32"))]
            self.request_connection(true);
            #[cfg(target_arch = "wasm32")]
            self.choose_device(false);
        }
    }

    pub(super) fn pause_acquisition(&mut self) {
        self.acquisition_requested = false;
        match self.session.set_streaming(false) {
            Ok(()) => self.stream_command_pending = true,
            Err(error) => self.status = error.to_string(),
        }
    }

    pub(super) fn disconnect_device(&mut self) {
        self.acquisition_requested = false;
        self.auto_connect_enabled = false;
        self.reconnect_at = None;
        #[cfg(target_arch = "wasm32")]
        {
            self.chooser = None;
        }
        self.stop_recording();
        if let Err(error) = self.session.disconnect() {
            self.status = error.to_string();
        }
    }

    pub(super) fn acquisition_controls(&mut self, ui: &mut egui::Ui) {
        let separate_rate = ui.available_width() < 560.0;
        let short = ui.ctx().content_rect().height() < 360.0;
        ui.horizontal_wrapped(|ui| {
            let ready = !self.connection_attempt_in_flight && !self.stream_command_pending && !self.offline_busy;
            #[cfg(target_arch = "wasm32")]
            let ready = ready && self.browser_devices.ready;
            if ui
                .add_enabled(
                    ready,
                    egui::Button::new(if self.streaming {
                        "Pause"
                    } else if self.measurement_paused && self.device_state.is_some() {
                        "Resume"
                    } else {
                        "Start"
                    }),
                )
                .on_hover_text(if self.streaming {
                    "Pause measurements and PD capture. Resume continues in the same open file."
                } else {
                    "Collect measurements from the meter"
                })
                .clicked()
            {
                if self.streaming {
                    self.pause_acquisition();
                } else {
                    self.start_acquisition();
                }
            }
            if short {
                ui.menu_button("Capture", |ui| {
                    ui.set_max_width(220.0);
                    self.capture_secondary_controls(ui);
                    ui.separator();
                    self.sample_rate_control(ui);
                });
            } else {
                self.capture_secondary_controls(ui);
            }
            if !separate_rate && !short {
                self.sample_rate_control(ui);
            }
        });
        if separate_rate && !short {
            ui.horizontal(|ui| {
                ui.label("Sample rate");
                self.sample_rate_control(ui);
            });
        }
    }

    fn capture_secondary_controls(&mut self, ui: &mut egui::Ui) {
        ui.separator();
        if ui
            .add_enabled(self.capture_open.is_none(), egui::Button::new("Open capture…"))
            .on_hover_text("View a .km003c capture: measurements with its PD messages")
            .clicked()
        {
            self.open_capture();
        }
        ui.separator();
        if let Some(recorder) = &self.recorder {
            if ui
                .add_enabled(!recorder.is_finishing(), egui::Button::new("Finish file"))
                .clicked()
            {
                self.stop_recording();
            }
        } else if ui
            .add_enabled(
                self.streaming && !self.offline_busy,
                egui::Button::new("Record to file"),
            )
            .clicked()
        {
            self.start_recording();
        }
    }

    fn chart_follow_control(&mut self, ui: &mut egui::Ui) {
        if self.plot_source != PlotSource::Live {
            if ui.small_button("Live charts").clicked() {
                self.plot_source = PlotSource::Live;
                self.reset_view();
            }
        } else if self.time_view.history.is_some() && ui.small_button("Show latest").clicked() {
            self.time_view.live();
        }
    }

    fn sample_rate_control(&mut self, ui: &mut egui::Ui) {
        ui.add_enabled_ui(!self.recording_busy() && !self.offline_busy, |ui| {
            let previous = self.selected_rate;
            egui::ComboBox::from_id_salt("sample_rate")
                .selected_text(self.selected_rate.label())
                .show_ui(ui, |ui| {
                    for rate in SampleRate::ALL {
                        ui.selectable_value(&mut self.selected_rate, rate, rate.label());
                    }
                });
            if previous != self.selected_rate && (self.device_state.is_some() || self.connection_attempt_in_flight) {
                let _ = self.session.set_sample_rate(self.selected_rate);
            }
        });
    }

    pub(super) fn settings_window(&mut self, ctx: &egui::Context) {
        if !self.settings_open {
            return;
        }
        let mut open = true;
        egui::Window::new("Settings & device").open(&mut open).default_width(380.0).vscroll(true).show(ctx, |ui| {
            self.device_info_section(ui);
            ui.separator();
            #[cfg(not(target_arch = "wasm32"))]
            ui.checkbox(&mut self.usb_reset, "USB reset on next connection");
            #[cfg(target_arch = "wasm32")]
            ui.add_enabled_ui(self.device_state.is_none() && !self.connection_attempt_in_flight, |ui| {
                let previous = self.browser_devices.selected;
                let label = self.browser_devices.selected_device().map_or("Choose a meter".into(), |d| d.serial_number().unwrap_or("KM003C").to_owned());
                egui::ComboBox::from_id_salt("permitted_meter").selected_text(label).show_ui(ui, |ui| {
                    for (index, device) in self.browser_devices.devices.iter().enumerate() {
                        ui.selectable_value(&mut self.browser_devices.selected, Some(index), device.serial_number().unwrap_or("KM003C"));
                    }
                });
                if previous != self.browser_devices.selected {
                    self.selected_serial = self.browser_devices.selected_device().and_then(|d| d.serial_number().map(str::to_owned));
                }
                if ui.button("Choose another USB device…").clicked() { self.choose_device(true); }
            });
            if ui.add_enabled(!self.recording_busy(), egui::Button::new("Clear live data")).clicked() { self.clear_data(); }
            #[cfg(target_arch = "wasm32")]
            ui.small("Browser recording uses memory (128 MiB limit). Stop to download. Keep this tab active to avoid browser throttling.");
        });
        self.settings_open = open;
    }

    fn series(&self) -> Series<'_> {
        match self.plot_source {
            PlotSource::Live => Series::Timeline {
                timeline: &self.live,
                capture: None,
            },
            PlotSource::Offline => Series::Offline(self.offline_view.as_ref()),
            PlotSource::Capture => match &self.capture_view {
                Some(document) => Series::Timeline {
                    timeline: &document.timeline,
                    capture: Some(document),
                },
                None => Series::Offline(None),
            },
        }
    }

    /// Handle input once before drawing, so every plot uses the same X bounds this frame.
    fn navigate_charts(&mut self, ui: &mut egui::Ui, first: f64, last: f64) -> [f64; 2] {
        let range = self.time_view.range(first, last, self.time_window.seconds());
        let pointer = ui.input(|i| i.pointer.hover_pos());
        let hovered = pointer.and_then(|pos| {
            self.chart_rects
                .iter()
                .flatten()
                .chain(self.pd_track_rect.iter())
                .find(|r| self.chart_clip.contains(pos) && r.contains(pos) && ui.rect_contains_pointer(**r))
                .copied()
        });
        let mut drag_started = false;
        if let Some((rect, pos)) = hovered.zip(pointer) {
            let anchor = f64::from(((pos.x - rect.left()) / rect.width()).clamp(0.0, 1.0));
            let (scroll, zoom, shift, pressed, double) = ui.input_mut(|i| {
                let scroll = std::mem::take(&mut i.smooth_scroll_delta);
                (
                    scroll,
                    i.zoom_delta(),
                    i.modifiers.shift,
                    i.pointer.primary_pressed(),
                    i.pointer.button_double_clicked(egui::PointerButton::Primary),
                )
            });
            if pressed || (zoom == 1.0 && scroll != egui::Vec2::ZERO) {
                self.zoom_focus = None;
            }
            if double {
                self.time_view.live();
            } else if zoom != 1.0 {
                let now = ui.input(|i| i.time);
                let previous = self
                    .zoom_focus
                    .filter(|focus| now - focus.last_input < 0.35 && pos.distance(focus.pointer) < 3.0);
                let time = previous
                    .map(|focus| focus.time)
                    .or_else(|| {
                        self.pd_track_rect.filter(|track| track.contains(pos))?;
                        self.track_layout.as_ref()?.zoom_time_at(pos)
                    })
                    .unwrap_or(range[0] + anchor * (range[1] - range[0]));
                self.zoom_focus = Some(chart_view::ZoomFocus {
                    pointer: previous.map_or(pos, |focus| focus.pointer),
                    time,
                    last_input: now,
                });
                let anchor = ((time - range[0]) / (range[1] - range[0])).clamp(0.0, 1.0);
                self.time_view.zoom(
                    range,
                    anchor,
                    f64::from(zoom),
                    (last - first).max(self.time_window.seconds().unwrap_or(1.0)).max(60.0) * 2.0,
                );
            } else if scroll != egui::Vec2::ZERO {
                let delta = if scroll.x.abs() > scroll.y.abs() {
                    scroll.x
                } else {
                    scroll.y
                };
                self.time_view
                    .pan(range, f64::from(-delta) / f64::from(rect.width()), first, last);
            }
            if pressed && shift {
                // Shift-drag selects a range instead of panning.
                self.selecting_from = Some(range[0] + anchor * (range[1] - range[0]));
            } else if pressed {
                self.dragging_plot = true;
                drag_started = true;
            }
        }
        if self.dragging_plot {
            if ui.input(|i| i.pointer.primary_down()) {
                let width = hovered
                    .or_else(|| self.chart_rects.iter().flatten().next().copied())
                    .map_or(1.0, |r| r.width());
                let delta = ui.input(|i| i.pointer.delta().x);
                if delta != 0.0 && !drag_started {
                    self.time_view.pan(
                        self.time_view.range(first, last, self.time_window.seconds()),
                        f64::from(-delta) / f64::from(width),
                        first,
                        last,
                    );
                }
            } else {
                self.dragging_plot = false;
            }
        }
        let range = self.time_view.range(first, last, self.time_window.seconds());
        self.shared_cursor = hovered.zip(pointer).map(|(rect, pos)| {
            range[0] + f64::from(pos.x - rect.left()) / f64::from(rect.width()) * (range[1] - range[0])
        });
        if let Some(from) = self.selecting_from {
            // The pointer may leave the charts while selecting; keep its time.
            let to = pointer
                .zip(self.chart_rects.iter().flatten().next())
                .map_or(from, |(pos, rect)| {
                    range[0] + f64::from((pos.x - rect.left()) / rect.width()) * (range[1] - range[0])
                })
                .clamp(range[0], range[1]);
            self.range_selection = Some([from.min(to), from.max(to)]);
            if !ui.input(|i| i.pointer.primary_down()) {
                self.selecting_from = None;
                // A click without a drag clears the selection.
                if (to - from).abs() < (range[1] - range[0]) * 0.002 {
                    self.range_selection = None;
                }
            }
        }
        range
    }

    fn time_window_selector(&mut self, ui: &mut egui::Ui) {
        let previous = self.time_window;
        egui::ComboBox::from_id_salt("time_window")
            .width(80.0)
            .selected_text(self.time_window.label())
            .show_ui(ui, |ui| {
                for &window in TimeWindow::all() {
                    ui.selectable_value(&mut self.time_window, window, window.label());
                }
            });
        if previous != self.time_window {
            self.time_view.live();
        }
    }

    pub(crate) fn chart_layout_selector(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.combine_charts, true, "Combined");
            ui.selectable_value(&mut self.combine_charts, false, "Stacked");
        });
    }

    pub(crate) fn chart_settings(&mut self, ui: &mut egui::Ui, index: usize) {
        ui.set_max_width(260.0);
        let previous = self.plot_metrics[index];
        egui::ComboBox::from_id_salt(("plot_metric", index))
            .selected_text(previous.label())
            .show_ui(ui, |ui| {
                for metric in Metric::ALL {
                    if self.plot_source != PlotSource::Offline || metric.supports_offline() {
                        ui.selectable_value(&mut self.plot_metrics[index], metric, metric.label());
                    }
                }
            });
        if index > 0 && ui.button("Move channel earlier").clicked() {
            self.plot_metrics.swap(index - 1, index);
            self.plot_scales.swap(index - 1, index);
            self.visible_channels.swap(index - 1, index);
            self.vertical_scales.swap(index - 1, index);
            ui.close();
            return;
        }
        let previous_mode = self.plot_scales[index].mode;
        for (mode, label) in [
            (PlotScaleMode::Stepped, "Stable Y range"),
            (PlotScaleMode::Fit, "Fit signal"),
            (PlotScaleMode::Manual, "Manual Y range"),
        ] {
            ui.selectable_value(&mut self.plot_scales[index].mode, mode, label);
        }
        if self.plot_scales[index].mode == PlotScaleMode::Manual {
            ui.add(
                egui::DragValue::new(&mut self.plot_scales[index].min)
                    .speed(0.1)
                    .prefix("Min "),
            );
            ui.add(
                egui::DragValue::new(&mut self.plot_scales[index].max)
                    .speed(0.1)
                    .prefix("Max "),
            );
            if self.plot_scales[index].min >= self.plot_scales[index].max {
                ui.label("Min must be below max");
            }
        }
        if previous != self.plot_metrics[index] || previous_mode != self.plot_scales[index].mode {
            self.vertical_scales[index].reset();
        }
    }

    pub(super) fn plots_panel(&mut self, ui: &mut egui::Ui) {
        if self.plot_source == PlotSource::Capture {
            self.capture_header(ui);
        }
        let state = if self.plot_source == PlotSource::Offline {
            "Offline recording"
        } else if self.plot_source == PlotSource::Capture {
            "Capture"
        } else if self.measurement_paused {
            "Measurements paused"
        } else if self.time_view.history.is_some() {
            "History"
        } else if !self.streaming && self.last_sample_at.is_some() {
            "Measurements stopped"
        } else {
            "Live measurements"
        };
        let timeline = ui
            .horizontal_wrapped(|ui| {
                ui.strong(state);
                self.time_window_selector(ui);
                self.chart_follow_control(ui);
                let timeline = self.shown_timeline();
                if timeline.as_ref().is_some_and(|t| !t.pd_entries().is_empty()) {
                    ui.separator();
                    ui.label("USB PD");
                    ui.selectable_value(&mut self.pd_packets, false, "Exchanges");
                    ui.selectable_value(&mut self.pd_packets, true, "Packets");
                }
                timeline
            })
            .inner;
        let has_pd = timeline.as_ref().is_some_and(|t| !t.pd_entries().is_empty());
        let [first, last] = timeline
            .as_ref()
            .and_then(|t| {
                t.time_range_ms()
                    .map(|range| [t.seconds(*range.start()), t.seconds(*range.end())])
            })
            .unwrap_or_else(|| self.series().time_range());
        let time_range = self.navigate_charts(ui, first, last);
        let filter = self.entry_filter();
        let hovered_entry = timeline.as_ref().and_then(|timeline| {
            self.shared_cursor
                .and_then(|cursor| Self::entry_at(timeline, filter, cursor, time_range))
        });
        if let Some(timeline) = &timeline {
            let empty = timeline.pd_entries().is_empty() && timeline.trace_entries().is_empty();
            if empty || !self.pd_log_open {
                egui::Panel::bottom("pd_log_collapsed").show(ui, |ui| {
                    if empty {
                        ui.weak("No PD messages");
                    } else if ui.small_button("Show PD log").clicked() {
                        self.pd_log_open = true;
                    }
                    if self.range_selection.is_some() {
                        self.selection_bar(ui, timeline);
                    }
                });
            } else {
                let available = ui.available_height();
                egui::Panel::bottom("pd_messages_panel")
                    .resizable(true)
                    .default_size((available * 0.35).max(120.0))
                    .size_range(80.0..=(available * 0.45).max(120.0))
                    .show(ui, |ui| self.messages_panel(ui, timeline, time_range, hovered_entry));
            }
        }
        ui.horizontal_wrapped(|ui| {
            for (slot, metric) in self.plot_metrics.iter().enumerate() {
                let name = match metric {
                    Metric::Voltage => "VBUS",
                    Metric::Current => "|IBUS|",
                    Metric::SignedCurrent => "IBUS",
                    Metric::Power => "|Power|",
                    Metric::SignedPower => "Power",
                    _ => metric.label(),
                };
                let label = egui::RichText::new(format!("{name} ({})", metric.unit()))
                    .color(metric.color(ui.visuals().dark_mode));
                ui.checkbox(&mut self.visible_channels[slot], label)
                    .on_hover_text(metric.label());
            }
        });
        let visible: Vec<_> = (0..3).filter(|&i| self.visible_channels[i]).collect();
        let per_plot = if self.combine_charts { 3 } else { 1 };
        let count = visible.len().div_ceil(per_plot);
        let pd_slot = visible
            .iter()
            .copied()
            .find(|&i| self.plot_metrics[i] == Metric::Voltage)
            .or(visible.first().copied());
        let separate_track = has_pd && !self.pd_overlay;
        let track_height = if separate_track {
            if self.pd_packets {
                3.0 * (45.0 + ui.spacing().item_spacing.y)
            } else {
                99.0
            }
        } else {
            0.0
        };
        let plot_height = ((ui.available_height() - 24.0 - track_height) / count.max(1) as f32 - 4.0).max(80.0);
        self.chart_rects = [None; 3];
        self.pd_track_rect = None;
        let ui_dark = ui.visuals().dark_mode;
        let mut chart_clicked = false;
        let scroll = egui::ScrollArea::vertical()
            .id_salt("measurement_charts")
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                if visible.is_empty() {
                    ui.weak("Select a channel to show its chart.");
                }
                for (position, channels) in visible.chunks(per_plot).enumerate() {
                    let index = channels[0];
                    let held = self.measurement_paused
                        || self.time_view.history.is_some()
                        || self.plot_source != PlotSource::Live;
                    let mut ranges = [[0.0, 1.0]; 3];
                    for &slot in channels {
                        let metric = self.plot_metrics[slot];
                        let extent = self.extents[slot]
                            .borrow_mut()
                            .extent(self.series(), metric, time_range);
                        ranges[slot] = self.vertical_scales[slot].range(
                            metric,
                            self.plot_scales[slot],
                            extent,
                            held,
                            ui.input(|i| i.time),
                        );
                    }
                    let y = ranges[index];
                    let axes = channels
                        .iter()
                        .enumerate()
                        .map(|(n, &slot)| {
                            let metric = self.plot_metrics[slot];
                            let range = ranges[slot];
                            let ratio = (range[1] - range[0]) / (y[1] - y[0]);
                            egui_plot::AxisHints::new_y()
                                .placement(if n == 0 {
                                    egui_plot::HPlacement::Left
                                } else {
                                    egui_plot::HPlacement::Right
                                })
                                .min_thickness(42.0)
                                .tick_label_color(metric.color(ui_dark))
                                .formatter(move |mark, _| {
                                    format!(
                                        "{} {}",
                                        chart_view::format_tick(
                                            range[0] + (mark.value - y[0]) * ratio,
                                            mark.step_size * ratio
                                        ),
                                        metric.unit()
                                    )
                                })
                        })
                        .collect();
                    let series = self.series();
                    let nearest = self.shared_cursor.and_then(|time| series.nearest(time));
                    let response = Plot::new(("measurement_plot", index))
                        .id(egui::Id::new(("measurement_plot", index)))
                        .label_formatter(|_| None)
                        .height(plot_height)
                        .show_axes([
                            position + 1 == count
                                || (separate_track && pd_slot.is_some_and(|slot| channels.contains(&slot))),
                            true,
                        ])
                        .show_x(false)
                        .show_y(false)
                        .custom_y_axes(axes)
                        .y_grid_spacer(egui_plot::uniform_grid_spacer(|input| {
                            // Decimal 1/2/5 ticks remain readable in short, stacked plots.
                            let target = input.base_step_size.max(f64::MIN_POSITIVE) * 3.0;
                            let decade = 10_f64.powf(target.log10().floor());
                            let step = [1.0, 2.0, 5.0, 10.0]
                                .into_iter()
                                .map(|n| n * decade)
                                .find(|&n| n >= target)
                                .unwrap_or(10.0 * decade);
                            [step / 5.0, step, step * 5.0]
                        }))
                        .auto_bounds(false)
                        .show_grid(true)
                        .allow_zoom(false)
                        .allow_drag(false)
                        .allow_scroll(false)
                        .allow_boxed_zoom(false)
                        .allow_axis_zoom_drag(false)
                        .allow_double_click_reset(false)
                        .show(ui, |plot_ui| {
                            plot_ui.set_plot_bounds(PlotBounds::from_min_max(
                                [time_range[0], y[0]],
                                [time_range[1], y[1]],
                            ));
                            if let Some(gpu_plots) = &self.gpu_plots {
                                for &slot in channels {
                                    plot_ui.add(GpuPlotItem::new(
                                        &gpu_plots[slot],
                                        series,
                                        self.plot_metrics[slot],
                                        None,
                                        0.0,
                                        ranges[slot],
                                    ));
                                }
                            }
                            if let Some(timeline) = &timeline {
                                self.draw_markers(plot_ui, timeline, hovered_entry, ui_dark);
                            }
                            if let Some(time) = self.shared_cursor {
                                plot_ui.vline(egui_plot::VLine::new("Time cursor", time).color(egui::Color32::GRAY));
                            }
                            if let Some(sample) = nearest {
                                for &slot in channels {
                                    let metric = self.plot_metrics[slot];
                                    let point = series.point(sample, metric);
                                    let [lo, hi] = ranges[slot];
                                    let mapped = y[0] + (point.y - lo) / (hi - lo) * (y[1] - y[0]);
                                    plot_ui.points(
                                        egui_plot::Points::new(metric.label(), vec![[point.x, mapped]])
                                            .radius(3.5)
                                            .color(metric.color(ui_dark)),
                                    );
                                }
                            }
                        });
                    let frame = *response.transform.frame();
                    if timeline.is_some() && response.response.clicked() && !ui.input(|i| i.modifiers.shift) {
                        chart_clicked = true;
                    }
                    if let Some(sample) = nearest {
                        response.response.on_hover_ui_at_pointer(|ui| {
                            ui.monospace(chart_view::timestamp(series.point(sample, self.plot_metrics[index]).x));
                            for &slot in channels {
                                let metric = self.plot_metrics[slot];
                                let point = series.point(sample, metric);
                                ui.monospace(format!("{}: {:.4} {}", metric.label(), point.y, metric.unit()));
                            }
                        });
                    }
                    for &slot in channels {
                        self.chart_rects[slot] = Some(frame);
                    }
                    if pd_slot.is_some_and(|slot| channels.contains(&slot))
                        && has_pd
                        && let Some(timeline) = &timeline
                    {
                        if self.pd_overlay {
                            let mut overlay =
                                ui.new_child(egui::UiBuilder::new().id_salt("pd_overlay").max_rect(frame));
                            overlay.set_clip_rect(frame.intersect(ui.clip_rect()));
                            self.pd_track(&mut overlay, timeline, frame, time_range);
                        } else {
                            self.pd_track(ui, timeline, frame, time_range);
                        }
                    }
                }
                // Tick labels extend below the last plot's frame.
                ui.add_space(ui.text_style_height(&egui::TextStyle::Body));
            });
        self.chart_clip = scroll.inner_rect;
        if chart_clicked {
            self.chart_clicked(time_range);
        }
    }
}
