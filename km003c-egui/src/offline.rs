//! Offline recordings: the catalog, downloads, exports and their panel.

use super::*;

impl PowerMonitorApp {
    pub(crate) fn request_offline_catalog(&mut self) {
        if self.device_state.is_none() {
            self.offline_status = "Connect the KM003C before loading its offline catalog".to_string();
            return;
        }
        if self.offline_busy || self.recorder.is_some() || self.offline_export.is_some() {
            return;
        }
        self.offline_busy = true;
        self.offline_status = "Loading offline recording catalog...".to_string();
        if self.session.request_offline_catalog().is_err() {
            self.offline_busy = false;
            self.offline_status = "USB task is not available".to_string();
        }
    }

    pub(crate) fn download_selected_offline_log(&mut self) {
        if self.device_state.is_none() {
            self.offline_status = "Connect the KM003C before downloading an offline recording".to_string();
            return;
        }
        if self.offline_busy || self.recorder.is_some() || self.offline_export.is_some() {
            return;
        }
        let Some(metadata) = self
            .offline_selected
            .and_then(|index| self.offline_catalog.get(index))
            .cloned()
        else {
            self.offline_status = "Select an offline recording first".to_string();
            return;
        };
        self.offline_busy = true;
        self.offline_status = format!(
            "Downloading {} samples from {}...",
            metadata.sample_count,
            metadata.filename_lossy()
        );
        if self.session.download_offline_log(metadata).is_err() {
            self.offline_busy = false;
            self.offline_status = "USB task is not available".to_string();
        }
    }

    pub(crate) fn export_offline_log(&mut self) {
        if self.offline_export.is_some() {
            return;
        }
        let (Some(view), Some(_)) = (&self.offline_view, &self.offline_device_metadata) else {
            self.offline_status = "Download an offline recording before exporting it".to_string();
            return;
        };
        let prefix = view.log.metadata.export_stem();
        self.request_save_path(SaveTarget::Offline, &prefix, "Export KM003C offline recording");
    }

    pub(crate) fn export_offline_log_to(&mut self, path: &std::path::Path) {
        if self.offline_export.is_some() {
            return;
        }
        let (Some(view), Some(device)) = (&self.offline_view, &self.offline_device_metadata) else {
            self.offline_status = "Download an offline recording before exporting it".to_string();
            return;
        };
        match OfflineExport::start(
            path.to_path_buf(),
            self.recording_format,
            device.clone(),
            Arc::clone(view),
        ) {
            Ok(task) => {
                self.offline_status = format!("Exporting to {}", path.display());
                self.offline_export = Some(task);
            }
            Err(error) => self.offline_status = error.to_string(),
        }
    }

    pub(crate) fn poll_offline_export(&mut self) {
        let event = self.offline_export.as_mut().and_then(OfflineExport::poll_event);
        match event {
            Some(OfflineExportEvent::Finished { path, rows }) => {
                self.offline_status = format!("Exported {rows} samples to {}", path.display());
                self.offline_export = None;
            }
            Some(OfflineExportEvent::Failed(error)) => {
                self.offline_status = error.to_string();
                self.offline_export = None;
            }
            Some(event) => {
                warn!("Unhandled export event: {event:?}");
                self.offline_export = None;
            }
            None => {}
        }
    }

    pub(crate) fn offline_recordings_section(&mut self, ui: &mut egui::Ui) {
        {
            ui.add_space(12.0);
            ui.separator();
            ui.heading("Offline Recordings");
            ui.separator();
            if self.offline_catalog.is_empty() {
                ui.label(if self.device_state.is_some() {
                    "Load the catalog to browse recordings stored on the meter."
                } else {
                    "Connect a meter to browse its stored recordings."
                });
            }

            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        self.device_state.is_some()
                            && !self.offline_busy
                            && self.recorder.is_none()
                            && self.offline_export.is_none(),
                        egui::Button::new(if self.offline_catalog.is_empty() {
                            "Load catalog"
                        } else {
                            "Refresh catalog"
                        }),
                    )
                    .clicked()
                {
                    self.request_offline_catalog();
                }
                if self.offline_busy {
                    ui.spinner();
                }
            });

            if !self.offline_catalog.is_empty() {
                let selected_text = self
                    .offline_selected
                    .and_then(|index| self.offline_catalog.get(index))
                    .map_or_else(
                        || "Select a recording".to_string(),
                        |metadata| metadata.filename_lossy().into_owned(),
                    );
                egui::ComboBox::from_id_salt("offline_recording")
                    .selected_text(selected_text)
                    .show_ui(ui, |ui| {
                        for (index, metadata) in self.offline_catalog.iter().enumerate() {
                            ui.selectable_value(
                                &mut self.offline_selected,
                                Some(index),
                                format!(
                                    "#{} {} ({} samples)",
                                    index,
                                    metadata.filename_lossy(),
                                    metadata.sample_count
                                ),
                            );
                        }
                    });

                if let Some(metadata) = self.offline_selected.and_then(|index| self.offline_catalog.get(index)) {
                    egui::Grid::new("offline_metadata_grid")
                        .num_columns(2)
                        .spacing([10.0, 4.0])
                        .show(ui, |ui| {
                            ui.label("Samples:");
                            ui.label(metadata.sample_count.to_string());
                            ui.end_row();
                            ui.label("Interval:");
                            ui.label(format!("{} ms", metadata.interval.get::<millisecond>()));
                            ui.end_row();
                            ui.label("Duration:");
                            ui.label(format!("{:.1} s", metadata.recorded_duration.get::<second>()));
                            ui.end_row();
                            ui.label("Final charge:");
                            ui.label(format!("{:.3} mAh", metadata.final_charge.get::<milliampere_hour>()));
                            ui.end_row();
                            ui.label("Final energy:");
                            ui.label(format!("{:.3} mWh", metadata.final_energy.get::<milliwatt_hour>()));
                            ui.end_row();
                        });
                }

                if ui
                    .add_enabled(
                        self.device_state.is_some()
                            && self.offline_selected.is_some()
                            && !self.offline_busy
                            && self.recorder.is_none()
                            && self.offline_export.is_none(),
                        egui::Button::new("Download and View"),
                    )
                    .clicked()
                {
                    self.download_selected_offline_log();
                }
            }

            if let Some(view) = &self.offline_view {
                ui.label(format!(
                    "Loaded: {} ({} samples)",
                    view.log.metadata.filename_lossy(),
                    view.samples.len()
                ));
                let previous_source = self.plot_source;
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.plot_source, PlotSource::Live, "View Live");
                    ui.selectable_value(&mut self.plot_source, PlotSource::Offline, "View Offline");
                });
                if previous_source != self.plot_source {
                    self.reset_view();
                    self.active_tab = AppTab::Charts;
                }
                if previous_source != self.plot_source && self.plot_source == PlotSource::Offline {
                    self.time_window = TimeWindow::All;
                    for metric in &mut self.plot_metrics {
                        if !metric.supports_offline() {
                            *metric = Metric::Voltage;
                        }
                    }
                }
                ui.add_enabled_ui(self.offline_export.is_none() && self.recorder.is_none(), |ui| {
                    ui.horizontal(|ui| {
                        ui.label("Export format:");
                        egui::ComboBox::from_id_salt("offline_recording_format")
                            .selected_text(self.recording_format.label())
                            .show_ui(ui, |ui| {
                                for format in RecordingFormat::ALL {
                                    ui.selectable_value(&mut self.recording_format, format, format.label());
                                }
                            });
                    });
                });
                if let Some(export) = &self.offline_export {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(format!("Exporting {}", export.path().display()));
                    });
                } else if ui.button("Export Downloaded").clicked() {
                    self.export_offline_log();
                }
            }
            ui.small(&self.offline_status);
        }
    }
}
