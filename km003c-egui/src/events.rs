//! The session's events applied to the app state.

use super::*;

impl PowerMonitorApp {
    pub(crate) fn process_messages(&mut self) {
        #[cfg(target_arch = "wasm32")]
        self.browser_devices.poll(self.selected_serial.as_deref());
        #[cfg(target_arch = "wasm32")]
        if let Some(result) = self.chooser.as_mut().and_then(|rx| rx.try_recv().ok()) {
            self.chooser = None;
            self.browser_devices.refresh();
            match result {
                Ok((device, serial)) => {
                    self.selected_serial = serial;
                    if let Err(error) = self.session.connect_device(device, self.selected_rate) {
                        self.connection_attempt_in_flight = false;
                        self.status = error.to_string();
                    }
                }
                Err(error) => {
                    self.connection_attempt_in_flight = false;
                    self.stream_command_pending = false;
                    self.status = error;
                }
            }
        }
        while let Ok(msg) = self.session_events.try_recv() {
            match msg {
                SessionEvent::WaitingForDevice => {
                    self.status = "Waiting for POWER-Z KM003C...".to_string();
                }
                SessionEvent::Connected(state) => {
                    self.accept_measurement_source(&state);
                    self.pd_wire_messages = 0;
                    self.connection_attempt_in_flight = false;
                    self.reconnect_at = None;
                    self.status = format!("Connected: {}", state.model());
                    self.device_state = Some(state);
                    self.offline_catalog.clear();
                    self.offline_selected = None;
                    self.offline_status = "Catalog not loaded".to_string();
                    // Keeps the contract; messages sent in between were missed.
                    self.pd.device_connected();
                    if self.pd_trace_enabled {
                        let _ = self.session.set_pd_trace_enabled(true);
                    }
                    // A new connection starts without forwarding frames.
                    if self.capture.is_some() {
                        let _ = self.session.set_frame_forwarding(true);
                    }
                }
                SessionEvent::ConnectionFailed {
                    error,
                    retry_when_present,
                } => {
                    self.connection_attempt_in_flight = false;
                    self.reconnect_at = None;
                    if retry_when_present && self.auto_connect_enabled {
                        self.reconnect_at = Some(Instant::now() + Self::RECONNECT_DELAY);
                        self.status = "Waiting for POWER-Z KM003C...".to_string();
                    } else {
                        self.status = format!("Connection failed: {error}");
                    }
                }
                SessionEvent::Samples(samples) => {
                    let rate = self.current_rate;
                    let measurements = samples
                        .into_iter()
                        .filter_map(|sample| self.measurement_accumulator.push(sample, rate))
                        .collect::<Vec<_>>();
                    self.discarded_repeats = self.measurement_accumulator.cumulative_discarded_repeats();

                    for measurement in &measurements {
                        self.data_points.push_back(*measurement);
                        self.dropped_samples = measurement.cumulative_missing_samples;

                        self.last_sample_at = Some(Instant::now());
                        // Update current readings
                        self.current_voltage = measurement.vbus_uv as f64 / 1_000_000.0;
                        self.current_current = measurement.ibus_ua as f64 / 1_000_000.0;
                        self.current_power = measurement.power_uw as f64 / 1_000_000.0;

                        self.total_samples += 1;

                        // Limit data points
                        while self.data_points.len() > self.max_points {
                            self.data_points.pop_front();
                        }
                    }

                    if let Some(recorder) = &mut self.recorder
                        && let Err(error) = recorder.push(&measurements)
                    {
                        self.recording_status = error.to_string();
                        recorder.request_finish();
                    }
                }
                SessionEvent::StreamingStarted(rate) => {
                    self.stream_command_pending = false;
                    if !self.acquisition_requested {
                        let _ = self.session.set_streaming(false);
                    }
                    self.streaming = true;
                    self.current_rate = rate;
                    self.selected_rate = self.current_rate;
                    self.status = format!("Streaming at {}", self.current_rate.label());
                    // A rate change starts a new continuity segment without
                    // inventing an interval across StopGraph/StartGraph.
                    self.measurement_accumulator.reset_continuity();
                }
                SessionEvent::PdEvents(events) => {
                    self.pd_timeline.invalidate_live();
                    let now = Instant::now();
                    for event in &events {
                        let entry = self.pd.observe_event(event, now);
                        if matches!(entry.kind, PdLogKind::Message(_) | PdLogKind::Chunk(_)) {
                            self.pd_wire_messages += 1;
                        }
                        pd_timeline::push(&mut self.pd_log, entry, self.max_pd_entries);
                    }
                }
                SessionEvent::PdStatusUpdate(status) => {
                    self.pd.observe_status(&status, Instant::now());
                    self.pd_status = Some(status);
                }
                SessionEvent::Frame { frame, rate } => self.record_frame(&frame, rate),
                SessionEvent::PdTrace(trace) => {
                    self.pd_timeline.invalidate_live();
                    for entry in trace.entries() {
                        self.pd_trace_log.push_back(entry);
                        while self.pd_trace_log.len() > self.max_pd_trace_entries {
                            self.pd_trace_log.pop_front();
                        }
                    }
                }
                SessionEvent::OfflineCatalog(catalog) => {
                    self.offline_busy = false;
                    self.offline_status = if catalog.is_empty() {
                        "No offline recordings stored on the device".to_string()
                    } else {
                        format!("Loaded {} offline recording(s)", catalog.len())
                    };
                    self.offline_selected = (!catalog.is_empty()).then_some(0);
                    self.offline_catalog = catalog;
                }
                SessionEvent::OfflineLogDownloaded(log) => {
                    let samples = log.samples.len();
                    let filename = log.metadata.filename_lossy().into_owned();
                    self.offline_view = Some(Arc::new(OfflineRecordingView::new(log)));
                    self.offline_device_metadata = self.device_state.as_deref().map(RecordingMetadata::from);
                    self.offline_busy = false;
                    self.offline_status = format!("Downloaded {samples} samples from {filename}");
                    self.plot_source = PlotSource::Offline;
                    self.active_tab = AppTab::Charts;
                    self.reset_view();
                    self.time_window = TimeWindow::All;
                    for metric in &mut self.plot_metrics {
                        if !metric.supports_offline() {
                            *metric = Metric::Voltage;
                        }
                    }
                }
                SessionEvent::OfflineOperationFailed(error) => {
                    self.offline_busy = false;
                    self.offline_status = error;
                }
                SessionEvent::StreamingStopped => {
                    self.streaming = false;
                    self.stream_command_pending = false;
                    self.status = "Connected · acquisition stopped".to_string();
                }
                SessionEvent::Error(err) => {
                    self.status = format!("Error: {err}");
                }
                SessionEvent::Disconnected { retry_when_present } => {
                    self.stream_command_pending = false;
                    self.connection_attempt_in_flight = false;
                    self.status = if retry_when_present && self.auto_connect_enabled {
                        self.reconnect_at = Some(Instant::now() + Self::RECONNECT_DELAY);
                        "Waiting for POWER-Z KM003C...".to_string()
                    } else {
                        self.reconnect_at = None;
                        "Disconnected".to_string()
                    };
                    self.streaming = false;
                    self.device_state = None;
                    self.pd_status = None;
                    self.pd.device_disconnected();
                    self.offline_busy = false;
                    self.stop_recording();
                }
                _ => {}
            }
        }

        self.retry_connection_if_due(Instant::now());
        self.pd.update(Instant::now());
        self.poll_save_dialog();
        self.poll_capture_open();
        self.poll_recording();
        self.poll_offline_export();
        #[cfg(not(target_arch = "wasm32"))]
        self.poll_recovery();
        self.save_preferences();
    }
}
