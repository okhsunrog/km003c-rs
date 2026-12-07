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
            // The worker drains PD queues even with the ADC stopped. Drop those
            // events and their raw frames together at the acknowledged pause boundary.
            if self.measurement_paused
                && matches!(
                    msg,
                    SessionEvent::Samples(_)
                        | SessionEvent::PdEvents(_)
                        | SessionEvent::PdStatusUpdate(_)
                        | SessionEvent::PdTrace(_)
                        | SessionEvent::Frame { .. }
                )
            {
                continue;
            }
            match msg {
                SessionEvent::WaitingForDevice => {
                    self.status = "Waiting for POWER-Z KM003C...".to_string();
                }
                SessionEvent::Connected(state) => {
                    let state_for_capture = Arc::clone(&state);
                    self.accept_measurement_source(&state);
                    self.connection_attempt_in_flight = false;
                    self.reconnect_at = None;
                    self.status = format!("Connected: {}", state.model());
                    self.device_state = Some(state);
                    self.offline_catalog.clear();
                    self.offline_selected = None;
                    self.offline_status = "Catalog not loaded".to_string();
                    // Keeps the contract; messages sent in between were missed.
                    Arc::make_mut(&mut self.live).device_connected();
                    if self.pd_trace_enabled {
                        let _ = self.session.set_pd_trace_enabled(true);
                    }
                    // Responses are kept as a capture, so a selected range can be
                    // saved; a new connection starts without forwarding them.
                    let _ = self.session.set_frame_forwarding(true);
                    self.live_capture.metadata =
                        km003c_lib::capture::CaptureMetadata::from_device(&state_for_capture, false);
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
                    let live = Arc::make_mut(&mut self.live);
                    let measurements = live.push_samples(&samples, self.current_rate);
                    self.discarded_repeats = live.accumulator().cumulative_discarded_repeats();
                    if let Some(measurement) = measurements.last() {
                        self.dropped_samples = measurement.cumulative_missing_samples;
                        self.last_sample_at = Some(Instant::now());
                        self.current_voltage = measurement.vbus_uv as f64 / 1_000_000.0;
                        self.current_current = measurement.ibus_ua as f64 / 1_000_000.0;
                        self.current_power = measurement.power_uw as f64 / 1_000_000.0;
                    }
                    self.total_samples += measurements.len() as u64;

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
                    self.streaming = self.acquisition_requested;
                    self.measurement_paused = !self.acquisition_requested;
                    self.current_rate = rate;
                    self.selected_rate = self.current_rate;
                    self.status = format!("Streaming at {}", self.current_rate.label());
                    // A rate change starts a new continuity segment without
                    // inventing an interval across StopGraph/StartGraph.
                    Arc::make_mut(&mut self.live).reset_continuity();
                }
                SessionEvent::PdEvents(events) => {
                    Arc::make_mut(&mut self.live).push_pd_events(&events, Instant::now());
                }
                SessionEvent::PdStatusUpdate(status) => {
                    Arc::make_mut(&mut self.live).push_status(status, Instant::now());
                }
                SessionEvent::Frame { frame, rate } => {
                    self.record_frame(&frame, rate);
                    self.keep_live_frame(&frame, rate);
                }
                SessionEvent::PdTrace(trace) => Arc::make_mut(&mut self.live).push_trace(&trace),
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
                    self.measurement_paused = !self.acquisition_requested;
                    self.status = if self.measurement_paused {
                        "Connected · measurements paused"
                    } else {
                        "Connected"
                    }
                    .into();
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
                    Arc::make_mut(&mut self.live).device_disconnected();
                    self.offline_busy = false;
                    self.stop_recording();
                }
                _ => {}
            }
        }

        self.retry_connection_if_due(Instant::now());
        Arc::make_mut(&mut self.live).update(Instant::now());
        self.poll_save_dialog();
        self.poll_capture_open();
        self.poll_recording();
        self.poll_offline_export();
        #[cfg(not(target_arch = "wasm32"))]
        self.poll_recovery();
        self.save_preferences();
    }
}
