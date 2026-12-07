//! Live recordings and buffer exports: save dialogs and the recorder.

use super::*;

impl PowerMonitorApp {
    pub(crate) fn start_recording(&mut self) {
        if self.device_state.is_none() {
            self.recording_status = "Connect the KM003C before starting a recording".to_string();
            return;
        }
        if self.recorder.is_some() {
            return;
        }

        self.request_save_path(SaveTarget::Live, "km003c-live", "Save KM003C live recording");
    }

    pub(crate) fn start_recording_at(&mut self, path: &std::path::Path) {
        let Some(state) = &self.device_state else {
            self.recording_status = "Connect the KM003C before starting a recording".to_string();
            return;
        };
        if self.recorder.is_some() {
            return;
        }
        let metadata = RecordingMetadata::from(state.as_ref());
        match Recorder::start(
            path.to_path_buf(),
            self.recording_format,
            metadata,
            self.live.samples().back().map(|sample| sample.value),
            &self.dirs.journal,
        ) {
            Ok(recorder) => {
                self.recording_status = format!("Recording to {}", path.display());
                self.last_recording = None;
                self.recorder = Some(recorder);
            }
            Err(error) => self.recording_status = error.to_string(),
        }
    }

    pub(crate) fn export_buffer(&mut self) {
        if self.measurement_source.is_none() {
            self.recording_status = "No live measurement source is available".to_string();
            return;
        }
        if self.live.samples().is_empty() {
            self.recording_status = "The plot buffer is empty".to_string();
            return;
        }
        self.request_save_path(SaveTarget::Buffer, "km003c-buffer", "Export KM003C plot buffer");
    }

    pub(crate) fn export_buffer_to(&mut self, path: &std::path::Path) {
        let Some(state) = &self.measurement_source else {
            self.recording_status = "No live measurement source is available".to_string();
            return;
        };
        let Some(first) = self.live.samples().front().map(|sample| sample.value) else {
            self.recording_status = "The plot buffer is empty".to_string();
            return;
        };
        let metadata = RecordingMetadata::from(state.as_ref());
        match Recorder::start(
            path.to_path_buf(),
            self.recording_format,
            metadata,
            Some(first),
            &self.dirs.journal,
        ) {
            Ok(mut recorder) => {
                let samples = self
                    .live
                    .samples()
                    .iter()
                    .map(|sample| sample.value)
                    .collect::<Vec<_>>();
                match recorder.push(&samples) {
                    Ok(()) => {
                        recorder.request_finish();
                        self.recording_status = format!("Exporting {}", path.display());
                        self.last_recording = None;
                        self.recorder = Some(recorder);
                    }
                    Err(error) => self.recording_status = error.to_string(),
                }
            }
            Err(error) => self.recording_status = error.to_string(),
        }
    }

    /// Ask where to save, then hand the path to the action for `target`. On
    /// desktop the dialog runs in the background so the UI keeps drawing;
    /// the browser saves through a download with the suggested name.
    pub(crate) fn request_save_path(&mut self, target: SaveTarget, prefix: &str, title: &str) {
        if self.pending_save.is_some() {
            return;
        }
        let unix_seconds = km003c_lib::runtime::SystemTime::now()
            .duration_since(km003c_lib::runtime::SystemTime::UNIX_EPOCH)
            .map_or(0, |duration| duration.as_secs());
        let (extension, label) = if matches!(target, SaveTarget::Capture | SaveTarget::Selection) {
            capture_recording::capture_file_type()
        } else {
            (self.recording_format.extension(), self.recording_format.label())
        };
        let filename = format!("{prefix}-{unix_seconds}.{extension}");
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (title, label);
            self.save_to(target, std::path::Path::new(&filename));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let dialog = rfd::AsyncFileDialog::new()
                .set_title(title)
                .add_filter(label, &[extension])
                .set_file_name(filename);
            let (tx, rx) = tokio::sync::oneshot::channel();
            km003c_lib::runtime::spawn(async move {
                let path = dialog.save_file().await.map(|file| {
                    let mut path = file.path().to_owned();
                    path.set_extension(extension);
                    path
                });
                let _ = tx.send(path);
            });
            self.pending_save = Some((target, rx));
        }
    }

    pub(crate) fn poll_save_dialog(&mut self) {
        let Some((target, rx)) = &mut self.pending_save else {
            return;
        };
        let target = *target;
        match rx.try_recv() {
            Ok(path) => {
                self.pending_save = None;
                if let Some(path) = path {
                    self.save_to(target, &path);
                }
            }
            Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {}
            Err(tokio::sync::oneshot::error::TryRecvError::Closed) => self.pending_save = None,
        }
    }

    pub(crate) fn save_to(&mut self, target: SaveTarget, path: &std::path::Path) {
        match target {
            SaveTarget::Live => self.start_recording_at(path),
            SaveTarget::Buffer => self.export_buffer_to(path),
            SaveTarget::Offline => self.export_offline_log_to(path),
            SaveTarget::Capture => self.start_capture_at(path),
            SaveTarget::Selection => self.save_selection_to(path),
        }
    }

    pub(crate) fn stop_recording(&mut self) {
        let Some(recorder) = &mut self.recorder else {
            return;
        };
        recorder.request_finish();
        self.recording_status = format!("Finalizing {}", recorder.path().display());
    }

    pub(crate) fn poll_recording(&mut self) {
        let event = self.recorder.as_mut().and_then(Recorder::poll_event);
        match event {
            Some(RecordingEvent::Finished(summary)) => {
                self.recording_status = format!(
                    "Saved {} samples to {} ({:.6}% complete)",
                    summary.rows,
                    summary.path.display(),
                    summary.completeness_percent()
                );
                self.last_recording = Some(summary);
                self.recorder = None;
            }
            Some(RecordingEvent::Interrupted(summary, reason)) => {
                self.recording_status =
                    format!("{reason}; saved {} samples to {}", summary.rows, summary.path.display());
                self.last_recording = Some(summary);
                self.recorder = None;
            }
            Some(RecordingEvent::Failed { error, journal }) => {
                self.recording_status = match journal {
                    Some(journal) => format!(
                        "{error}; the samples are kept in {} and are recovered on the next start",
                        journal.display()
                    ),
                    None => error.to_string(),
                };
                self.recorder = None;
            }
            Some(event) => {
                warn!("Unhandled recording event: {event:?}");
                self.recorder = None;
            }
            None => {}
        }
    }
}
