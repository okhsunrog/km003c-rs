//! Recording a `.km003c` capture from the session's response frames.

use km003c_lib::bytes::Bytes;
use km003c_lib::capture::{CAPTURE_EXTENSION, CaptureMetadata, CaptureWriter};

use super::*;

/// Where a capture is written: a file on the desktop, memory in the
/// browser until it is downloaded.
#[cfg(not(target_arch = "wasm32"))]
type Sink = std::io::BufWriter<std::fs::File>;
#[cfg(target_arch = "wasm32")]
type Sink = std::io::Cursor<Vec<u8>>;

/// A capture being recorded.
pub(crate) struct CaptureRecording {
    writer: CaptureWriter<Sink>,
    path: PathBuf,
    pub(crate) frames: u64,
}

impl PowerMonitorApp {
    pub(crate) fn start_capture(&mut self) {
        if self.device_state.is_none() {
            self.capture_status = "Connect the KM003C before recording a capture".to_string();
            return;
        }
        if self.capture.is_none() {
            self.request_save_path(SaveTarget::Capture, "km003c", "Save KM003C capture");
        }
    }

    pub(crate) fn start_capture_at(&mut self, path: &std::path::Path) {
        let Some(state) = &self.device_state else {
            self.capture_status = "Connect the KM003C before recording a capture".to_string();
            return;
        };
        if self.capture.is_some() {
            return;
        }
        let metadata = CaptureMetadata::from_device(state, false);
        #[cfg(not(target_arch = "wasm32"))]
        let sink = match std::fs::File::create(path) {
            Ok(file) => std::io::BufWriter::new(file),
            Err(error) => {
                self.capture_status = format!("Cannot create {}: {error}", path.display());
                return;
            }
        };
        #[cfg(target_arch = "wasm32")]
        let sink = std::io::Cursor::new(Vec::new());
        match CaptureWriter::new(sink, &metadata, false) {
            Ok(writer) => {
                let _ = self.session.set_frame_forwarding(true);
                self.capture = Some(CaptureRecording {
                    writer,
                    path: path.to_path_buf(),
                    frames: 0,
                });
                self.capture_status = format!("Recording capture to {}", path.display());
            }
            Err(error) => self.capture_status = error.to_string(),
        }
    }

    pub(crate) fn record_frame(&mut self, frame: &Bytes, rate: SampleRate) {
        let Some(capture) = &mut self.capture else {
            return;
        };
        match capture.writer.record(frame, rate) {
            Ok(()) => capture.frames += 1,
            Err(error) => {
                self.capture_status = format!("Capture stopped: {error}");
                self.stop_capture();
            }
        }
    }

    pub(crate) fn stop_capture(&mut self) {
        let Some(capture) = self.capture.take() else {
            return;
        };
        let _ = self.session.set_frame_forwarding(false);
        let path = capture.path;
        let frames = capture.frames;
        match capture.writer.finish() {
            #[cfg(not(target_arch = "wasm32"))]
            Ok(sink) => match sink
                .into_inner()
                .map_err(std::io::IntoInnerError::into_error)
                .and_then(|file| file.sync_all())
            {
                Ok(()) => self.capture_status = format!("Saved {} responses to {}", frames, path.display()),
                Err(error) => self.capture_status = format!("Saving {} failed: {error}", path.display()),
            },
            #[cfg(target_arch = "wasm32")]
            Ok(sink) => {
                let bytes = sink.into_inner();
                let name = path.to_string_lossy().into_owned();
                self.capture_status = format!("Downloading {frames} responses as {name}");
                wasm_bindgen_futures::spawn_local(async move {
                    if let Err(error) = km003c_lib::runtime::download(&name, &bytes).await {
                        tracing::warn!("capture download failed: {error}");
                    }
                });
            }
            Err(error) => self.capture_status = format!("Saving {} failed: {error}", path.display()),
        }
    }
}

/// The extension and file-type label of a capture file.
pub(crate) fn capture_file_type() -> (&'static str, &'static str) {
    (CAPTURE_EXTENSION, "KM003C capture")
}
