//! What recorders and exports report, on the desktop and in the browser.

use std::path::PathBuf;

use super::RecordingSummary;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RecordingError {
    #[error("output directory does not exist: {}", .0.display())]
    MissingDirectory(PathBuf),
    #[error("recording paths must be UTF-8: {}", .0.display())]
    NonUtf8Path(PathBuf),
    #[error("no recording format uses the extension of {}", .0.display())]
    UnknownFormat(PathBuf),
    #[error("the recording writer could not keep up; capture stopped rather than dropping rows")]
    WriterBehind,
    #[error("the recording writer stopped unexpectedly")]
    WriterStopped,
    #[error("{} is not a recording journal: {reason}", path.display())]
    InvalidJournal { path: PathBuf, reason: String },
    /// A browser capture outgrew the memory it may hold; the rows collected
    /// so far are saved.
    #[cfg(all(target_arch = "wasm32", feature = "browser"))]
    #[error("browser recording memory limit reached; saving collected samples")]
    MemoryLimit,
    /// The browser could not encode or download the file.
    #[cfg(all(target_arch = "wasm32", feature = "browser"))]
    #[error("{0}")]
    Browser(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Parquet(#[from] parquet::errors::ParquetError),
    /// A file read as a recording is not one: a column has the wrong type,
    /// is missing or is only partly filled.
    #[error("not a recording: {0}")]
    InvalidRecording(String),
}

/// What a [`Recorder`](super::Recorder) reports when it ends.
#[derive(Debug)]
#[non_exhaustive]
pub enum RecordingEvent {
    /// The file is complete.
    Finished(RecordingSummary),
    /// The capture stopped early; the file holds the rows up to the error.
    Interrupted(RecordingSummary, RecordingError),
    /// No file was written. The rows remain in `journal`, when there is one,
    /// for `recover_interrupted` to convert later.
    Failed {
        error: RecordingError,
        journal: Option<PathBuf>,
    },
}

/// What an [`OfflineExport`](super::OfflineExport) reports when it ends.
#[derive(Debug)]
#[non_exhaustive]
pub enum OfflineExportEvent {
    Finished { path: PathBuf, rows: usize },
    Failed(RecordingError),
}
