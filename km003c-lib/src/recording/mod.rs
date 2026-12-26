//! Measurements as Parquet or CSV tables, from captures and offline logs.
//!
//! Every file shares one 22-column schema, [`RECORDING_SCHEMA_VERSION`]:
//! elapsed and device time, sample quality, VBUS, current and power,
//! the CC and D+/D- voltages, and cumulative charge and energy. Integer
//! electrical columns carry their unit in the name (`*_uv`, `*_ua`, `*_uw`).
//!
//! The `tables` feature exports captures and offline logs, and
//! [`read_recording`] reads the files back as [`MeasurementColumns`], plain
//! vectors that any data frame library takes in a few lines. A live
//! recording is a [capture](crate::capture), exported when it stops.

use std::path::Path;

use crate::device::DeviceState;

#[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
mod export;
pub(crate) mod row;
#[cfg(feature = "tables")]
pub(crate) mod table;

#[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
pub use export::{
    OfflineExport, read_recording, write_atomically, write_measurement_recording,
    write_measurement_recording_with_unix_time, write_offline_recording,
};
#[cfg(feature = "tables")]
pub use table::{RecordingFile, UNIX_TIME_COLUMN, read_recording_bytes};

#[cfg(feature = "tables")]
mod event;
#[cfg(feature = "tables")]
pub use event::{OfflineExportEvent, RecordingError};

pub use row::{ColumnValues, MeasurementColumns, MeasurementRow};

/// Version of the column layout, stored in Parquet metadata.
pub const RECORDING_SCHEMA_VERSION: &str = "2";

/// File format of a recording or export.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum RecordingFormat {
    /// Typed columns and device metadata; the default.
    #[default]
    Parquet,
    /// Plain text for tools without Parquet support.
    Csv,
}

impl RecordingFormat {
    pub const ALL: [Self; 2] = [Self::Parquet, Self::Csv];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Parquet => "Parquet",
            Self::Csv => "CSV",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Parquet => "parquet",
            Self::Csv => "csv",
        }
    }

    /// The format a file name's extension names, ignoring case.
    pub fn from_path(path: &Path) -> Option<Self> {
        let extension = path.extension()?.to_str()?;
        Self::ALL
            .into_iter()
            .find(|format| format.extension().eq_ignore_ascii_case(extension))
    }
}

/// The meter a recording came from, stored in Parquet metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecordingMetadata {
    pub model: String,
    pub firmware: String,
    pub serial: String,
}

impl RecordingMetadata {
    pub fn new(model: impl Into<String>, firmware: impl Into<String>, serial: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            firmware: firmware.into(),
            serial: serial.into(),
        }
    }
}

impl From<&DeviceState> for RecordingMetadata {
    fn from(state: &DeviceState) -> Self {
        Self::new(&state.info.model, &state.info.fw_version, &state.info.serial_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_follows_the_extension() {
        assert_eq!(
            RecordingFormat::from_path(Path::new("a/b.PARQUET")),
            Some(RecordingFormat::Parquet)
        );
        assert_eq!(
            RecordingFormat::from_path(Path::new("b.csv")),
            Some(RecordingFormat::Csv)
        );
        assert_eq!(RecordingFormat::from_path(Path::new("b.txt")), None);
    }
}

#[cfg(all(feature = "browser", any(target_arch = "wasm32", test)))]
mod web_export;
#[cfg(all(target_arch = "wasm32", feature = "browser"))]
mod web_offline_export;
#[cfg(all(target_arch = "wasm32", feature = "browser"))]
pub use web_offline_export::OfflineExport;
