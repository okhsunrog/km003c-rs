//! Measurements as Parquet or CSV tables, from captures and the meter's logs.
//!
//! Every file shares one 22-column schema, [`TABLE_SCHEMA_VERSION`]:
//! elapsed and device time, sample quality, VBUS, current and power,
//! the CC and D+/D- voltages, and cumulative charge and energy. Integer
//! electrical columns carry their unit in the name (`*_uv`, `*_ua`, `*_uw`).
//!
//! The `tables` feature writes them, and
//! [`read_table`] reads the files back as [`MeasurementColumns`], plain
//! vectors that any data frame library takes in a few lines. A recording is
//! kept as a [capture](crate::capture); tables are made of it.

use std::path::Path;

use crate::device::DeviceState;

#[cfg(feature = "tables")]
pub(crate) mod encode;
#[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
mod file;
pub(crate) mod row;

#[cfg(feature = "tables")]
pub use encode::{Start, TableFile, UNIX_TIME_COLUMN, read_table_bytes, write_stored};
#[cfg(all(feature = "tables", not(target_arch = "wasm32")))]
pub use file::{read_table, write_atomically};

#[cfg(feature = "tables")]
mod error;
#[cfg(feature = "tables")]
pub use error::TableError;

pub use row::{ColumnValues, MeasurementColumns, MeasurementRow};

/// Version of the column layout, stored in Parquet metadata.
pub const TABLE_SCHEMA_VERSION: &str = "2";

/// File format of a table.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[non_exhaustive]
pub enum TableFormat {
    /// Typed columns and device metadata; the default.
    #[default]
    Parquet,
    /// Plain text for tools without Parquet support.
    Csv,
}

impl TableFormat {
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

/// The meter a table's measurements came from, stored in Parquet metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TableMetadata {
    pub model: String,
    pub firmware: String,
    pub serial: String,
}

impl TableMetadata {
    pub fn new(model: impl Into<String>, firmware: impl Into<String>, serial: impl Into<String>) -> Self {
        Self {
            model: model.into(),
            firmware: firmware.into(),
            serial: serial.into(),
        }
    }
}

impl From<&DeviceState> for TableMetadata {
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
            TableFormat::from_path(Path::new("a/b.PARQUET")),
            Some(TableFormat::Parquet)
        );
        assert_eq!(TableFormat::from_path(Path::new("b.csv")), Some(TableFormat::Csv));
        assert_eq!(TableFormat::from_path(Path::new("b.txt")), None);
    }
}
