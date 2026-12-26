//! What can go wrong with tables.

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TableError {
    #[error("output directory does not exist: {}", .0.display())]
    MissingDirectory(PathBuf),
    #[error("no table format uses the extension of {}", .0.display())]
    UnknownFormat(PathBuf),
    /// A table with no rows is not written: the recording, or the part of it
    /// chosen, has nothing of the kind.
    #[error("there is nothing of this kind in the recording or the part chosen")]
    NoRows,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Parquet(#[from] parquet::errors::ParquetError),
    /// A file read as a measurement table is not one: a column has the wrong type,
    /// is missing or is only partly filled.
    #[error("not a table of measurements: {0}")]
    Invalid(String),
}
