//! Tables as files on the desktop and Android.

use std::path::Path;

use bytes::Bytes;

use super::encode::{TableFile, read_table_bytes};
use super::{TableError, TableFormat};

/// Read a Parquet or CSV table of measurements, choosing the format by extension.
pub fn read_table(path: &Path) -> Result<TableFile, TableError> {
    let format = TableFormat::from_path(path).ok_or_else(|| TableError::UnknownFormat(path.to_path_buf()))?;
    read_table_bytes(Bytes::from(std::fs::read(path)?), format)
}

/// Write a file through a unique temporary file in the destination
/// directory, then rename it over `path`: a failed write leaves what was
/// there, and the file gets the mode of an ordinarily created one.
/// Concurrent exports never share temporary files. `write` gets the
/// temporary file's path.
pub fn write_atomically(path: &Path, write: impl FnOnce(&Path) -> Result<(), TableError>) -> Result<(), TableError> {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(TableError::MissingDirectory(parent.to_path_buf()));
    }
    let mut builder = tempfile::Builder::new();
    builder.prefix(".km003c-").suffix(".partial");
    // The file stays once renamed: give it the mode of an ordinarily
    // created file, the umask applied, not a temporary file's 0600.
    #[cfg(unix)]
    builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666));
    let partial = builder.tempfile_in(parent)?;
    write(partial.path())?;
    partial.as_file().sync_all()?;
    partial.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn a_failed_write_leaves_the_existing_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("table.csv");
        std::fs::write(&path, "previous").unwrap();

        let result = write_atomically(&path, |_| Err(TableError::NoRows));

        assert!(result.is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "previous");
    }

    #[cfg(unix)]
    #[test]
    fn exports_get_the_mode_of_an_ordinary_file() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let ordinary = directory.path().join("ordinary");
        std::fs::write(&ordinary, b"").unwrap();
        let export = directory.path().join("table.csv");
        write_atomically(&export, |partial| {
            std::fs::write(partial, b"rows")?;
            Ok(())
        })
        .unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&export), mode(&ordinary));
    }

    #[test]
    fn concurrent_exports_keep_independent_temporary_files_and_a_complete_result() {
        use std::sync::Barrier;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("table.csv");
        std::fs::write(&path, b"original").unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let first_path = path.clone();
        let first_barrier = Arc::clone(&barrier);
        let first = std::thread::spawn(move || {
            write_atomically(&first_path, |partial| {
                std::fs::write(partial, b"first complete table")?;
                first_barrier.wait();
                first_barrier.wait();
                Ok(())
            })
        });
        barrier.wait();
        write_atomically(&path, |partial| {
            std::fs::write(partial, b"second complete table")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second complete table");
        barrier.wait();
        first.join().unwrap().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first complete table");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_replacement_keeps_the_destination_and_cleans_the_temporary_file() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("existing-directory");
        std::fs::create_dir(&destination).unwrap();
        std::fs::write(destination.join("keep"), b"original").unwrap();
        assert!(
            write_atomically(&destination, |partial| {
                std::fs::write(partial, b"replacement")?;
                Ok(())
            })
            .is_err()
        );
        assert_eq!(std::fs::read(destination.join("keep")).unwrap(), b"original");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
