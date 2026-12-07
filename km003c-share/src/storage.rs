//! Capture files on a local filesystem directory, named by content.
//!
//! A file with SHA-256 `abcd…` is stored at `captures/ab/cd/abcd…` under
//! the storage root, so identical uploads share one file. Writes go to a
//! temporary file that is renamed into place, so a reader never sees half
//! a file.

use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use object_store::local::LocalFileSystem;
use object_store::path::Path;
use object_store::{ObjectStoreExt, PutPayload};
use sha2::{Digest, Sha256};

pub type StorageError = object_store::Error;

/// The SHA-256 of `bytes` in lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Where capture files live.
#[derive(Debug, Clone)]
pub struct Storage {
    root: PathBuf,
    store: Arc<LocalFileSystem>,
}

impl Storage {
    /// Storage under `root`, which is created if it does not exist.
    pub fn open(root: impl AsRef<FsPath>) -> std::io::Result<Self> {
        let root = root.as_ref();
        std::fs::create_dir_all(root)?;
        let store = LocalFileSystem::new_with_prefix(root)
            .map_err(std::io::Error::other)?
            .with_automatic_cleanup(true);
        Ok(Self {
            root: root.to_path_buf(),
            store: Arc::new(store),
        })
    }

    pub fn root(&self) -> &FsPath {
        &self.root
    }

    /// The object path of a file with this hash.
    pub fn path_for(sha256: &str) -> Path {
        let prefix = |range: std::ops::Range<usize>| sha256.get(range).unwrap_or("00");
        Path::from(format!("captures/{}/{}/{sha256}", prefix(0..2), prefix(2..4)))
    }

    /// Store `bytes` under their hash, unless a file with that hash is
    /// already there.
    pub async fn put(&self, sha256: &str, bytes: Bytes) -> Result<(), StorageError> {
        let path = Self::path_for(sha256);
        match self.store.head(&path).await {
            Ok(_) => return Ok(()),
            Err(StorageError::NotFound { .. }) => {}
            Err(error) => return Err(error),
        }
        self.store.put(&path, PutPayload::from_bytes(bytes)).await?;
        Ok(())
    }

    /// The file with this hash.
    pub async fn get(&self, sha256: &str) -> Result<Bytes, StorageError> {
        self.store.get(&Self::path_for(sha256)).await?.bytes().await
    }

    /// Remove the file with this hash; a missing file is not an error.
    pub async fn delete(&self, sha256: &str) -> Result<(), StorageError> {
        match self.store.delete(&Self::path_for(sha256)).await {
            Ok(()) | Err(StorageError::NotFound { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Bytes free for this user on the filesystem holding the storage
    /// root. On a ZFS dataset with a quota, this is what is left of it.
    pub fn available_space(&self) -> std::io::Result<u64> {
        fs4::available_space(&self.root)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_fan_out_by_hash_prefix() {
        let hash = sha256_hex(b"km003c");
        assert_eq!(hash.len(), 64);
        let path = Storage::path_for(&hash);
        assert_eq!(path.as_ref(), format!("captures/{}/{}/{hash}", &hash[..2], &hash[2..4]));
    }

    #[tokio::test]
    async fn stores_reads_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open(dir.path().join("store")).unwrap();
        let bytes = Bytes::from_static(b"capture bytes");
        let hash = sha256_hex(&bytes);
        storage.put(&hash, bytes.clone()).await.unwrap();
        storage.put(&hash, bytes.clone()).await.unwrap();
        assert_eq!(storage.get(&hash).await.unwrap(), bytes);
        assert!(storage.available_space().unwrap() > 0);
        storage.delete(&hash).await.unwrap();
        storage.delete(&hash).await.unwrap();
        assert!(matches!(storage.get(&hash).await, Err(StorageError::NotFound { .. })));
    }
}
