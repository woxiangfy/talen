use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use talen_core::peers::access_card_manager::AccessCardStorage;

struct FileAccessCardStorage {
    path: PathBuf,
}

impl AccessCardStorage for FileAccessCardStorage {
    fn load(&self) -> anyhow::Result<Option<String>> {
        let serialized = match std::fs::read_to_string(&self.path) {
            Ok(serialized) => serialized,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        tracing::info!(path = %self.path.display(), "loaded access card store");
        Ok(Some(serialized))
    }

    fn store(&self, serialized_cards: &str) -> anyhow::Result<()> {
        write_atomic_restricted(&self.path, serialized_cards.as_bytes())?;
        Ok(())
    }
}

/// Replaces `path` with `contents` atomically. The temporary file is created
/// with owner-only permissions on Unix before the rename, so the card store
/// (which contains plaintext symmetric secrets) is never readable by other
/// local users. On Windows the file lives in the instance config directory and
/// relies on account ACL isolation.
fn write_atomic_restricted(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(contents)?;
        file.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

pub(crate) fn runtime_access_card_storage_from_path(
    path: Option<PathBuf>,
) -> Option<Arc<dyn AccessCardStorage>> {
    path.map(|path| Arc::new(FileAccessCardStorage { path }) as Arc<dyn AccessCardStorage>)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_storage_round_trips_serialized_cards() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileAccessCardStorage {
            path: directory.path().join("access-cards.json"),
        };

        assert_eq!(storage.load().unwrap(), None);
        storage.store("{\"version\":1}").unwrap();
        storage.store("{\"version\":2}").unwrap();
        assert_eq!(storage.load().unwrap().as_deref(), Some("{\"version\":2}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            assert_eq!(
                std::fs::metadata(&storage.path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn file_storage_reports_read_errors() {
        let directory = tempfile::tempdir().unwrap();
        let storage = FileAccessCardStorage {
            path: directory.path().to_path_buf(),
        };

        assert!(storage.load().is_err());
    }
}
