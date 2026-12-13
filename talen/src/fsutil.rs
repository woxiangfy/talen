//! Atomic file replacement shared by status, token, and configuration writes.

use std::path::{Path, PathBuf};

use anyhow::Context as _;

/// Builds the temporary sibling for `path` by appending a `.tmp` suffix to the
/// last path component. The suffix has to go onto the file name itself:
/// `PathBuf::push` appends a *component*, which would turn `state.json` into a
/// directory and produce `state.json/.tmp`.
fn sibling_temp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

/// Replaces `path` with `bytes` by writing a sibling temporary file and
/// renaming it into place. `private` sets POSIX 0600 on the temporary file.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> anyhow::Result<()> {
    let tmp = sibling_temp_path(path);

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }

    {
        use std::io::Write as _;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("failed to open {}", tmp.display()))?;
        #[cfg(unix)]
        if private {
            // `mode` only applies when the file is created; a stale temporary
            // file from an interrupted write could still be group-readable.
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    std::fs::rename(&tmp, path).with_context(|| format!("failed to replace {}", path.display()))?;
    Ok(())
}

/// Refreshes the modification time without rewriting the contents.
///
/// The status file doubles as a liveness signal: readers treat an old
/// modification time as a stale snapshot, so unchanged snapshots still need
/// this refresh.
pub(crate) fn touch(path: &Path) -> anyhow::Result<()> {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    file.set_modified(std::time::SystemTime::now())
        .with_context(|| format!("failed to refresh {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "talen-fsutil-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ))
    }

    #[test]
    fn temp_path_is_a_sibling_with_a_suffix() {
        let tmp = sibling_temp_path(Path::new("/var/lib/talen/state.json"));
        assert_eq!(tmp, PathBuf::from("/var/lib/talen/state.json.tmp"));
        assert_eq!(tmp.parent(), Some(Path::new("/var/lib/talen")));
    }

    #[test]
    fn temp_path_keeps_windows_prefixes() {
        let tmp = sibling_temp_path(Path::new(r"C:\pf\talen\talen-state.json"));
        assert_eq!(tmp, PathBuf::from(r"C:\pf\talen\talen-state.json.tmp"));
    }

    #[test]
    fn write_creates_missing_parents_and_leaves_no_temp_file() {
        let dir = scratch_path("nested");
        let target = dir.join("deeper").join("state.json");

        write_atomic(&target, b"first", false).expect("writing the state file");
        assert_eq!(std::fs::read(&target).unwrap(), b"first");

        write_atomic(&target, b"second", false).expect("replacing the state file");
        assert_eq!(std::fs::read(&target).unwrap(), b"second");
        assert!(!sibling_temp_path(&target).exists());

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
