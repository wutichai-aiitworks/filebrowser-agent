//! Reading root-owned configuration files. Both daemons run as unprivileged
//! users that can read, but must not be able to change, their config.

use std::path::Path;

/// Upper bound on a config file's size.
pub const MAX_CONFIG_BYTES: u64 = 64 << 10;

#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("{0} is writable by group/other")]
    Perms(String),
    #[error("{0} is not a regular file")]
    NotFile(String),
    #[error("{0} exceeds {MAX_CONFIG_BYTES} bytes")]
    TooBig(String),
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
}

/// Reads `path` as UTF-8 after checking that it is a regular file, at most
/// [`MAX_CONFIG_BYTES`], and (on Unix) not writable by group or other.
pub fn read_config(path: &Path) -> Result<String, FileError> {
    let shown = path.display().to_string();
    let meta = std::fs::metadata(path).map_err(|e| FileError::Io(shown.clone(), e))?;
    if !meta.is_file() {
        return Err(FileError::NotFile(shown));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(FileError::Perms(shown));
        }
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(FileError::TooBig(shown));
    }
    std::fs::read_to_string(path).map_err(|e| FileError::Io(shown, e))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    #[test]
    fn checks_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.toml");
        std::fs::write(&p, "a = 1\n").unwrap();
        chmod(&p, 0o644);
        assert_eq!(read_config(&p).unwrap(), "a = 1\n");

        chmod(&p, 0o664);
        assert!(matches!(read_config(&p), Err(FileError::Perms(_))));
        chmod(&p, 0o646);
        assert!(matches!(read_config(&p), Err(FileError::Perms(_))));
        assert!(matches!(
            read_config(dir.path()),
            Err(FileError::NotFile(_))
        ));
        assert!(matches!(
            read_config(&dir.path().join("missing")),
            Err(FileError::Io(..))
        ));

        let big = dir.path().join("big.toml");
        std::fs::write(
            &big,
            vec![b' '; usize::try_from(MAX_CONFIG_BYTES).unwrap() + 1],
        )
        .unwrap();
        chmod(&big, 0o600);
        assert!(matches!(read_config(&big), Err(FileError::TooBig(_))));
    }
}
