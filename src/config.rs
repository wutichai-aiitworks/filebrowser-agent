//! The agent's root-owned configuration (TOML). The agent runs as an
//! unprivileged user that can read but not write it, and nothing in the
//! protocol can change it.
//!
//! ```toml
//! key = "/var/lib/filebrowser-agent/agent.key"
//! [cp]
//! address = "10.8.0.1:8443"   # WireGuard / VPN address of the CP
//! pin = "sha256:…"
//! ```

use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::identity::Pin;

/// Upper bound on the config file size.
pub const MAX_FILE_BYTES: u64 = 64 << 10;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0} is writable by group/other")]
    Perms(String),
    #[error("{0} is not a regular file")]
    NotFile(String),
    #[error("{0} exceeds {MAX_FILE_BYTES} bytes")]
    TooBig(String),
    #[error("parse: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("cp.address must be host:port, got {0:?}")]
    Address(String),
    #[error("cp.pin: {0}")]
    Pin(#[from] crate::identity::IdentityError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    key: PathBuf,
    cp: RawCp,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCp {
    address: String,
    pin: String,
}

/// Validated configuration.
#[derive(Debug)]
pub struct Config {
    pub key: PathBuf,
    pub cp_address: String,
    pub cp_pin: Pin,
}

impl Config {
    /// Reads and validates `path`.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let meta = std::fs::metadata(path)?;
        let shown = path.display().to_string();
        if !meta.is_file() {
            return Err(ConfigError::NotFile(shown));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o022 != 0 {
                return Err(ConfigError::Perms(shown));
            }
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(ConfigError::TooBig(shown));
        }
        Self::parse(&std::fs::read_to_string(path)?)
    }

    /// Parses and validates TOML text. Unknown keys are errors, so a typo
    /// can't silently disable a setting.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: Raw = toml::from_str(text)?;
        let ok = raw.cp.address.rsplit_once(':').is_some_and(|(host, port)| {
            !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0)
        });
        if !ok {
            return Err(ConfigError::Address(raw.cp.address));
        }
        Ok(Self {
            key: raw.key,
            cp_address: raw.cp.address,
            cp_pin: Pin::parse(&raw.cp.pin)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::AgentKey;

    fn doc(pin: &str, extra: &str) -> String {
        format!("key = \"/k\"\n{extra}[cp]\naddress = \"10.8.0.1:8443\"\npin = \"{pin}\"\n")
    }

    #[test]
    fn parses_valid() {
        let pin = AgentKey::generate().unwrap().pin();
        let c = Config::parse(&doc(&pin.to_string(), "")).unwrap();
        assert_eq!(c.cp_address, "10.8.0.1:8443");
        assert_eq!(c.cp_pin, pin);
        assert_eq!(c.key, PathBuf::from("/k"));
    }

    #[test]
    fn rejects_invalid() {
        let pin = AgentKey::generate().unwrap().pin().to_string();
        let good = doc(&pin, "");
        for (name, text) in [
            ("unknown key", doc(&pin, "debug = true\n")),
            ("typo", good.replace("address", "adress")),
            ("missing key", good.replace("key = \"/k\"\n", "")),
            ("no port", good.replace("10.8.0.1:8443", "10.8.0.1")),
            ("port 0", good.replace("8443", "0")),
            ("empty host", good.replace("10.8.0.1", "")),
            ("bad pin", doc("sha256:nope", "")),
            ("empty", String::new()),
        ] {
            assert!(Config::parse(&text).is_err(), "{name} accepted");
        }
    }

    #[cfg(unix)]
    #[test]
    fn load_checks_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("agent.toml");
        std::fs::write(
            &p,
            doc(&AgentKey::generate().unwrap().pin().to_string(), ""),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        Config::load(&p).unwrap();

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(matches!(Config::load(&p), Err(ConfigError::Perms(_))));
        assert!(matches!(
            Config::load(dir.path()),
            Err(ConfigError::NotFile(_))
        ));

        let big = dir.path().join("big.toml");
        std::fs::write(
            &big,
            vec![b' '; usize::try_from(MAX_FILE_BYTES).unwrap() + 1],
        )
        .unwrap();
        std::fs::set_permissions(&big, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(Config::load(&big), Err(ConfigError::TooBig(_))));
        assert!(Config::load(&dir.path().join("missing")).is_err());
    }
}
