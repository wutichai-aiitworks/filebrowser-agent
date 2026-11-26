//! The agent's root-owned configuration (TOML). The agent runs as an
//! unprivileged user that can read but not write it, and nothing in the
//! protocol can change it.
//!
//! ```toml
//! key = "/var/lib/filebrowser-agent/agent.key"
//! [hub]
//! address = "10.8.0.1:8443"   # WireGuard / VPN address of fbhub
//! pin = "sha256:…"
//! ```

use std::path::{Path, PathBuf};

use serde::Deserialize;

use fbagent_core::file::{self, FileError};
use fbagent_core::identity::{IdentityError, Pin};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error(transparent)]
    File(#[from] FileError),
    #[error("parse: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("hub.address must be host:port, got {0:?}")]
    Address(String),
    #[error("hub.pin: {0}")]
    Pin(#[from] IdentityError),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    key: PathBuf,
    hub: RawHub,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHub {
    address: String,
    pin: String,
}

/// Validated configuration.
#[derive(Debug)]
pub struct Config {
    pub key: PathBuf,
    pub hub_address: String,
    pub hub_pin: Pin,
}

impl Config {
    /// Reads (see [`file::read_config`]) and validates `path`.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(&file::read_config(path)?)
    }

    /// Parses and validates TOML text. Unknown keys are errors, so a typo
    /// can't silently disable a setting.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: Raw = toml::from_str(text)?;
        let ok = raw
            .hub
            .address
            .rsplit_once(':')
            .is_some_and(|(host, port)| {
                !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p != 0)
            });
        if !ok {
            return Err(ConfigError::Address(raw.hub.address));
        }
        Ok(Self {
            key: raw.key,
            hub_address: raw.hub.address,
            hub_pin: Pin::parse(&raw.hub.pin)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::NodeKey;

    fn doc(pin: &str, extra: &str) -> String {
        format!("key = \"/k\"\n{extra}[hub]\naddress = \"10.8.0.1:8443\"\npin = \"{pin}\"\n")
    }

    #[test]
    fn parses_valid() {
        let pin = NodeKey::generate().unwrap().pin();
        let c = Config::parse(&doc(&pin.to_string(), "")).unwrap();
        assert_eq!(c.hub_address, "10.8.0.1:8443");
        assert_eq!(c.hub_pin, pin);
        assert_eq!(c.key, PathBuf::from("/k"));
    }

    #[test]
    fn rejects_invalid() {
        let pin = NodeKey::generate().unwrap().pin().to_string();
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
        let pin = NodeKey::generate().unwrap().pin().to_string();
        std::fs::write(&p, doc(&pin, "")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        Config::load(&p).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(matches!(
            Config::load(&p),
            Err(ConfigError::File(FileError::Perms(_)))
        ));
    }
}
