//! fbhub's root-owned configuration (TOML). Unknown keys are errors, so a
//! typo can't silently disable a restriction.
//!
//! ```toml
//! key    = "/var/lib/fbhub/hub.key"
//! listen = "10.8.0.1:8443"          # the WireGuard/VPN address, never 0.0.0.0
//! allow  = ["10.8.0.0/24"]          # agent source prefixes; no /0
//! state  = "/var/lib/fbhub/state.json"  # enrollment registry (fbhub-owned, 0600)
//! # max_handshakes = 32
//! # handshakes_per_ip_per_min = 10   # P4; checked before any TLS byte
//! # heartbeat_secs = 15
//!
//! # B5: offline keys whose signature authorizes a new hub key (sent to
//! # agents at enrollment; without one, hub key rotation is refused).
//! # rotation_keys = ["sha256:…"]
//!
//! [control]
//! socket     = "/run/fbhub/control.sock"
//! allow_uids = [998]                # filebrowser's uid
//! # admin_uids = [0]                # B3: may issue/approve/revoke/rotate
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fbagent_core::file::{self, FileError};
use ipnet::IpNet;
use serde::Deserialize;

use crate::control::ControlConfig;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error(transparent)]
    File(#[from] FileError),
    #[error("parse: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("listen must be a concrete ip:port (the VPN address), got {0:?}")]
    Listen(String),
    #[error("allow: {0:?} is not an address prefix")]
    Prefix(String),
    #[error("allow: {0} admits every address; list the VPN subnet")]
    AllowAll(String),
    #[error("allow must list at least one prefix")]
    NoAllow,
    #[error("{0} must be between {1} and {2}")]
    Range(&'static str, u64, u64),
    #[error("control.allow_uids must list at least one uid")]
    NoUids,
    #[error("rotation_keys: {0}")]
    RotationKeys(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    key: PathBuf,
    listen: String,
    allow: Vec<String>,
    state: PathBuf,
    max_handshakes: Option<u64>,
    handshakes_per_ip_per_min: Option<u64>,
    heartbeat_secs: Option<u64>,
    #[serde(default)]
    rotation_keys: Vec<String>,
    control: RawControl,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawControl {
    socket: PathBuf,
    allow_uids: Vec<u32>,
    admin_uids: Option<Vec<u32>>,
}

/// Validated configuration.
#[derive(Debug)]
pub struct Config {
    pub key: PathBuf,
    pub listen: SocketAddr,
    pub allow: Vec<IpNet>,
    /// The enrollment registry file.
    pub state: PathBuf,
    pub max_handshakes: usize,
    /// Handshakes one source IP may start per minute.
    pub per_ip_per_min: u32,
    pub heartbeat: Duration,
    /// B5: offline keys that may authorize a new hub key.
    pub rotation_keys: Vec<fbagent_core::identity::Pin>,
    pub control: ControlConfig,
}

fn ranged(
    name: &'static str,
    v: Option<u64>,
    default: u64,
    lo: u64,
    hi: u64,
) -> Result<u64, ConfigError> {
    let v = v.unwrap_or(default);
    if (lo..=hi).contains(&v) {
        Ok(v)
    } else {
        Err(ConfigError::Range(name, lo, hi))
    }
}

impl Config {
    /// Reads (see [`file::read_config`]) and validates `path`.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::parse(&file::read_config(path)?)
    }

    /// Parses and validates TOML text.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let raw: Raw = toml::from_str(text)?;
        let listen: SocketAddr = raw
            .listen
            .parse()
            .ok()
            .filter(|a: &SocketAddr| !a.ip().is_unspecified() && a.port() != 0)
            .ok_or_else(|| ConfigError::Listen(raw.listen.clone()))?;

        if raw.allow.is_empty() {
            return Err(ConfigError::NoAllow);
        }
        let mut allow = Vec::with_capacity(raw.allow.len());
        for s in &raw.allow {
            let n: IpNet = s.parse().map_err(|_| ConfigError::Prefix(s.clone()))?;
            if n.prefix_len() == 0 {
                return Err(ConfigError::AllowAll(s.clone()));
            }
            allow.push(n);
        }

        if raw.control.allow_uids.is_empty() {
            return Err(ConfigError::NoUids);
        }
        let max_handshakes = ranged("max_handshakes", raw.max_handshakes, 32, 1, 1024)?;
        let per_ip = ranged(
            "handshakes_per_ip_per_min",
            raw.handshakes_per_ip_per_min,
            10,
            1,
            600,
        )?;
        let heartbeat = ranged("heartbeat_secs", raw.heartbeat_secs, 15, 1, 60)?;
        if raw.rotation_keys.len() > fbagent_core::hubkey::MAX_ROTATION_KEYS {
            return Err(ConfigError::RotationKeys(format!(
                "at most {}",
                fbagent_core::hubkey::MAX_ROTATION_KEYS
            )));
        }
        let rotation_keys = raw
            .rotation_keys
            .iter()
            .map(|p| {
                fbagent_core::identity::Pin::parse(p)
                    .map_err(|_| ConfigError::RotationKeys(format!("{p:?} is not a sha256:… pin")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            key: raw.key,
            listen,
            allow,
            state: raw.state,
            max_handshakes: usize::try_from(max_handshakes).unwrap_or(32),
            per_ip_per_min: u32::try_from(per_ip).unwrap_or(10),
            heartbeat: Duration::from_secs(heartbeat),
            rotation_keys,
            control: ControlConfig {
                socket: raw.control.socket,
                allow_uids: raw.control.allow_uids,
                admin_uids: raw.control.admin_uids.unwrap_or_else(|| vec![0]),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "key = \"/k\"\nlisten = \"10.8.0.1:8443\"\nallow = [\"10.8.0.0/24\"]\n\
                        state = \"/var/lib/fbhub/state.json\"\n\
                        [control]\nsocket = \"/run/fbhub/control.sock\"\nallow_uids = [998]\n";

    #[test]
    fn parses_valid() {
        let c = Config::parse(GOOD).unwrap();
        assert_eq!(c.listen, "10.8.0.1:8443".parse().unwrap());
        assert_eq!(c.allow, vec!["10.8.0.0/24".parse::<IpNet>().unwrap()]);
        assert_eq!(c.state, PathBuf::from("/var/lib/fbhub/state.json"));
        assert_eq!(c.max_handshakes, 32);
        assert_eq!(c.per_ip_per_min, 10);
        assert_eq!(c.heartbeat, Duration::from_secs(15));
        assert_eq!(c.control.allow_uids, vec![998]);
    }

    #[test]
    fn rejects_invalid() {
        let good = GOOD.to_string();
        for (name, text) in [
            ("unknown key", format!("debug = true\n{good}")),
            ("typo", good.replace("allow_uids", "allow_uid")),
            ("P0 agents list", format!("agents = []\n{good}")),
            (
                "no state",
                good.replace("state = \"/var/lib/fbhub/state.json\"\n", ""),
            ),
            (
                "listen any v4",
                good.replace("10.8.0.1:8443", "0.0.0.0:8443"),
            ),
            ("listen any v6", good.replace("10.8.0.1:8443", "[::]:8443")),
            ("listen hostname", good.replace("10.8.0.1:8443", "hub:8443")),
            ("listen port 0", good.replace("10.8.0.1:8443", "10.8.0.1:0")),
            ("allow all v4", good.replace("10.8.0.0/24", "0.0.0.0/0")),
            ("allow all v6", good.replace("10.8.0.0/24", "::/0")),
            ("allow garbage", good.replace("10.8.0.0/24", "vpn")),
            ("allow empty", good.replace("[\"10.8.0.0/24\"]", "[]")),
            ("no uids", good.replace("[998]", "[]")),
            ("heartbeat 0", format!("heartbeat_secs = 0\n{good}")),
            ("heartbeat 61", format!("heartbeat_secs = 61\n{good}")),
            ("handshakes 0", format!("max_handshakes = 0\n{good}")),
            ("per ip 0", format!("handshakes_per_ip_per_min = 0\n{good}")),
            ("empty", String::new()),
        ] {
            assert!(Config::parse(&text).is_err(), "{name} accepted");
        }
    }
}
