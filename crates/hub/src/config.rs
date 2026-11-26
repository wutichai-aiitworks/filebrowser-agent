//! fbhub's root-owned configuration (TOML). Unknown keys are errors, so a
//! typo can't silently disable a restriction.
//!
//! ```toml
//! key    = "/var/lib/fbhub/hub.key"
//! listen = "10.8.0.1:8443"          # the WireGuard/VPN address, never 0.0.0.0
//! allow  = ["10.8.0.0/24"]          # agent source prefixes; no /0
//! agents = ["sha256:…"]             # enrolled agent pins (P1 replaces this
//!                                   # with the enrollment store)
//! # max_handshakes = 32
//! # heartbeat_secs = 15
//!
//! [control]
//! socket     = "/run/fbhub/control.sock"
//! allow_uids = [998]                # filebrowser's uid
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fbagent_core::file::{self, FileError};
use fbagent_core::identity::{IdentityError, Pin};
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
    #[error("agents: {0}")]
    Pin(#[from] IdentityError),
    #[error("agents: {0} is listed twice")]
    Duplicate(String),
    #[error("{0} must be between {1} and {2}")]
    Range(&'static str, u64, u64),
    #[error("control.allow_uids must list at least one uid")]
    NoUids,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    key: PathBuf,
    listen: String,
    allow: Vec<String>,
    #[serde(default)]
    agents: Vec<String>,
    max_handshakes: Option<u64>,
    heartbeat_secs: Option<u64>,
    control: RawControl,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawControl {
    socket: PathBuf,
    allow_uids: Vec<u32>,
}

/// Validated configuration.
#[derive(Debug)]
pub struct Config {
    pub key: PathBuf,
    pub listen: SocketAddr,
    pub allow: Vec<IpNet>,
    pub agents: Vec<Pin>,
    pub max_handshakes: usize,
    pub heartbeat: Duration,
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

        let mut agents: Vec<Pin> = Vec::with_capacity(raw.agents.len());
        for s in &raw.agents {
            let p = Pin::parse(s)?;
            if agents.contains(&p) {
                return Err(ConfigError::Duplicate(s.clone()));
            }
            agents.push(p);
        }

        if raw.control.allow_uids.is_empty() {
            return Err(ConfigError::NoUids);
        }
        let max_handshakes = ranged("max_handshakes", raw.max_handshakes, 32, 1, 1024)?;
        let heartbeat = ranged("heartbeat_secs", raw.heartbeat_secs, 15, 1, 60)?;
        Ok(Self {
            key: raw.key,
            listen,
            allow,
            agents,
            max_handshakes: usize::try_from(max_handshakes).unwrap_or(32),
            heartbeat: Duration::from_secs(heartbeat),
            control: ControlConfig {
                socket: raw.control.socket,
                allow_uids: raw.control.allow_uids,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fbagent_core::identity::NodeKey;

    fn doc(pin: &str) -> String {
        format!(
            "key = \"/k\"\nlisten = \"10.8.0.1:8443\"\nallow = [\"10.8.0.0/24\"]\nagents = [\"{pin}\"]\n\
             [control]\nsocket = \"/run/fbhub/control.sock\"\nallow_uids = [998]\n"
        )
    }

    #[test]
    fn parses_valid() {
        let pin = NodeKey::generate().unwrap().pin();
        let c = Config::parse(&doc(&pin.to_string())).unwrap();
        assert_eq!(c.listen, "10.8.0.1:8443".parse().unwrap());
        assert_eq!(c.allow, vec!["10.8.0.0/24".parse::<IpNet>().unwrap()]);
        assert_eq!(c.agents, vec![pin]);
        assert_eq!(c.max_handshakes, 32);
        assert_eq!(c.heartbeat, Duration::from_secs(15));
        assert_eq!(c.control.allow_uids, vec![998]);
    }

    #[test]
    fn rejects_invalid() {
        let pin = NodeKey::generate().unwrap().pin().to_string();
        let good = doc(&pin);
        for (name, text) in [
            ("unknown key", format!("debug = true\n{good}")),
            ("typo", good.replace("allow_uids", "allow_uid")),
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
            ("bad pin", doc("sha256:nope")),
            (
                "duplicate pin",
                good.replace(&format!("\"{pin}\"]"), &format!("\"{pin}\", \"{pin}\"]")),
            ),
            ("no uids", good.replace("[998]", "[]")),
            ("heartbeat 0", format!("heartbeat_secs = 0\n{good}")),
            ("heartbeat 61", format!("heartbeat_secs = 61\n{good}")),
            ("handshakes 0", format!("max_handshakes = 0\n{good}")),
            ("empty", String::new()),
        ] {
            assert!(Config::parse(&text).is_err(), "{name} accepted");
        }
    }

    #[test]
    fn agents_may_be_empty() {
        let text = doc("x").replace("agents = [\"x\"]\n", "");
        assert!(Config::parse(&text).unwrap().agents.is_empty());
    }
}
