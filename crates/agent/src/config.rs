//! The agent's root-owned configuration (TOML). The agent runs as an
//! unprivileged user that can read but not write it, and nothing in the
//! protocol can change it.
//!
//! ```toml
//! key = "/var/lib/filebrowser-agent/agent.key"
//! [hub]
//! address = "10.8.0.1:8443"   # WireGuard / VPN address of fbhub
//! pin = "sha256:…"
//!
//! [[roots]]                    # P2: exported trees, seen as /<name>/…
//! name = "logs"
//! path = "/var/log/app"
//! mode = "ro"                  # "ro" (default) | "rw"; P2 serves reads only
//!
//! [limits]                     # all optional
//! max_streams = 4              # concurrent file RPCs (1-7)
//! max_bandwidth_bps = 52428800 # shared read cap; 0 = unlimited
//! rpc_timeout_secs = 120
//!
//! [deny]                       # globs over /<root>/… paths, applied after roots
//! globs = ["**/.ssh", "**/.ssh/**", "**/*.pem", "**/.env*"]
//! ```
//!
//! Exported roots are opened, and checked against dangerous locations, by
//! [`crate::files::Files::load`].

use std::path::{Path, PathBuf};

use serde::Deserialize;

use fbagent_core::file::{self, FileError};
use fbagent_core::identity::{IdentityError, Pin};
use fbagent_core::limits::MAX_CONCURRENT_STREAMS;
use fbagent_core::path::valid_root_name;

/// Cap on exported roots.
pub const MAX_ROOTS: usize = 64;
/// Cap on deny globs.
pub const MAX_DENY_GLOBS: usize = 256;
/// Default concurrent file RPCs.
pub const DEFAULT_MAX_STREAMS: u32 = 4;
/// Default shared read bandwidth: 50 MiB/s.
pub const DEFAULT_MAX_BANDWIDTH_BPS: u64 = 50 << 20;
/// Default deadline of one file RPC, and of each chunk of a stream.
pub const DEFAULT_RPC_TIMEOUT_SECS: u32 = 120;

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
    #[error("roots: {0}")]
    Roots(String),
    #[error("limits: {0}")]
    Limits(String),
    #[error("deny.globs: {0}")]
    Deny(String),
    #[error("ctl.socket must be an absolute path, not {0:?}")]
    Ctl(String),
    #[error("approvers: {0}")]
    Approvers(String),
    #[error("hub.rotation_keys: {0}")]
    RotationKeys(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    key: PathBuf,
    hub: RawHub,
    #[serde(default)]
    roots: Vec<Root>,
    #[serde(default)]
    limits: RawLimits,
    #[serde(default)]
    deny: RawDeny,
    #[serde(default)]
    sandbox: RawSandbox,
    /// P5: people whose passkeys may approve deletes.
    #[serde(default)]
    approvers: Vec<crate::approve::RawApprover>,
    /// P5: the local admin socket.
    #[serde(default)]
    ctl: RawCtl,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCtl {
    socket: Option<PathBuf>,
}

/// P5: whether a root allows delete, and how.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Delete {
    /// No delete at all (the default).
    #[default]
    Never,
    /// Delete, each approved by an approver's passkey (verified here).
    Passkey,
}

impl Delete {
    pub fn as_str(self) -> &'static str {
        match self {
            Delete::Never => "never",
            Delete::Passkey => "passkey",
        }
    }
}

/// P5: whether replacing a file (`overwrite`) or renaming (`rename`) on a
/// root needs a passkey approval.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Gate {
    /// Allowed by mode = "rw" alone (the default).
    #[default]
    Allow,
    /// Each one approved by an approver's passkey (verified here).
    Passkey,
}

impl Gate {
    pub fn as_str(self) -> &'static str {
        match self {
            Gate::Allow => "allow",
            Gate::Passkey => "passkey",
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSandbox {
    landlock: Option<Sandbox>,
}

/// P4: how the agent confines itself with Landlock (Linux).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Sandbox {
    /// Refuse to start without Landlock.
    Required,
    /// Use Landlock when the kernel has it; otherwise run and report
    /// reduced isolation to the hub.
    #[default]
    BestEffort,
    /// Don't sandbox (not recommended).
    Off,
}

/// What a root allows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Read only (the default).
    #[default]
    Ro,
    /// Read and write (Put, CreateExcl, MkdirAll, Rename). Must be
    /// explicit. There is no delete.
    Rw,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Ro => "ro",
            Mode::Rw => "rw",
        }
    }
}

/// One exported tree.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Root {
    /// Seen by the control plane as `/<name>`.
    pub name: String,
    /// The host directory. Must be absolute.
    pub path: PathBuf,
    #[serde(default)]
    pub mode: Mode,
    /// Allows a root such as /home or /var/log as a whole. Never allows a
    /// root that contains the agent's own key or config.
    #[serde(default)]
    pub allow_dangerous_root: bool,
    /// P3: allows Chmod (permission bits 0-0777) on an "rw" root.
    #[serde(default)]
    pub chmod: bool,
    /// P3: cap on one uploaded file.
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    /// P5: delete policy; `passkey` needs mode = "rw" and approvers.
    #[serde(default)]
    pub delete: Delete,
    /// P5: replacing an existing file (an upload with replace, or a rename
    /// onto it); `passkey` needs mode = "rw" and approvers.
    #[serde(default)]
    pub overwrite: Gate,
    /// P5: every rename or move; `passkey` needs mode = "rw" and approvers.
    #[serde(default)]
    pub rename: Gate,
}

impl Root {
    /// Whether any operation on this root needs a passkey approval.
    pub fn needs_approvers(&self) -> bool {
        self.delete == Delete::Passkey
            || self.overwrite == Gate::Passkey
            || self.rename == Gate::Passkey
    }
}

/// Default cap on one uploaded file: 2 GiB.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 << 30;

fn default_max_file_bytes() -> u64 {
    DEFAULT_MAX_FILE_BYTES
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLimits {
    max_streams: Option<u32>,
    max_bandwidth_bps: Option<u64>,
    rpc_timeout_secs: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeny {
    #[serde(default)]
    globs: Vec<String>,
}

/// Resource limits on file RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_streams: u32,
    /// 0 means unlimited.
    pub max_bandwidth_bps: u64,
    pub rpc_timeout_secs: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_streams: DEFAULT_MAX_STREAMS,
            max_bandwidth_bps: DEFAULT_MAX_BANDWIDTH_BPS,
            rpc_timeout_secs: DEFAULT_RPC_TIMEOUT_SECS,
        }
    }
}

/// The file-access part of the configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub roots: Vec<Root>,
    pub limits: Limits,
    pub deny_globs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHub {
    address: String,
    pin: String,
    #[serde(default)]
    rotation_keys: Vec<String>,
}

/// Validated configuration.
#[derive(Debug)]
pub struct Config {
    pub key: PathBuf,
    pub hub_address: String,
    pub hub_pin: Pin,
    /// B5: offline keys that may authorize a new hub key (none: hub key
    /// rotation is refused).
    pub hub_rotation_keys: Vec<Pin>,
    pub policy: Policy,
    pub sandbox: Sandbox,
    /// P5: passkey approvers (validated).
    pub approvers: Vec<crate::approve::Approver>,
    /// P5: where the local admin socket listens (`None`: no socket).
    pub ctl_socket: Option<PathBuf>,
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
        let hub_pin = Pin::parse(&raw.hub.pin)?;
        if raw.hub.rotation_keys.len() > fbagent_core::hubkey::MAX_ROTATION_KEYS {
            return Err(ConfigError::RotationKeys(format!(
                "at most {} keys",
                fbagent_core::hubkey::MAX_ROTATION_KEYS
            )));
        }
        let hub_rotation_keys = raw
            .hub
            .rotation_keys
            .iter()
            .map(|p| Pin::parse(p).map_err(|e| ConfigError::RotationKeys(format!("{p:?}: {e}"))))
            .collect::<Result<Vec<_>, _>>()?;
        let approvers = raw
            .approvers
            .iter()
            .map(crate::approve::RawApprover::parse)
            .collect::<Result<Vec<_>, _>>()
            .map_err(ConfigError::Approvers)?;
        let policy = policy(raw.roots, &raw.limits, raw.deny.globs)?;
        if policy.roots.iter().any(Root::needs_approvers) && approvers.is_empty() {
            return Err(ConfigError::Approvers(
                "a \"passkey\" setting (delete, overwrite, rename) needs at least one \
                 [[approvers]] entry"
                    .into(),
            ));
        }
        if let Some(s) = &raw.ctl.socket
            && !s.is_absolute()
        {
            return Err(ConfigError::Ctl(s.display().to_string()));
        }
        Ok(Self {
            ctl_socket: raw.ctl.socket,
            key: raw.key,
            hub_address: raw.hub.address,
            hub_pin,
            hub_rotation_keys,
            policy,
            sandbox: raw.sandbox.landlock.unwrap_or_default(),
            approvers,
        })
    }
}

/// One root's own rules (names, paths, write options).
fn check_root(r: &Root) -> Result<(), ConfigError> {
    if !valid_root_name(&r.name) {
        return Err(ConfigError::Roots(format!(
            "name {:?} must be 1-64 of [A-Za-z0-9._-]",
            r.name
        )));
    }
    if r.max_file_bytes == 0 {
        return Err(ConfigError::Roots(format!(
            "{}: max_file_bytes must be at least 1",
            r.name
        )));
    }
    if r.needs_approvers() && r.mode != Mode::Rw {
        return Err(ConfigError::Roots(format!(
            "{}: a \"passkey\" setting (delete, overwrite, rename) needs mode = \"rw\"",
            r.name
        )));
    }
    if r.chmod && r.mode != Mode::Rw {
        return Err(ConfigError::Roots(format!(
            "{}: chmod = true needs mode = \"rw\"",
            r.name
        )));
    }
    if !r.path.is_absolute() {
        return Err(ConfigError::Roots(format!(
            "{}: path must be absolute",
            r.name
        )));
    }
    Ok(())
}

fn policy(roots: Vec<Root>, l: &RawLimits, deny_globs: Vec<String>) -> Result<Policy, ConfigError> {
    if roots.len() > MAX_ROOTS {
        return Err(ConfigError::Roots(format!("at most {MAX_ROOTS}")));
    }
    let mut names = std::collections::HashSet::new();
    for r in &roots {
        check_root(r)?;
        if !names.insert(r.name.as_str()) {
            return Err(ConfigError::Roots(format!(
                "name {:?} is used twice",
                r.name
            )));
        }
    }
    let d = Limits::default();
    let limits = Limits {
        max_streams: l.max_streams.unwrap_or(d.max_streams),
        max_bandwidth_bps: l.max_bandwidth_bps.unwrap_or(d.max_bandwidth_bps),
        rpc_timeout_secs: l.rpc_timeout_secs.unwrap_or(d.rpc_timeout_secs),
    };
    // One HTTP/2 stream stays reserved for the heartbeat.
    let max = MAX_CONCURRENT_STREAMS - 1;
    if !(1..=max).contains(&limits.max_streams) {
        return Err(ConfigError::Limits(format!("max_streams must be 1-{max}")));
    }
    if !(1..=3600).contains(&limits.rpc_timeout_secs) {
        return Err(ConfigError::Limits(
            "rpc_timeout_secs must be 1-3600".into(),
        ));
    }
    if deny_globs.len() > MAX_DENY_GLOBS {
        return Err(ConfigError::Deny(format!("at most {MAX_DENY_GLOBS}")));
    }
    crate::files::compile_deny(&deny_globs).map_err(ConfigError::Deny)?;
    Ok(Policy {
        roots,
        limits,
        deny_globs,
    })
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
        assert_eq!(c.policy, Policy::default(), "no roots: nothing exported");
        assert_eq!(c.sandbox, Sandbox::BestEffort);
        for (v, want) in [("required", Sandbox::Required), ("off", Sandbox::Off)] {
            let t = doc(&pin.to_string(), "") + &format!("[sandbox]\nlandlock = \"{v}\"\n");
            assert_eq!(Config::parse(&t).unwrap().sandbox, want);
        }
    }

    /// The shipped example must stay valid (with a real pin filled in).
    #[test]
    fn example_config_parses() {
        let pin = NodeKey::generate().unwrap().pin().to_string();
        let text = include_str!("../../../deploy/agent.toml.example")
            .replace("sha256:REPLACE_WITH_HUB_PIN", &pin);
        let c = Config::parse(&text).unwrap();
        assert_eq!(c.policy.roots[0].name, "logs");
        assert_eq!(c.policy.limits, Limits::default());
        assert!(c.policy.deny_globs.iter().any(|g| g == "**/.ssh/**"));
    }

    #[test]
    fn parses_policy() {
        let pin = NodeKey::generate().unwrap().pin();
        let text = doc(&pin.to_string(), "")
            + "[[roots]]\nname = \"logs\"\npath = \"/var/log/app\"\n\
               [[roots]]\nname = \"www\"\npath = \"/srv/www\"\nmode = \"rw\"\nallow_dangerous_root = true\n\
               [limits]\nmax_streams = 2\nmax_bandwidth_bps = 0\n\
               [deny]\nglobs = [\"**/.ssh/**\"]\n";
        let p = Config::parse(&text).unwrap().policy;
        assert_eq!(p.roots.len(), 2);
        assert_eq!(p.roots[0].mode, Mode::Ro, "ro is the default");
        assert_eq!(p.roots[1].mode.as_str(), "rw");
        assert!(p.roots[1].allow_dangerous_root);
        assert_eq!(
            p.limits,
            Limits {
                max_streams: 2,
                max_bandwidth_bps: 0,
                rpc_timeout_secs: DEFAULT_RPC_TIMEOUT_SECS
            }
        );
        assert_eq!(p.deny_globs, vec!["**/.ssh/**".to_string()]);
    }

    /// An `[[approvers]]` entry with a real Ed25519 key.
    fn approver_toml() -> String {
        use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
        let k = Ed25519KeyPair::generate().unwrap();
        let spki = [
            &fbagent_core::identity::ED25519_SPKI_PREFIX[..],
            k.public_key().as_ref(),
        ]
        .concat();
        format!(
            "[[approvers]]\nname = \"alice\"\ncredential_id = \"{}\"\npublic_key = \"{}\"\n\
             rp_id = \"files.example.com\"\norigins = [\"https://files.example.com\"]\n",
            data_encoding::BASE64URL_NOPAD.encode(&[7u8; 16]),
            data_encoding::BASE64.encode(&spki)
        )
    }

    /// P5: delete = "passkey" needs a writable root and an approver.
    #[test]
    fn passkey_delete_rules() {
        let pin = NodeKey::generate().unwrap().pin().to_string();
        let rw = "[[roots]]\nname = \"a\"\npath = \"/a\"\nmode = \"rw\"\ndelete = \"passkey\"\n";
        let c = Config::parse(&(doc(&pin, "") + rw + &approver_toml())).unwrap();
        assert_eq!(c.policy.roots[0].delete, Delete::Passkey);
        assert_eq!(c.approvers.len(), 1);
        let plain =
            Config::parse(&(doc(&pin, "") + "[[roots]]\nname = \"a\"\npath = \"/a\"\n")).unwrap();
        assert_eq!(
            plain.policy.roots[0].delete,
            Delete::Never,
            "never by default"
        );

        let no_approver = Config::parse(&(doc(&pin, "") + rw)).unwrap_err();
        assert!(
            matches!(no_approver, ConfigError::Approvers(_)),
            "{no_approver}"
        );
        let ro = rw.replace("mode = \"rw\"\n", "");
        assert!(
            Config::parse(&(doc(&pin, "") + &ro + &approver_toml())).is_err(),
            "ro root"
        );
        let bad = approver_toml().replace("https://files.example.com", "http://files.example.com");
        assert!(
            Config::parse(&(doc(&pin, "") + rw + &bad)).is_err(),
            "bad approver"
        );
        let typo = rw.replace("passkey", "always");
        assert!(
            Config::parse(&(doc(&pin, "") + &typo + &approver_toml())).is_err(),
            "bad value"
        );
    }

    /// P5: overwrite and rename gates: allow by default, passkey needs a
    /// writable root and an approver.
    #[test]
    fn passkey_overwrite_and_rename_rules() {
        let pin = NodeKey::generate().unwrap().pin().to_string();
        let plain =
            Config::parse(&(doc(&pin, "") + "[[roots]]\nname = \"a\"\npath = \"/a\"\n")).unwrap();
        assert_eq!(
            (
                plain.policy.roots[0].overwrite,
                plain.policy.roots[0].rename
            ),
            (Gate::Allow, Gate::Allow),
            "allow by default"
        );
        for key in ["overwrite", "rename"] {
            let rw = format!(
                "[[roots]]\nname = \"a\"\npath = \"/a\"\nmode = \"rw\"\n{key} = \"passkey\"\n"
            );
            let c = Config::parse(&(doc(&pin, "") + &rw + &approver_toml())).unwrap();
            let r = &c.policy.roots[0];
            assert!(r.needs_approvers(), "{key}");
            assert_eq!(r.delete, Delete::Never, "{key} leaves delete alone");
            assert!(
                matches!(
                    Config::parse(&(doc(&pin, "") + &rw)),
                    Err(ConfigError::Approvers(_))
                ),
                "{key} without approvers"
            );
            let ro = rw.replace("mode = \"rw\"\n", "");
            assert!(
                Config::parse(&(doc(&pin, "") + &ro + &approver_toml())).is_err(),
                "{key} on a read-only root"
            );
            let typo = rw.replace("passkey", "never");
            assert!(
                Config::parse(&(doc(&pin, "") + &typo + &approver_toml())).is_err(),
                "{key}: only allow or passkey"
            );
        }
        let both = "[[roots]]\nname = \"a\"\npath = \"/a\"\nmode = \"rw\"\n\
                    overwrite = \"passkey\"\nrename = \"allow\"\n";
        let c = Config::parse(&(doc(&pin, "") + both + &approver_toml())).unwrap();
        assert_eq!(
            (c.policy.roots[0].overwrite, c.policy.roots[0].rename),
            (Gate::Passkey, Gate::Allow)
        );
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
            (
                "root typo",
                doc(&pin, "") + "[[roots]]\nname = \"a\"\npath = \"/a\"\nmod = \"ro\"\n",
            ),
            (
                "bad mode",
                doc(&pin, "") + "[[roots]]\nname = \"a\"\npath = \"/a\"\nmode = \"rwx\"\n",
            ),
            (
                "bad root name",
                doc(&pin, "") + "[[roots]]\nname = \"a/b\"\npath = \"/a\"\n",
            ),
            (
                "relative root",
                doc(&pin, "") + "[[roots]]\nname = \"a\"\npath = \"a\"\n",
            ),
            (
                "duplicate root",
                doc(&pin, "") + &"[[roots]]\nname = \"a\"\npath = \"/a\"\n".repeat(2),
            ),
            ("streams 0", doc(&pin, "") + "[limits]\nmax_streams = 0\n"),
            ("streams 8", doc(&pin, "") + "[limits]\nmax_streams = 8\n"),
            (
                "timeout 0",
                doc(&pin, "") + "[limits]\nrpc_timeout_secs = 0\n",
            ),
            ("limits typo", doc(&pin, "") + "[limits]\nmax_stream = 2\n"),
            ("bad glob", doc(&pin, "") + "[deny]\nglobs = [\"a[\"]\n"),
            ("deny typo", doc(&pin, "") + "[deny]\nglob = []\n"),
            (
                "relative ctl",
                doc(&pin, "") + "[ctl]\nsocket = \"ctl.sock\"\n",
            ),
            ("ctl typo", doc(&pin, "") + "[ctl]\nsock = \"/run/x\"\n"),
            (
                "chmod on ro",
                doc(&pin, "") + "[[roots]]\nname = \"a\"\npath = \"/a\"\nchmod = true\n",
            ),
            (
                "zero max",
                doc(&pin, "")
                    + "[[roots]]\nname = \"a\"\npath = \"/a\"\nmode = \"rw\"\nmax_file_bytes = 0\n",
            ),
            (
                "bad sandbox",
                doc(&pin, "") + "[sandbox]\nlandlock = \"maybe\"\n",
            ),
            (
                "sandbox typo",
                doc(&pin, "") + "[sandbox]\nlandlok = \"off\"\n",
            ),
            (
                "delete is not a setting",
                doc(&pin, "") + "[[roots]]\nname = \"a\"\npath = \"/a\"\ndelete = true\n",
            ),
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
