//! P4: the agent sandboxes itself with Landlock (Linux ≥ 5.13) before it
//! starts its runtime, so every thread inherits the restriction and it
//! can't be lifted.
//!
//! What stays reachable (everything else is refused by the kernel, even if
//! the agent's own checks had a bug):
//! - each exported root, through the very directory handle the jail
//!   opened: read-only roots `ReadFile | ReadDir`; `rw` roots also
//!   `WriteFile | Truncate | MakeReg | MakeDir | RemoveFile | RemoveDir |
//!   Refer` (rename needs the remove rights; the protocol has no delete);
//! - the key's directory, to rotate the key and delete it on revocation;
//! - the config file, read-only;
//! - name resolution files under /etc and /dev/urandom, read-only;
//! - TCP: connect to the hub's port only, bind nothing (ABI ≥ 4);
//! - no signals to, or abstract sockets of, processes outside (ABI ≥ 6).
//!
//! `[sandbox] landlock` in agent.toml: `required` refuses to start without
//! Landlock; `best-effort` (default) runs anyway and reports reduced
//! isolation to the hub, which shows it in filebrowser; `off` disables it.

use std::path::Path;

use crate::config::{Config, Sandbox as Level};
use crate::files::Files;

/// What the sandbox achieved, as reported to the hub in Hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Isolation {
    /// e.g. "landlock (abi 8, full)" or "none: …".
    pub summary: String,
    /// Landlock restricts this process (fully or partially).
    pub enforced: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("sandbox: Landlock is required (agent.toml [sandbox]) but {0}")]
    Unavailable(String),
    #[error("sandbox: {0}")]
    Setup(String),
}

/// Applies the sandbox for `cfg` (whose file is `config_path`) and `files`.
/// Call before starting any thread that must be confined.
pub fn apply(cfg: &Config, config_path: &Path, files: &Files) -> Result<Isolation, SandboxError> {
    if cfg.sandbox == Level::Off {
        return Ok(Isolation {
            summary: "none: disabled in agent.toml".into(),
            enforced: false,
        });
    }
    let got = imp::landlock(cfg, config_path, files);
    match got {
        Ok(iso) if iso.enforced => Ok(iso),
        Ok(iso) if cfg.sandbox == Level::Required => Err(SandboxError::Unavailable(iso.summary)),
        Ok(iso) => Ok(iso),
        Err(e) if cfg.sandbox == Level::Required => Err(e),
        Err(e) => Ok(Isolation {
            summary: format!("none: {e}"),
            enforced: false,
        }),
    }
}

/// The hub's TCP port, from `host:port`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hub_port(addr: &str) -> Option<u16> {
    addr.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
}

/// Read-only files name resolution may need (if they exist).
pub const RESOLVER_FILES: &[&str] = &[
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/host.conf",
    "/etc/services",
    "/dev/urandom",
];

#[cfg(target_os = "linux")]
mod imp {
    use std::os::fd::AsFd;
    use std::path::Path;

    use landlock::{
        ABI, Access, AccessFs, AccessNet, BitFlags, NetPort, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope,
    };

    use super::{Isolation, RESOLVER_FILES, SandboxError, hub_port};
    use crate::config::{Config, Mode};
    use crate::files::Files;

    /// The newest ABI this code was written and tested for; older kernels
    /// get the subset they support (best effort, reported as partial).
    const TARGET: ABI = ABI::V6;

    fn setup<E: std::fmt::Display>(e: E) -> SandboxError {
        SandboxError::Setup(e.to_string())
    }

    pub(super) fn landlock(
        cfg: &Config,
        config_path: &Path,
        files: &Files,
    ) -> Result<Isolation, SandboxError> {
        let read: BitFlags<AccessFs> = AccessFs::ReadFile | AccessFs::ReadDir;
        let write: BitFlags<AccessFs> = read
            | AccessFs::WriteFile
            | AccessFs::Truncate
            | AccessFs::MakeReg
            | AccessFs::MakeDir
            | AccessFs::RemoveFile
            | AccessFs::RemoveDir
            | AccessFs::Refer;
        let key_dir: BitFlags<AccessFs> = read
            | AccessFs::WriteFile
            | AccessFs::Truncate
            | AccessFs::MakeReg
            | AccessFs::RemoveFile;

        let mut rs = Ruleset::default()
            .handle_access(AccessFs::from_all(TARGET))
            .map_err(setup)?
            .handle_access(AccessNet::ConnectTcp | AccessNet::BindTcp)
            .map_err(setup)?
            .scope(Scope::from_all(TARGET))
            .map_err(setup)?
            .create()
            .map_err(setup)?;
        for (dir, mode) in files.root_dirs() {
            let access = if mode == Mode::Rw { write } else { read };
            rs = rs
                .add_rule(PathBeneath::new(dir.as_fd(), access))
                .map_err(setup)?;
        }
        let key_parent = cfg
            .key
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        rs = rs
            .add_rule(PathBeneath::new(
                PathFd::new(key_parent).map_err(setup)?,
                key_dir,
            ))
            .map_err(setup)?;
        rs = rs
            .add_rule(PathBeneath::new(
                PathFd::new(config_path).map_err(setup)?,
                AccessFs::ReadFile,
            ))
            .map_err(setup)?;
        for f in RESOLVER_FILES {
            if let Ok(fd) = PathFd::new(f) {
                rs = rs
                    .add_rule(PathBeneath::new(fd, AccessFs::ReadFile))
                    .map_err(setup)?;
            }
        }
        let port = hub_port(&cfg.hub_address).ok_or_else(|| setup("hub.address has no port"))?;
        rs = rs
            .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
            .map_err(setup)?;
        let st = rs.restrict_self().map_err(setup)?;
        let abi = match st.landlock {
            landlock::LandlockStatus::Available { effective_abi, .. } => {
                format!("{}", effective_abi as u32)
            }
            ref other => {
                return Ok(Isolation {
                    summary: format!("none: Landlock {other:?} in this kernel"),
                    enforced: false,
                });
            }
        };
        Ok(match st.ruleset {
            RulesetStatus::FullyEnforced => Isolation {
                summary: format!("landlock (abi {abi}, full)"),
                enforced: true,
            },
            RulesetStatus::PartiallyEnforced => Isolation {
                summary: format!("landlock (abi {abi}, partial: older kernel)"),
                enforced: true,
            },
            RulesetStatus::NotEnforced => Isolation {
                summary: "none: Landlock not enforced".into(),
                enforced: false,
            },
        })
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use std::path::Path;

    use super::{Isolation, SandboxError};
    use crate::config::Config;
    use crate::files::Files;

    pub(super) fn landlock(_: &Config, _: &Path, _: &Files) -> Result<Isolation, SandboxError> {
        Err(SandboxError::Setup(format!(
            "Landlock is Linux-only (this is {}): reduced isolation, jail only",
            std::env::consts::OS
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hub_port_parses() {
        assert_eq!(hub_port("10.8.0.1:8443"), Some(8443));
        assert_eq!(hub_port("[fd00::1]:9"), Some(9));
        assert_eq!(hub_port("nope"), None);
    }
}
