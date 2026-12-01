//! P5: the agent's own record of fbhub keys, for hub key rotation.
//!
//! The pin in agent.toml is root-owned and the agent can't change it, so
//! the keys fbhub announces live beside the agent key in `<key>.hubpins`
//! (0600, agent-owned): lines `trust <pin>` and `retire <pin>`.
//!
//! - While fbhub rotates, it announces its next key (`trust`): the agent
//!   then accepts the current *or* the next key.
//! - When fbhub finishes, it announces the new key as exclusive: every other
//!   key, the config pin included, is retired. A retired key is never
//!   trusted again, so a leaked old hub key can't impersonate the hub and a
//!   replayed announcement can't undo the rotation.
//!
//! Announcements arrive only over a session pinned to a trusted hub key,
//! and each needs an authorization by an offline rotation key listed in
//! agent.toml (B5, `fbagent_core::hubkey`), so fbhub can't introduce a key
//! of its own. Retired keys are never forgotten (B5: dropping the oldest
//! once let the config pin be trusted again); a full list is refused.

use std::io::Write;
use std::path::{Path, PathBuf};

use fbagent_core::identity::Pin;

/// Cap on trusted (announced) keys.
pub const MAX_PINS: usize = 16;
/// Cap on retired keys; a rotation past it is refused, never forgotten.
pub const MAX_RETIRED: usize = 256;

/// Where the record lives for the agent key at `key`.
pub fn path(key: &Path) -> PathBuf {
    let mut s = key.as_os_str().to_owned();
    s.push(".hubpins");
    s.into()
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HubPins {
    pub trusted: Vec<Pin>,
    pub retired: Vec<Pin>,
}

impl HubPins {
    /// Loads the record for `key`; none yet is an empty record. A corrupt
    /// or loosely-permissioned file is an error (fail closed).
    pub fn load(key: &Path) -> Result<Self, String> {
        let p = path(key);
        let text = match std::fs::read_to_string(&p) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => return Err(format!("{}: {e}", p.display())),
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!("{} must be 0600", p.display()));
            }
        }
        let mut out = Self::default();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let (kind, pin) = line
                .split_once(' ')
                .ok_or_else(|| format!("{}: bad line {line:?}", p.display()))?;
            let pin = Pin::parse(pin).map_err(|_| format!("{}: bad pin", p.display()))?;
            match kind {
                "trust" => out.trusted.push(pin),
                "retire" => out.retired.push(pin),
                _ => return Err(format!("{}: bad line {line:?}", p.display())),
            }
        }
        if out.trusted.len() > MAX_PINS || out.retired.len() > MAX_RETIRED {
            return Err(format!("{}: too many entries", p.display()));
        }
        Ok(out)
    }

    /// The hub keys to accept: announced ones, then the config pin, minus
    /// anything retired.
    pub fn effective(&self, config_pin: &Pin) -> Vec<Pin> {
        let mut v: Vec<Pin> = Vec::new();
        for p in self.trusted.iter().chain(std::iter::once(config_pin)) {
            if !self.retired.contains(p) && !v.contains(p) {
                v.push(p.clone());
            }
        }
        v
    }

    /// Records an announcement. `exclusive` retires every other key,
    /// `config_pin` included. A retired key is refused.
    pub fn trust(&mut self, pin: Pin, exclusive: bool, config_pin: &Pin) -> Result<(), String> {
        if self.retired.contains(&pin) {
            return Err("that hub key was retired and can't be trusted again".into());
        }
        if exclusive {
            let mut retired = self.retired.clone();
            for p in self.trusted.iter().chain(std::iter::once(config_pin)) {
                if *p != pin && !retired.contains(p) {
                    retired.push(p.clone());
                }
            }
            if retired.len() > MAX_RETIRED {
                return Err(format!(
                    "more than {MAX_RETIRED} retired hub keys; re-enroll this agent"
                ));
            }
            self.retired = retired;
            self.trusted = vec![pin];
        } else if !self.trusted.contains(&pin) {
            self.trusted.push(pin);
        }
        let excess = self.trusted.len().saturating_sub(MAX_PINS);
        self.trusted.drain(..excess);
        Ok(())
    }

    /// Writes the record atomically (temp file, fsync, rename), 0600.
    pub fn save(&self, key: &Path) -> Result<(), String> {
        let p = path(key);
        let tmp = p.with_extension("hubpins.tmp");
        let mut text = String::new();
        for t in &self.trusted {
            text.push_str(&format!("trust {t}\n"));
        }
        for r in &self.retired {
            text.push_str(&format!("retire {r}\n"));
        }
        let _ = std::fs::remove_file(&tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(text.as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &p).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fbagent_core::identity::NodeKey;

    fn pin() -> Pin {
        NodeKey::generate().unwrap().pin()
    }

    #[test]
    fn rotation_then_exclusive_retires_the_old_keys() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("agent.key");
        let (old, next) = (pin(), pin());
        let mut h = HubPins::load(&key).unwrap();
        assert_eq!(h.effective(&old), vec![old.clone()]);
        h.trust(next.clone(), false, &old).unwrap();
        h.save(&key).unwrap();
        let h2 = HubPins::load(&key).unwrap();
        assert_eq!(
            h2.effective(&old),
            vec![next.clone(), old.clone()],
            "both during rotation"
        );
        let mut h3 = h2.clone();
        h3.trust(next.clone(), true, &old).unwrap();
        assert_eq!(h3.effective(&old), vec![next.clone()], "config pin retired");
        assert!(
            h3.trust(old.clone(), false, &old).is_err(),
            "retired never comes back"
        );
        h3.save(&key).unwrap();
        assert_eq!(HubPins::load(&key).unwrap(), h3);
    }

    /// B5: however many rotations, the config pin stays retired.
    #[test]
    fn retired_keys_are_never_forgotten() {
        let config = pin();
        let mut h = HubPins::default();
        for _ in 0..40 {
            let k = pin();
            h.trust(k.clone(), false, &config).unwrap();
            h.trust(k, true, &config).unwrap();
        }
        assert!(h.retired.contains(&config));
        assert!(!h.effective(&config).contains(&config));
        assert!(h.trust(config.clone(), false, &config).is_err());
        let mut full = HubPins {
            trusted: vec![],
            retired: (0..MAX_RETIRED).map(|_| pin()).collect(),
        };
        assert!(full.trust(pin(), true, &config).is_err(), "full: refused");
        assert_eq!(full.retired.len(), MAX_RETIRED, "nothing dropped");
    }

    #[cfg(unix)]
    #[test]
    fn corrupt_or_open_files_are_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("agent.key");
        let p = path(&key);
        for bad in ["trust nope\n", "maybe sha256:x\n", "garbage"] {
            std::fs::write(&p, bad).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert!(HubPins::load(&key).is_err(), "{bad}");
        }
        std::fs::write(&p, format!("trust {}\n", pin())).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(HubPins::load(&key).is_err(), "readable by others");
    }
}
