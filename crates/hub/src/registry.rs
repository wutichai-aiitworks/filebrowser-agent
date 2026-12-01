//! The enrollment registry: which agent keys are pending, active or
//! revoked, and which one-time tokens are outstanding. It replaces P0's
//! static pin list.
//!
//! Persisted as JSON in fbhub's state directory (owner-only, mode 0600),
//! rewritten atomically (temp file, fsync, rename, fsync dir) on every
//! change. It holds **no secrets**: agents' public pins, and only the
//! SHA-256 of each token secret. A stolen file can't impersonate anyone.
//!
//! Token rules (spec §3.1): 256-bit secret, TTL of at most 15 minutes,
//! single use, burned on the first attempt whether it succeeds or not,
//! compared in constant time.

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use data_encoding::BASE64_NOPAD;
use fbagent_core::enroll::{self, EnrollError};
use fbagent_core::identity::Pin;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Store format version.
pub const FORMAT: u32 = 1;
/// Default and maximum token lifetime.
pub const MAX_TOKEN_TTL: Duration = Duration::from_secs(15 * 60);
/// Bound on outstanding tokens.
pub const MAX_TOKENS: usize = 32;
/// Bound on agent records (all states).
pub const MAX_AGENTS: usize = 10_000;
/// Bound on the store file.
pub const MAX_FILE_BYTES: u64 = 8 << 20;
/// Bound on the self-reported hostname kept for display.
pub const MAX_HOST_LEN: usize = 253;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AgentState {
    Pending,
    Active,
    Revoked,
}

/// One enrolled agent. Public data only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRecord {
    pub agent_id: String,
    /// `sha256:…` (stored as text; parsed on load).
    pub pin: String,
    pub name: String,
    pub state: AgentState,
    pub expected_host: String,
    /// Self-reported in Hello at enrollment: display only.
    pub reported_host: String,
    pub enrolled_from: String,
    pub created_unix_ms: i64,
    pub approved_unix_ms: i64,
    pub revoked_unix_ms: i64,
    /// P4: the key the agent is rotating to, between `begin_rotation` and
    /// the agent's first connection with it. Admitted like `pin`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_pin: Option<String>,
    /// When the key last rotated (0 = never).
    #[serde(default)]
    pub rotated_unix_ms: i64,
    /// Keys this agent rotated away from: known, never admitted again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_pins: Vec<String>,
}

/// Retired keys kept per agent.
pub const MAX_RETIRED_PINS: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TokenRecord {
    id: String,
    /// base64(SHA-256(secret)).
    secret_sha256: String,
    name: String,
    expected_host: String,
    issued_unix_ms: i64,
    expires_unix_ms: i64,
}

/// An outstanding token, without its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenInfo {
    pub id: String,
    pub name: String,
    pub expected_host: String,
    pub issued_unix_ms: i64,
    pub expires_unix_ms: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    format: u32,
    agents: Vec<AgentRecord>,
    tokens: Vec<TokenRecord>,
    /// P5: fbhub's own key rotation.
    #[serde(default, skip_serializing_if = "HubKeys::is_idle")]
    hub: HubKeys,
}

/// P5: where fbhub's own key rotation stands.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubKeys {
    /// The key fbhub is rotating to (announced, not yet serving).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_pin: Option<String>,
    /// Agents that recorded `next_pin`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub acked: Vec<String>,
    /// Agents still to be told the current key is now their only one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclusive_due: Vec<String>,
    /// fbhub keys retired by past rotations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<String>,
    /// B5: authorizations by an offline rotation key of the next key and
    /// of the current one (agents told late still need it).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorizations: Vec<StoredAuthorization>,
}

/// B5: a rotation key's authorization of a hub key (base64).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredAuthorization {
    pub pin: String,
    pub authorizer: String,
    pub signature: String,
}

impl HubKeys {
    fn is_idle(&self) -> bool {
        *self == Self::default()
    }
}

/// A freshly issued token: the only time the secret exists on the hub.
pub struct Issued {
    pub id: String,
    pub secret: Zeroizing<[u8; 32]>,
    pub expires_unix_ms: i64,
}

/// What an enrolling agent presented, plus what the hub knows about it.
pub struct Redeem<'a> {
    pub token_id: &'a str,
    pub secret: &'a [u8],
    /// From the TLS key, never from the agent's word.
    pub pin: &'a Pin,
    pub reported_host: &'a str,
    pub remote: SocketAddr,
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("name must be 1-64 of [A-Za-z0-9._-]")]
    Name,
    #[error("expected_host must be at most 253 of [A-Za-z0-9.-]")]
    Host,
    #[error("ttl must be between 1 and {} seconds", MAX_TOKEN_TTL.as_secs())]
    Ttl,
    #[error("name {0:?} is already used by an agent or an outstanding token")]
    NameTaken(String),
    #[error("too many outstanding tokens (max {MAX_TOKENS})")]
    TooManyTokens,
    #[error("too many agents (max {MAX_AGENTS})")]
    TooManyAgents,
    #[error("no agent {0}")]
    UnknownAgent(String),
    #[error("agent {0} is {1:?}, not pending")]
    NotPending(String, AgentState),
    #[error("agent {0} is already revoked")]
    AlreadyRevoked(String),
    #[error("fingerprint does not match agent {0}; compare it on the target again")]
    WrongPin(String),
    #[error("agent {0} is {1:?}; only an active agent can rotate its key")]
    NotActive(String, AgentState),
    #[error("that key is already known to fbhub")]
    KeyInUse,
    #[error("{0}")]
    Conflict(String),
    #[error(transparent)]
    Token(#[from] EnrollError),
    #[error("{0} is readable or writable by group/other; chmod 600")]
    Perms(String),
    #[error("{0} is not a regular file")]
    NotFile(String),
    #[error("{0} exceeds {MAX_FILE_BYTES} bytes")]
    TooBig(String),
    #[error("{0}: {1}")]
    Corrupt(String, String),
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
}

/// Why an enrollment attempt was refused. The text is sent to the agent,
/// so it never says whether a token ID exists.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Refusal {
    #[error("invalid or already used token")]
    InvalidToken,
    #[error("token expired")]
    Expired,
    #[error("hostname {reported:?} does not match the token's expected host {expected:?}")]
    HostMismatch { expected: String, reported: String },
    #[error("this key is already enrolled ({0:?}); generate a new key to enroll again")]
    KeyKnown(AgentState),
    #[error("name {0:?} was taken while the token was outstanding")]
    NameTaken(String),
    #[error("too many agents")]
    TooManyAgents,
    #[error("the hub could not save the enrollment")]
    Persist,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn valid_host(s: &str) -> bool {
    s.len() <= MAX_HOST_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

/// Keeps printable ASCII only and bounds the length: the value came from
/// the agent and ends up in logs and the UI.
fn sanitize(s: &str) -> String {
    s.chars()
        .take(MAX_HOST_LEN)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// The registry. Every mutation is persisted before it returns.
pub struct Registry {
    path: Option<PathBuf>,
    state: Mutex<State>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("path", &self.path)
            .finish()
    }
}

impl Registry {
    /// A registry that lives only in memory (tests).
    pub fn memory() -> Self {
        Self {
            path: None,
            state: Mutex::new(State {
                format: FORMAT,
                ..State::default()
            }),
        }
    }

    /// Loads `path`, or starts empty if it doesn't exist yet. The file
    /// must be a regular file closed to group and other.
    pub fn open(path: &Path) -> Result<Self, RegistryError> {
        let shown = path.display().to_string();
        let state = match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => State {
                format: FORMAT,
                ..State::default()
            },
            Err(e) => return Err(RegistryError::Io(shown, e)),
            Ok(meta) => {
                use std::os::unix::fs::PermissionsExt;
                if !meta.is_file() {
                    return Err(RegistryError::NotFile(shown));
                }
                if meta.permissions().mode() & 0o077 != 0 {
                    return Err(RegistryError::Perms(shown));
                }
                if meta.len() > MAX_FILE_BYTES {
                    return Err(RegistryError::TooBig(shown));
                }
                let text = std::fs::read(path).map_err(|e| RegistryError::Io(shown.clone(), e))?;
                let st: State = serde_json::from_slice(&text)
                    .map_err(|e| RegistryError::Corrupt(shown.clone(), e.to_string()))?;
                validate(&st).map_err(|why| RegistryError::Corrupt(shown.clone(), why))?;
                st
            }
        };
        Ok(Self {
            path: Some(path.to_path_buf()),
            state: Mutex::new(state),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes `st` atomically. Called with the lock held, so writes are
    /// serialized and the file always matches memory after a success.
    fn save(&self, st: &State) -> Result<(), RegistryError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        use std::os::unix::fs::OpenOptionsExt;
        let shown = path.display().to_string();
        let io = |e| RegistryError::Io(shown.clone(), e);
        let json = serde_json::to_vec_pretty(st)
            .map_err(|e| RegistryError::Corrupt(shown.clone(), e.to_string()))?;
        let tmp = path.with_extension("tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(io)?;
        f.write_all(&json).map_err(io)?;
        f.sync_all().map_err(io)?;
        drop(f);
        std::fs::rename(&tmp, path).map_err(io)?;
        if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(io)?;
        }
        Ok(())
    }

    /// Applies `f` to a copy of the state and commits it only if saving
    /// succeeds, so a failed write never leaves memory ahead of disk.
    /// Expired tokens are pruned first, so `f` sees only live ones.
    fn mutate<T, E: From<RegistryError>>(
        &self,
        f: impl FnOnce(&mut State) -> Result<T, E>,
    ) -> Result<T, E> {
        self.mutate_with(true, f)
    }

    fn mutate_with<T, E: From<RegistryError>>(
        &self,
        prune_first: bool,
        f: impl FnOnce(&mut State) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut st = self.lock();
        let mut next = State {
            format: FORMAT,
            ..(*st).clone()
        };
        let now = now_ms();
        if prune_first {
            next.tokens.retain(|t| t.expires_unix_ms > now);
        }
        let out = f(&mut next)?;
        next.tokens.retain(|t| t.expires_unix_ms > now);
        self.save(&next)?;
        *st = next;
        Ok(out)
    }

    /// The record that knows `pin`: as its key, its next key, or a key it
    /// retired.
    fn find<'a>(st: &'a State, pin: &Pin) -> Option<&'a AgentRecord> {
        let text = pin.to_string();
        st.agents.iter().find(|a| {
            a.pin == text || a.next_pin.as_deref() == Some(&text) || a.retired_pins.contains(&text)
        })
    }

    /// Whether `pin` may hold a session: the key, or the next key, of an
    /// active agent. Retired keys never.
    fn usable(a: &AgentRecord, pin: &Pin) -> bool {
        let text = pin.to_string();
        a.state == AgentState::Active && (a.pin == text || a.next_pin.as_deref() == Some(&text))
    }

    /// Whether `pin` belongs to an active agent (as its key or next key).
    pub fn is_active(&self, pin: &Pin) -> bool {
        Self::find(&self.lock(), pin).is_some_and(|a| Self::usable(a, pin))
    }

    /// Whether any token is outstanding (the enrollment window is open).
    pub fn enrolling(&self) -> bool {
        let now = now_ms();
        self.lock().tokens.iter().any(|t| t.expires_unix_ms > now)
    }

    /// The TLS-level gate: active agents always, unknown keys only while
    /// the enrollment window is open. Revoked and pending keys never get
    /// a session, and that is decided after the handshake by ALPN.
    pub fn admits(&self, pin: &Pin) -> bool {
        let st = self.lock();
        match Self::find(&st, pin) {
            Some(a) => Self::usable(a, pin),
            None => {
                let now = now_ms();
                st.tokens.iter().any(|t| t.expires_unix_ms > now)
            }
        }
    }

    fn name_taken(st: &State, name: &str) -> bool {
        st.agents
            .iter()
            .any(|a| a.state != AgentState::Revoked && a.name == name)
            || st.tokens.iter().any(|t| t.name == name)
    }

    /// Issues a one-time token for a new agent called `name`.
    pub fn issue(
        &self,
        name: &str,
        expected_host: &str,
        ttl: Duration,
    ) -> Result<Issued, RegistryError> {
        if !valid_name(name) {
            return Err(RegistryError::Name);
        }
        if !valid_host(expected_host) {
            return Err(RegistryError::Host);
        }
        if ttl < Duration::from_secs(1) || ttl > MAX_TOKEN_TTL {
            return Err(RegistryError::Ttl);
        }
        let id = enroll::generate_token_id()?;
        let secret = enroll::generate_secret()?;
        let now = now_ms();
        let expires = now.saturating_add(i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX));
        self.mutate(|st| {
            if st.tokens.len() >= MAX_TOKENS {
                return Err(RegistryError::TooManyTokens);
            }
            if Self::name_taken(st, name) {
                return Err(RegistryError::NameTaken(name.to_string()));
            }
            st.tokens.push(TokenRecord {
                id: id.clone(),
                secret_sha256: BASE64_NOPAD.encode(&enroll::hash_secret(secret.as_slice())),
                name: name.to_string(),
                expected_host: expected_host.to_string(),
                issued_unix_ms: now,
                expires_unix_ms: expires,
            });
            Ok(())
        })?;
        Ok(Issued {
            id,
            secret,
            expires_unix_ms: expires,
        })
    }

    /// Burns an outstanding token; reports whether there was one.
    pub fn cancel(&self, token_id: &str) -> Result<bool, RegistryError> {
        self.mutate(|st| {
            let before = st.tokens.len();
            st.tokens.retain(|t| t.id != token_id);
            Ok(before != st.tokens.len())
        })
    }

    /// Checks an enrollment attempt. The token is burned (and that is
    /// persisted) **before** any other check, so every attempt uses it up.
    pub fn redeem(&self, r: &Redeem<'_>) -> Result<AgentRecord, Refusal> {
        // Burn first, in its own committed step. Expired tokens are looked
        // up too (then pruned), so an expired token reports "expired".
        let token = self
            .mutate_with(false, |st| {
                let i = st.tokens.iter().position(|t| t.id == r.token_id);
                Ok::<_, RegistryError>(i.map(|i| st.tokens.remove(i)))
            })
            .map_err(|e| {
                tracing::error!(error = %e, "could not burn enrollment token");
                Refusal::Persist
            })?;
        let Some(token) = token else {
            return Err(Refusal::InvalidToken);
        };
        if token.expires_unix_ms <= now_ms() {
            return Err(Refusal::Expired);
        }
        let want = BASE64_NOPAD
            .decode(token.secret_sha256.as_bytes())
            .map_err(|_| Refusal::InvalidToken)?;
        let got = enroll::hash_secret(r.secret);
        if r.secret.len() != 32
            || aws_lc_rs::constant_time::verify_slices_are_equal(&want, &got).is_err()
        {
            return Err(Refusal::InvalidToken);
        }
        let reported = sanitize(r.reported_host);
        if !token.expected_host.is_empty() && !token.expected_host.eq_ignore_ascii_case(&reported) {
            return Err(Refusal::HostMismatch {
                expected: token.expected_host,
                reported,
            });
        }
        let rec = AgentRecord {
            agent_id: r.pin.agent_id(),
            pin: r.pin.to_string(),
            name: token.name.clone(),
            state: AgentState::Pending,
            expected_host: token.expected_host.clone(),
            reported_host: reported,
            enrolled_from: r.remote.to_string(),
            created_unix_ms: now_ms(),
            approved_unix_ms: 0,
            revoked_unix_ms: 0,
            next_pin: None,
            rotated_unix_ms: 0,
            retired_pins: Vec::new(),
        };
        let res: Result<Result<(), Refusal>, RegistryError> = self.mutate(|st| {
            if let Some(a) = Self::find(st, r.pin) {
                return Ok(Err(Refusal::KeyKnown(a.state)));
            }
            if Self::name_taken(st, &token.name) {
                return Ok(Err(Refusal::NameTaken(token.name.clone())));
            }
            if st.agents.len() >= MAX_AGENTS {
                return Ok(Err(Refusal::TooManyAgents));
            }
            st.agents.push(rec.clone());
            Ok(Ok(()))
        });
        match res {
            Ok(Ok(())) => Ok(rec),
            Ok(Err(refusal)) => Err(refusal),
            Err(e) => {
                tracing::error!(error = %e, "could not save enrollment");
                Err(Refusal::Persist)
            }
        }
    }

    /// Activates a pending agent. `pin` must be the fingerprint the admin
    /// compared on the target.
    pub fn approve(&self, agent_id: &str, pin: &Pin) -> Result<AgentRecord, RegistryError> {
        self.mutate(|st| {
            let a = st
                .agents
                .iter_mut()
                .find(|a| a.agent_id == agent_id)
                .ok_or_else(|| RegistryError::UnknownAgent(agent_id.to_string()))?;
            if a.state != AgentState::Pending {
                return Err(RegistryError::NotPending(agent_id.to_string(), a.state));
            }
            let stored = Pin::parse(&a.pin)
                .map_err(|e| RegistryError::Corrupt(a.agent_id.clone(), e.to_string()))?;
            if !stored.ct_eq(pin) {
                return Err(RegistryError::WrongPin(agent_id.to_string()));
            }
            a.state = AgentState::Active;
            a.approved_unix_ms = now_ms();
            Ok(a.clone())
        })
    }

    /// Revokes a pending or active agent.
    pub fn revoke(&self, agent_id: &str) -> Result<AgentRecord, RegistryError> {
        self.mutate(|st| {
            let a = st
                .agents
                .iter_mut()
                .find(|a| a.agent_id == agent_id)
                .ok_or_else(|| RegistryError::UnknownAgent(agent_id.to_string()))?;
            if a.state == AgentState::Revoked {
                return Err(RegistryError::AlreadyRevoked(agent_id.to_string()));
            }
            a.state = AgentState::Revoked;
            a.revoked_unix_ms = now_ms();
            a.next_pin = None;
            Ok(a.clone())
        })
    }

    /// P4: records `next` as the key active agent `agent_id` is rotating
    /// to. Both keys are admitted until the agent connects with `next`.
    pub fn begin_rotation(&self, agent_id: &str, next: &Pin) -> Result<AgentRecord, RegistryError> {
        self.mutate(|st| {
            if Self::find(st, next).is_some() {
                return Err(RegistryError::KeyInUse);
            }
            let a = st
                .agents
                .iter_mut()
                .find(|a| a.agent_id == agent_id)
                .ok_or_else(|| RegistryError::UnknownAgent(agent_id.to_string()))?;
            if a.state != AgentState::Active {
                return Err(RegistryError::NotActive(agent_id.to_string(), a.state));
            }
            a.next_pin = Some(next.to_string());
            Ok(a.clone())
        })
    }

    /// The rotation `pin`'s agent still has to finish: `(agent_id, next)`
    /// when `pin` is the current key of an active agent with a next key.
    pub fn pending_rotation(&self, pin: &Pin) -> Option<(String, Pin)> {
        let st = self.lock();
        let a = Self::find(&st, pin)?;
        let next = Pin::parse(a.next_pin.as_deref()?).ok()?;
        (a.pin == pin.to_string() && a.state == AgentState::Active)
            .then(|| (a.agent_id.clone(), next))
    }

    /// Called when an agent connects with `pin`: if it is an active agent's
    /// next key, the rotation completes. The record takes the new key and
    /// its ID; the old key is retired (refused from now on).
    pub fn complete_rotation(&self, pin: &Pin) -> Result<Option<AgentRecord>, RegistryError> {
        let text = pin.to_string();
        let is_next =
            |a: &AgentRecord| a.state == AgentState::Active && a.next_pin.as_deref() == Some(&text);
        if !self.lock().agents.iter().any(is_next) {
            return Ok(None);
        }
        self.mutate(|st| {
            let Some(a) = st.agents.iter_mut().find(|a| is_next(a)) else {
                return Ok(None);
            };
            let old = std::mem::replace(&mut a.pin, text.clone());
            a.retired_pins.push(old);
            let excess = a.retired_pins.len().saturating_sub(MAX_RETIRED_PINS);
            a.retired_pins.drain(..excess);
            a.agent_id = pin.agent_id();
            a.next_pin = None;
            a.rotated_unix_ms = now_ms();
            Ok(Some(a.clone()))
        })
    }

    /// Drops a pending rotation (the agent lost its next key). Reports
    /// whether one was pending.
    pub fn abort_rotation(&self, agent_id: &str) -> Result<bool, RegistryError> {
        self.mutate(|st| {
            Ok(st
                .agents
                .iter_mut()
                .find(|a| a.agent_id == agent_id)
                .and_then(|a| a.next_pin.take())
                .is_some())
        })
    }

    /// P5: fbhub's key rotation state.
    pub fn hub_keys(&self) -> HubKeys {
        self.lock().hub.clone()
    }

    /// P5: starts (or keeps) a hub key rotation to `next`.
    pub fn hub_rotation_begin(&self, next: &Pin) -> Result<(), RegistryError> {
        self.mutate(|st| {
            let text = next.to_string();
            if st.hub.next_pin.as_deref() != Some(&text) {
                // An abandoned next key's authorization goes with it.
                let old = st.hub.next_pin.take();
                st.hub
                    .authorizations
                    .retain(|x| Some(&x.pin) != old.as_ref());
                st.hub.next_pin = Some(text);
                st.hub.acked.clear();
            }
            Ok(())
        })
    }

    /// B5: records the authorization of the next key (it must be the one
    /// in progress; the caller verified it).
    pub fn hub_rotation_authorize(
        &self,
        next: &Pin,
        a: &fbagent_core::hubkey::Authorization,
    ) -> Result<(), RegistryError> {
        self.mutate(|st| {
            let text = next.to_string();
            if st.hub.next_pin.as_deref() != Some(&text) {
                return Err(RegistryError::Conflict(
                    "that is not the hub key being rotated to".into(),
                ));
            }
            st.hub.authorizations.retain(|x| x.pin != text);
            st.hub.authorizations.push(StoredAuthorization {
                pin: text,
                authorizer: BASE64_NOPAD.encode(&a.authorizer),
                signature: BASE64_NOPAD.encode(&a.signature),
            });
            Ok(())
        })
    }

    /// B5: the stored authorization of hub key `pin`, if any.
    pub fn hub_authorization(&self, pin: &Pin) -> Option<fbagent_core::hubkey::Authorization> {
        let text = pin.to_string();
        let st = self.lock();
        let x = st.hub.authorizations.iter().find(|x| x.pin == text)?;
        Some(fbagent_core::hubkey::Authorization {
            authorizer: BASE64_NOPAD.decode(x.authorizer.as_bytes()).ok()?,
            signature: BASE64_NOPAD.decode(x.signature.as_bytes()).ok()?,
        })
    }

    /// P5: `agent_id` recorded the next hub key.
    pub fn hub_rotation_ack(&self, agent_id: &str) -> Result<(), RegistryError> {
        self.mutate(|st| {
            if st.hub.next_pin.is_some() && !st.hub.acked.iter().any(|a| a == agent_id) {
                st.hub.acked.push(agent_id.to_string());
            }
            Ok(())
        })
    }

    /// P5: active agents that haven't recorded the next hub key.
    pub fn hub_rotation_unacked(&self) -> Vec<AgentRecord> {
        let st = self.lock();
        st.agents
            .iter()
            .filter(|a| a.state == AgentState::Active && !st.hub.acked.contains(&a.agent_id))
            .cloned()
            .collect()
    }

    /// P5: the rotation is done: `old` retired, and every active agent not
    /// in `told` must still be told the new key is exclusive.
    pub fn hub_rotation_finish(
        &self,
        old: Option<&Pin>,
        told: &[String],
    ) -> Result<(), RegistryError> {
        self.mutate(|st| {
            // The next key is now the current one: keep only its
            // authorization (agents told late need it).
            let current = st.hub.next_pin.take();
            st.hub
                .authorizations
                .retain(|x| Some(&x.pin) == current.as_ref());
            st.hub.acked.clear();
            st.hub.retired.extend(old.map(ToString::to_string));
            let excess = st.hub.retired.len().saturating_sub(MAX_RETIRED_PINS);
            st.hub.retired.drain(..excess);
            st.hub.exclusive_due = st
                .agents
                .iter()
                .filter(|a| a.state == AgentState::Active && !told.contains(&a.agent_id))
                .map(|a| a.agent_id.clone())
                .collect();
            Ok(())
        })
    }

    /// P5: `agent_id` was told the current hub key is exclusive.
    pub fn hub_exclusive_done(&self, agent_id: &str) -> Result<(), RegistryError> {
        self.mutate(|st| {
            st.hub.exclusive_due.retain(|a| a != agent_id);
            Ok(())
        })
    }

    /// P5: drops a rotation whose next key is gone.
    pub fn hub_rotation_abort(&self) -> Result<(), RegistryError> {
        self.mutate(|st| {
            let old = st.hub.next_pin.take();
            st.hub
                .authorizations
                .retain(|x| Some(&x.pin) != old.as_ref());
            st.hub.acked.clear();
            Ok(())
        })
    }

    /// Every agent record, sorted by name then ID.
    pub fn agents(&self) -> Vec<AgentRecord> {
        let mut v = self.lock().agents.clone();
        v.sort_by(|a, b| (&a.name, &a.agent_id).cmp(&(&b.name, &b.agent_id)));
        v
    }

    /// The outstanding tokens, soonest expiry first.
    pub fn tokens(&self) -> Vec<TokenInfo> {
        let now = now_ms();
        let mut v: Vec<TokenInfo> = self
            .lock()
            .tokens
            .iter()
            .filter(|t| t.expires_unix_ms > now)
            .map(|t| TokenInfo {
                id: t.id.clone(),
                name: t.name.clone(),
                expected_host: t.expected_host.clone(),
                issued_unix_ms: t.issued_unix_ms,
                expires_unix_ms: t.expires_unix_ms,
            })
            .collect();
        v.sort_by_key(|t| t.expires_unix_ms);
        v
    }
}

/// Load-time consistency: a corrupt or hand-edited store must not be able
/// to smuggle in a malformed pin or a mismatched ID.
/// One record: its pin matches its ID, and none of its keys (current,
/// next, retired) appears twice in the registry.
fn validate_agent(
    a: &AgentRecord,
    pins: &mut std::collections::HashSet<String>,
) -> Result<(), String> {
    let pin = Pin::parse(&a.pin).map_err(|_| format!("agent {}: bad pin", a.agent_id))?;
    if pin.agent_id() != a.agent_id {
        return Err(format!("agent {}: id does not match its pin", a.agent_id));
    }
    if !pins.insert(a.pin.clone()) {
        return Err(format!("agent {}: listed twice", a.agent_id));
    }
    for extra in a.next_pin.iter().chain(&a.retired_pins) {
        Pin::parse(extra).map_err(|_| format!("agent {}: bad rotation pin", a.agent_id))?;
        if !pins.insert(extra.clone()) {
            return Err(format!("agent {}: a key is listed twice", a.agent_id));
        }
    }
    if a.retired_pins.len() > MAX_RETIRED_PINS {
        return Err(format!("agent {}: too many retired keys", a.agent_id));
    }
    Ok(())
}

fn validate(st: &State) -> Result<(), String> {
    if st.format != FORMAT {
        return Err(format!("unsupported format {}", st.format));
    }
    let mut pins = std::collections::HashSet::new();
    for a in &st.agents {
        validate_agent(a, &mut pins)?;
    }
    for t in &st.tokens {
        let ok = enroll::valid_token_id(&t.id)
            && BASE64_NOPAD
                .decode(t.secret_sha256.as_bytes())
                .is_ok_and(|h| h.len() == 32);
        if !ok {
            return Err(format!("token {:?}: malformed", t.id));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fbagent_core::identity::NodeKey;
    use std::os::unix::fs::PermissionsExt;

    const TTL: Duration = MAX_TOKEN_TTL;

    fn remote() -> SocketAddr {
        "10.8.0.7:40000".parse().unwrap()
    }

    fn redeem<'a>(i: &'a Issued, pin: &'a Pin, host: &'a str) -> Redeem<'a> {
        Redeem {
            token_id: &i.id,
            secret: i.secret.as_slice(),
            pin,
            reported_host: host,
            remote: remote(),
        }
    }

    #[test]
    fn enroll_approve_revoke() {
        let r = Registry::memory();
        let k = NodeKey::generate().unwrap().pin();
        assert!(!r.admits(&k), "window closed: unknown keys refused");
        let t = r.issue("web-1", "Web-1.example", TTL).unwrap();
        assert!(r.enrolling() && r.admits(&k), "window open");
        assert_eq!(r.tokens().len(), 1);

        let rec = r.redeem(&redeem(&t, &k, "web-1.EXAMPLE")).unwrap();
        assert_eq!(rec.state, AgentState::Pending);
        assert_eq!(rec.agent_id, k.agent_id());
        assert_eq!(rec.enrolled_from, "10.8.0.7:40000");
        assert!(!r.enrolling(), "token burned");
        assert!(!r.is_active(&k) && !r.admits(&k), "pending is not admitted");

        let other = NodeKey::generate().unwrap().pin();
        assert!(matches!(
            r.approve(&rec.agent_id, &other),
            Err(RegistryError::WrongPin(_))
        ));
        let rec = r.approve(&rec.agent_id, &k).unwrap();
        assert_eq!(rec.state, AgentState::Active);
        assert!(rec.approved_unix_ms > 0);
        assert!(r.is_active(&k) && r.admits(&k));
        assert!(matches!(
            r.approve(&rec.agent_id, &k),
            Err(RegistryError::NotPending(_, AgentState::Active))
        ));

        let rec = r.revoke(&rec.agent_id).unwrap();
        assert_eq!(rec.state, AgentState::Revoked);
        assert!(!r.is_active(&k) && !r.admits(&k));
        assert!(matches!(
            r.revoke(&rec.agent_id),
            Err(RegistryError::AlreadyRevoked(_))
        ));
        assert!(matches!(
            r.revoke("nobody"),
            Err(RegistryError::UnknownAgent(_))
        ));
        // A revoked key stays known: it can't enroll again.
        let t2 = r.issue("web-1", "", TTL).unwrap();
        assert_eq!(
            r.redeem(&redeem(&t2, &k, "x")).unwrap_err(),
            Refusal::KeyKnown(AgentState::Revoked)
        );
    }

    #[test]
    fn tokens_are_single_use_and_burned_on_failure() {
        let r = Registry::memory();
        let k = NodeKey::generate().unwrap().pin();
        let t = r.issue("a", "", TTL).unwrap();
        r.redeem(&redeem(&t, &k, "h")).unwrap();
        let k2 = NodeKey::generate().unwrap().pin();
        assert_eq!(
            r.redeem(&redeem(&t, &k2, "h")).unwrap_err(),
            Refusal::InvalidToken,
            "reused"
        );

        // Wrong secret: refused, and the token is gone afterwards.
        let t = r.issue("b", "", TTL).unwrap();
        let mut bad = *t.secret;
        bad[0] ^= 1;
        let attempt = Redeem {
            secret: &bad,
            ..redeem(&t, &k2, "h")
        };
        assert_eq!(r.redeem(&attempt).unwrap_err(), Refusal::InvalidToken);
        assert_eq!(
            r.redeem(&redeem(&t, &k2, "h")).unwrap_err(),
            Refusal::InvalidToken,
            "burned by the failed attempt"
        );
        let short = Redeem {
            secret: &[1, 2, 3],
            ..redeem(&t, &k2, "h")
        };
        assert_eq!(r.redeem(&short).unwrap_err(), Refusal::InvalidToken);

        // Wrong host: refused and burned too.
        let t = r.issue("c", "db-1", TTL).unwrap();
        assert!(matches!(
            r.redeem(&redeem(&t, &k2, "web-1")).unwrap_err(),
            Refusal::HostMismatch { .. }
        ));
        assert!(r.tokens().is_empty());
        // The pin was never recorded by the failed attempts.
        assert_eq!(r.agents().len(), 1);
    }

    #[test]
    fn expired_tokens_are_refused_and_close_the_window() {
        let r = Registry::memory();
        let k = NodeKey::generate().unwrap().pin();
        let t = r.issue("a", "", TTL).unwrap();
        r.lock().tokens[0].expires_unix_ms = now_ms() - 1;
        assert!(!r.enrolling() && !r.admits(&k));
        assert!(r.tokens().is_empty());
        assert_eq!(
            r.redeem(&redeem(&t, &k, "h")).unwrap_err(),
            Refusal::Expired
        );
        assert!(r.lock().tokens.is_empty(), "expired token pruned");
        assert!(r.agents().is_empty());
    }

    #[test]
    fn issue_validates() {
        let r = Registry::memory();
        assert!(matches!(r.issue("", "", TTL), Err(RegistryError::Name)));
        assert!(matches!(r.issue("a b", "", TTL), Err(RegistryError::Name)));
        assert!(matches!(
            r.issue(&"a".repeat(65), "", TTL),
            Err(RegistryError::Name)
        ));
        assert!(matches!(r.issue("a", "x/y", TTL), Err(RegistryError::Host)));
        assert!(matches!(
            r.issue("a", "", Duration::ZERO),
            Err(RegistryError::Ttl)
        ));
        assert!(matches!(
            r.issue("a", "", TTL + Duration::from_secs(1)),
            Err(RegistryError::Ttl)
        ));
        r.issue("a", "", TTL).unwrap();
        assert!(matches!(
            r.issue("a", "", TTL),
            Err(RegistryError::NameTaken(_))
        ));
        for i in 1..MAX_TOKENS {
            r.issue(&format!("n{i}"), "", TTL).unwrap();
        }
        assert!(matches!(
            r.issue("last", "", TTL),
            Err(RegistryError::TooManyTokens)
        ));
        assert!(r.cancel(&r.tokens()[0].id).unwrap());
        assert!(!r.cancel("aaaaaaaaaaaaaaaa").unwrap());
        r.issue("last", "", TTL).unwrap();
    }

    #[test]
    fn sanitizes_reported_host() {
        assert_eq!(sanitize("a\nb\u{1b}[31m"), "a?b?[31m");
        assert_eq!(sanitize(&"x".repeat(300)).len(), MAX_HOST_LEN);
    }

    #[test]
    fn rotation_persists_and_old_files_still_load() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        let reg = Registry::open(&path).unwrap();
        let (old, next) = (
            NodeKey::generate().unwrap().pin(),
            NodeKey::generate().unwrap().pin(),
        );
        let i = reg.issue("a", "", TTL).unwrap();
        reg.redeem(&redeem(&i, &old, "h")).unwrap();
        reg.approve(&old.agent_id(), &old).unwrap();
        reg.begin_rotation(&old.agent_id(), &next).unwrap();
        let again = Registry::open(&path).unwrap();
        assert_eq!(
            again.pending_rotation(&old).map(|(_, p)| p),
            Some(next.clone())
        );
        assert!(
            again.is_active(&next) && again.is_active(&old),
            "both admitted while pending"
        );
        let done = again.complete_rotation(&next).unwrap().unwrap();
        assert_eq!(done.agent_id, next.agent_id());
        let third = Registry::open(&path).unwrap();
        assert!(third.is_active(&next) && !third.is_active(&old) && !third.admits(&old));
        assert!(third.pending_rotation(&next).is_none());
        // A P1-era record (no rotation fields) still loads.
        let text = std::fs::read_to_string(&path).unwrap();
        let mut v: serde_json::Value = serde_json::from_str(&text).unwrap();
        for a in v["agents"].as_array_mut().unwrap() {
            let o = a.as_object_mut().unwrap();
            o.remove("rotated_unix_ms");
            o.remove("retired_pins");
        }
        std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(Registry::open(&path).unwrap().is_active(&next));
        // Corrupt rotation data is refused on load.
        v["agents"][0]["next_pin"] = serde_json::Value::String("sha256:nope".into());
        std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(matches!(
            Registry::open(&path),
            Err(RegistryError::Corrupt(..))
        ));
    }

    #[test]
    fn persists_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("state.json");
        let k = NodeKey::generate().unwrap().pin();
        {
            let r = Registry::open(&p).unwrap();
            let t = r.issue("a", "", TTL).unwrap();
            let rec = r.redeem(&redeem(&t, &k, "h")).unwrap();
            r.approve(&rec.agent_id, &k).unwrap();
            r.issue("b", "", TTL).unwrap();
        }
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("secret\""), "no secrets on disk");
        let r = Registry::open(&p).unwrap();
        assert!(r.is_active(&k));
        assert_eq!(r.tokens().len(), 1);
        assert_eq!(r.agents()[0].name, "a");
        assert!(!dir.path().join("state.tmp").exists());
    }

    #[test]
    fn open_refuses_unsafe_or_corrupt_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("state.json");
        assert!(
            Registry::open(&p).unwrap().agents().is_empty(),
            "missing is empty"
        );

        let write = |text: &str, mode: u32| {
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        write(r#"{"format":1,"agents":[],"tokens":[]}"#, 0o640);
        assert!(matches!(Registry::open(&p), Err(RegistryError::Perms(_))));
        write("not json", 0o600);
        assert!(matches!(
            Registry::open(&p),
            Err(RegistryError::Corrupt(..))
        ));
        write(r#"{"format":2,"agents":[],"tokens":[]}"#, 0o600);
        assert!(matches!(
            Registry::open(&p),
            Err(RegistryError::Corrupt(..))
        ));
        write(r#"{"format":1,"agents":[],"tokens":[],"extra":1}"#, 0o600);
        assert!(matches!(
            Registry::open(&p),
            Err(RegistryError::Corrupt(..))
        ));

        // A hand-edited record whose ID doesn't match its pin.
        let pin = NodeKey::generate().unwrap().pin();
        let rec = format!(
            r#"{{"agent_id":"forged","pin":"{pin}","name":"a","state":"active","expected_host":"","reported_host":"","enrolled_from":"","created_unix_ms":0,"approved_unix_ms":0,"revoked_unix_ms":0}}"#
        );
        write(
            &format!(r#"{{"format":1,"agents":[{rec}],"tokens":[]}}"#),
            0o600,
        );
        assert!(matches!(
            Registry::open(&p),
            Err(RegistryError::Corrupt(..))
        ));
        let twice = rec.replace("forged", &pin.agent_id());
        write(
            &format!(r#"{{"format":1,"agents":[{twice},{twice}],"tokens":[]}}"#),
            0o600,
        );
        assert!(matches!(
            Registry::open(&p),
            Err(RegistryError::Corrupt(..))
        ));
        write(
            r#"{"format":1,"agents":[],"tokens":[{"id":"x","secret_sha256":"","name":"a","expected_host":"","issued_unix_ms":0,"expires_unix_ms":0}]}"#,
            0o600,
        );
        assert!(matches!(
            Registry::open(&p),
            Err(RegistryError::Corrupt(..))
        ));

        assert!(matches!(
            Registry::open(dir.path()),
            Err(RegistryError::NotFile(_))
        ));
    }

    #[test]
    fn failed_save_leaves_memory_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("gone");
        std::fs::create_dir(&sub).unwrap();
        let r = Registry::open(&sub.join("state.json")).unwrap();
        std::fs::remove_dir(&sub).unwrap();
        assert!(matches!(r.issue("a", "", TTL), Err(RegistryError::Io(..))));
        assert!(r.tokens().is_empty(), "memory must not run ahead of disk");
    }
}
