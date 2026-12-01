//! The agent listener: authenticate agents by pinned key and keep one live
//! [`Session`] per agent, whose gRPC client the hub uses to call into it.
//!
//! Order of checks for every inbound connection:
//!   1. source address in `allow` (the WireGuard/VPN subnet), before any
//!      TLS byte is read;
//!   2. a free handshake slot (bounded, so floods can't pile up);
//!   3. TLS 1.3 with a mandatory client certificate, and proof of
//!      possession of its key (fbagent-core `tls`). The key must be active,
//!      or unknown while a token is outstanding ([`Registry::admits`]);
//!      with no token outstanding, strangers fail right here, as in P0;
//!   4. ALPN and exactly one peer certificate. `fbagent/1` needs an
//!      **active** key (re-checked now: it may have changed during the
//!      handshake). `fbagent-enroll/1` needs an **unknown** key and yields
//!      no session: the hub asks for the token, records the agent as
//!      pending (or refuses), tells the agent, and closes;
//!   5. `Hello`: protocol version, and the self-reported agent ID must equal
//!      the ID derived from the TLS key. Self-reported facts are never trusted.
//!
//! The hub never serves RPCs to agents: it is the HTTP/2 *client* on the
//! connection the agent dialled, and HTTP/2 lets only clients open streams.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fbagent_core::enroll::EnrollToken;
use fbagent_core::identity::{IdentityError, NodeKey, Pin};
use fbagent_core::limits::{HANDSHAKE_TIMEOUT, MAX_MSG_BYTES, PROTOCOL_VERSION};
use fbagent_core::tls::{self, ALPN, Authorizer, ENROLL_ALPN};
use ipnet::IpNet;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tonic::codegen::http::Uri;

use crate::h2::{self, H2Channel};
use crate::pb::agent::agent_client::AgentClient;
use crate::pb::agent::{
    EnrollRequest, EnrollResultRequest, HeartbeatRequest, HelloRequest, HelloResponse,
    RevokeRequest, RotateCommitRequest, RotateRequest, TrustHubKeyRequest,
};
use crate::registry::{AgentRecord, Redeem, Registry, RegistryError};

/// Default bound on concurrent in-flight handshakes.
pub const DEFAULT_MAX_HANDSHAKES: usize = 32;
/// Bound on the agent's Hello answer.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Heartbeat interval bounds (the agent clamps to the same range).
pub const MIN_HEARTBEAT: Duration = Duration::from_secs(1);
pub const MAX_HEARTBEAT: Duration = Duration::from_secs(60);
/// A session whose heartbeat is silent for this many intervals is closed.
pub const HEARTBEAT_MISSES: u32 = 3;
/// Bound on each enrollment RPC and on telling an agent it was revoked.
pub const RPC_TIMEOUT: Duration = Duration::from_secs(10);

/// Configures a [`Hub`].
pub struct HubConfig {
    /// The hub's own identity. Agents pin its SPKI.
    pub key: NodeKey,
    /// Enrollment state: which keys are active, which tokens outstanding.
    pub registry: Arc<Registry>,
    /// Source prefixes that may connect (the WireGuard/VPN subnet). Empty,
    /// or a /0 prefix, is refused: there is no allow-all.
    pub allow: Vec<IpNet>,
    /// Bound on concurrent handshakes; 0 means [`DEFAULT_MAX_HANDSHAKES`].
    pub max_handshakes: usize,
    /// Handshakes one source IP may start per minute; 0 means unlimited
    /// (tests). `hub.toml` defaults to 10.
    pub per_ip_per_min: u32,
    /// Heartbeat interval each session is watched at; `None` disables the
    /// watch (HTTP/2 keepalive still detects dead links).
    pub heartbeat: Option<Duration>,
    /// Where `key` is stored. With it, a hub key rotation (P5) persists the
    /// next key beside it (`<key>.next`) and survives restarts.
    pub key_path: Option<std::path::PathBuf>,
    /// B5: offline keys whose signature authorizes a new hub key; sent to
    /// agents at enrollment. None: hub key rotation can't be authorized.
    pub rotation_keys: Vec<Pin>,
}

/// Where a pending next hub key is kept.
pub fn next_hub_key_path(key: &std::path::Path) -> std::path::PathBuf {
    let mut s = key.as_os_str().to_owned();
    s.push(".next");
    s.into()
}

fn acceptor_for(registry: &Arc<Registry>, key: &NodeKey) -> Result<TlsAcceptor, HubError> {
    let (cert, der) = key.tls_identity()?;
    let gate = registry.clone();
    let authorize: Authorizer = Arc::new(move |p: &Pin| gate.admits(p));
    Ok(TlsAcceptor::from(Arc::new(tls::server_config(
        cert, der, authorize,
    )?)))
}

/// P5: picks up a hub key rotation across a restart. The next key on disk
/// resumes it; a finish interrupted after the key file was replaced is
/// completed; a rotation whose next key is gone is abandoned.
fn recover_hub_rotation(cfg: &HubConfig) -> Result<Option<NodeKey>, HubError> {
    let (Some(kp), Some(next_pin)) = (&cfg.key_path, cfg.registry.hub_keys().next_pin) else {
        return Ok(None);
    };
    if next_pin == cfg.key.pin().to_string() {
        tracing::warn!("completing a hub key rotation interrupted after the key was replaced");
        cfg.registry.hub_rotation_finish(None, &[])?;
        return Ok(None);
    }
    match NodeKey::load_file(&next_hub_key_path(kp)) {
        Ok(k) if k.pin().to_string() == next_pin => Ok(Some(k)),
        _ => {
            tracing::warn!("hub key rotation abandoned: its next key is missing");
            cfg.registry.hub_rotation_abort()?;
            Ok(None)
        }
    }
}

/// Why the hub refused to start, or refused one agent connection.
#[derive(Debug, thiserror::Error)]
pub enum HubError {
    #[error("allow must list at least one source prefix")]
    NoAllow,
    #[error("allow prefix {0} admits every address; list the VPN subnet instead")]
    AllowAll(IpNet),
    #[error("hub is closed")]
    Closed,
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error(transparent)]
    Identity(#[from] IdentityError),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("{0} timed out")]
    Timeout(&'static str),
    #[error("agent did not negotiate a known ALPN")]
    Alpn,
    #[error("agent must present exactly one certificate")]
    PeerCert,
    #[error("agent {0} is not active (unknown, pending approval or revoked)")]
    NotEnrolled(Pin),
    #[error("enrollment by {0}: {1}")]
    Enroll(String, String),
    #[error("the agent listener is not serving yet")]
    NotServing,
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error("http/2: {0}")]
    Http(#[from] hyper::Error),
    #[error("hello: {0}")]
    Hello(#[from] tonic::Status),
    #[error("agent speaks protocol {0}")]
    Protocol(u32),
    #[error("agent claims id {claimed:?} but its key is {actual:?}")]
    Spoofed { claimed: String, actual: String },
    #[error("agent {0} is not connected; key rotation needs a live session")]
    Offline(String),
    #[error("rotation: {0}")]
    Rotation(String),
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// One live, authenticated agent connection.
pub struct Session {
    /// Derived from the TLS key (and verified against Hello).
    pub agent_id: String,
    pub pin: Pin,
    pub remote: SocketAddr,
    /// What the agent reported; display only.
    pub hello: HelloResponse,
    pub connected_unix_ms: i64,
    client: AgentClient<H2Channel>,
    close: CancellationToken,
    gone: CancellationToken,
    last_heartbeat_ms: AtomicI64,
}

impl Session {
    /// A gRPC client for this agent. Calls fail once the session ends.
    pub fn client(&self) -> AgentClient<H2Channel> {
        self.client.clone()
    }

    /// Ends the session (drops the connection).
    pub fn close(&self) {
        self.close.cancel();
    }

    /// Resolves once the connection is gone, whoever ended it.
    pub async fn closed(&self) {
        self.gone.cancelled().await;
    }

    pub fn is_closed(&self) -> bool {
        self.gone.is_cancelled()
    }

    /// Unix ms of the last heartbeat, 0 before the first.
    pub fn last_heartbeat_unix_ms(&self) -> i64 {
        self.last_heartbeat_ms.load(Ordering::Relaxed)
    }
}

/// Accepts agent connections; create with [`Hub::new`].
pub struct Hub {
    /// The TLS acceptor and the pin of the key it serves (swapped when a
    /// hub key rotation finishes, P5).
    tls: std::sync::RwLock<(TlsAcceptor, Pin)>,
    /// P5: the key being rotated to, while a rotation is in progress.
    next: Mutex<Option<NodeKey>>,
    /// Where the hub key lives (`None` in tests: rotation stays in memory).
    key_path: Option<std::path::PathBuf>,
    registry: Arc<Registry>,
    allow: Vec<IpNet>,
    /// The address agents dial, recorded by `serve`; goes into tokens.
    advertise: Mutex<Option<SocketAddr>>,
    heartbeat: Option<Duration>,
    handshakes: Arc<Semaphore>,
    per_ip: RateLimit,
    live: Mutex<HashMap<String, Arc<Session>>>,
    shutdown: CancellationToken,
    /// B5: offline keys that may authorize a new hub key.
    rotation_keys: Vec<Pin>,
    /// Serializes hub key rotation begin/finish.
    rotating: tokio::sync::Mutex<()>,
}

impl Hub {
    /// Validates `cfg` and prepares the TLS identity.
    pub fn new(cfg: HubConfig) -> Result<Arc<Self>, HubError> {
        if cfg.allow.is_empty() {
            return Err(HubError::NoAllow);
        }
        if let Some(n) = cfg.allow.iter().find(|n| n.prefix_len() == 0) {
            return Err(HubError::AllowAll(*n));
        }
        let acceptor = acceptor_for(&cfg.registry, &cfg.key)?;
        let next = recover_hub_rotation(&cfg)?;
        let max = if cfg.max_handshakes == 0 {
            DEFAULT_MAX_HANDSHAKES
        } else {
            cfg.max_handshakes
        };
        Ok(Arc::new(Self {
            tls: std::sync::RwLock::new((acceptor, cfg.key.pin())),
            next: Mutex::new(next),
            key_path: cfg.key_path,
            registry: cfg.registry,
            allow: cfg.allow,
            advertise: Mutex::new(None),
            heartbeat: cfg.heartbeat.map(|d| d.clamp(MIN_HEARTBEAT, MAX_HEARTBEAT)),
            handshakes: Arc::new(Semaphore::new(max)),
            per_ip: RateLimit::new(cfg.per_ip_per_min),
            live: Mutex::new(HashMap::new()),
            shutdown: CancellationToken::new(),
            rotation_keys: cfg.rotation_keys,
            rotating: tokio::sync::Mutex::new(()),
        }))
    }

    /// The hub's own pin, which agents must be configured with.
    pub fn pin(&self) -> Pin {
        self.tls
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .1
            .clone()
    }

    fn acceptor(&self) -> TlsAcceptor {
        self.tls
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .clone()
    }

    /// The enrollment registry.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Accepts connections on `ln` until [`Hub::close`].
    pub async fn serve(self: &Arc<Self>, ln: TcpListener) -> Result<(), HubError> {
        if self.shutdown.is_cancelled() {
            return Err(HubError::Closed);
        }
        *self
            .advertise
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(ln.local_addr()?);
        loop {
            let (tcp, remote) = tokio::select! {
                () = self.shutdown.cancelled() => return Ok(()),
                r = ln.accept() => match r {
                    Ok(c) => c,
                    Err(e) => {
                        // EMFILE, ECONNABORTED…: transient; don't spin.
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            if !self.allowed(remote.ip()) {
                tracing::warn!(remote = %remote, "agent connection refused: source not allowed");
                continue; // dropping `tcp` closes it before any TLS byte
            }
            if !self.per_ip.admit(remote.ip(), std::time::Instant::now()) {
                tracing::warn!(remote = %remote, "agent connection refused: handshake rate limit");
                continue; // closed before any TLS byte
            }
            let Ok(permit) = self.handshakes.clone().try_acquire_owned() else {
                tracing::warn!(remote = %remote, "agent connection refused: too many handshakes");
                continue;
            };
            let hub = self.clone();
            tokio::spawn(async move {
                let res = hub.open(tcp, remote).await;
                drop(permit);
                match res {
                    Ok(Some(s)) => hub.register(s),
                    Ok(None) => {} // an enrollment; already logged
                    Err(e) => {
                        tracing::warn!(remote = %remote, error = %e, "agent session refused");
                    }
                }
            });
        }
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        self.allow.iter().any(|n| n.contains(&ip))
    }

    /// Turns an accepted TCP connection into a verified session, or runs
    /// an enrollment on it (`Ok(None)`).
    async fn open(
        &self,
        tcp: TcpStream,
        remote: SocketAddr,
    ) -> Result<Option<Arc<Session>>, HubError> {
        tcp.set_nodelay(true)?;
        let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.acceptor().accept(tcp))
            .await
            .map_err(|_| HubError::Timeout("tls handshake"))??;
        let conn = stream.get_ref().1;
        let enrolling = match conn.alpn_protocol() {
            Some(ALPN) => false,
            Some(ENROLL_ALPN) => true,
            _ => return Err(HubError::Alpn),
        };
        let pin = match conn.peer_certificates() {
            Some([cert]) => tls::peer_pin(cert)?,
            _ => return Err(HubError::PeerCert),
        };
        if !enrolling && !self.registry.is_active(&pin) {
            return Err(HubError::NotEnrolled(pin));
        }
        let id = pin.agent_id();

        let (chan, h2conn) = h2::handshake(stream).await?;
        let close = CancellationToken::new();
        let gone = CancellationToken::new();
        {
            let (close, gone) = (close.clone(), gone.clone());
            tokio::spawn(async move {
                tokio::select! {
                    // Dropping the connection future closes the socket.
                    () = close.cancelled() => {}
                    r = h2conn => if let Err(e) = r {
                        tracing::debug!(error = %e, "agent connection ended");
                    },
                }
                gone.cancel();
            });
        }
        let mut client = AgentClient::with_origin(chan, Uri::from_static("http://agent"))
            .max_decoding_message_size(MAX_MSG_BYTES)
            .max_encoding_message_size(MAX_MSG_BYTES);
        let req = HelloRequest {
            protocol_version: PROTOCOL_VERSION,
        };
        let checked = match tokio::time::timeout(HELLO_TIMEOUT, client.hello(req)).await {
            Err(_) => Err(HubError::Timeout("hello")),
            Ok(Err(status)) => Err(HubError::Hello(status)),
            Ok(Ok(resp)) => verify_hello(resp.into_inner(), &id),
        };
        let hello = match checked {
            Ok(h) => h,
            Err(e) => {
                close.cancel();
                return Err(e);
            }
        };
        if enrolling {
            let res = self.enroll(&mut client, &pin, &hello, remote).await;
            close.cancel();
            return res.map(|()| None);
        }
        // P4: the agent's first session with its next key finishes the
        // rotation (its record takes the new key and ID).
        match self.registry.complete_rotation(&pin) {
            Ok(Some(rec)) => {
                tracing::warn!(agent = %rec.agent_id, name = %rec.name, "key rotation completed")
            }
            Ok(None) => {}
            Err(e) => {
                close.cancel();
                return Err(e.into());
            }
        }
        Ok(Some(Arc::new(Session {
            agent_id: id,
            pin,
            remote,
            hello,
            connected_unix_ms: now_ms(),
            client,
            close,
            gone,
            last_heartbeat_ms: AtomicI64::new(0),
        })))
    }

    /// The enrollment exchange on an `fbagent-enroll/1` connection: get the
    /// token, check and burn it, tell the agent. Never yields a session.
    async fn enroll(
        &self,
        client: &mut AgentClient<H2Channel>,
        pin: &Pin,
        hello: &HelloResponse,
        remote: SocketAddr,
    ) -> Result<(), HubError> {
        let id = pin.agent_id();
        let presented = tokio::time::timeout(RPC_TIMEOUT, client.enroll(EnrollRequest {}))
            .await
            .map_err(|_| HubError::Timeout("enroll"))??
            .into_inner();
        let outcome = self.registry.redeem(&Redeem {
            token_id: &presented.token_id,
            secret: &presented.secret,
            pin,
            reported_host: &hello.hostname,
            remote,
        });
        let result = match &outcome {
            Ok(_) => EnrollResultRequest {
                accepted: true,
                agent_id: id.clone(),
                reason: String::new(),
                rotation_keys: self.rotation_keys.iter().map(ToString::to_string).collect(),
            },
            Err(why) => EnrollResultRequest {
                accepted: false,
                agent_id: id.clone(),
                reason: why.to_string(),
                rotation_keys: Vec::new(),
            },
        };
        let told = tokio::time::timeout(RPC_TIMEOUT, client.enroll_result(result)).await;
        match outcome {
            Ok(rec) => {
                tracing::warn!(
                    agent = %id, name = %rec.name, remote = %remote, host = %rec.reported_host,
                    pin = %pin, token = %presented.token_id, "agent enrolled; pending approval"
                );
                if !matches!(told, Ok(Ok(_))) {
                    tracing::warn!(agent = %id, "agent was not told it is pending");
                }
                Ok(())
            }
            Err(why) => Err(HubError::Enroll(id, why.to_string())),
        }
    }
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<Session>>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn register(self: &Arc<Self>, s: Arc<Session>) {
        let old = {
            let mut live = self.lock();
            // Checked under the lock: close() cancels first, then drains.
            if self.shutdown.is_cancelled() {
                drop(live);
                s.close();
                return;
            }
            live.insert(s.agent_id.clone(), s.clone())
        };
        // Checked after the insert: revoke() updates the registry first and
        // then closes the live session, so one of the two always sees the
        // other and a revoked agent can't keep a session it raced into.
        if !self.registry.is_active(&s.pin) {
            tracing::warn!(agent = %s.agent_id, "agent revoked during handshake; closing");
            s.close();
        }
        if let Some(old) = old {
            tracing::warn!(agent = %s.agent_id, "agent reconnected; closing previous session");
            old.close();
        }
        // B7: a key rotation this session completed retired the agent's old
        // key; its old session (another ID) must not live on.
        self.close_inactive();
        tracing::info!(
            agent = %s.agent_id, remote = %s.remote, version = %s.hello.agent_version,
            host = %s.hello.hostname, "agent connected"
        );
        let hub = Arc::downgrade(self);
        let watched = s.clone();
        tokio::spawn(async move {
            watched.closed().await;
            if let Some(hub) = hub.upgrade() {
                let mut live = hub.lock();
                if live
                    .get(&watched.agent_id)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &watched))
                {
                    live.remove(&watched.agent_id);
                }
            }
            tracing::info!(agent = %watched.agent_id, "agent disconnected");
        });
        // P4: a rotation the agent hasn't finished (it went offline before
        // the commit, or the commit was lost) resumes on reconnect.
        if let Some((agent_id, next)) = self.registry.pending_rotation(&s.pin) {
            let (hub, sess) = (Arc::clone(self), s.clone());
            tokio::spawn(async move {
                tracing::warn!(agent = %agent_id, "resuming key rotation");
                if let Err(e) = hub.commit_rotation(&sess, &agent_id, &next).await {
                    tracing::warn!(agent = %agent_id, error = %e, "key rotation not resumed");
                }
            });
        }
        // P5: hub key rotation: announce the next key to agents that haven't
        // recorded it, and the exclusive key to those still due.
        let hk = self.registry.hub_keys();
        let next = hk.next_pin.as_deref().and_then(|p| Pin::parse(p).ok());
        let announce = match next {
            Some(p) if !hk.acked.contains(&s.agent_id) => Some((p, false)),
            _ if hk.exclusive_due.contains(&s.agent_id) => Some((self.pin(), true)),
            _ => None,
        };
        if let Some((pin, exclusive)) = announce {
            let (hub, sess) = (Arc::clone(self), s.clone());
            tokio::spawn(async move {
                hub.announce(&sess, &pin, exclusive).await;
            });
        }
        if let Some(period) = self.heartbeat {
            tokio::spawn(watch_heartbeat(s, period));
        }
    }

    /// The live session for `agent_id`.
    pub fn session(&self, agent_id: &str) -> Option<Arc<Session>> {
        self.lock().get(agent_id).cloned()
    }

    /// A snapshot of all live sessions, sorted by agent ID.
    pub fn sessions(&self) -> Vec<Arc<Session>> {
        let mut v: Vec<_> = self.lock().values().cloned().collect();
        v.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        v
    }

    /// Closes `agent_id`'s session; reports whether there was one.
    pub fn disconnect(&self, agent_id: &str) -> bool {
        self.session(agent_id).inspect(|s| s.close()).is_some()
    }

    /// B7: closes every live session whose key is no longer active (a
    /// revoked agent, or a key a rotation retired). Returns how many.
    pub fn close_inactive(&self) -> usize {
        let stale: Vec<Arc<Session>> = self
            .lock()
            .values()
            .filter(|s| !self.registry.is_active(&s.pin))
            .cloned()
            .collect();
        for s in &stale {
            tracing::warn!(agent = %s.agent_id, "closing a session whose key is no longer active");
            s.close();
        }
        stale.len()
    }

    /// The listener address agents dial, once `serve` is running.
    pub fn advertised(&self) -> Option<SocketAddr> {
        *self
            .advertise
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Issues a one-time token and returns it with its enrollment string.
    /// Needs `serve` to be running, since the string carries its address.
    pub fn issue_token(
        &self,
        name: &str,
        expected_host: &str,
        ttl: Duration,
    ) -> Result<(EnrollToken, i64), HubError> {
        let addr = self.advertised().ok_or(HubError::NotServing)?;
        let issued = self.registry.issue(name, expected_host, ttl)?;
        tracing::warn!(token = %issued.id, name, expected_host, "enrollment token issued");
        let token = EnrollToken::new(issued.id, *issued.secret, self.pin(), addr.to_string());
        Ok((token, issued.expires_unix_ms))
    }

    /// Activates a pending agent; `pin` is the compared fingerprint.
    pub fn approve(&self, agent_id: &str, pin: &Pin) -> Result<AgentRecord, HubError> {
        let rec = self.registry.approve(agent_id, pin)?;
        tracing::warn!(agent = %agent_id, name = %rec.name, "agent approved");
        Ok(rec)
    }

    /// Revokes an agent: its key is refused from now on, and a live
    /// session is told `Revoke` (so the agent deletes its key) and closed.
    /// Reports whether it was connected.
    pub async fn revoke(&self, agent_id: &str) -> Result<(AgentRecord, bool), HubError> {
        let rec = self.registry.revoke(agent_id)?;
        tracing::warn!(agent = %agent_id, name = %rec.name, "agent revoked");
        let Some(s) = self.session(agent_id) else {
            self.close_inactive();
            return Ok((rec, false));
        };
        let mut c = s.client();
        match tokio::time::timeout(RPC_TIMEOUT, c.revoke(RevokeRequest {})).await {
            Ok(Ok(_)) => {}
            Ok(Err(status)) => {
                tracing::warn!(agent = %agent_id, %status, "revoke not acknowledged")
            }
            Err(_) => tracing::warn!(agent = %agent_id, "revoke not acknowledged in time"),
        }
        s.close();
        // B7: and any session under the record's other keys.
        self.close_inactive();
        Ok((rec, true))
    }

    /// P4: rotates `agent_id`'s key. The agent creates its next key, fbhub
    /// records it (both admitted), then tells the agent to switch; the
    /// agent reconnects with the new key, which completes the rotation in
    /// [`Hub::open`]. Returns the new pin; `completed` says whether the
    /// agent reconnected within `wait`.
    pub async fn rotate(&self, agent_id: &str, wait: Duration) -> Result<(Pin, bool), HubError> {
        let s = self
            .session(agent_id)
            .ok_or_else(|| HubError::Offline(agent_id.to_string()))?;
        let mut c = s.client();
        let next = tokio::time::timeout(RPC_TIMEOUT, c.rotate(RotateRequest {}))
            .await
            .map_err(|_| HubError::Timeout("rotate"))??
            .into_inner()
            .next_pin;
        let next = Pin::parse(&next)
            .map_err(|_| HubError::Rotation("agent sent a malformed key pin".into()))?;
        if next == s.pin {
            return Err(HubError::Rotation("agent offered its current key".into()));
        }
        self.registry.begin_rotation(agent_id, &next)?;
        tracing::warn!(agent = %agent_id, next = %next, "key rotation started");
        self.commit_rotation(&s, agent_id, &next).await?;
        let new_id = next.agent_id();
        let deadline = tokio::time::Instant::now() + wait;
        while tokio::time::Instant::now() < deadline {
            if self.session(&new_id).is_some() {
                return Ok((next, true));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok((next, false))
    }

    /// Tells the agent to switch to `next`. If it no longer has that key
    /// (FAILED_PRECONDITION), the rotation is abandoned and the old key
    /// stays valid.
    async fn commit_rotation(
        &self,
        s: &Session,
        agent_id: &str,
        next: &Pin,
    ) -> Result<(), HubError> {
        let mut c = s.client();
        let req = RotateCommitRequest {
            next_pin: next.to_string(),
        };
        match tokio::time::timeout(RPC_TIMEOUT, c.rotate_commit(req)).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(st)) if st.code() == tonic::Code::FailedPrecondition => {
                self.registry.abort_rotation(agent_id)?;
                tracing::warn!(agent = %agent_id, reason = %st.message(), "key rotation abandoned");
                Err(HubError::Rotation(format!("abandoned: {}", st.message())))
            }
            // Lost on the way: the agent either switched (and reconnects
            // with the new key) or didn't (and this resumes on reconnect).
            Ok(Err(st)) => Err(HubError::Hello(st)),
            Err(_) => Err(HubError::Timeout("rotate commit")),
        }
    }

    /// P5: tells one agent about a hub key, with its authorization (B5);
    /// records its acknowledgement.
    async fn announce(&self, s: &Session, pin: &Pin, exclusive: bool) -> bool {
        let Some(auth) = self.registry.hub_authorization(pin) else {
            tracing::warn!(agent = %s.agent_id, pin = %pin, "hub key not announced: not authorized");
            return false;
        };
        let mut c = s.client();
        let req = TrustHubKeyRequest {
            pin: pin.to_string(),
            exclusive,
            authorizer: auth.authorizer,
            signature: auth.signature,
        };
        let ok = matches!(
            tokio::time::timeout(RPC_TIMEOUT, c.trust_hub_key(req)).await,
            Ok(Ok(_))
        );
        if !ok {
            tracing::warn!(agent = %s.agent_id, exclusive, "agent did not record the hub key");
            return false;
        }
        let rec = if exclusive {
            self.registry.hub_exclusive_done(&s.agent_id)
        } else {
            self.registry.hub_rotation_ack(&s.agent_id)
        };
        if let Err(e) = rec {
            tracing::warn!(agent = %s.agent_id, error = %e, "could not record the hub key acknowledgement");
        }
        true
    }

    /// P5: starts rotating fbhub's own key (or returns the one in
    /// progress). The next key is stored beside the current one. B5: once
    /// `auth` (a rotation key's signature over
    /// [`fbagent_core::hubkey::statement`]) is given and checks out against
    /// `rotation_keys`, it is announced to every connected agent (and to
    /// the rest as they connect); fbhub keeps serving the current key until
    /// the finish. Returns the next pin and whether it is authorized.
    pub async fn begin_hub_rotation(
        self: &Arc<Self>,
        auth: Option<fbagent_core::hubkey::Authorization>,
    ) -> Result<(Pin, bool), HubError> {
        let _one = self.rotating.lock().await;
        let next = {
            let mut g = self.next.lock().unwrap_or_else(PoisonError::into_inner);
            if g.is_none() {
                let k = NodeKey::generate()?;
                if let Some(kp) = &self.key_path {
                    let np = next_hub_key_path(kp);
                    let _ = std::fs::remove_file(&np); // a stale one from an abandoned rotation
                    k.write_file(&np)?;
                }
                *g = Some(k);
            }
            g.as_ref().map(NodeKey::pin)
        }
        .ok_or_else(|| HubError::Rotation("no next key".into()))?;
        self.registry.hub_rotation_begin(&next)?;
        if let Some(a) = auth {
            let by = a
                .verify(&next, &self.rotation_keys)
                .map_err(|e| HubError::Rotation(format!("authorization refused: {e}")))?;
            self.registry.hub_rotation_authorize(&next, &a)?;
            tracing::warn!(next = %next, authorized_by = %by, "hub key rotation authorized");
        }
        let authorized = self.registry.hub_authorization(&next).is_some();
        if authorized {
            for s in self.sessions() {
                self.announce(&s, &next, false).await;
            }
        } else {
            tracing::warn!(next = %next, "hub key rotation started; waiting for a rotation key's authorization");
        }
        Ok((next, authorized))
    }

    /// P5: switches fbhub to its next key. Connected agents are told it is
    /// now their only hub key; the old key is retired; sessions are closed
    /// and agents reconnect against the new key. Refused while active
    /// agents haven't recorded the next key (they would have to re-enroll),
    /// unless `force`. Returns the new pin and the agents left behind.
    pub async fn finish_hub_rotation(
        self: &Arc<Self>,
        force: bool,
    ) -> Result<(Pin, Vec<String>), HubError> {
        let _one = self.rotating.lock().await;
        let Some(next_pin) = self
            .registry
            .hub_keys()
            .next_pin
            .and_then(|p| Pin::parse(&p).ok())
        else {
            return Err(HubError::Rotation(
                "no hub key rotation is in progress".into(),
            ));
        };
        if self.registry.hub_authorization(&next_pin).is_none() {
            return Err(HubError::Rotation(
                "the next hub key is not authorized yet: sign it with a rotation key \
                 (fbhub rotate-hub begin --rotation-key PATH)"
                    .into(),
            ));
        }
        let behind: Vec<String> = self
            .registry
            .hub_rotation_unacked()
            .into_iter()
            .map(|a| a.name)
            .collect();
        if !behind.is_empty() && !force {
            return Err(HubError::Rotation(format!(
                "{} active agent(s) haven't recorded the new hub key yet ({}); they would have to re-enroll. \
                 Wait for them to connect, or finish with force.",
                behind.len(),
                behind.join(", ")
            )));
        }
        let key = self
            .next
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| HubError::Rotation("the next hub key is missing".into()))?;
        let new = key.pin();
        // Switch first (key file, registry, acceptor), then tell agents: a
        // failure leaves the hub consistent, and agents are never told a
        // key is exclusive before the hub serves it.
        if let Some(kp) = &self.key_path {
            let np = next_hub_key_path(kp);
            if NodeKey::load_file(&np).map(|k| k.pin()).ok() != Some(new.clone()) {
                *self.next.lock().unwrap_or_else(PoisonError::into_inner) = Some(key);
                return Err(HubError::Rotation("the next hub key file changed".into()));
            }
            std::fs::rename(np, kp)?;
            if let Some(dir) = kp.parent().filter(|p| !p.as_os_str().is_empty()) {
                let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
            }
        }
        let old = self.pin();
        self.registry.hub_rotation_finish(Some(&old), &[])?;
        let acceptor = acceptor_for(&self.registry, &key)?;
        *self.tls.write().unwrap_or_else(PoisonError::into_inner) = (acceptor, new.clone());
        for s in self.sessions() {
            self.announce(&s, &new, true).await;
        }
        tracing::warn!(old = %old, new = %new, left_behind = behind.len(), "hub key rotation finished");
        for s in self.sessions() {
            s.close();
        }
        Ok((new, behind))
    }

    /// Stops every `serve` loop and ends every session. Idempotent.
    pub fn close(&self) {
        self.shutdown.cancel();
        let live = std::mem::take(&mut *self.lock());
        for s in live.values() {
            s.close();
        }
    }
}

/// Window of the per-IP handshake limit.
pub const RATE_WINDOW: Duration = Duration::from_secs(60);
/// Sources tracked before stale windows are pruned.
const RATE_TRACKED: usize = 4096;

/// A fixed-window count of handshakes per source IP.
struct RateLimit {
    per_window: u32,
    seen: Mutex<HashMap<IpAddr, (std::time::Instant, u32)>>,
}

impl RateLimit {
    fn new(per_window: u32) -> Self {
        Self {
            per_window,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one handshake from `ip`; false once its window is full.
    fn admit(&self, ip: IpAddr, now: std::time::Instant) -> bool {
        if self.per_window == 0 {
            return true;
        }
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.len() >= RATE_TRACKED {
            seen.retain(|_, (start, _)| now.duration_since(*start) < RATE_WINDOW);
        }
        let e = seen.entry(ip).or_insert((now, 0));
        if now.duration_since(e.0) >= RATE_WINDOW {
            *e = (now, 0);
        }
        if e.1 >= self.per_window {
            return false;
        }
        e.1 += 1;
        true
    }
}

fn verify_hello(h: HelloResponse, id: &str) -> Result<HelloResponse, HubError> {
    if h.protocol_version != PROTOCOL_VERSION {
        return Err(HubError::Protocol(h.protocol_version));
    }
    if h.agent_id != id {
        // Never trust the self-reported ID: it must match the key.
        return Err(HubError::Spoofed {
            claimed: h.agent_id,
            actual: id.to_string(),
        });
    }
    Ok(h)
}

/// Streams the session's heartbeat and closes the session when it ends or
/// goes silent for [`HEARTBEAT_MISSES`] intervals: a healthy agent never
/// ends the stream, so either means it is stuck or misbehaving.
async fn watch_heartbeat(s: Arc<Session>, period: Duration) {
    let req = HeartbeatRequest {
        interval_ms: u32::try_from(period.as_millis()).unwrap_or(u32::MAX),
    };
    let mut client = s.client();
    let deadline = period * HEARTBEAT_MISSES;
    let why = match client.heartbeat(req).await {
        Err(status) => format!("heartbeat refused: {status}"),
        Ok(resp) => {
            let mut stream = resp.into_inner();
            loop {
                tokio::select! {
                    () = s.closed() => return,
                    m = tokio::time::timeout(deadline, stream.message()) => match m {
                        Ok(Ok(Some(_))) => s.last_heartbeat_ms.store(now_ms(), Ordering::Relaxed),
                        Ok(Ok(None)) => break "heartbeat stream ended".to_string(),
                        Ok(Err(status)) => break format!("heartbeat failed: {status}"),
                        Err(_) => break "heartbeat silent".to_string(),
                    },
                }
            }
        }
    };
    if !s.is_closed() {
        tracing::warn!(agent = %s.agent_id, reason = %why, "closing session");
        s.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hub(allow: &[&str]) -> Result<Arc<Hub>, HubError> {
        Hub::new(HubConfig {
            rotation_keys: vec![],
            key: NodeKey::generate().unwrap(),
            registry: Arc::new(Registry::memory()),
            allow: allow.iter().map(|s| s.parse().unwrap()).collect(),
            max_handshakes: 0,
            per_ip_per_min: 0,
            heartbeat: Some(Duration::ZERO),
            key_path: None,
        })
    }

    #[test]
    fn new_validates_allow() {
        assert!(matches!(hub(&[]), Err(HubError::NoAllow)));
        assert!(matches!(hub(&["0.0.0.0/0"]), Err(HubError::AllowAll(_))));
        assert!(matches!(hub(&["::/0"]), Err(HubError::AllowAll(_))));
        let h = hub(&["10.8.0.0/24"]).unwrap();
        assert_eq!(h.heartbeat, Some(MIN_HEARTBEAT), "heartbeat is clamped");
        assert!(matches!(
            h.issue_token("a", "", Duration::from_secs(60)),
            Err(HubError::NotServing)
        ));
    }

    #[test]
    fn allow_matches_v4_and_mapped_v6() {
        let h = hub(&["10.8.0.0/24", "fd00::/8"]).unwrap();
        assert!(h.allowed("10.8.0.7".parse().unwrap()));
        assert!(h.allowed("::ffff:10.8.0.7".parse().unwrap()));
        assert!(h.allowed("fd00::1".parse().unwrap()));
        assert!(!h.allowed("10.9.0.1".parse().unwrap()));
        assert!(!h.allowed("127.0.0.1".parse().unwrap()));
        assert!(!h.allowed("::1".parse().unwrap()));
    }

    #[test]
    fn per_ip_rate_limit() {
        let r = RateLimit::new(3);
        let t0 = std::time::Instant::now();
        let (a, b): (IpAddr, IpAddr) = ("10.8.0.7".parse().unwrap(), "10.8.0.8".parse().unwrap());
        assert!((0..3).all(|_| r.admit(a, t0)));
        assert!(!r.admit(a, t0), "fourth in the window");
        assert!(r.admit(b, t0), "other sources keep their own count");
        assert!(!r.admit(a, t0 + Duration::from_secs(59)));
        assert!(r.admit(a, t0 + RATE_WINDOW), "a new window");
        assert!(RateLimit::new(0).admit(a, t0), "0 = unlimited");
        // Pruning keeps memory bounded under a spray of sources.
        let big = RateLimit::new(1);
        for i in 0..(RATE_TRACKED as u32 + 10) {
            big.admit(IpAddr::from(i.to_be_bytes()), t0);
        }
        big.admit(a, t0 + RATE_WINDOW);
        assert!(big.seen.lock().unwrap().len() <= RATE_TRACKED + 10);
    }

    #[test]
    fn hello_must_match_key() {
        let ok = HelloResponse {
            protocol_version: PROTOCOL_VERSION,
            agent_id: "abc".into(),
            ..Default::default()
        };
        assert!(verify_hello(ok.clone(), "abc").is_ok());
        assert!(matches!(
            verify_hello(ok.clone(), "xyz"),
            Err(HubError::Spoofed { .. })
        ));
        let v2 = HelloResponse {
            protocol_version: 2,
            ..ok
        };
        assert!(matches!(
            verify_hello(v2, "abc"),
            Err(HubError::Protocol(2))
        ));
    }
}
