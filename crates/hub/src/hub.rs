//! The agent listener: authenticate agents by pinned key and keep one live
//! [`Session`] per agent, whose gRPC client the hub uses to call into it.
//!
//! Order of checks for every inbound connection:
//!   1. source address in `allow` (the WireGuard/VPN subnet), before any
//!      TLS byte is read;
//!   2. a free handshake slot (bounded, so floods can't pile up);
//!   3. TLS 1.3 with a mandatory client certificate whose key is enrolled,
//!      and proof of possession of that key (fbagent-core `tls`);
//!   4. ALPN `fbagent/1` and exactly one peer certificate;
//!   5. enrollment re-checked (it may have changed during the handshake);
//!   6. `Hello`: protocol version, and the self-reported agent ID must equal
//!      the ID derived from the TLS key. Self-reported facts are never trusted.
//!
//! The hub never serves RPCs to agents: it is the HTTP/2 *client* on the
//! connection the agent dialled, and HTTP/2 lets only clients open streams.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fbagent_core::identity::{IdentityError, NodeKey, Pin};
use fbagent_core::limits::{HANDSHAKE_TIMEOUT, MAX_MSG_BYTES, PROTOCOL_VERSION};
use fbagent_core::tls::{self, ALPN, Authorizer};
use ipnet::IpNet;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tonic::codegen::http::Uri;

use crate::h2::{self, H2Channel};
use crate::pb::agent::agent_client::AgentClient;
use crate::pb::agent::{HeartbeatRequest, HelloRequest, HelloResponse};

/// Default bound on concurrent in-flight handshakes.
pub const DEFAULT_MAX_HANDSHAKES: usize = 32;
/// Bound on the agent's Hello answer.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// Heartbeat interval bounds (the agent clamps to the same range).
pub const MIN_HEARTBEAT: Duration = Duration::from_secs(1);
pub const MAX_HEARTBEAT: Duration = Duration::from_secs(60);
/// A session whose heartbeat is silent for this many intervals is closed.
pub const HEARTBEAT_MISSES: u32 = 3;

/// Configures a [`Hub`].
pub struct HubConfig {
    /// The hub's own identity. Agents pin its SPKI.
    pub key: NodeKey,
    /// Whether an agent key is enrolled and active.
    pub authorize: Authorizer,
    /// Source prefixes that may connect (the WireGuard/VPN subnet). Empty,
    /// or a /0 prefix, is refused: there is no allow-all.
    pub allow: Vec<IpNet>,
    /// Bound on concurrent handshakes; 0 means [`DEFAULT_MAX_HANDSHAKES`].
    pub max_handshakes: usize,
    /// Heartbeat interval each session is watched at; `None` disables the
    /// watch (HTTP/2 keepalive still detects dead links).
    pub heartbeat: Option<Duration>,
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
    #[error("agent did not negotiate ALPN fbagent/1")]
    Alpn,
    #[error("agent must present exactly one certificate")]
    PeerCert,
    #[error("agent {0} is not enrolled")]
    NotEnrolled(Pin),
    #[error("http/2: {0}")]
    Http(#[from] hyper::Error),
    #[error("hello: {0}")]
    Hello(#[from] tonic::Status),
    #[error("agent speaks protocol {0}")]
    Protocol(u32),
    #[error("agent claims id {claimed:?} but its key is {actual:?}")]
    Spoofed { claimed: String, actual: String },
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
    acceptor: TlsAcceptor,
    authorize: Authorizer,
    allow: Vec<IpNet>,
    heartbeat: Option<Duration>,
    pin: Pin,
    handshakes: Arc<Semaphore>,
    live: Mutex<HashMap<String, Arc<Session>>>,
    shutdown: CancellationToken,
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
        let (cert, der) = cfg.key.tls_identity()?;
        let tls = tls::server_config(cert, der, cfg.authorize.clone())?;
        let max = if cfg.max_handshakes == 0 {
            DEFAULT_MAX_HANDSHAKES
        } else {
            cfg.max_handshakes
        };
        Ok(Arc::new(Self {
            acceptor: TlsAcceptor::from(Arc::new(tls)),
            authorize: cfg.authorize,
            allow: cfg.allow,
            heartbeat: cfg.heartbeat.map(|d| d.clamp(MIN_HEARTBEAT, MAX_HEARTBEAT)),
            pin: cfg.key.pin(),
            handshakes: Arc::new(Semaphore::new(max)),
            live: Mutex::new(HashMap::new()),
            shutdown: CancellationToken::new(),
        }))
    }

    /// The hub's own pin, which agents must be configured with.
    pub fn pin(&self) -> &Pin {
        &self.pin
    }

    /// Accepts connections on `ln` until [`Hub::close`].
    pub async fn serve(self: &Arc<Self>, ln: TcpListener) -> Result<(), HubError> {
        if self.shutdown.is_cancelled() {
            return Err(HubError::Closed);
        }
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
            let Ok(permit) = self.handshakes.clone().try_acquire_owned() else {
                tracing::warn!(remote = %remote, "agent connection refused: too many handshakes");
                continue;
            };
            let hub = self.clone();
            tokio::spawn(async move {
                let res = hub.open(tcp, remote).await;
                drop(permit);
                match res {
                    Ok(s) => hub.register(s),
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

    /// Turns an accepted TCP connection into a verified session.
    async fn open(&self, tcp: TcpStream, remote: SocketAddr) -> Result<Arc<Session>, HubError> {
        tcp.set_nodelay(true)?;
        let stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, self.acceptor.accept(tcp))
            .await
            .map_err(|_| HubError::Timeout("tls handshake"))??;
        let conn = stream.get_ref().1;
        if conn.alpn_protocol() != Some(ALPN) {
            return Err(HubError::Alpn);
        }
        let pin = match conn.peer_certificates() {
            Some([cert]) => tls::peer_pin(cert)?,
            _ => return Err(HubError::PeerCert),
        };
        if !(self.authorize)(&pin) {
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
        Ok(Arc::new(Session {
            agent_id: id,
            pin,
            remote,
            hello,
            connected_unix_ms: now_ms(),
            client,
            close,
            gone,
            last_heartbeat_ms: AtomicI64::new(0),
        }))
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
        if let Some(old) = old {
            tracing::warn!(agent = %s.agent_id, "agent reconnected; closing previous session");
            old.close();
        }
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

    /// Stops every `serve` loop and ends every session. Idempotent.
    pub fn close(&self) {
        self.shutdown.cancel();
        let live = std::mem::take(&mut *self.lock());
        for s in live.values() {
            s.close();
        }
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
            key: NodeKey::generate().unwrap(),
            authorize: Arc::new(|_: &Pin| false),
            allow: allow.iter().map(|s| s.parse().unwrap()).collect(),
            max_handshakes: 0,
            heartbeat: Some(Duration::ZERO),
        })
    }

    #[test]
    fn new_validates_allow() {
        assert!(matches!(hub(&[]), Err(HubError::NoAllow)));
        assert!(matches!(hub(&["0.0.0.0/0"]), Err(HubError::AllowAll(_))));
        assert!(matches!(hub(&["::/0"]), Err(HubError::AllowAll(_))));
        let h = hub(&["10.8.0.0/24"]).unwrap();
        assert_eq!(h.heartbeat, Some(MIN_HEARTBEAT), "heartbeat is clamped");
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
