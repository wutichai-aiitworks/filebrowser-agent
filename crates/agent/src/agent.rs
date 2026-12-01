//! The agent runtime: dial the CP, complete the pinned TLS 1.3 handshake,
//! then serve the Agent gRPC service as the HTTP/2 *server* on that same
//! connection. The CP is the HTTP/2 client; in HTTP/2 only clients open
//! streams, so the agent cannot start a request towards the CP. The agent
//! never listens on a network socket.
//!
//! Two kinds of connection, told apart by ALPN:
//! - a session (`fbagent/1`, [`Agent::run`]) of an active agent, which ends
//!   for good when the hub sends `Revoke`;
//! - a one-shot enrollment (`fbagent-enroll/1`, [`Agent::enroll`]), on
//!   which the hub asks for the token and reports the outcome.

use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::files::Files;
use crate::service::pb::agent_server::AgentServer;
use crate::service::{AgentService, Event};
use fbagent_core::enroll::EnrollToken;
use fbagent_core::identity::{NodeKey, Pin};
use fbagent_core::limits::{
    HANDSHAKE_TIMEOUT, KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, MAX_CONCURRENT_STREAMS,
    MAX_HEADER_BYTES, MAX_MSG_BYTES,
};
use fbagent_core::tls::{self, ALPN, ENROLL_ALPN};

/// Reconnect backoff bounds.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(300);
/// How long the agent keeps serving after a final event, so its answer
/// reaches the hub before the connection is dropped.
pub const FINAL_GRACE: Duration = Duration::from_secs(2);
/// Bound on a whole enrollment attempt.
pub const ENROLL_TIMEOUT: Duration = Duration::from_secs(30);

/// Why a session attempt ended.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("connect: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("{0} timed out")]
    Timeout(&'static str),
    #[error("control plane did not negotiate the expected ALPN")]
    Alpn,
    #[error("http/2: {0}")]
    Http(#[from] hyper::Error),
    #[error("session closed by control plane")]
    Closed,
    #[error("revoked by the control plane")]
    Revoked,
    #[error("key rotated; reconnecting with the new key")]
    Rotated,
    #[error("enrollment refused by the control plane: {0}")]
    Refused(String),
    #[error("control plane recorded agent {got}, but this key is {want}")]
    WrongId { got: String, want: String },
    #[error("cancelled")]
    Cancelled,
    #[error(transparent)]
    Identity(#[from] fbagent_core::identity::IdentityError),
}

/// How [`Agent::run`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stopped {
    /// `cancel` fired (shutdown signal).
    Cancelled,
    /// The hub revoked this agent; it must not reconnect.
    Revoked,
}

/// How a connection ended, short of an error.
enum Ended {
    Cancelled,
    Event(Event),
}

/// A configured agent.
pub struct Agent {
    hub_address: String,
    /// The current TLS identity and ID; swapped after a key rotation.
    ident: std::sync::Mutex<(Arc<ClientConfig>, String)>,
    /// The key's certificate and private key, for rebuilding the TLS
    /// config when the trusted hub keys change (P5).
    creds: std::sync::Mutex<(
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    )>,
    hub_pin: Pin,
    /// B5: offline keys that may authorize a new hub key.
    rotation_keys: Vec<Pin>,
    /// Where the key lives (P4 rotation reloads it from here).
    key_path: Option<std::path::PathBuf>,
    version: String,
    /// Set when this agent only enrolls.
    enroll: Option<EnrollToken>,
    /// What sessions serve to the hub (P2).
    files: Arc<Files>,
    /// Connection state for the local admin socket (P5).
    #[cfg(unix)]
    live: Arc<crate::ctl::Live>,
}

impl Agent {
    /// Prepares the TLS identity for `key`, pinned to `hub_pin`.
    pub fn new(
        hub_address: String,
        hub_pin: Pin,
        key: &NodeKey,
        version: String,
    ) -> Result<Self, AgentError> {
        let (cert, der) = key.tls_identity()?;
        let creds = std::sync::Mutex::new((cert.clone(), der.clone_key()));
        let tls = Arc::new(tls::client_config(cert, der, hub_pin.clone(), ALPN)?);
        Ok(Self {
            hub_address,
            ident: std::sync::Mutex::new((tls, key.pin().agent_id())),
            creds,
            hub_pin,
            rotation_keys: Vec::new(),
            key_path: None,
            version,
            enroll: None,
            files: Arc::new(Files::empty()),
            #[cfg(unix)]
            live: Arc::default(),
        })
    }

    /// The connection state the local admin socket reports (P5).
    #[cfg(unix)]
    pub fn live(&self) -> Arc<crate::ctl::Live> {
        self.live.clone()
    }

    /// The fbhub address this agent dials.
    pub fn hub_address(&self) -> &str {
        &self.hub_address
    }

    /// The hub keys the next connection will accept (P5: announced keys
    /// plus the configured pin, minus retired ones).
    pub fn trusted_hub_pins(&self) -> Vec<Pin> {
        match &self.key_path {
            Some(k) => crate::hubpins::HubPins::load(k)
                .map(|h| h.effective(&self.hub_pin))
                .unwrap_or_default(),
            None => vec![self.hub_pin.clone()],
        }
    }

    /// B5: the rotation keys that may authorize a new hub key (agent.toml
    /// `[hub] rotation_keys`; none: hub key rotation is refused).
    #[must_use]
    pub fn with_rotation_keys(mut self, keys: Vec<Pin>) -> Self {
        self.rotation_keys = keys;
        self
    }

    /// Whether the hub keys trusted now differ from the agent.toml pin
    /// (after a hub key rotation): shown by `status` (B5).
    pub fn hub_pins_differ_from_config(&self) -> bool {
        self.trusted_hub_pins() != [self.hub_pin.clone()]
    }

    /// Serves `files` on every session (no roots by default).
    #[must_use]
    pub fn with_files(mut self, files: Arc<Files>) -> Self {
        self.files = files;
        self
    }

    /// An agent that enrolls `key` with `token` (see [`Agent::enroll`]).
    /// It pins the hub key carried in the token before sending anything.
    pub fn enrolling(
        token: EnrollToken,
        key: &NodeKey,
        version: String,
    ) -> Result<Self, AgentError> {
        let (cert, der) = key.tls_identity()?;
        let creds = std::sync::Mutex::new((cert.clone(), der.clone_key()));
        let tls = Arc::new(tls::client_config(
            cert,
            der,
            token.hub_pin.clone(),
            ENROLL_ALPN,
        )?);
        Ok(Self {
            hub_address: token.address.clone(),
            ident: std::sync::Mutex::new((tls, key.pin().agent_id())),
            creds,
            hub_pin: token.hub_pin.clone(),
            rotation_keys: Vec::new(),
            key_path: None,
            version,
            enroll: Some(token),
            files: Arc::new(Files::empty()),
            #[cfg(unix)]
            live: Arc::default(),
        })
    }

    /// The agent ID derived from the key.
    pub fn id(&self) -> String {
        self.ident().1
    }

    fn ident(&self) -> (Arc<ClientConfig>, String) {
        self.ident
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Lets the hub rotate this agent's key, stored at `path` (P4).
    #[must_use]
    pub fn with_key_path(mut self, path: std::path::PathBuf) -> Self {
        self.key_path = Some(path);
        self
    }

    /// Reloads the key from its file after a rotation and rebuilds the
    /// pinned TLS identity.
    fn reload_key(&self) -> Result<(), AgentError> {
        let path = self
            .key_path
            .as_ref()
            .ok_or(AgentError::Refused("no key path to reload".into()))?;
        let key = NodeKey::load_file(path)?;
        let (cert, der) = key.tls_identity()?;
        *self
            .creds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (cert.clone(), der.clone_key());
        let tls = Arc::new(tls::client_config(cert, der, self.hub_pin.clone(), ALPN)?);
        *self
            .ident
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = (tls, key.pin().agent_id());
        Ok(())
    }

    /// Keeps a session to the CP until `cancel` fires or the hub revokes
    /// this agent, reconnecting with jittered exponential backoff. The
    /// backoff resets after a session that lasted longer than `BACKOFF_MAX`.
    pub async fn run(&self, cancel: CancellationToken) -> Stopped {
        let mut backoff = BACKOFF_MIN;
        loop {
            let start = Instant::now();
            let res = self.connect_once(&cancel).await;
            #[cfg(unix)]
            self.live.ended(res.as_ref().err().map(ToString::to_string));
            if cancel.is_cancelled() {
                return Stopped::Cancelled;
            }
            if matches!(res, Err(AgentError::Revoked)) {
                tracing::warn!("revoked by the control plane; not reconnecting");
                return Stopped::Revoked;
            }
            if matches!(res, Err(AgentError::Rotated)) {
                match self.reload_key() {
                    Ok(()) => {
                        tracing::warn!(agent = %self.id(), "key rotated; reconnecting with it");
                        backoff = BACKOFF_MIN;
                        continue;
                    }
                    Err(e) => tracing::error!(error = %e, "key rotated but could not be reloaded"),
                }
            }
            if start.elapsed() > BACKOFF_MAX {
                backoff = BACKOFF_MIN;
            }
            let wait = jitter(backoff);
            match &res {
                Ok(()) => tracing::warn!(in_ms = wait.as_millis(), "session ended; reconnecting"),
                Err(e) => {
                    tracing::warn!(error = %e, in_ms = wait.as_millis(), "session ended; reconnecting")
                }
            }
            tokio::select! {
                () = cancel.cancelled() => return Stopped::Cancelled,
                () = tokio::time::sleep(wait) => {}
            }
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
    }

    /// One session: dial, handshake, serve until the connection ends
    /// (`Err(Closed)` or a transport error), the hub revokes the agent
    /// (`Err(Revoked)`), or `cancel` fires (`Ok`).
    pub async fn connect_once(&self, cancel: &CancellationToken) -> Result<(), AgentError> {
        match self.connection(cancel).await? {
            Ended::Cancelled => Ok(()),
            Ended::Event(Event::Revoked) => Err(AgentError::Revoked),
            Ended::Event(Event::Rotated) => Err(AgentError::Rotated),
            // A session service never emits enrollment results.
            Ended::Event(Event::EnrollResult { .. }) => Err(AgentError::Closed),
        }
    }

    /// One enrollment attempt (no retries: the token is single use). On
    /// success the agent is recorded as **pending** and waits for an admin
    /// to approve it after comparing fingerprints.
    /// Returns the hub's rotation keys (B5) for agent.toml.
    pub async fn enroll(&self, cancel: &CancellationToken) -> Result<Vec<Pin>, AgentError> {
        if self.enroll.is_none() {
            return Err(AgentError::Refused("not configured to enroll".into()));
        }
        let ended = tokio::time::timeout(ENROLL_TIMEOUT, self.connection(cancel))
            .await
            .map_err(|_| AgentError::Timeout("enrollment"))??;
        match ended {
            Ended::Cancelled => Err(AgentError::Cancelled),
            Ended::Event(Event::EnrollResult {
                accepted: true,
                agent_id,
                rotation_keys,
                ..
            }) if agent_id == self.id() => {
                if rotation_keys.len() > fbagent_core::hubkey::MAX_ROTATION_KEYS {
                    return Err(AgentError::Refused("too many rotation keys".into()));
                }
                rotation_keys
                    .iter()
                    .map(|p| Pin::parse(p))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| AgentError::Refused("malformed rotation key".into()))
            }
            Ended::Event(Event::EnrollResult {
                accepted: true,
                agent_id,
                ..
            }) => Err(AgentError::WrongId {
                got: agent_id,
                want: self.id(),
            }),
            Ended::Event(Event::EnrollResult { reason, .. }) => Err(AgentError::Refused(reason)),
            Ended::Event(Event::Revoked | Event::Rotated) => Err(AgentError::Closed),
        }
    }

    async fn connection(&self, cancel: &CancellationToken) -> Result<Ended, AgentError> {
        let (mut tls, id) = self.ident();
        // P5: trust the hub keys fbhub announced (and not the retired ones).
        if self.enroll.is_none() {
            if let Some(kp) = &self.key_path {
                let pins = crate::hubpins::HubPins::load(kp)
                    .map_err(|e| AgentError::Refused(format!("hub keys: {e}")))?
                    .effective(&self.hub_pin);
                if pins.is_empty() {
                    return Err(AgentError::Refused(
                        "every hub key this agent knew was retired; re-enroll".into(),
                    ));
                }
                if pins != [self.hub_pin.clone()] {
                    let (cert, der) = {
                        let c = self
                            .creds
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        (c.0.clone(), c.1.clone_key())
                    };
                    tls = Arc::new(tls::client_config_any(cert, der, pins, ALPN)?);
                }
            }
        }
        let tcp = tokio::select! {
            () = cancel.cancelled() => return Ok(Ended::Cancelled),
            r = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&self.hub_address)) => {
                r.map_err(|_| AgentError::Timeout("connect"))??
            }
        };
        tcp.set_nodelay(true)?;
        // SNI is disabled in the config; the name only satisfies the API.
        let name = ServerName::try_from("filebrowser-cp")
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let stream = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            TlsConnector::from(tls).connect(name, tcp),
        )
        .await
        .map_err(|_| AgentError::Timeout("tls handshake"))??;
        let want = if self.enroll.is_some() {
            ENROLL_ALPN
        } else {
            ALPN
        };
        if stream.get_ref().1.alpn_protocol() != Some(want) {
            return Err(AgentError::Alpn);
        }
        tracing::info!(hub = %self.hub_address, enrolling = self.enroll.is_some(), "connected to control plane");
        #[cfg(unix)]
        self.live.connected();

        let (tx, mut rx) = mpsc::channel(4);
        let mut svc = AgentService::new(id, self.version.clone())
            .with_events(tx)
            .with_files(self.files.clone());
        if let Some(p) = &self.key_path {
            svc = svc
                .with_key_path(p.clone())
                .with_hub_pin(self.hub_pin.clone())
                .with_rotation_keys(self.rotation_keys.clone());
        }
        if let Some(token) = &self.enroll {
            svc = svc.enrolling(token.clone());
        }
        let svc = AgentServer::new(svc)
            .max_decoding_message_size(MAX_MSG_BYTES)
            .max_encoding_message_size(MAX_MSG_BYTES);
        let mut http2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        http2
            .timer(TokioTimer::new())
            .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
            .max_header_list_size(MAX_HEADER_BYTES)
            .keep_alive_interval(KEEPALIVE_INTERVAL)
            .keep_alive_timeout(KEEPALIVE_TIMEOUT);
        let conn = http2.serve_connection(TokioIo::new(stream), TowerToHyperService::new(svc));
        tokio::pin!(conn);

        let ev = tokio::select! {
            // Dropping `conn` closes the socket.
            () = cancel.cancelled() => return Ok(Ended::Cancelled),
            r = &mut conn => {
                r?;
                return Err(AgentError::Closed);
            }
            Some(ev) = rx.recv() => ev,
        };
        // Let the answer reach the hub; it closes the connection next.
        let _ = tokio::time::timeout(FINAL_GRACE, &mut conn).await;
        Ok(Ended::Event(ev))
    }
}

/// Uniform jitter in [d/2, d], from the system CSPRNG.
fn jitter(d: Duration) -> Duration {
    let mut b = [0u8; 8];
    let r = aws_lc_rs::rand::fill(&mut b).map_or(0, |()| u64::from_le_bytes(b));
    let half = d / 2;
    let span = u64::try_from(half.as_millis()).unwrap_or(u64::MAX).max(1);
    half + Duration::from_millis(r % (span + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_in_range() {
        for _ in 0..1000 {
            let j = jitter(Duration::from_secs(2));
            assert!(
                j >= Duration::from_secs(1) && j <= Duration::from_secs(2),
                "{j:?}"
            );
        }
    }

    #[tokio::test]
    async fn connect_refused_and_cancel() {
        let key = NodeKey::generate().unwrap();
        // Port 1 on loopback: nothing listens there.
        let a = Agent::new("127.0.0.1:1".into(), key.pin(), &key, "t".into()).unwrap();
        assert_eq!(a.id(), key.pin().agent_id());
        let cancel = CancellationToken::new();
        assert!(matches!(
            a.connect_once(&cancel).await,
            Err(AgentError::Io(_))
        ));

        // run() returns promptly once cancelled, even mid-backoff.
        let c2 = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            c2.cancel();
        });
        let stopped = tokio::time::timeout(Duration::from_secs(5), a.run(cancel))
            .await
            .expect("run did not stop");
        assert_eq!(stopped, Stopped::Cancelled);
        assert!(matches!(
            a.enroll(&CancellationToken::new()).await,
            Err(AgentError::Refused(_))
        ));
    }
}
