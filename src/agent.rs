//! The agent runtime: dial the CP, complete the pinned TLS 1.3 handshake,
//! then serve the Agent gRPC service as the HTTP/2 *server* on that same
//! connection. The CP is the HTTP/2 client; in HTTP/2 only clients open
//! streams, so the agent cannot start a request towards the CP. The agent
//! never listens on a network socket.

use std::sync::Arc;
use std::time::{Duration, Instant};

use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use crate::identity::{AgentKey, Pin};
use crate::service::AgentService;
use crate::service::pb::agent_server::AgentServer;
use crate::tls::{self, ALPN};

/// Caps shared with the Go control plane (`cp-go/wire`).
pub const MAX_MSG_BYTES: usize = 1 << 20;
pub const MAX_HEADER_BYTES: u32 = 16 << 10;
pub const MAX_CONCURRENT_STREAMS: u32 = 8;
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
/// Reconnect backoff bounds.
pub const BACKOFF_MIN: Duration = Duration::from_secs(1);
pub const BACKOFF_MAX: Duration = Duration::from_secs(300);

/// Why a session attempt ended.
#[derive(Debug, thiserror::Error)]
pub enum AgentError {
    #[error("connect: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("{0} timed out")]
    Timeout(&'static str),
    #[error("control plane did not negotiate ALPN fbagent/1")]
    Alpn,
    #[error("http/2: {0}")]
    Http(#[from] hyper::Error),
    #[error("session closed by control plane")]
    Closed,
    #[error(transparent)]
    Identity(#[from] crate::identity::IdentityError),
}

/// A configured agent.
pub struct Agent {
    cp_address: String,
    tls: Arc<ClientConfig>,
    id: String,
    version: String,
}

impl Agent {
    /// Prepares the TLS identity for `key`, pinned to `cp_pin`.
    pub fn new(
        cp_address: String,
        cp_pin: Pin,
        key: &AgentKey,
        version: String,
    ) -> Result<Self, AgentError> {
        let (cert, der) = key.tls_identity()?;
        let tls = Arc::new(tls::client_config(cert, der, cp_pin)?);
        Ok(Self {
            cp_address,
            tls,
            id: key.pin().agent_id(),
            version,
        })
    }

    /// The agent ID derived from the key.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Keeps a session to the CP until `cancel` fires, reconnecting with
    /// jittered exponential backoff. The backoff resets after a session
    /// that lasted longer than `BACKOFF_MAX`.
    pub async fn run(&self, cancel: CancellationToken) {
        let mut backoff = BACKOFF_MIN;
        loop {
            let start = Instant::now();
            let res = self.connect_once(&cancel).await;
            if cancel.is_cancelled() {
                return;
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
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
            backoff = (backoff * 2).min(BACKOFF_MAX);
        }
    }

    /// One session: dial, handshake, serve until the connection ends
    /// (`Err(Closed)` or a transport error) or `cancel` fires (`Ok`).
    pub async fn connect_once(&self, cancel: &CancellationToken) -> Result<(), AgentError> {
        let tcp = tokio::select! {
            () = cancel.cancelled() => return Ok(()),
            r = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(&self.cp_address)) => {
                r.map_err(|_| AgentError::Timeout("connect"))??
            }
        };
        tcp.set_nodelay(true)?;
        // SNI is disabled in the config; the name only satisfies the API.
        let name = ServerName::try_from("filebrowser-cp")
            .map_err(|e| rustls::Error::General(e.to_string()))?;
        let stream = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            TlsConnector::from(self.tls.clone()).connect(name, tcp),
        )
        .await
        .map_err(|_| AgentError::Timeout("tls handshake"))??;
        if stream.get_ref().1.alpn_protocol() != Some(ALPN) {
            return Err(AgentError::Alpn);
        }
        tracing::info!(cp = %self.cp_address, "connected to control plane");

        let svc = AgentServer::new(AgentService::new(self.id.clone(), self.version.clone()))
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

        tokio::select! {
            // Dropping `conn` closes the socket.
            () = cancel.cancelled() => Ok(()),
            r = conn => {
                r?;
                Err(AgentError::Closed)
            }
        }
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
        let key = AgentKey::generate().unwrap();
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
        tokio::time::timeout(Duration::from_secs(5), a.run(cancel))
            .await
            .expect("run did not stop");
    }
}
