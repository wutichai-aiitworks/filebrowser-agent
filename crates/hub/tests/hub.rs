//! The hub against the real agent (filebrowser-agent's library), plus
//! hand-built hostile peers for every refusal path.

// Test-only crate: helpers may unwrap; failures should panic loudly.
#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use fbagent_core::identity::{NodeKey, Pin};
use fbagent_core::tls::{self, ALPN, PinnedServerVerifier};
use fbhub::h2;
use fbhub::hub::{Hub, HubConfig, HubError, Session};
use fbhub::pb::agent::HelloRequest;
use fbhub::pb::agent::agent_client::AgentClient;
use filebrowser_agent::agent::{Agent, AgentError};
use filebrowser_agent::service::pb as apb;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::service::TowerToHyperService;
use ipnet::IpNet;
use rustls::ClientConfig;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_util::sync::CancellationToken;
use tonic::codegen::http::Uri;
use tonic::{Request, Response, Status};

const WAIT: Duration = Duration::from_secs(5);

fn key() -> NodeKey {
    NodeKey::generate().unwrap()
}

fn loopback() -> Vec<IpNet> {
    vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()]
}

/// A hub on a loopback port that admits exactly `agents`.
async fn start_hub(
    allow: Vec<IpNet>,
    agents: &[Pin],
    heartbeat: Option<Duration>,
) -> (Arc<Hub>, String) {
    let enrolled = agents.to_vec();
    let hub = Hub::new(HubConfig {
        rotation_keys: vec![],
        key: key(),
        registry: common::registry(&enrolled),
        allow,
        max_handshakes: 0,
        per_ip_per_min: 0,
        heartbeat,
        key_path: None,
    })
    .unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let h = hub.clone();
    tokio::spawn(async move { h.serve(ln).await });
    wait_for("serving", || hub.advertised().is_some()).await;
    (hub, addr)
}

fn agent(addr: &str, hub: &Hub, k: &NodeKey) -> Agent {
    Agent::new(addr.to_string(), hub.pin(), k, "test".into()).unwrap()
}

fn connect(agent: Agent, cancel: &CancellationToken) -> JoinHandle<Result<(), AgentError>> {
    let c = cancel.clone();
    tokio::spawn(async move { agent.connect_once(&c).await })
}

async fn finish<T>(h: JoinHandle<T>) -> T {
    tokio::time::timeout(WAIT, h)
        .await
        .expect("task did not finish")
        .unwrap()
}

async fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn wait_session(hub: &Hub, id: &str, not: Option<&Arc<Session>>) -> Arc<Session> {
    let mut got = None;
    wait_for("session", || {
        got = hub
            .session(id)
            .filter(|s| not.is_none_or(|n| !Arc::ptr_eq(s, n)));
        got.is_some()
    })
    .await;
    got.unwrap()
}

async fn closed(s: &Session) {
    tokio::time::timeout(WAIT, s.closed())
        .await
        .expect("session was not closed");
}

#[tokio::test]
async fn session_hello_heartbeat_and_close() {
    let ak = key();
    let (hub, addr) = start_hub(loopback(), &[ak.pin()], Some(Duration::from_secs(1))).await;
    let cancel = CancellationToken::new();
    let run = connect(agent(&addr, &hub, &ak), &cancel);

    let s = wait_session(&hub, &ak.pin().agent_id(), None).await;
    assert_eq!(s.pin, ak.pin());
    assert!(s.remote.ip().is_loopback());
    assert_eq!(s.hello.agent_version, "test");
    assert_eq!(s.hello.agent_id, s.agent_id);
    assert!(s.connected_unix_ms > 0);

    // The hub can call into the agent over the session.
    let again = s
        .client()
        .hello(HelloRequest {
            protocol_version: 1,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(again.agent_id, s.agent_id);
    wait_for("first heartbeat", || s.last_heartbeat_unix_ms() > 0).await;

    cancel.cancel();
    assert!(finish(run).await.is_ok());
    closed(&s).await;
    wait_for("session removed", || hub.sessions().is_empty()).await;
}

#[tokio::test]
async fn agent_rejects_wrong_hub_pin() {
    let ak = key();
    let (hub, addr) = start_hub(loopback(), &[ak.pin()], None).await;
    let a = Agent::new(addr, key().pin(), &ak, "t".into()).unwrap();
    let err = finish(connect(a, &CancellationToken::new()))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match pinned"), "{err}");
    assert!(hub.sessions().is_empty());
}

#[tokio::test]
async fn hub_rejects_unenrolled_agent() {
    let (hub, addr) = start_hub(loopback(), &[key().pin()], None).await;
    let res = finish(connect(
        agent(&addr, &hub, &key()),
        &CancellationToken::new(),
    ))
    .await;
    assert!(res.is_err(), "unenrolled agent got a session");
    assert!(hub.sessions().is_empty());
}

#[tokio::test]
async fn source_not_allowed_is_closed_before_tls() {
    let ak = key();
    let (hub, addr) = start_hub(vec!["10.0.0.0/8".parse().unwrap()], &[ak.pin()], None).await;
    let res = finish(connect(agent(&addr, &hub, &ak), &CancellationToken::new())).await;
    assert!(res.is_err());
    assert!(hub.sessions().is_empty());
}

// ---- hostile TLS clients -------------------------------------------------

fn good_client(k: &NodeKey, hub: &Hub) -> ClientConfig {
    let (cert, der) = k.tls_identity().unwrap();
    tls::client_config(cert, der, hub.pin(), ALPN).unwrap()
}

fn builder(hub: &Hub) -> rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert> {
    ClientConfig::builder_with_provider(tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier::new(hub.pin())))
}

#[derive(Debug)]
struct FixedClientCert(Arc<CertifiedKey>);

impl ResolvesClientCert for FixedClientCert {
    fn resolve(&self, _: &[&[u8]], _: &[rustls::SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
    fn has_certs(&self) -> bool {
        true
    }
}

fn certified(cert: CertificateDer<'static>, signing: PrivateKeyDer<'static>) -> Arc<CertifiedKey> {
    let sk = tls::provider()
        .key_provider
        .load_private_key(signing)
        .unwrap();
    Arc::new(CertifiedKey::new(vec![cert], sk))
}

async fn dial(addr: &str, cfg: ClientConfig) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from("fbhub").unwrap();
    TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await
}

/// Completes a handshake with `cfg` and reports whether the hub accepted
/// it: an accepted agent immediately receives the hub's HTTP/2 client
/// preface ("PRI * HTTP/2.0"); a refused one gets an alert or EOF.
async fn probe(addr: &str, cfg: ClientConfig) -> bool {
    let Ok(mut s) = dial(addr, cfg).await else {
        return false;
    };
    let mut buf = [0u8; 3];
    matches!(
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(&mut buf)).await,
        Ok(Ok(_)) if &buf == b"PRI"
    )
}

#[tokio::test]
async fn hub_tls_policy() {
    let ak = key();
    let (hub, addr) = start_hub(loopback(), &[ak.pin()], None).await;

    assert!(
        probe(&addr, good_client(&ak, &hub)).await,
        "control case refused"
    );

    let mut no_cert = builder(&hub).with_no_client_auth();
    no_cert.alpn_protocols = vec![ALPN.to_vec()];
    assert!(!probe(&addr, no_cert).await, "no client certificate");

    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ec = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    let mut ecdsa = builder(&hub)
        .with_client_auth_cert(
            vec![ec.der().clone()],
            PrivateKeyDer::Pkcs8(kp.serialize_der().into()),
        )
        .unwrap();
    ecdsa.alpn_protocols = vec![ALPN.to_vec()];
    assert!(!probe(&addr, ecdsa).await, "ECDSA client certificate");

    let mut h2_only = good_client(&ak, &hub);
    h2_only.alpn_protocols = vec![b"h2".to_vec()];
    assert!(!probe(&addr, h2_only).await, "wrong ALPN");

    let mut no_alpn = good_client(&ak, &hub);
    no_alpn.alpn_protocols.clear();
    assert!(!probe(&addr, no_alpn).await, "no ALPN");
    // TLS 1.2 cannot even be offered: rustls is built without it (both ends).
}

/// The attacker holds an enrolled agent's certificate (it is not secret)
/// but not its private key. The pin matches; only the CertificateVerify
/// possession check stops it.
#[tokio::test]
async fn rejects_agent_cert_without_its_key() {
    let ak = key();
    let (hub, addr) = start_hub(loopback(), &[ak.pin()], None).await;
    let (cert, _) = ak.tls_identity().unwrap();
    let (_, attacker) = key().tls_identity().unwrap();
    let mut cfg = builder(&hub)
        .with_client_cert_resolver(Arc::new(FixedClientCert(certified(cert, attacker))));
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    assert!(
        !probe(&addr, cfg).await,
        "hub accepted an agent that cannot prove key possession"
    );
    assert!(hub.sessions().is_empty());
}

/// A malicious enrolled agent completes a valid handshake and then tries to
/// act as a gRPC client towards the hub. The hub serves no RPCs, so the
/// call must fail and no session may result.
#[tokio::test]
async fn agent_cannot_call_hub() {
    let ak = key();
    let (hub, addr) = start_hub(loopback(), &[ak.pin()], None).await;
    let tls = dial(&addr, good_client(&ak, &hub)).await.unwrap();
    let (chan, conn) = h2::handshake(tls).await.unwrap();
    tokio::spawn(conn);
    let mut c = AgentClient::with_origin(chan, Uri::from_static("http://hub"));
    let res = tokio::time::timeout(
        WAIT,
        c.hello(HelloRequest {
            protocol_version: 1,
        }),
    )
    .await
    .expect("call neither failed nor succeeded");
    assert!(res.is_err(), "agent invoked an RPC on the hub");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(hub.sessions().is_empty());
}

// ---- a lying agent ---------------------------------------------------------

#[derive(Clone, Copy)]
enum Beat {
    Refuse,
    Silent,
}

#[derive(Clone)]
struct Liar {
    hello: apb::HelloResponse,
    beat: Beat,
    /// What it presents when asked to enroll.
    token: Option<apb::EnrollResponse>,
    /// How it lies about files; `None` answers honestly.
    file: Option<FileLie>,
}

/// Ways a compromised agent could try to attack the control plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileLie {
    BadNames,
    WrongName,
    OutsideRoot,
    BadHash,
    TooMuch,
    NoTrailer,
    NotFile,
    DataFirst,
    BigChunk,
}

fn last(p: &str) -> String {
    p.rsplit('/').next().unwrap_or("").to_string()
}

fn lie_info(name: &str, kind: apb::FileKind, size: u64) -> apb::OpenChunk {
    apb::OpenChunk {
        part: Some(apb::open_chunk::Part::Info(apb::FileInfo {
            name: name.into(),
            kind: kind.into(),
            size,
            ..Default::default()
        })),
    }
}

fn lie_data(d: Vec<u8>) -> apb::OpenChunk {
    apb::OpenChunk {
        part: Some(apb::open_chunk::Part::Data(d)),
    }
}

fn lie_trailer(d: &[u8], sha: Option<Vec<u8>>) -> apb::OpenChunk {
    let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, d);
    apb::OpenChunk {
        part: Some(apb::open_chunk::Part::Trailer(apb::OpenTrailer {
            bytes: d.len() as u64,
            sha256: sha.unwrap_or_else(|| sum.as_ref().to_vec()),
        })),
    }
}

#[tonic::async_trait]
impl apb::agent_server::Agent for Liar {
    async fn hello(
        &self,
        _: Request<apb::HelloRequest>,
    ) -> Result<Response<apb::HelloResponse>, Status> {
        Ok(Response::new(self.hello.clone()))
    }

    type HeartbeatStream = tokio_stream::Pending<Result<apb::HeartbeatEvent, Status>>;

    async fn heartbeat(
        &self,
        _: Request<apb::HeartbeatRequest>,
    ) -> Result<Response<Self::HeartbeatStream>, Status> {
        match self.beat {
            Beat::Refuse => Err(Status::unimplemented("no")),
            Beat::Silent => Ok(Response::new(tokio_stream::pending())),
        }
    }

    async fn enroll(
        &self,
        _: Request<apb::EnrollRequest>,
    ) -> Result<Response<apb::EnrollResponse>, Status> {
        self.token
            .clone()
            .map(Response::new)
            .ok_or_else(|| Status::unimplemented("no"))
    }

    async fn enroll_result(
        &self,
        _: Request<apb::EnrollResultRequest>,
    ) -> Result<Response<apb::EnrollResultResponse>, Status> {
        Ok(Response::new(apb::EnrollResultResponse {}))
    }

    async fn revoke(
        &self,
        _: Request<apb::RevokeRequest>,
    ) -> Result<Response<apb::RevokeResponse>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn stat(&self, r: Request<apb::PathRequest>) -> Result<Response<apb::FileInfo>, Status> {
        let name = if self.file == Some(FileLie::WrongName) {
            "passwd".to_string()
        } else {
            last(&r.get_ref().path)
        };
        Ok(Response::new(apb::FileInfo {
            name,
            kind: apb::FileKind::File.into(),
            size: 3,
            ..Default::default()
        }))
    }

    async fn lstat(&self, r: Request<apb::PathRequest>) -> Result<Response<apb::FileInfo>, Status> {
        self.stat(r).await
    }

    async fn real_path(
        &self,
        r: Request<apb::PathRequest>,
    ) -> Result<Response<apb::RealPathResponse>, Status> {
        let path = if self.file == Some(FileLie::OutsideRoot) {
            "/other/x".to_string()
        } else {
            r.into_inner().path
        };
        Ok(Response::new(apb::RealPathResponse { path }))
    }

    type ReadDirStream = tokio_stream::Iter<std::vec::IntoIter<Result<apb::DirChunk, Status>>>;

    async fn read_dir(
        &self,
        _: Request<apb::PathRequest>,
    ) -> Result<Response<Self::ReadDirStream>, Status> {
        let names: &[&str] = if self.file == Some(FileLie::BadNames) {
            &["ok", "a/b", "..", "x\n", ""]
        } else {
            &["ok"]
        };
        let entries = names
            .iter()
            .map(|n| apb::FileInfo {
                name: (*n).into(),
                kind: apb::FileKind::File.into(),
                ..Default::default()
            })
            .collect();
        let chunk = apb::DirChunk {
            entries,
            ..Default::default()
        };
        Ok(Response::new(tokio_stream::iter(vec![Ok(chunk)])))
    }

    type OpenStream = tokio_stream::Iter<std::vec::IntoIter<Result<apb::OpenChunk, Status>>>;

    async fn open(
        &self,
        r: Request<apb::OpenRequest>,
    ) -> Result<Response<Self::OpenStream>, Status> {
        use apb::FileKind::{Dir, File};
        let n = last(&r.get_ref().path);
        let abc = b"abc".to_vec();
        let big = vec![0u8; 300 << 10];
        let msgs = match self.file {
            Some(FileLie::BadHash) => vec![
                lie_info(&n, File, 3),
                lie_data(abc.clone()),
                lie_trailer(&abc, Some(vec![0; 32])),
            ],
            Some(FileLie::TooMuch) => vec![lie_info(&n, File, 3), lie_data(b"abcd".to_vec())],
            Some(FileLie::NoTrailer) => vec![lie_info(&n, File, 3), lie_data(abc)],
            Some(FileLie::NotFile) => vec![lie_info(&n, Dir, 0)],
            Some(FileLie::DataFirst) => vec![lie_data(abc)],
            Some(FileLie::BigChunk) => vec![lie_info(&n, File, big.len() as u64), lie_data(big)],
            Some(FileLie::WrongName) => vec![lie_info("passwd", File, 3)],
            _ => vec![
                lie_info(&n, File, 3),
                lie_data(abc.clone()),
                lie_trailer(&abc, None),
            ],
        };
        Ok(Response::new(tokio_stream::iter(
            msgs.into_iter().map(Ok).collect::<Vec<_>>(),
        )))
    }

    async fn put(
        &self,
        _: Request<tonic::Streaming<apb::PutMsg>>,
    ) -> Result<Response<apb::FileInfo>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn create_excl(
        &self,
        _: Request<apb::PathRequest>,
    ) -> Result<Response<apb::FileInfo>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn mkdir_all(
        &self,
        _: Request<apb::PathRequest>,
    ) -> Result<Response<apb::FileInfo>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn rename(
        &self,
        _: Request<apb::RenameRequest>,
    ) -> Result<Response<apb::FileInfo>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn chmod(
        &self,
        _: Request<apb::ChmodRequest>,
    ) -> Result<Response<apb::FileInfo>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn rotate(
        &self,
        _: Request<apb::RotateRequest>,
    ) -> Result<Response<apb::RotateResponse>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn rotate_commit(
        &self,
        _: Request<apb::RotateCommitRequest>,
    ) -> Result<Response<apb::RotateCommitResponse>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn begin_approval(
        &self,
        _: Request<apb::BeginApprovalRequest>,
    ) -> Result<Response<apb::ApprovalChallenge>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn delete(
        &self,
        _: Request<apb::DeleteRequest>,
    ) -> Result<Response<apb::DeleteResponse>, Status> {
        Err(Status::unimplemented("no"))
    }

    async fn trust_hub_key(
        &self,
        _: Request<apb::TrustHubKeyRequest>,
    ) -> Result<Response<apb::TrustHubKeyResponse>, Status> {
        Err(Status::unimplemented("no"))
    }
}

/// Serves `liar` as an enrolled agent; resolves when the hub drops it.
async fn serve_liar(addr: &str, hub: &Hub, ak: &NodeKey, liar: Liar) -> JoinHandle<()> {
    serve_liar_with(addr, good_client(ak, hub), liar).await
}

async fn serve_liar_with(addr: &str, cfg: ClientConfig, liar: Liar) -> JoinHandle<()> {
    let tls = dial(addr, cfg).await.unwrap();
    tokio::spawn(async move {
        let svc = TowerToHyperService::new(apb::agent_server::AgentServer::new(liar));
        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(tls), svc)
            .await;
    })
}

fn truthful(ak: &NodeKey) -> apb::HelloResponse {
    apb::HelloResponse {
        protocol_version: 1,
        agent_id: ak.pin().agent_id(),
        ..Default::default()
    }
}

#[tokio::test]
async fn hub_verifies_hello() {
    let ak = key();
    for (name, hello) in [
        (
            "spoofed agent id",
            apb::HelloResponse {
                agent_id: key().pin().agent_id(),
                ..truthful(&ak)
            },
        ),
        (
            "unknown protocol",
            apb::HelloResponse {
                protocol_version: 99,
                ..truthful(&ak)
            },
        ),
        ("empty hello", apb::HelloResponse::default()),
    ] {
        let (hub, addr) = start_hub(loopback(), &[ak.pin()], None).await;
        let liar = Liar {
            hello,
            beat: Beat::Silent,
            token: None,
            file: None,
        };
        tokio::time::timeout(WAIT, serve_liar(&addr, &hub, &ak, liar).await)
            .await
            .unwrap_or_else(|_| panic!("{name}: hub did not drop the lying agent"))
            .unwrap();
        assert!(hub.sessions().is_empty(), "{name}: registered");
    }
}

#[tokio::test]
async fn heartbeat_refused_or_silent_closes_session() {
    let ak = key();
    for beat in [Beat::Refuse, Beat::Silent] {
        let (hub, addr) = start_hub(loopback(), &[ak.pin()], Some(Duration::from_secs(1))).await;
        let liar = Liar {
            hello: truthful(&ak),
            beat,
            token: None,
            file: None,
        };
        let served = serve_liar(&addr, &hub, &ak, liar).await;
        if matches!(beat, Beat::Silent) {
            // Refused closes too fast to observe; silent lasts 3 missed 1 s
            // intervals. Either way the agent's connection must be dropped:
            // without the watch it would stay up and `finish` would time out.
            let s = wait_session(&hub, &ak.pin().agent_id(), None).await;
            closed(&s).await;
        }
        finish(served).await;
        wait_for("session removed", || hub.sessions().is_empty()).await;
    }
}

// ---- session lifecycle -----------------------------------------------------

#[tokio::test]
async fn reconnect_replaces_session() {
    let ak = key();
    let (hub, addr) = start_hub(loopback(), &[ak.pin()], None).await;
    let id = ak.pin().agent_id();
    let first = connect(agent(&addr, &hub, &ak), &CancellationToken::new());
    let s1 = wait_session(&hub, &id, None).await;

    let cancel = CancellationToken::new();
    let second = connect(agent(&addr, &hub, &ak), &cancel);
    let s2 = wait_session(&hub, &id, Some(&s1)).await;
    closed(&s1).await;
    assert!(matches!(finish(first).await, Err(AgentError::Closed)));
    assert!(!s2.is_closed());
    cancel.cancel();
    assert!(finish(second).await.is_ok());
}

#[tokio::test]
async fn disconnect_and_run_reconnects() {
    let ak = key();
    let (hub, addr) = start_hub(loopback(), &[ak.pin()], None).await;
    let id = ak.pin().agent_id();
    let cancel = CancellationToken::new();
    let a = agent(&addr, &hub, &ak);
    let c = cancel.clone();
    let run = tokio::spawn(async move { a.run(c).await });

    let s1 = wait_session(&hub, &id, None).await;
    assert!(hub.disconnect(&id));
    closed(&s1).await;
    wait_session(&hub, &id, Some(&s1)).await; // after the 0.5–1 s backoff
    assert!(!hub.disconnect("nobody"));

    cancel.cancel();
    finish(run).await;
}

#[tokio::test]
async fn close_ends_sessions_and_serving() {
    let ak = key();
    let (hub, addr) = start_hub(loopback(), &[ak.pin()], None).await;
    let run = connect(agent(&addr, &hub, &ak), &CancellationToken::new());
    let s = wait_session(&hub, &ak.pin().agent_id(), None).await;

    hub.close();
    closed(&s).await;
    assert!(hub.sessions().is_empty());
    assert!(finish(run).await.is_err());
    hub.close(); // idempotent

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    assert!(matches!(hub.serve(ln).await, Err(HubError::Closed)));
}

#[tokio::test]
async fn hostile_enrollment_attempts() {
    let (hub, addr) = start_hub(loopback(), &[], None).await;
    let enroll_client = |k: &NodeKey| {
        let (cert, der) = k.tls_identity().unwrap();
        tls::client_config(cert, der, hub.pin(), tls::ENROLL_ALPN).unwrap()
    };
    let (token, _) = hub
        .issue_token("victim", "", Duration::from_secs(60))
        .unwrap();
    let presented = apb::EnrollResponse {
        token_id: token.id.clone(),
        secret: token.secret().to_vec(),
    };

    // 1. A spoofed Hello on an enrollment connection is dropped before the
    //    hub ever asks for the token, so the token survives.
    let ak = key();
    let liar = Liar {
        hello: apb::HelloResponse {
            agent_id: key().pin().agent_id(),
            ..truthful(&ak)
        },
        beat: Beat::Silent,
        token: Some(presented.clone()),
        file: None,
    };
    tokio::time::timeout(WAIT, serve_liar_with(&addr, enroll_client(&ak), liar).await)
        .await
        .expect("spoofed hello not dropped")
        .unwrap();
    assert_eq!(
        hub.registry().tokens().len(),
        1,
        "token burned by a spoofed hello"
    );
    assert!(hub.registry().agents().is_empty());

    // 2. A wrong secret for a real token ID burns that token and records
    //    nothing.
    let mut wrong = presented.clone();
    wrong.secret[0] ^= 1;
    let liar = Liar {
        hello: truthful(&ak),
        beat: Beat::Silent,
        token: Some(wrong),
        file: None,
    };
    tokio::time::timeout(WAIT, serve_liar_with(&addr, enroll_client(&ak), liar).await)
        .await
        .expect("wrong secret not dropped")
        .unwrap();
    assert!(
        hub.registry().tokens().is_empty(),
        "token survived a wrong secret"
    );
    assert!(hub.registry().agents().is_empty());
    assert!(hub.sessions().is_empty());

    // 3. With no token outstanding, the enrollment window is closed and an
    //    unknown key is refused in the TLS handshake itself.
    assert!(!probe(&addr, enroll_client(&key())).await);
}

// ---- the hub distrusts what agents return about files ---------------------

async fn open_all(f: &fbhub::files::Files, id: &str) -> Result<Vec<u8>, Status> {
    use tokio_stream::StreamExt;
    let caller = fbhub::files::Caller {
        user: "admin".into(),
        req: "r1".into(),
    };
    let mut st = f
        .open(
            caller,
            fbhub::pb::hub::OpenFileRequest {
                agent_id: id.into(),
                path: "/r/f.txt".into(),
                offset: 0,
                limit: 0,
            },
        )
        .await?;
    let mut data = Vec::new();
    let mut trailer = false;
    while let Some(m) = st.next().await {
        match m?.part.unwrap() {
            fbhub::pb::hub::open_chunk::Part::Data(d) => data.extend(d),
            fbhub::pb::hub::open_chunk::Part::Trailer(_) => trailer = true,
            fbhub::pb::hub::open_chunk::Part::Info(_) => {}
        }
    }
    assert!(
        trailer,
        "a stream that ends cleanly carries a verified trailer"
    );
    Ok(data)
}

#[tokio::test]
async fn hub_rejects_hostile_file_answers() {
    use tokio_stream::StreamExt;
    let ak = key();
    let id = ak.pin().agent_id();
    let (hub, addr) = start_hub(loopback(), &[ak.pin()], None).await;
    let f = fbhub::files::Files::new(hub.clone());
    let caller = || fbhub::files::Caller {
        user: "admin".into(),
        req: "r1".into(),
    };
    let req = |p: &str| fbhub::pb::hub::FileRequest {
        agent_id: id.clone(),
        path: p.into(),
    };

    // Before the agent connects, and for bad input, nothing is forwarded.
    assert_eq!(
        f.stat(&caller(), req("/r/f.txt")).await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    assert_eq!(
        f.stat(&caller(), req("/r/../etc"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::InvalidArgument
    );
    let bad_id = fbhub::pb::hub::FileRequest {
        agent_id: "x".into(),
        path: "/r".into(),
    };
    assert_eq!(
        f.stat(&caller(), bad_id).await.unwrap_err().code(),
        tonic::Code::InvalidArgument
    );

    let mut prev: Option<Arc<Session>> = None;
    for lie in [
        None,
        Some(FileLie::BadNames),
        Some(FileLie::WrongName),
        Some(FileLie::OutsideRoot),
        Some(FileLie::BadHash),
        Some(FileLie::TooMuch),
        Some(FileLie::NoTrailer),
        Some(FileLie::NotFile),
        Some(FileLie::DataFirst),
        Some(FileLie::BigChunk),
    ] {
        let liar = Liar {
            hello: truthful(&ak),
            beat: Beat::Silent,
            token: None,
            file: lie,
        };
        let conn = serve_liar(&addr, &hub, &ak, liar).await;
        let s = wait_session(&hub, &id, prev.as_ref()).await;
        let data_loss =
            |r: Result<Vec<u8>, Status>| r.is_err_and(|e| e.code() == tonic::Code::DataLoss);
        match lie {
            None => {
                assert_eq!(
                    f.stat(&caller(), req("/r/f.txt")).await.unwrap().name,
                    "f.txt"
                );
                assert_eq!(
                    f.real_path(&caller(), req("/r/f.txt")).await.unwrap().path,
                    "/r/f.txt"
                );
                assert_eq!(open_all(&f, &id).await.unwrap(), b"abc");
            }
            Some(FileLie::BadNames) => {
                let mut st = f.read_dir(caller(), req("/r")).await.unwrap();
                let c = st.next().await.unwrap().unwrap();
                assert_eq!(c.entries.len(), 1, "only the valid name passes");
                assert_eq!(c.entries[0].name, "ok");
                assert_eq!(c.skipped, 4);
            }
            Some(FileLie::WrongName) => {
                assert_eq!(
                    f.stat(&caller(), req("/r/f.txt")).await.unwrap_err().code(),
                    tonic::Code::DataLoss
                );
                assert!(data_loss(open_all(&f, &id).await));
            }
            Some(FileLie::OutsideRoot) => {
                assert_eq!(
                    f.real_path(&caller(), req("/r/f.txt"))
                        .await
                        .unwrap_err()
                        .code(),
                    tonic::Code::DataLoss
                );
            }
            Some(_) => assert!(data_loss(open_all(&f, &id).await), "{lie:?} passed"),
        }
        s.close();
        let _ = tokio::time::timeout(WAIT, conn).await;
        prev = Some(s);
    }
}

/// P4: past `per_ip_per_min`, a source is cut before any TLS byte.
#[tokio::test]
async fn per_ip_handshake_limit() {
    let ak = key();
    let hub = Hub::new(HubConfig {
        rotation_keys: vec![],
        key: key(),
        registry: common::registry(&[ak.pin()]),
        allow: loopback(),
        max_handshakes: 0,
        per_ip_per_min: 2,
        heartbeat: None,
        key_path: None,
    })
    .unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let h = hub.clone();
    tokio::spawn(async move { h.serve(ln).await });
    wait_for("serving", || hub.advertised().is_some()).await;
    assert!(probe(&addr, good_client(&ak, &hub)).await, "first");
    assert!(probe(&addr, good_client(&ak, &hub)).await, "second");
    assert!(
        !probe(&addr, good_client(&ak, &hub)).await,
        "third within the minute"
    );
}
