//! The agent against an independent, hand-built fake control plane (a bare
//! rustls server and a raw HTTP/2 gRPC client), so the agent is not only
//! ever tested against our own hub. The real hub is covered by
//! crates/hub/tests (library) and crates/hub/tests/e2e.rs (binaries).

// Test-only crate: helpers may unwrap; failures should panic loudly.
#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use filebrowser_agent::agent::{Agent, AgentError};
use filebrowser_agent::identity::NodeKey;
use filebrowser_agent::service::pb::{
    HeartbeatEvent, HeartbeatRequest, HelloRequest, HelloResponse,
};
use filebrowser_agent::tls;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_util::sync::CancellationToken;

const WAIT: Duration = Duration::from_secs(5);

/// Test CP's client verifier: any single ed25519 certificate whose key
/// proves possession.
#[derive(Debug)]
struct AnyEd25519Client;

impl ClientCertVerifier for AnyEd25519Client {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        ee: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        tls::peer_pin(ee)?;
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("no TLS 1.2".into()))
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &tls::provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

#[derive(Debug)]
struct Fixed(Arc<CertifiedKey>);

impl ResolvesServerCert for Fixed {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

/// A certificate for `cert_key` that signs handshakes with `signing_der`.
/// Matching keys give a normal CP; mismatched keys model an attacker who has
/// the CP's public certificate but not its private key.
fn certified(
    cert: CertificateDer<'static>,
    signing_der: PrivateKeyDer<'static>,
) -> Arc<CertifiedKey> {
    let sk = tls::provider()
        .key_provider
        .load_private_key(signing_der)
        .unwrap();
    Arc::new(CertifiedKey::new(vec![cert], sk))
}

fn cp_identity(k: &NodeKey) -> Arc<CertifiedKey> {
    let (cert, der) = k.tls_identity().unwrap();
    certified(cert, der)
}

fn cp_config(id: Arc<CertifiedKey>, alpn: &[&[u8]]) -> ServerConfig {
    let mut c = ServerConfig::builder_with_provider(tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(Arc::new(AnyEd25519Client))
        .with_cert_resolver(Arc::new(Fixed(id)));
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    c
}

async fn listen(cfg: ServerConfig) -> (String, JoinHandle<std::io::Result<TlsStream<TcpStream>>>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let acc = TlsAcceptor::from(Arc::new(cfg));
    let h = tokio::spawn(async move {
        let (s, _) = ln.accept().await?;
        acc.accept(s).await
    });
    (addr, h)
}

fn spawn_agent(agent: Agent, cancel: &CancellationToken) -> JoinHandle<Result<(), AgentError>> {
    let c = cancel.clone();
    tokio::spawn(async move { agent.connect_once(&c).await })
}

async fn finish(h: JoinHandle<Result<(), AgentError>>) -> Result<(), AgentError> {
    tokio::time::timeout(WAIT, h)
        .await
        .expect("agent did not return")
        .unwrap()
}

fn grpc_frame(msg: &impl Message) -> Bytes {
    let mut b = BytesMut::new();
    b.put_u8(0);
    b.put_u32(u32::try_from(msg.encoded_len()).unwrap());
    msg.encode(&mut b).unwrap();
    b.freeze()
}

fn grpc_request(method: &str, body: Bytes) -> hyper::Request<Full<Bytes>> {
    hyper::Request::builder()
        .method("POST")
        .uri(format!("http://agent/fbagent.v1.Agent/{method}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(body))
        .unwrap()
}

#[tokio::test]
async fn session_hello_heartbeat_and_cancel() {
    let cp = NodeKey::generate().unwrap();
    let ak = NodeKey::generate().unwrap();
    let (addr, accept) = listen(cp_config(cp_identity(&cp), &[tls::ALPN])).await;
    let agent = Agent::new(addr, cp.pin(), &ak, "test".into()).unwrap();
    let id = agent.id().to_string();
    let cancel = CancellationToken::new();
    let run = spawn_agent(agent, &cancel);

    let stream = accept.await.unwrap().unwrap();
    let peer = stream.get_ref().1.peer_certificates().unwrap()[0].clone();
    assert_eq!(
        tls::peer_pin(&peer).unwrap(),
        ak.pin(),
        "CP must see the agent's own key"
    );

    let (mut send, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(conn);

    let resp = send
        .send_request(grpc_request(
            "Hello",
            grpc_frame(&HelloRequest {
                protocol_version: 1,
            }),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let collected = resp.into_body().collect().await.unwrap();
    let status = collected
        .trailers()
        .and_then(|t| t.get("grpc-status").cloned());
    let body = collected.to_bytes();
    let hello = HelloResponse::decode(&body[5..]).unwrap();
    assert_eq!(status.unwrap(), "0");
    assert_eq!(hello.agent_id, id);
    assert_eq!(hello.agent_version, "test");
    assert_eq!(hello.protocol_version, 1);

    let resp = send
        .send_request(grpc_request(
            "Heartbeat",
            grpc_frame(&HeartbeatRequest { interval_ms: 1000 }),
        ))
        .await
        .unwrap();
    let mut body = resp.into_body();
    let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(HeartbeatEvent::decode(&data[5..]).unwrap().seq, 1);

    cancel.cancel();
    assert!(finish(run).await.is_ok());
}

#[tokio::test]
async fn session_ends_when_cp_closes() {
    let cp = NodeKey::generate().unwrap();
    let ak = NodeKey::generate().unwrap();
    let (addr, accept) = listen(cp_config(cp_identity(&cp), &[tls::ALPN])).await;
    let cancel = CancellationToken::new();
    let run = spawn_agent(
        Agent::new(addr, cp.pin(), &ak, "t".into()).unwrap(),
        &cancel,
    );
    drop(accept.await.unwrap().unwrap());
    assert!(finish(run).await.is_err());
}

#[tokio::test]
async fn rejects_wrong_cp_pin() {
    let cp = NodeKey::generate().unwrap();
    let ak = NodeKey::generate().unwrap();
    let (addr, _accept) = listen(cp_config(cp_identity(&cp), &[tls::ALPN])).await;
    let other = NodeKey::generate().unwrap().pin();
    let err = finish(spawn_agent(
        Agent::new(addr, other, &ak, "t".into()).unwrap(),
        &CancellationToken::new(),
    ))
    .await
    .unwrap_err();
    assert!(err.to_string().contains("does not match pinned"), "{err}");
}

/// The attacker holds the CP's real certificate (it is public) but not its
/// private key. The pin matches; only the CertificateVerify check stops it.
#[tokio::test]
async fn rejects_cp_cert_without_its_key() {
    let cp = NodeKey::generate().unwrap();
    let attacker = NodeKey::generate().unwrap();
    let (cp_cert, _) = cp.tls_identity().unwrap();
    let (_, attacker_der) = attacker.tls_identity().unwrap();
    let (addr, _accept) = listen(cp_config(certified(cp_cert, attacker_der), &[tls::ALPN])).await;
    let ak = NodeKey::generate().unwrap();
    let res = finish(spawn_agent(
        Agent::new(addr, cp.pin(), &ak, "t".into()).unwrap(),
        &CancellationToken::new(),
    ))
    .await;
    assert!(
        res.is_err(),
        "agent accepted a CP that cannot prove key possession"
    );
}

#[tokio::test]
async fn rejects_non_ed25519_cp() {
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(Vec::<String>::new())
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    let id = certified(
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(kp.serialize_der().into()),
    );
    let (addr, _accept) = listen(cp_config(id, &[tls::ALPN])).await;
    let ak = NodeKey::generate().unwrap();
    let pin = NodeKey::generate().unwrap().pin();
    let res = finish(spawn_agent(
        Agent::new(addr, pin, &ak, "t".into()).unwrap(),
        &CancellationToken::new(),
    ))
    .await;
    assert!(res.is_err());
}

#[tokio::test]
async fn requires_alpn() {
    let ak = NodeKey::generate().unwrap();
    // CP that selects no ALPN: the handshake completes, the agent refuses.
    let cp = NodeKey::generate().unwrap();
    let (addr, _a) = listen(cp_config(cp_identity(&cp), &[])).await;
    let res = finish(spawn_agent(
        Agent::new(addr, cp.pin(), &ak, "t".into()).unwrap(),
        &CancellationToken::new(),
    ))
    .await;
    assert!(matches!(res, Err(AgentError::Alpn)), "{res:?}");

    // CP that only speaks h2: no common protocol, the handshake fails.
    let cp = NodeKey::generate().unwrap();
    let (addr, _a) = listen(cp_config(cp_identity(&cp), &[b"h2"])).await;
    let res = finish(spawn_agent(
        Agent::new(addr, cp.pin(), &ak, "t".into()).unwrap(),
        &CancellationToken::new(),
    ))
    .await;
    assert!(res.is_err());
}
