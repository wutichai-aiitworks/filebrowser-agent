//! P1 enrollment against the real agent library: token → pending →
//! approve → session → revoke, and every refusal the spec lists (expired,
//! reused, wrong source, wrong host, closed window).

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use fbagent_core::enroll::{self, EnrollToken};
use fbagent_core::identity::NodeKey;
use fbhub::hub::{Hub, HubConfig};
use fbhub::registry::{AgentState, Registry};
use filebrowser_agent::agent::{Agent, AgentError, Stopped};
use ipnet::IpNet;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const WAIT: Duration = Duration::from_secs(5);
const TTL: Duration = Duration::from_secs(60);

async fn start(allow: &str) -> (Arc<Hub>, String) {
    let hub = Hub::new(HubConfig {
        rotation_keys: vec![],
        key: NodeKey::generate().unwrap(),
        registry: Arc::new(Registry::memory()),
        allow: vec![allow.parse::<IpNet>().unwrap()],
        max_handshakes: 0,
        per_ip_per_min: 0,
        heartbeat: Some(Duration::from_secs(1)),
        key_path: None,
    })
    .unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let h = hub.clone();
    tokio::spawn(async move { h.serve(ln).await });
    wait("serving", || hub.advertised().is_some()).await;
    (hub, addr)
}

async fn wait(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn enroll_with(token: &EnrollToken, k: &NodeKey) -> Result<(), AgentError> {
    let a = Agent::enrolling(token.clone(), k, "test".into()).unwrap();
    tokio::time::timeout(WAIT, a.enroll(&CancellationToken::new()))
        .await
        .expect("enrollment did not finish")
        .map(|_| ())
}

fn refused(r: Result<(), AgentError>, want: &str) {
    match r {
        Err(AgentError::Refused(why)) => assert!(why.contains(want), "{why}"),
        other => panic!("want refusal {want:?}, got {other:?}"),
    }
}

#[tokio::test]
async fn enroll_pending_approve_session_revoke() {
    let (hub, addr) = start("127.0.0.0/8").await;
    let reg = hub.registry();
    let (token, expires) = hub.issue_token("web-1", "", TTL).unwrap();
    assert!(expires > 0);
    assert_eq!(token.hub_pin, hub.pin());
    assert_eq!(token.address, addr);

    let k = NodeKey::generate().unwrap();
    let id = k.pin().agent_id();
    enroll_with(&token, &k).await.unwrap();
    let rec = &reg.agents()[0];
    assert_eq!(
        (rec.agent_id.as_str(), rec.state),
        (id.as_str(), AgentState::Pending)
    );
    assert_eq!(rec.name, "web-1");
    assert!(reg.tokens().is_empty(), "token burned");
    assert!(
        hub.sessions().is_empty(),
        "enrolling never yields a session"
    );

    // Pending: refused. With a token outstanding the key passes TLS and is
    // refused after it; with none it is refused in the handshake. Both.
    let session = |k: &NodeKey| Agent::new(addr.clone(), hub.pin(), k, "t".into()).unwrap();
    let (other, _) = hub.issue_token("keep-window-open", "", TTL).unwrap();
    let res = session(&k).connect_once(&CancellationToken::new()).await;
    assert!(res.is_err(), "pending agent got a session (window open)");
    reg.cancel(&other.id).unwrap();
    let res = session(&k).connect_once(&CancellationToken::new()).await;
    assert!(res.is_err(), "pending agent got a session (window closed)");
    assert!(hub.sessions().is_empty());

    // Approve needs the compared fingerprint.
    assert!(
        hub.approve(&id, &NodeKey::generate().unwrap().pin())
            .is_err()
    );
    assert!(hub.approve("nobody", &k.pin()).is_err());
    hub.approve(&id, &k.pin()).unwrap();

    let cancel = CancellationToken::new();
    let agent = session(&k);
    let run = tokio::spawn(async move { agent.run(cancel).await });
    wait("session", || hub.session(&id).is_some()).await;

    // Revoke: the agent is told, stops for good, and its key is refused.
    let (rec, was_connected) = hub.revoke(&id).await.unwrap();
    assert!(was_connected);
    assert_eq!(rec.state, AgentState::Revoked);
    let stopped = tokio::time::timeout(WAIT, run)
        .await
        .expect("agent kept running")
        .unwrap();
    assert_eq!(stopped, Stopped::Revoked);
    wait("session gone", || hub.sessions().is_empty()).await;
    assert!(
        session(&k)
            .connect_once(&CancellationToken::new())
            .await
            .is_err()
    );
    assert!(hub.revoke(&id).await.is_err(), "revoked twice");

    // The same key can't come back through a fresh token either: a known
    // key never benefits from the open window, so it is refused in the
    // handshake and the token is not even spent.
    let (again, _) = hub.issue_token("web-1", "", TTL).unwrap();
    let res = enroll_with(&again, &k).await;
    assert!(
        res.is_err() && !matches!(res, Err(AgentError::Refused(_))),
        "{res:?}"
    );
    assert_eq!(reg.tokens().len(), 1, "token spent by a revoked key");
}

#[tokio::test]
async fn revoke_pending_and_offline_agents() {
    let (hub, _) = start("127.0.0.0/8").await;
    let (token, _) = hub.issue_token("a", "", TTL).unwrap();
    let k = NodeKey::generate().unwrap();
    enroll_with(&token, &k).await.unwrap();
    let (rec, was_connected) = hub.revoke(&k.pin().agent_id()).await.unwrap();
    assert_eq!(rec.state, AgentState::Revoked);
    assert!(!was_connected);
    assert!(
        hub.approve(&rec.agent_id, &k.pin()).is_err(),
        "approve after revoke"
    );
}

#[tokio::test]
async fn reused_token_is_refused() {
    let (hub, _) = start("127.0.0.0/8").await;
    let (token, _) = hub.issue_token("a", "", TTL).unwrap();
    // A second token keeps the window open, so the reuse reaches the token
    // check instead of failing in the handshake.
    hub.issue_token("keep-open", "", TTL).unwrap();
    enroll_with(&token, &NodeKey::generate().unwrap())
        .await
        .unwrap();
    refused(
        enroll_with(&token, &NodeKey::generate().unwrap()).await,
        "invalid or already used",
    );
    assert_eq!(hub.registry().agents().len(), 1);
}

#[tokio::test]
async fn expired_token_is_refused() {
    let (hub, _) = start("127.0.0.0/8").await;
    let (token, _) = hub.issue_token("a", "", Duration::from_secs(1)).unwrap();
    hub.issue_token("keep-open", "", TTL).unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    refused(
        enroll_with(&token, &NodeKey::generate().unwrap()).await,
        "expired",
    );
    assert!(hub.registry().agents().is_empty());
}

#[tokio::test]
async fn wrong_source_is_refused_before_tls_and_keeps_the_token() {
    let (hub, _) = start("10.0.0.0/8").await;
    let (token, _) = hub.issue_token("a", "", TTL).unwrap();
    let res = enroll_with(&token, &NodeKey::generate().unwrap()).await;
    assert!(
        res.is_err() && !matches!(res, Err(AgentError::Refused(_))),
        "{res:?}"
    );
    // Dropped before TLS: the token was never presented, so it survives.
    assert_eq!(hub.registry().tokens().len(), 1);
    assert!(hub.registry().agents().is_empty());
}

#[tokio::test]
async fn wrong_host_is_refused() {
    let (hub, _) = start("127.0.0.0/8").await;
    let (token, _) = hub.issue_token("db-1", "db-1.invalid", TTL).unwrap();
    refused(
        enroll_with(&token, &NodeKey::generate().unwrap()).await,
        "does not match",
    );
    assert!(hub.registry().tokens().is_empty(), "burned anyway");
}

#[tokio::test]
async fn closed_window_and_forged_tokens() {
    let (hub, _) = start("127.0.0.0/8").await;
    let addr = hub.advertised().unwrap().to_string();
    let forged = EnrollToken::new(
        enroll::generate_token_id().unwrap(),
        *enroll::generate_secret().unwrap(),
        hub.pin(),
        addr.clone(),
    );
    // No token outstanding: refused in the handshake, not by the token check.
    let res = enroll_with(&forged, &NodeKey::generate().unwrap()).await;
    assert!(
        matches!(
            res,
            Err(AgentError::Tls(_) | AgentError::Io(_) | AgentError::Http(_))
        ),
        "{res:?}"
    );

    // Window open: the forged token reaches the check and is refused.
    hub.issue_token("real", "", TTL).unwrap();
    refused(
        enroll_with(&forged, &NodeKey::generate().unwrap()).await,
        "invalid or already used",
    );

    // A token pinned to some other hub is refused by the agent itself.
    let wrong_hub = EnrollToken::new(
        forged.id.clone(),
        *forged.secret(),
        NodeKey::generate().unwrap().pin(),
        addr,
    );
    let err = enroll_with(&wrong_hub, &NodeKey::generate().unwrap())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match pinned"), "{err}");
    assert_eq!(hub.registry().tokens().len(), 1, "real token untouched");
}
