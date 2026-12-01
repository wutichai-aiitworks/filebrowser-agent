//! P4 key rotation against the real agent library, including an agent that
//! goes offline mid-rotation (resumed on reconnect), one that lost its next
//! key (abandoned, old key still valid), an offline agent, and retired keys.

#![allow(clippy::unwrap_used)]

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use fbagent_core::identity::{NodeKey, Pin};
use fbhub::hub::{Hub, HubConfig, HubError};
use fbhub::pb::agent::{RotateCommitRequest, RotateRequest};
use filebrowser_agent::agent::Agent;
use filebrowser_agent::service::next_key_path;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const WAIT: Duration = Duration::from_secs(10);

async fn wait(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

struct Fx {
    _tmp: tempfile::TempDir,
    hub: Arc<Hub>,
    addr: String,
    key_path: std::path::PathBuf,
    old: Pin,
}

/// A hub, and an active agent whose key lives in a file.
async fn fx() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let key_path = tmp.path().join("agent.key");
    let k = NodeKey::generate().unwrap();
    k.write_file(&key_path).unwrap();
    let hub = Hub::new(HubConfig {
        rotation_keys: vec![],
        key: NodeKey::generate().unwrap(),
        registry: common::registry(&[k.pin()]),
        allow: vec!["127.0.0.0/8".parse().unwrap()],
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
    Fx {
        _tmp: tmp,
        hub,
        addr,
        key_path,
        old: k.pin(),
    }
}

/// Runs an agent from the key file until `cancel`.
fn start_agent(f: &Fx, cancel: &CancellationToken) -> tokio::task::JoinHandle<()> {
    let k = NodeKey::load_file(&f.key_path).unwrap();
    let a = Agent::new(f.addr.clone(), f.hub.pin(), &k, "t".into())
        .unwrap()
        .with_key_path(f.key_path.clone());
    let c = cancel.clone();
    tokio::spawn(async move {
        a.run(c).await;
    })
}

fn file_pin(p: &Path) -> Pin {
    NodeKey::load_file(p).unwrap().pin()
}

#[tokio::test]
async fn rotation_switches_keys_and_retires_the_old_one() {
    let f = fx().await;
    let old_id = f.old.agent_id();
    let cancel = CancellationToken::new();
    start_agent(&f, &cancel);
    wait("session", || f.hub.session(&old_id).is_some()).await;

    let (new, completed) = f.hub.rotate(&old_id, WAIT).await.unwrap();
    assert!(completed, "agent reconnected with the new key");
    assert_eq!(file_pin(&f.key_path), new, "key file replaced");
    assert!(!next_key_path(&f.key_path).exists(), "no pending key left");
    let reg = f.hub.registry();
    let rec = &reg.agents()[0];
    assert_eq!(
        (rec.agent_id.as_str(), rec.pin.as_str()),
        (new.agent_id().as_str(), new.to_string().as_str())
    );
    assert!(rec.next_pin.is_none() && rec.rotated_unix_ms > 0);
    assert_eq!(rec.retired_pins, vec![f.old.to_string()]);
    assert!(
        reg.is_active(&new) && !reg.is_active(&f.old),
        "old key refused"
    );
    assert!(!reg.admits(&f.old), "even at the TLS gate");
    // A retired key can't come back through enrollment either.
    reg.issue("again", "", Duration::from_secs(60)).unwrap();
    assert!(
        !reg.admits(&f.old),
        "not even with the enrollment window open"
    );
    wait("old session gone", || f.hub.session(&old_id).is_none()).await;
    assert!(f.hub.session(&new.agent_id()).is_some());
    cancel.cancel();
}

#[tokio::test]
async fn offline_mid_rotation_resumes_on_reconnect() {
    let f = fx().await;
    let id = f.old.agent_id();
    let cancel = CancellationToken::new();
    let run = start_agent(&f, &cancel);
    wait("session", || f.hub.session(&id).is_some()).await;
    // The hub records the next key, then the agent drops off before the
    // commit reaches it.
    let s = f.hub.session(&id).unwrap();
    let next = s
        .client()
        .rotate(RotateRequest {})
        .await
        .unwrap()
        .into_inner()
        .next_pin;
    let next = Pin::parse(&next).unwrap();
    f.hub.registry().begin_rotation(&id, &next).unwrap();
    cancel.cancel();
    run.await.unwrap();
    wait("disconnect", || f.hub.session(&id).is_none()).await;
    assert_eq!(file_pin(&f.key_path), f.old, "not switched yet");
    assert!(next_key_path(&f.key_path).exists());

    // Back online with the old key: the hub resumes and the agent switches.
    let cancel2 = CancellationToken::new();
    start_agent(&f, &cancel2);
    wait("session under the new key", || {
        f.hub.session(&next.agent_id()).is_some()
    })
    .await;
    assert_eq!(file_pin(&f.key_path), next);
    assert!(!f.hub.registry().is_active(&f.old));
    cancel2.cancel();
}

#[tokio::test]
async fn crash_after_commit_reconnects_with_the_new_key() {
    let f = fx().await;
    let id = f.old.agent_id();
    let cancel = CancellationToken::new();
    let run = start_agent(&f, &cancel);
    wait("session", || f.hub.session(&id).is_some()).await;
    let s = f.hub.session(&id).unwrap();
    let next = Pin::parse(
        &s.client()
            .rotate(RotateRequest {})
            .await
            .unwrap()
            .into_inner()
            .next_pin,
    )
    .unwrap();
    f.hub.registry().begin_rotation(&id, &next).unwrap();
    // The agent stops right as it commits (its answer may be lost).
    cancel.cancel();
    let _ = s
        .client()
        .rotate_commit(RotateCommitRequest {
            next_pin: next.to_string(),
        })
        .await;
    run.await.unwrap();
    // A fresh start loads whichever key is on disk; either way it ends on the new one.
    let cancel2 = CancellationToken::new();
    start_agent(&f, &cancel2);
    wait("session under the new key", || {
        f.hub.session(&next.agent_id()).is_some()
    })
    .await;
    cancel2.cancel();
}

#[tokio::test]
async fn lost_next_key_abandons_the_rotation() {
    let f = fx().await;
    let id = f.old.agent_id();
    let cancel = CancellationToken::new();
    let run = start_agent(&f, &cancel);
    wait("session", || f.hub.session(&id).is_some()).await;
    let s = f.hub.session(&id).unwrap();
    let next = Pin::parse(
        &s.client()
            .rotate(RotateRequest {})
            .await
            .unwrap()
            .into_inner()
            .next_pin,
    )
    .unwrap();
    f.hub.registry().begin_rotation(&id, &next).unwrap();
    cancel.cancel();
    run.await.unwrap();
    std::fs::remove_file(next_key_path(&f.key_path)).unwrap();

    let cancel2 = CancellationToken::new();
    start_agent(&f, &cancel2);
    wait("session with the old key", || f.hub.session(&id).is_some()).await;
    wait("rotation abandoned", || {
        f.hub.registry().agents()[0].next_pin.is_none()
    })
    .await;
    let reg = f.hub.registry();
    assert!(reg.is_active(&f.old) && !reg.is_active(&next));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        f.hub.session(&id).is_some(),
        "the agent keeps working with its old key"
    );
    cancel2.cancel();
}

#[tokio::test]
async fn rotation_needs_a_live_active_agent() {
    let f = fx().await;
    let err = f.hub.rotate(&f.old.agent_id(), WAIT).await.unwrap_err();
    assert!(matches!(err, HubError::Offline(_)), "{err:?}");
    let reg = f.hub.registry();
    let other = NodeKey::generate().unwrap().pin();
    assert!(reg.begin_rotation("nope", &other).is_err());
    assert!(
        reg.begin_rotation(&f.old.agent_id(), &f.old).is_err(),
        "current key is in use"
    );
    reg.revoke(&f.old.agent_id()).unwrap();
    assert!(
        reg.begin_rotation(&f.old.agent_id(), &other).is_err(),
        "revoked"
    );
}

/// B7: an agent that completes a rotation on a new connection but keeps
/// its old one open (a compromised agent ignoring the switch): the old
/// session is closed as soon as the new key's session completes the
/// rotation, and a revoke closes sessions under any of the record's keys.
#[tokio::test]
async fn a_session_under_a_retired_key_does_not_live_on() {
    let f = fx().await;
    let old_id = f.old.agent_id();
    let cancel = CancellationToken::new();
    start_agent(&f, &cancel); // keeps the old key: never told to rotate
    wait("old session", || f.hub.session(&old_id).is_some()).await;
    let old = f.hub.session(&old_id).unwrap();

    // The same host connects with its next key: that completes the
    // rotation (as after RotateCommit) and retires the old key.
    let tmp = tempfile::tempdir().unwrap();
    let next_path = tmp.path().join("next.key");
    let nk = NodeKey::generate().unwrap();
    nk.write_file(&next_path).unwrap();
    f.hub.registry().begin_rotation(&old_id, &nk.pin()).unwrap();
    let a = Agent::new(f.addr.clone(), f.hub.pin(), &nk, "t".into())
        .unwrap()
        .with_key_path(next_path);
    let c2 = CancellationToken::new();
    let cc = c2.clone();
    tokio::spawn(async move { a.run(cc).await });
    let new_id = nk.pin().agent_id();
    wait("new session", || f.hub.session(&new_id).is_some()).await;
    tokio::time::timeout(WAIT, old.closed())
        .await
        .expect("the old key's session was closed");
    assert!(!f.hub.registry().is_active(&f.old));
    // The old agent can't get back in either.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(f.hub.session(&old_id).is_none());

    // Revoke by the new ID: every session under the record goes.
    let (_, was) = f.hub.revoke(&new_id).await.unwrap();
    assert!(was);
    wait("all closed", || f.hub.sessions().is_empty()).await;
    cancel.cancel();
    c2.cancel();
}
