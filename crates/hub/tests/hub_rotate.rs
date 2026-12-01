//! P5: fbhub rotating its own key, against the real agent library: live
//! agents record the next key and follow the switch, an offline agent
//! blocks the finish until it connects (or is left behind by force), the
//! old key is retired on the agents, and a restart resumes or completes a
//! rotation. B5: nothing is announced, and agents record nothing, without
//! an authorization by an offline rotation key both sides list.

#![allow(clippy::unwrap_used)]

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fbagent_core::hubkey::Authorization;
use fbagent_core::identity::{NodeKey, Pin};
use fbhub::hub::{Hub, HubConfig, HubError, next_hub_key_path};
use fbhub::registry::Registry;
use filebrowser_agent::agent::Agent;
use filebrowser_agent::hubpins::HubPins;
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

struct Node {
    key_path: PathBuf,
    pin: Pin,
}

struct Fx {
    tmp: tempfile::TempDir,
    hub: Arc<Hub>,
    registry: Arc<Registry>,
    addr: String,
    hub_key: PathBuf,
    /// The pin agents were configured with (agent.toml's hub.pin).
    config_pin: Pin,
    agents: Vec<Node>,
    /// B5: the offline rotation key (hub.toml and agent.toml list it).
    rot: NodeKey,
}

fn hub_config(registry: &Arc<Registry>, hub_key: &Path, rot: &NodeKey) -> HubConfig {
    HubConfig {
        rotation_keys: vec![rot.pin()],
        key: NodeKey::load_file(hub_key).unwrap(),
        registry: registry.clone(),
        allow: vec!["127.0.0.0/8".parse().unwrap()],
        max_handshakes: 0,
        per_ip_per_min: 0,
        heartbeat: Some(Duration::from_secs(1)),
        key_path: Some(hub_key.to_path_buf()),
    }
}

/// A hub whose key lives in a file, and `n` active agents with key files.
async fn fx(n: usize) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let hub_key = tmp.path().join("hub.key");
    NodeKey::generate().unwrap().write_file(&hub_key).unwrap();
    let agents: Vec<Node> = (0..n)
        .map(|i| {
            let key_path = tmp.path().join(format!("agent{i}.key"));
            let k = NodeKey::generate().unwrap();
            k.write_file(&key_path).unwrap();
            Node {
                key_path,
                pin: k.pin(),
            }
        })
        .collect();
    let pins: Vec<Pin> = agents.iter().map(|a| a.pin.clone()).collect();
    let registry = common::registry(&pins);
    let rot = NodeKey::generate().unwrap();
    let hub = Hub::new(hub_config(&registry, &hub_key, &rot)).unwrap();
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let h = hub.clone();
    tokio::spawn(async move { h.serve(ln).await });
    Fx {
        config_pin: hub.pin(),
        tmp,
        hub,
        registry,
        addr,
        hub_key,
        agents,
        rot,
    }
}

/// Begins a rotation and authorizes it with the rotation key, the way
/// `fbhub rotate-hub begin --rotation-key` does.
async fn begin(f: &Fx, hub: &Arc<Hub>) -> Pin {
    let (next, authorized) = hub.begin_hub_rotation(None).await.unwrap();
    if authorized {
        return next;
    }
    let (n2, ok) = hub
        .begin_hub_rotation(Some(Authorization::sign(&f.rot, &next)))
        .await
        .unwrap();
    assert!(ok && n2 == next);
    next
}

/// Runs agent `i` (configured with the original hub pin) until `cancel`.
fn start(f: &Fx, i: usize, cancel: &CancellationToken) {
    let n = &f.agents[i];
    let k = NodeKey::load_file(&n.key_path).unwrap();
    let a = Agent::new(f.addr.clone(), f.config_pin.clone(), &k, "t".into())
        .unwrap()
        .with_key_path(n.key_path.clone())
        .with_rotation_keys(vec![f.rot.pin()]);
    let c = cancel.clone();
    tokio::spawn(async move {
        a.run(c).await;
    });
}

fn online(f: &Fx, i: usize) -> bool {
    f.hub.session(&f.agents[i].pin.agent_id()).is_some()
}

fn pins_of(f: &Fx, i: usize) -> HubPins {
    HubPins::load(&f.agents[i].key_path).unwrap()
}

#[tokio::test]
async fn rotation_waits_for_every_agent_then_switches_and_retires() {
    let f = fx(3).await;
    let cancel = CancellationToken::new();
    start(&f, 0, &cancel);
    start(&f, 1, &cancel);
    wait("two sessions", || online(&f, 0) && online(&f, 1)).await;

    let next = begin(&f, &f.hub).await;
    assert_ne!(next, f.config_pin);
    assert!(next_hub_key_path(&f.hub_key).exists(), "next key persisted");
    assert_eq!(
        f.hub.begin_hub_rotation(None).await.unwrap(),
        (next.clone(), true),
        "begin is idempotent (and stays authorized)"
    );
    for i in 0..2 {
        assert_eq!(
            pins_of(&f, i).effective(&f.config_pin),
            vec![next.clone(), f.config_pin.clone()],
            "agent {i} accepts both keys"
        );
    }
    let behind: Vec<String> = f
        .registry
        .hub_rotation_unacked()
        .into_iter()
        .map(|a| a.agent_id)
        .collect();
    assert_eq!(behind, vec![f.agents[2].pin.agent_id()], "the offline one");

    // The offline agent blocks the finish...
    let err = f.hub.finish_hub_rotation(false).await.unwrap_err();
    assert!(matches!(err, HubError::Rotation(_)), "{err}");
    assert_eq!(f.hub.pin(), f.config_pin, "nothing switched");

    // ...until it connects and records the key.
    start(&f, 2, &cancel);
    wait("third agent acked", || {
        f.registry.hub_rotation_unacked().is_empty()
    })
    .await;

    let (new, left) = f.hub.finish_hub_rotation(false).await.unwrap();
    assert_eq!((new.clone(), left.len()), (next.clone(), 0));
    assert_eq!(f.hub.pin(), next);
    assert_eq!(
        NodeKey::load_file(&f.hub_key).unwrap().pin(),
        next,
        "key file replaced"
    );
    assert!(!next_hub_key_path(&f.hub_key).exists());
    let hk = f.registry.hub_keys();
    assert!(hk.next_pin.is_none() && hk.exclusive_due.is_empty());
    assert_eq!(hk.retired, vec![f.config_pin.to_string()]);

    // Every agent reconnects against the new key, and only trusts it.
    for i in 0..3 {
        wait("reconnected on the new key", || online(&f, i)).await;
        let p = pins_of(&f, i);
        assert_eq!(p.effective(&f.config_pin), vec![next.clone()], "agent {i}");
        assert!(p.retired.contains(&f.config_pin), "old key retired");
    }
    assert!(
        f.hub.finish_hub_rotation(false).await.is_err(),
        "nothing left to finish"
    );
    cancel.cancel();
}

#[tokio::test]
async fn forced_finish_leaves_offline_agents_behind() {
    let f = fx(2).await;
    let cancel = CancellationToken::new();
    start(&f, 0, &cancel);
    wait("session", || online(&f, 0)).await;
    let next = begin(&f, &f.hub).await;
    let (new, left) = f.hub.finish_hub_rotation(true).await.unwrap();
    assert_eq!(new, next);
    assert_eq!(left.len(), 1, "agent 1 never recorded the key");
    wait("agent 0 back", || online(&f, 0)).await;

    // Agent 1 still only trusts the old key: it can't reach the new hub
    // (and must re-enroll), while the hub keeps owing it the exclusive.
    start(&f, 1, &cancel);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!online(&f, 1), "agent pinned to the old key is refused");
    assert_eq!(
        f.registry.hub_keys().exclusive_due,
        vec![f.agents[1].pin.agent_id()]
    );
    cancel.cancel();
}

#[tokio::test]
async fn an_acked_agent_offline_at_the_finish_is_told_when_it_returns() {
    let f = fx(1).await;
    let cancel = CancellationToken::new();
    start(&f, 0, &cancel);
    wait("session", || online(&f, 0)).await;
    let next = begin(&f, &f.hub).await;
    cancel.cancel();
    wait("offline", || !online(&f, 0)).await;

    let (_, left) = f.hub.finish_hub_rotation(false).await.unwrap();
    assert!(left.is_empty(), "it had recorded the key");
    assert_eq!(
        f.registry.hub_keys().exclusive_due,
        vec![f.agents[0].pin.agent_id()]
    );
    // Before it returns it still accepts both keys.
    assert_eq!(pins_of(&f, 0).effective(&f.config_pin).len(), 2);

    let again = CancellationToken::new();
    start(&f, 0, &again);
    wait("exclusive delivered", || {
        f.registry.hub_keys().exclusive_due.is_empty()
    })
    .await;
    assert_eq!(pins_of(&f, 0).effective(&f.config_pin), vec![next]);
    again.cancel();
}

#[tokio::test]
async fn restart_resumes_completes_or_abandons_a_rotation() {
    let f = fx(1).await;
    let next = begin(&f, &f.hub).await;
    f.hub.close();

    // Resumed: the next key on disk is picked up again.
    let h2 = Hub::new(hub_config(&f.registry, &f.hub_key, &f.rot)).unwrap();
    assert_eq!(f.registry.hub_keys().next_pin, Some(next.to_string()));
    assert_eq!(
        h2.begin_hub_rotation(None).await.unwrap(),
        (next.clone(), true),
        "same key, still authorized"
    );

    // A finish interrupted right after the key file was replaced.
    std::fs::rename(next_hub_key_path(&f.hub_key), &f.hub_key).unwrap();
    let h3 = Hub::new(hub_config(&f.registry, &f.hub_key, &f.rot)).unwrap();
    assert_eq!(h3.pin(), next);
    let hk = f.registry.hub_keys();
    assert!(hk.next_pin.is_none(), "completed");
    assert_eq!(
        hk.exclusive_due,
        vec![f.agents[0].pin.agent_id()],
        "every agent still to be told"
    );

    // A rotation whose next key vanished is abandoned; the key stays.
    let next2 = begin(&f, &h3).await;
    std::fs::remove_file(next_hub_key_path(&f.hub_key)).unwrap();
    let h4 = Hub::new(hub_config(&f.registry, &f.hub_key, &f.rot)).unwrap();
    assert_eq!(h4.pin(), next);
    let hk = f.registry.hub_keys();
    assert!(hk.next_pin.is_none(), "{next2} dropped");
    assert!(
        hk.authorizations.iter().all(|a| a.pin != next2.to_string()),
        "with its authorization"
    );
    drop(f.tmp);
}

/// B5: without a valid authorization nothing is announced, agents record
/// nothing, and the finish is refused; agents also refuse an announcement
/// a hub makes without one.
#[tokio::test]
async fn an_unauthorized_rotation_goes_nowhere() {
    let f = fx(1).await;
    let cancel = CancellationToken::new();
    start(&f, 0, &cancel);
    wait("session", || online(&f, 0)).await;

    let (next, authorized) = f.hub.begin_hub_rotation(None).await.unwrap();
    assert!(!authorized);
    let err = f.hub.finish_hub_rotation(true).await.unwrap_err();
    assert!(err.to_string().contains("not authorized"), "{err}");
    assert_eq!(f.hub.pin(), f.config_pin, "nothing switched, even forced");

    // Signed by a key the hub doesn't list, or for another key: refused.
    let stranger = NodeKey::generate().unwrap();
    for a in [
        Authorization::sign(&stranger, &next),
        Authorization::sign(&f.rot, &f.config_pin),
    ] {
        let e = f.hub.begin_hub_rotation(Some(a)).await.unwrap_err();
        assert!(e.to_string().contains("authorization refused"), "{e}");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        pins_of(&f, 0).effective(&f.config_pin),
        vec![f.config_pin.clone()],
        "the agent recorded nothing"
    );

    // A hub listing a rotation key the agent doesn't: authorized on the
    // hub, refused by the agent (it never acks).
    let f2 = fx(1).await;
    let c2 = CancellationToken::new();
    let k = NodeKey::load_file(&f2.agents[0].key_path).unwrap();
    let a = Agent::new(f2.addr.clone(), f2.config_pin.clone(), &k, "t".into())
        .unwrap()
        .with_key_path(f2.agents[0].key_path.clone())
        .with_rotation_keys(vec![stranger.pin()]);
    let cc = c2.clone();
    tokio::spawn(async move { a.run(cc).await });
    wait("session", || online(&f2, 0)).await;
    begin(&f2, &f2.hub).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        f2.registry.hub_rotation_unacked().len(),
        1,
        "agent refused it"
    );
    assert_eq!(pins_of(&f2, 0).effective(&f2.config_pin).len(), 1);
    cancel.cancel();
    c2.cancel();
}
