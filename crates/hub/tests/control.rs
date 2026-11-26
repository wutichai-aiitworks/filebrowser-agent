//! The local control API over its Unix socket: what filebrowser sees, and
//! every refusal (uid, directory, existing path).

#![allow(clippy::unwrap_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fbagent_core::identity::{NodeKey, Pin};
use fbhub::control::{self, ControlConfig, ControlError};
use fbhub::hub::{Hub, HubConfig};
use fbhub::pb::hub::{DisconnectRequest, ListAgentsRequest, StatusRequest};
use filebrowser_agent::agent::Agent;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const WAIT: Duration = Duration::from_secs(5);

fn chmod(p: &Path, mode: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A private socket directory (mode 0700) and our own uid.
fn sock_dir() -> (tempfile::TempDir, PathBuf, u32) {
    let dir = tempfile::tempdir().unwrap();
    chmod(dir.path(), 0o700);
    let uid = std::fs::metadata(dir.path()).unwrap().uid();
    let sock = dir.path().join("control.sock");
    (dir, sock, uid)
}

fn hub(agents: &[Pin]) -> Arc<Hub> {
    let enrolled = agents.to_vec();
    Hub::new(HubConfig {
        key: NodeKey::generate().unwrap(),
        authorize: Arc::new(move |p: &Pin| enrolled.iter().any(|q| q.ct_eq(p))),
        allow: vec!["127.0.0.0/8".parse().unwrap()],
        max_handshakes: 0,
        heartbeat: Some(Duration::from_secs(1)),
    })
    .unwrap()
}

#[tokio::test]
async fn status_list_and_disconnect() {
    let ak = NodeKey::generate().unwrap();
    let hub = hub(&[ak.pin()]);
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap().to_string();
    let h = hub.clone();
    tokio::spawn(async move { h.serve(ln).await });

    let (_dir, sock, uid) = sock_dir();
    let ctl = control::bind(ControlConfig {
        socket: sock.clone(),
        allow_uids: vec![uid],
    })
    .unwrap();
    let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);
    let cancel = CancellationToken::new();
    let served = tokio::spawn(ctl.serve(hub.clone(), cancel.clone()));

    let mut c = control::connect(&sock).await.unwrap();
    let st = c.status(StatusRequest {}).await.unwrap().into_inner();
    assert_eq!(st.hub_pin, hub.pin().to_string());
    assert_eq!(st.sessions, 0);

    let agent_cancel = CancellationToken::new();
    let a = Agent::new(addr, hub.pin().clone(), &ak, "v-test".into()).unwrap();
    let ac = agent_cancel.clone();
    tokio::spawn(async move { a.run(ac).await });

    let id = ak.pin().agent_id();
    let deadline = tokio::time::Instant::now() + WAIT;
    let info = loop {
        let list = c
            .list_agents(ListAgentsRequest {})
            .await
            .unwrap()
            .into_inner();
        if let Some(a) = list
            .agents
            .into_iter()
            .find(|a| a.last_heartbeat_unix_ms > 0)
        {
            break a;
        }
        assert!(tokio::time::Instant::now() < deadline, "agent never listed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(info.agent_id, id);
    assert_eq!(info.pin, ak.pin().to_string());
    assert_eq!(info.agent_version, "v-test");
    assert!(info.remote_addr.starts_with("127.0.0.1:"));
    assert!(info.connected_unix_ms > 0);

    let r = c
        .disconnect(DisconnectRequest {
            agent_id: id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.was_connected);
    let r = c
        .disconnect(DisconnectRequest {
            agent_id: "nobody".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!r.was_connected);

    agent_cancel.cancel();
    cancel.cancel();
    tokio::time::timeout(WAIT, served).await.unwrap().unwrap();
    assert!(!sock.exists(), "socket left behind after shutdown");
}

#[tokio::test]
async fn refuses_uid_not_allowed() {
    let (_dir, sock, uid) = sock_dir();
    let ctl = control::bind(ControlConfig {
        socket: sock.clone(),
        allow_uids: vec![uid.wrapping_add(1)],
    })
    .unwrap();
    let cancel = CancellationToken::new();
    tokio::spawn(ctl.serve(hub(&[]), cancel.clone()));

    // The kernel lets us connect (mode 0660, our own file); the hub drops
    // the connection on the uid check before reading any HTTP/2.
    let mut c = control::connect(&sock).await.unwrap();
    let res = tokio::time::timeout(WAIT, c.status(StatusRequest {}))
        .await
        .expect("call neither failed nor succeeded");
    assert!(res.is_err(), "uid outside allow_uids reached the API");
    cancel.cancel();
}

#[tokio::test]
async fn bind_refusals() {
    let cfg = |socket: PathBuf, uid| ControlConfig {
        socket,
        allow_uids: vec![uid],
    };
    let (dir, sock, uid) = sock_dir();

    assert!(matches!(
        control::bind(ControlConfig {
            socket: sock.clone(),
            allow_uids: vec![]
        }),
        Err(ControlError::NoUids)
    ));

    for mode in [0o755, 0o705, 0o770, 0o701] {
        chmod(dir.path(), mode);
        assert!(
            matches!(
                control::bind(cfg(sock.clone(), uid)),
                Err(ControlError::DirPerms(_))
            ),
            "dir mode {mode:o} accepted"
        );
    }
    chmod(dir.path(), 0o750); // group may enter, not write: allowed
    drop(control::bind(cfg(sock.clone(), uid)).unwrap());
    chmod(dir.path(), 0o700);

    assert!(matches!(
        control::bind(cfg(dir.path().join("missing/control.sock"), uid)),
        Err(ControlError::DirPerms(_))
    ));

    // A stale socket from a previous run is replaced …
    let first = control::bind(cfg(sock.clone(), uid)).unwrap();
    drop(first);
    assert!(sock.exists());
    drop(control::bind(cfg(sock.clone(), uid)).unwrap());

    // … but nothing else is ever deleted.
    let file = dir.path().join("precious");
    std::fs::write(&file, "keep").unwrap();
    assert!(matches!(
        control::bind(cfg(file.clone(), uid)),
        Err(ControlError::NotSocket(_))
    ));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep");

    let err = control::connect(&dir.path().join("nothing.sock"))
        .await
        .unwrap_err();
    assert!(matches!(err, ControlError::Io(..)));
}
