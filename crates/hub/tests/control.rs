//! The local control API over its Unix socket: what filebrowser sees, and
//! every refusal (uid, directory, existing path).

#![allow(clippy::unwrap_used)]

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fbagent_core::enroll::EnrollToken;
use fbagent_core::identity::{NodeKey, Pin};
use fbhub::control::{self, ControlConfig, ControlError};
use fbhub::hub::{Hub, HubConfig};
use fbhub::pb::hub::{
    AgentState, ApproveRequest, CancelTokenRequest, DisconnectRequest, IssueTokenRequest,
    ListAgentsRequest, ListEnrollmentsRequest, RevokeRequest, StatusRequest,
};
use filebrowser_agent::agent::{Agent, Stopped};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tonic::Code;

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
        rotation_keys: vec![],
        key: NodeKey::generate().unwrap(),
        registry: common::registry(&enrolled),
        allow: vec!["127.0.0.0/8".parse().unwrap()],
        max_handshakes: 0,
        per_ip_per_min: 0,
        heartbeat: Some(Duration::from_secs(1)),
        key_path: None,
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
        admin_uids: vec![uid],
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
    let a = Agent::new(addr, hub.pin(), &ak, "v-test".into()).unwrap();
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
        admin_uids: vec![uid.wrapping_add(1)],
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
        admin_uids: vec![uid],
    };
    let (dir, sock, uid) = sock_dir();

    assert!(matches!(
        control::bind(ControlConfig {
            socket: sock.clone(),
            allow_uids: vec![],
            admin_uids: vec![],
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

/// The whole P1 lifecycle as filebrowser drives it: only control API calls
/// on the hub side, the real agent library on the other.
#[tokio::test]
async fn enrollment_over_the_control_api() {
    let hub = hub(&[]);
    let (_dir, sock, uid) = sock_dir();
    let ctl = control::bind(ControlConfig {
        socket: sock.clone(),
        allow_uids: vec![uid],
        admin_uids: vec![uid],
    })
    .unwrap();
    let cancel = CancellationToken::new();
    tokio::spawn(ctl.serve(hub.clone(), cancel.clone()));
    let mut c = control::connect(&sock).await.unwrap();
    let issue = |name: &str, ttl| IssueTokenRequest {
        name: name.into(),
        expected_host: String::new(),
        ttl_secs: ttl,
    };

    // Not serving agents yet: there is no address to put in a token.
    let e = c.issue_token(issue("web-1", 0)).await.unwrap_err();
    assert_eq!(e.code(), Code::Unavailable);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h = hub.clone();
    tokio::spawn(async move { h.serve(ln).await });
    while hub.advertised().is_none() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    for (req, code) in [
        (issue("bad name", 0), Code::InvalidArgument),
        (issue("web-1", 901), Code::InvalidArgument),
    ] {
        assert_eq!(c.issue_token(req).await.unwrap_err().code(), code);
    }
    let r = c.issue_token(issue("web-1", 0)).await.unwrap().into_inner();
    assert_eq!(
        c.issue_token(issue("web-1", 0)).await.unwrap_err().code(),
        Code::AlreadyExists
    );
    let token = EnrollToken::parse(&r.enrollment).unwrap();
    assert_eq!(token.id, r.token_id);
    assert_eq!(token.hub_pin, hub.pin());

    // A second token, cancelled: listed, then gone.
    let spare = c
        .issue_token(issue("spare", 60))
        .await
        .unwrap()
        .into_inner();
    let list = c
        .list_enrollments(ListEnrollmentsRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(list.tokens.len(), 2);
    assert!(
        !format!("{list:?}").contains(&r.enrollment),
        "a listing leaked a secret"
    );
    let gone = c
        .cancel_token(CancelTokenRequest {
            token_id: spare.token_id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(gone.was_outstanding);

    // Enroll on the target.
    let ak = NodeKey::generate().unwrap();
    let id = ak.pin().agent_id();
    let a = Agent::enrolling(token, &ak, "v-test".into()).unwrap();
    a.enroll(&CancellationToken::new()).await.unwrap();
    let list = c
        .list_enrollments(ListEnrollmentsRequest {})
        .await
        .unwrap()
        .into_inner();
    let e = &list.agents[0];
    assert_eq!(
        (e.agent_id.as_str(), e.state),
        (id.as_str(), AgentState::Pending.into())
    );
    assert!(list.tokens.is_empty());

    // Approve: bad fingerprint text, wrong fingerprint, unknown agent.
    let approve = |pin: String, agent_id: &str| ApproveRequest {
        agent_id: agent_id.into(),
        pin,
    };
    for (req, code) in [
        (approve("nope".into(), &id), Code::InvalidArgument),
        (
            approve(NodeKey::generate().unwrap().pin().to_string(), &id),
            Code::FailedPrecondition,
        ),
        (approve(ak.pin().to_string(), "nobody"), Code::NotFound),
    ] {
        assert_eq!(c.approve(req).await.unwrap_err().code(), code);
    }
    let ok = c
        .approve(approve(ak.pin().to_string(), &id))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ok.agent.unwrap().state, AgentState::Active as i32);

    // Session, then revoke over the API: the agent stops for good.
    let agent = Agent::new(
        hub.advertised().unwrap().to_string(),
        hub.pin(),
        &ak,
        "v-test".into(),
    )
    .unwrap();
    let run = tokio::spawn(async move { agent.run(CancellationToken::new()).await });
    let deadline = tokio::time::Instant::now() + WAIT;
    while hub.session(&id).is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no session after approve"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let list = c
        .list_enrollments(ListEnrollmentsRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(list.agents[0].connected);

    let r = c
        .revoke(RevokeRequest {
            agent_id: id.clone(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(r.was_connected);
    assert_eq!(r.agent.unwrap().state, AgentState::Revoked as i32);
    assert_eq!(
        tokio::time::timeout(WAIT, run).await.unwrap().unwrap(),
        Stopped::Revoked
    );
    let again = c.revoke(RevokeRequest { agent_id: id }).await.unwrap_err();
    assert_eq!(again.code(), Code::FailedPrecondition);
    cancel.cancel();
}

/// P2 end to end: a real agent exporting a real root, through the real
/// control socket, as filebrowser calls it.
#[tokio::test]
async fn file_access_over_the_control_api() {
    use fbhub::pb::hub::{FileKind, FileRequest, OpenFileRequest, open_chunk};
    use filebrowser_agent::config::{Limits, Mode, Policy, Root};
    use filebrowser_agent::files::Files;
    use tokio_stream::StreamExt;

    let data = tempfile::tempdir().unwrap();
    let root = data.path().canonicalize().unwrap();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/a.txt"), "hello agent").unwrap();
    std::fs::write(root.join("id.pem"), "nope").unwrap();
    let files = Files::load(
        &Policy {
            roots: vec![Root {
                name: "data".into(),
                path: root.clone(),
                mode: Mode::Ro,
                allow_dangerous_root: false,
                chmod: false,
                max_file_bytes: filebrowser_agent::config::DEFAULT_MAX_FILE_BYTES,
                delete: Default::default(),
                overwrite: Default::default(),
                rename: Default::default(),
            }],
            limits: Limits::default(),
            deny_globs: vec!["**/*.pem".into()],
        },
        &[],
    )
    .unwrap();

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
        admin_uids: vec![uid],
    })
    .unwrap();
    let cancel = CancellationToken::new();
    tokio::spawn(ctl.serve(hub.clone(), cancel.clone()));
    let a = Agent::new(addr, hub.pin(), &ak, "v".into())
        .unwrap()
        .with_files(Arc::new(files));
    let ac = cancel.clone();
    tokio::spawn(async move { a.run(ac).await });

    let mut c = control::connect(&sock).await.unwrap();
    let id = ak.pin().agent_id();
    let deadline = tokio::time::Instant::now() + WAIT;
    let info = loop {
        let list = c
            .list_agents(ListAgentsRequest {})
            .await
            .unwrap()
            .into_inner();
        if let Some(a) = list.agents.into_iter().next() {
            break a;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "agent never connected"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let policy = info.policy.expect("policy reported");
    assert_eq!(policy.roots[0].name, "data");
    assert_eq!(policy.roots[0].mode, "ro");
    assert_eq!(policy.deny_globs, vec!["**/*.pem".to_string()]);

    let req = |p: &str| {
        let mut r = tonic::Request::new(FileRequest {
            agent_id: id.clone(),
            path: p.into(),
        });
        r.metadata_mut()
            .insert("x-fb-user", "admin".parse().unwrap());
        r
    };
    let mut ls = c.read_dir(req("/")).await.unwrap().into_inner();
    let top = ls.next().await.unwrap().unwrap();
    assert_eq!(
        top.entries
            .iter()
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>(),
        vec!["data"]
    );

    let mut ls = c.read_dir(req("/data")).await.unwrap().into_inner();
    let mut names = Vec::new();
    while let Some(m) = ls.next().await {
        names.extend(m.unwrap().entries.into_iter().map(|e| e.name));
    }
    assert_eq!(names, vec!["sub".to_string()], "denied file hidden");

    let st = c.stat(req("/data/sub/a.txt")).await.unwrap().into_inner();
    assert_eq!((st.size, st.kind), (11, i32::from(FileKind::File)));
    let e = c.stat(req("/data/id.pem")).await.unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied);
    assert!(
        e.message()
            .starts_with("agent: refused by the agent policy"),
        "{}",
        e.message()
    );
    assert_eq!(
        c.stat(req("/data/nope")).await.unwrap_err().code(),
        Code::NotFound
    );
    assert_eq!(
        c.stat(req("/data/../x")).await.unwrap_err().code(),
        Code::InvalidArgument
    );
    assert_eq!(
        c.real_path(req("/data/sub/a.txt"))
            .await
            .unwrap()
            .into_inner()
            .path,
        "/data/sub/a.txt"
    );

    let open = |offset, limit| OpenFileRequest {
        agent_id: id.clone(),
        path: "/data/sub/a.txt".into(),
        offset,
        limit,
    };
    for (off, lim, want) in [(0, 0, &b"hello agent"[..]), (6, 3, &b"age"[..])] {
        let mut st = c.open(open(off, lim)).await.unwrap().into_inner();
        let (mut got, mut trailer) = (Vec::new(), None);
        while let Some(m) = st.next().await {
            match m.unwrap().part.unwrap() {
                open_chunk::Part::Info(i) => assert_eq!(i.size, 11),
                open_chunk::Part::Data(d) => got.extend(d),
                open_chunk::Part::Trailer(t) => trailer = Some(t),
            }
        }
        assert_eq!(got, want);
        let t = trailer.expect("trailer");
        assert_eq!(t.bytes, want.len() as u64);
        let sum = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, want);
        assert_eq!(t.sha256, sum.as_ref());
    }
    let other = FileRequest {
        agent_id: "a".repeat(26),
        path: "/".into(),
    };
    assert_eq!(c.stat(other).await.unwrap_err().code(), Code::Unavailable);
    cancel.cancel();
}

/// P3 end to end: writes through the control socket to a real agent with
/// one "rw" and one "ro" root.
#[tokio::test]
async fn writes_over_the_control_api() {
    use fbhub::pb::hub::{
        ChmodFileRequest, FileRequest, PutFileHeader, PutFileMsg, PutFileTrailer,
        RenameFileRequest, put_file_msg::Part,
    };
    use filebrowser_agent::config::{Limits, Mode, Policy, Root};
    use filebrowser_agent::files::Files;

    let data = tempfile::tempdir().unwrap();
    let base = data.path().canonicalize().unwrap();
    let (rw, ro) = (base.join("rw"), base.join("ro"));
    std::fs::create_dir_all(&rw).unwrap();
    std::fs::create_dir_all(&ro).unwrap();
    std::fs::write(rw.join("old.txt"), "old").unwrap();
    let root = |name: &str, path: &std::path::Path, mode| Root {
        name: name.into(),
        path: path.to_path_buf(),
        mode,
        allow_dangerous_root: false,
        chmod: false,
        max_file_bytes: 64,
        delete: Default::default(),
        overwrite: Default::default(),
        rename: Default::default(),
    };
    let files = Files::load(
        &Policy {
            roots: vec![root("rw", &rw, Mode::Rw), root("ro", &ro, Mode::Ro)],
            limits: Limits::default(),
            deny_globs: vec![],
        },
        &[],
    )
    .unwrap();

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
        admin_uids: vec![uid],
    })
    .unwrap();
    let cancel = CancellationToken::new();
    tokio::spawn(ctl.serve(hub.clone(), cancel.clone()));
    let a = Agent::new(addr, hub.pin(), &ak, "v".into())
        .unwrap()
        .with_files(Arc::new(files));
    let ac = cancel.clone();
    tokio::spawn(async move { a.run(ac).await });
    let id = ak.pin().agent_id();
    let deadline = tokio::time::Instant::now() + WAIT;
    while hub.session(&id).is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "agent never connected"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut c = control::connect(&sock).await.unwrap();

    let sha = |d: &[u8]| {
        aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, d)
            .as_ref()
            .to_vec()
    };
    let msgs = |path: &str, replace: bool, data: &[u8], trailer: Option<(u64, Vec<u8>)>| {
        let mut v = vec![PutFileMsg {
            part: Some(Part::Header(PutFileHeader {
                agent_id: id.clone(),
                path: path.into(),
                replace,
                limit: 0,
                mtime_unix_ms: 0,
                nonce: vec![],
                approval: None,
            })),
        }];
        for ch in data.chunks(5) {
            v.push(PutFileMsg {
                part: Some(Part::Data(ch.to_vec())),
            });
        }
        let (bytes, sha256) = trailer.unwrap_or((data.len() as u64, sha(data)));
        v.push(PutFileMsg {
            part: Some(Part::Trailer(PutFileTrailer { bytes, sha256 })),
        });
        tokio_stream::iter(v)
    };

    let info = c
        .put(msgs("/rw/new.txt", false, b"hello agent", None))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((info.name.as_str(), info.size), ("new.txt", 11));
    assert_eq!(std::fs::read(rw.join("new.txt")).unwrap(), b"hello agent");

    let e = c
        .put(msgs("/rw/old.txt", false, b"x", None))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::AlreadyExists, "{e:?}");
    c.put(msgs("/rw/old.txt", true, b"replaced", None))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(rw.join("old.txt")).unwrap(),
        "replaced"
    );

    // fbhub recomputes the trailer: a mismatch never reaches the agent's commit.
    let e = c
        .put(msgs("/rw/bad.txt", false, b"abc", Some((3, vec![0; 32]))))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::DataLoss);
    // fbhub refused it itself (the agent's own check would say "agent: …").
    assert!(
        e.message().contains("upload checksum mismatch") && !e.message().starts_with("agent:"),
        "{}",
        e.message()
    );
    let e = c
        .put(msgs("/rw/big.txt", false, &[7u8; 65], None))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::OutOfRange, "root max_file_bytes = 64");
    let e = c
        .put(msgs("/ro/x.txt", false, b"x", None))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied);
    let e = c
        .put(msgs("/rw/../x", false, b"x", None))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument);
    // Give the agent a moment to finish discarding, then: no trace.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut names: Vec<_> = std::fs::read_dir(&rw)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["new.txt", "old.txt"],
        "failed uploads left files behind"
    );
    assert_eq!(std::fs::read_dir(&ro).unwrap().count(), 0);

    let req = |p: &str| FileRequest {
        agent_id: id.clone(),
        path: p.into(),
    };
    let d = c.mkdir_all(req("/rw/a/b")).await.unwrap().into_inner();
    assert_eq!(d.name, "b");
    c.create_excl(req("/rw/a/b/e")).await.unwrap();
    assert_eq!(
        c.create_excl(req("/rw/a/b/e")).await.unwrap_err().code(),
        Code::AlreadyExists
    );
    let ren = |from: &str, to: &str, replace| RenameFileRequest {
        agent_id: id.clone(),
        from: from.into(),
        to: to.into(),
        replace,
        nonce: vec![],
        approval: None,
    };
    let i = c
        .rename(ren("/rw/new.txt", "/rw/a/moved.txt", false))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(i.name, "moved.txt");
    assert_eq!(
        c.rename(ren("/rw/old.txt", "/rw/a/moved.txt", false))
            .await
            .unwrap_err()
            .code(),
        Code::AlreadyExists
    );
    assert_eq!(
        c.rename(ren("/rw/old.txt", "/ro/old.txt", false))
            .await
            .unwrap_err()
            .code(),
        Code::InvalidArgument
    );
    let chmod = ChmodFileRequest {
        agent_id: id.clone(),
        path: "/rw/old.txt".into(),
        mode: 0o600,
    };
    assert_eq!(
        c.chmod(chmod).await.unwrap_err().code(),
        Code::PermissionDenied,
        "chmod not enabled"
    );
    assert_eq!(
        c.mkdir_all(req("/ro/d")).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    cancel.cancel();
}

/// P5 end to end: a delete, an overwrite or a gated rename through the
/// control socket happens only with a passkey assertion the agent verifies
/// for exactly that operation; fbhub alone can't approve one.
#[tokio::test]
async fn passkey_approvals_over_the_control_api() {
    use aws_lc_rs::digest;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use data_encoding::{BASE64, BASE64URL_NOPAD};
    use fbhub::pb::hub::begin_approval_file_request::Op as H;
    use fbhub::pb::hub::put_file_msg::Part;
    use fbhub::pb::hub::{
        Approval, BeginApprovalFileRequest, DeleteFileRequest, DeleteOp, OverwriteOp,
        PutFileHeader, PutFileMsg, PutFileTrailer, RenameFileRequest, RenameOp,
    };
    use filebrowser_agent::approve::{Approvals, P256_SPKI_PREFIX, RawApprover};
    use filebrowser_agent::config::{Delete, Gate, Limits, Mode, Policy, Root};
    use filebrowser_agent::files::Files;

    let data = tempfile::tempdir().unwrap();
    let base = data.path().canonicalize().unwrap();
    for d in ["del", "keep", "gate"] {
        std::fs::create_dir_all(base.join(d)).unwrap();
    }
    for f in [
        "del/a.txt",
        "del/b.txt",
        "keep/c.txt",
        "gate/g.txt",
        "gate/h.txt",
    ] {
        std::fs::write(base.join(f), "x").unwrap();
    }
    let root = |name: &str, delete, gate| Root {
        name: name.into(),
        path: base.join(name),
        mode: Mode::Rw,
        allow_dangerous_root: false,
        chmod: false,
        max_file_bytes: 1 << 20,
        delete,
        overwrite: gate,
        rename: gate,
    };
    let mut files = Files::load(
        &Policy {
            roots: vec![
                root("del", Delete::Passkey, Gate::Allow),
                root("keep", Delete::Never, Gate::Allow),
                root("gate", Delete::Never, Gate::Passkey),
            ],
            limits: Limits::default(),
            deny_globs: vec![],
        },
        &[],
    )
    .unwrap();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let pk = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
    let cred = b"passkey-credential-1".to_vec();
    let approver = RawApprover {
        name: "alice".into(),
        credential_id: BASE64URL_NOPAD.encode(&cred),
        public_key: BASE64.encode(&[&P256_SPKI_PREFIX[..], pk.public_key().as_ref()].concat()),
        rp_id: "localhost".into(),
        origins: vec!["http://localhost:8080".into()],
    }
    .parse()
    .unwrap();
    files.set_approvals(Approvals::new(vec![approver]));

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
        admin_uids: vec![uid],
    })
    .unwrap();
    let cancel = CancellationToken::new();
    tokio::spawn(ctl.serve(hub.clone(), cancel.clone()));
    let a = Agent::new(addr, hub.pin(), &ak, "v".into())
        .unwrap()
        .with_files(Arc::new(files));
    let ac = cancel.clone();
    tokio::spawn(async move { a.run(ac).await });
    let id = ak.pin().agent_id();
    let deadline = tokio::time::Instant::now() + WAIT;
    while hub.session(&id).is_none() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "agent never connected"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut c = control::connect(&sock).await.unwrap();

    // A browser's assertion for `challenge`, from the approver's passkey.
    let assert = |challenge: &[u8]| {
        let cdj = format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"http://localhost:8080","crossOrigin":false}}"#,
            BASE64URL_NOPAD.encode(challenge)
        )
        .into_bytes();
        let mut ad = digest::digest(&digest::SHA256, b"localhost")
            .as_ref()
            .to_vec();
        ad.extend([0x05, 0, 0, 0, 1]);
        let mut msg = ad.clone();
        msg.extend_from_slice(digest::digest(&digest::SHA256, &cdj).as_ref());
        Approval {
            credential_id: cred.clone(),
            authenticator_data: ad,
            client_data_json: cdj,
            signature: pk
                .sign(&SystemRandom::new(), &msg)
                .unwrap()
                .as_ref()
                .to_vec(),
        }
    };
    let begin = |p: &str| BeginApprovalFileRequest {
        agent_id: id.clone(),
        op: Some(H::Delete(DeleteOp {
            path: p.into(),
            recursive: false,
        })),
    };
    let del = |p: &str, nonce: Vec<u8>, approval| DeleteFileRequest {
        agent_id: id.clone(),
        path: p.into(),
        recursive: false,
        nonce,
        approval,
    };

    let ch = c
        .begin_approval(begin("/del/a.txt"))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ch.allow[0].rp_id, "localhost");
    let ok = c
        .delete(del(
            "/del/a.txt",
            ch.nonce.clone(),
            Some(assert(&ch.challenge)),
        ))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ok.approved_by, "alice");
    assert!(!base.join("del/a.txt").exists());

    // fbhub (or anyone without the passkey) can't approve: forged, replayed,
    // or no approval at all.
    let ch = c
        .begin_approval(begin("/del/b.txt"))
        .await
        .unwrap()
        .into_inner();
    let mut forged = assert(&ch.challenge);
    forged.signature[8] ^= 1;
    let e = c
        .delete(del("/del/b.txt", ch.nonce.clone(), Some(forged)))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "{e:?}");
    let e = c
        .delete(del(
            "/del/b.txt",
            ch.nonce.clone(),
            Some(assert(&ch.challenge)),
        ))
        .await
        .unwrap_err();
    assert_eq!(
        e.code(),
        Code::PermissionDenied,
        "nonce spent by the failed attempt"
    );
    let e = c
        .delete(del("/del/b.txt", vec![0; 32], None))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied);
    assert!(base.join("del/b.txt").exists());
    let e = c.begin_approval(begin("/keep/c.txt")).await.unwrap_err();
    assert_eq!(
        e.code(),
        Code::PermissionDenied,
        "root without delete = passkey"
    );
    assert!(base.join("keep/c.txt").exists());

    // Overwrite on /gate (overwrite = "passkey"): refused without an
    // approval, done with one, and an approval for one file is useless for
    // another.
    let put = |path: &str, data: &[u8], nonce: Vec<u8>, approval| {
        let sha = digest::digest(&digest::SHA256, data).as_ref().to_vec();
        let msgs = vec![
            PutFileMsg {
                part: Some(Part::Header(PutFileHeader {
                    agent_id: id.clone(),
                    path: path.into(),
                    replace: true,
                    limit: 0,
                    mtime_unix_ms: 0,
                    nonce,
                    approval,
                })),
            },
            PutFileMsg {
                part: Some(Part::Data(data.to_vec())),
            },
            PutFileMsg {
                part: Some(Part::Trailer(PutFileTrailer {
                    bytes: data.len() as u64,
                    sha256: sha,
                })),
            },
        ];
        tokio_stream::iter(msgs)
    };
    let overwrite = |p: &str| BeginApprovalFileRequest {
        agent_id: id.clone(),
        op: Some(H::Overwrite(OverwriteOp { path: p.into() })),
    };
    let read = |f: &str| std::fs::read_to_string(base.join(f)).unwrap();
    let e = c
        .put(put("/gate/g.txt", b"evil", vec![], None))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "{e:?}");
    assert_eq!(read("gate/g.txt"), "x");
    let ch = c
        .begin_approval(overwrite("/gate/g.txt"))
        .await
        .unwrap()
        .into_inner();
    let e = c
        .put(put(
            "/gate/h.txt",
            b"evil",
            ch.nonce.clone(),
            Some(assert(&ch.challenge)),
        ))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "approved g, not h");
    assert_eq!(read("gate/h.txt"), "x");
    let ch = c
        .begin_approval(overwrite("/gate/g.txt"))
        .await
        .unwrap()
        .into_inner();
    c.put(put(
        "/gate/g.txt",
        b"new",
        ch.nonce.clone(),
        Some(assert(&ch.challenge)),
    ))
    .await
    .unwrap();
    assert_eq!(read("gate/g.txt"), "new");
    let e = c
        .begin_approval(overwrite("/keep/c.txt"))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument, "not gated: no challenge");

    // Rename on /gate (rename = "passkey"): fbhub refuses one without an
    // approval before asking the agent; an approval binds from, to and
    // replace.
    let ren = |from: &str, to: &str, nonce: Vec<u8>, approval| RenameFileRequest {
        agent_id: id.clone(),
        from: from.into(),
        to: to.into(),
        replace: false,
        nonce,
        approval,
    };
    let rename = |from: &str, to: &str| BeginApprovalFileRequest {
        agent_id: id.clone(),
        op: Some(H::Rename(RenameOp {
            from: from.into(),
            to: to.into(),
            replace: false,
        })),
    };
    let e = c
        .rename(ren("/gate/h.txt", "/gate/i.txt", vec![], None))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied);
    let ch = c
        .begin_approval(rename("/gate/h.txt", "/gate/i.txt"))
        .await
        .unwrap()
        .into_inner();
    let e = c
        .rename(ren(
            "/gate/h.txt",
            "/gate/j.txt",
            ch.nonce.clone(),
            Some(assert(&ch.challenge)),
        ))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied, "other destination");
    assert!(base.join("gate/h.txt").exists());
    let ch = c
        .begin_approval(rename("/gate/h.txt", "/gate/i.txt"))
        .await
        .unwrap()
        .into_inner();
    c.rename(ren(
        "/gate/h.txt",
        "/gate/i.txt",
        ch.nonce.clone(),
        Some(assert(&ch.challenge)),
    ))
    .await
    .unwrap();
    assert!(base.join("gate/i.txt").exists() && !base.join("gate/h.txt").exists());
    let listed = c
        .list_agents(fbhub::pb::hub::ListAgentsRequest {})
        .await
        .unwrap()
        .into_inner();
    let gate = listed.agents[0]
        .policy
        .as_ref()
        .unwrap()
        .roots
        .iter()
        .find(|r| r.name == "gate")
        .cloned()
        .unwrap();
    assert_eq!(
        (gate.overwrite.as_str(), gate.rename.as_str()),
        ("passkey", "passkey")
    );
    cancel.cancel();
}

/// B3: a peer uid that may connect but isn't in admin_uids (filebrowser by
/// default) can read and use files, but can't change the fleet, and never
/// sees a pending agent's pin (the human paste is the proof of enrollment).
#[tokio::test]
async fn fleet_changes_need_an_admin_uid() {
    use fbhub::pb::hub::{BeginHubRotationRequest, FinishHubRotationRequest, RotateKeyRequest};
    let hub = hub(&[]);
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h = hub.clone();
    tokio::spawn(async move { h.serve(ln).await });
    while hub.advertised().is_none() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let (token, _) = hub
        .issue_token("web-1", "", Duration::from_secs(60))
        .unwrap();
    let ak = NodeKey::generate().unwrap();
    let a = Agent::enrolling(token, &ak, "v".into()).unwrap();
    tokio::time::timeout(WAIT, a.enroll(&CancellationToken::new()))
        .await
        .unwrap()
        .unwrap();
    let id = ak.pin().agent_id();

    let serve = |admin: bool| {
        let (dir, sock, uid) = sock_dir();
        let admin_uids = if admin {
            vec![uid]
        } else {
            vec![uid.wrapping_add(1)]
        };
        let ctl = control::bind(ControlConfig {
            socket: sock.clone(),
            allow_uids: vec![uid],
            admin_uids,
        })
        .unwrap();
        tokio::spawn(ctl.serve(hub.clone(), CancellationToken::new()));
        (dir, sock)
    };
    let (_d1, plain) = serve(false);
    let mut c = control::connect(&plain).await.unwrap();
    c.status(StatusRequest {}).await.unwrap();
    let pending = c
        .list_enrollments(ListEnrollmentsRequest {})
        .await
        .unwrap()
        .into_inner()
        .agents;
    assert_eq!(pending.len(), 1);
    assert!(pending[0].pin.is_empty(), "a pending pin is withheld");

    let denied = |r: Result<(), tonic::Status>| {
        let e = r.unwrap_err();
        assert_eq!(e.code(), Code::PermissionDenied, "{e}");
        assert!(e.message().contains("fbhub admin"), "{e}");
    };
    denied(
        c.issue_token(IssueTokenRequest {
            name: "web-2".into(),
            expected_host: String::new(),
            ttl_secs: 0,
        })
        .await
        .map(|_| ()),
    );
    denied(
        c.approve(ApproveRequest {
            agent_id: id.clone(),
            pin: ak.pin().to_string(),
        })
        .await
        .map(|_| ()),
    );
    denied(
        c.revoke(RevokeRequest {
            agent_id: id.clone(),
        })
        .await
        .map(|_| ()),
    );
    denied(
        c.rotate_key(RotateKeyRequest {
            agent_id: id.clone(),
        })
        .await
        .map(|_| ()),
    );
    denied(
        c.begin_hub_rotation(BeginHubRotationRequest::default())
            .await
            .map(|_| ()),
    );
    denied(
        c.finish_hub_rotation(FinishHubRotationRequest { force: true })
            .await
            .map(|_| ()),
    );
    assert_eq!(
        hub.registry().agents()[0].state,
        fbhub::registry::AgentState::Pending,
        "still pending"
    );

    // An admin sees the pin and approves.
    let (_d2, admin) = serve(true);
    let mut c = control::connect(&admin).await.unwrap();
    let rec = &c
        .list_enrollments(ListEnrollmentsRequest {})
        .await
        .unwrap()
        .into_inner()
        .agents[0];
    assert_eq!(rec.pin, ak.pin().to_string());
    c.approve(ApproveRequest {
        agent_id: id,
        pin: ak.pin().to_string(),
    })
    .await
    .unwrap();
}
