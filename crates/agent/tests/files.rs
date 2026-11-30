//! P2 escape suite: every way out of an exported root must fail closed.
//! Covers `..`, absolute paths, symlinks out (file and directory), a
//! symlink swap race, NUL and control characters, non-UTF-8 and long
//! names, FIFOs, hard links to the agent's key, deny globs (including via
//! a symlink inside the root) and dangerous roots. Then the service level:
//! the Open stream's framing and hash, the concurrency cap, and refusal on
//! enrollment connections.

// Test-only crate: failures should panic loudly.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use filebrowser_agent::config::{Limits, Mode, Policy, Root};
use filebrowser_agent::files::{Files, FsError};
use filebrowser_agent::service::AgentService;
use filebrowser_agent::service::pb::agent_server::Agent;
use filebrowser_agent::service::pb::{self, OpenRequest, PathRequest, open_chunk};
use tokio_stream::StreamExt;
use tonic::{Code, Request};

const SECRET: &str = "SECRET-OUTSIDE-THE-ROOT";

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    outside: PathBuf,
    key: PathBuf,
    files: Files,
}

fn write(p: &Path, s: &str) {
    std::fs::write(p, s).unwrap();
}

fn policy(root: &Path) -> Policy {
    Policy {
        roots: vec![Root {
            name: "r".into(),
            path: root.to_path_buf(),
            mode: Mode::Ro,
            allow_dangerous_root: false,
            chmod: false,
            max_file_bytes: filebrowser_agent::config::DEFAULT_MAX_FILE_BYTES,
            delete: Default::default(),
            overwrite: Default::default(),
            rename: Default::default(),
        }],
        limits: Limits::default(),
        deny_globs: vec!["**/.ssh".into(), "**/.ssh/**".into(), "**/*.pem".into()],
    }
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (root, outside, own) = (base.join("root"), base.join("outside"), base.join("own"));
    for d in [&root, &outside, &own, &root.join("sub"), &root.join(".ssh")] {
        std::fs::create_dir_all(d).unwrap();
    }
    write(&outside.join("secret.txt"), SECRET);
    write(&outside.join("f.txt"), SECRET);
    write(&root.join("a.txt"), "hello");
    write(&root.join("sub/b.txt"), "inside");
    write(&root.join(".ssh/id"), "private");
    write(&root.join("k.pem"), "pem");
    let key = own.join("agent.key");
    write(&key, "the agent key");
    symlink(outside.join("secret.txt"), root.join("abs_out")).unwrap();
    symlink("../outside/secret.txt", root.join("rel_out")).unwrap();
    symlink(&outside, root.join("dir_out")).unwrap();
    symlink("sub/b.txt", root.join("link_in")).unwrap();
    symlink(".ssh/id", root.join("link_ssh")).unwrap();
    symlink("loop", root.join("loop")).unwrap();
    std::fs::hard_link(&key, root.join("key_link")).unwrap();
    let ok = std::process::Command::new("mkfifo")
        .arg(root.join("fifo"))
        .status()
        .unwrap();
    assert!(ok.success());
    let files = Files::load(&policy(&root), &[&key]).unwrap();
    Fixture {
        _tmp: tmp,
        root,
        outside,
        key,
        files,
    }
}

fn read_all(f: &Files, p: &str) -> Result<String, FsError> {
    let mut o = f.open(p, 0, 0)?;
    let mut s = String::new();
    std::io::Read::read_to_string(&mut o.file, &mut s).unwrap();
    Ok(s)
}

fn names(f: &Files, p: &str) -> Result<(Vec<String>, u32), FsError> {
    let mut out = Vec::new();
    let mut skipped = 0;
    f.read_dir(p, |c| {
        out.extend(c.entries.into_iter().map(|e| e.name));
        skipped += c.skipped;
        true
    })?;
    out.sort();
    Ok((out, skipped))
}

fn denied<T>(r: Result<T, FsError>) -> bool {
    matches!(r, Err(FsError::Denied(_)))
}

#[test]
fn grammar_violations_never_touch_the_filesystem() {
    let fx = fixture();
    let f = &fx.files;
    let long = format!("/r/{}", "a".repeat(256));
    let deep = format!("/r{}", "/abcdefg".repeat(600));
    for p in [
        "",
        "r/a.txt",
        "/r/../outside/secret.txt",
        "/r/sub/../../outside/secret.txt",
        "/r/./a.txt",
        "/r//a.txt",
        "/r/a.txt/",
        "/..",
        "/r/a\0.txt",
        "/r/a\n.txt",
        long.as_str(),
        deep.as_str(),
    ] {
        assert!(matches!(f.stat(p), Err(FsError::Path(_))), "stat {p:?}");
        assert!(
            matches!(f.open(p, 0, 0), Err(FsError::Path(_))),
            "open {p:?}"
        );
        assert!(
            matches!(f.real_path(p), Err(FsError::Path(_))),
            "realpath {p:?}"
        );
    }
    // Absolute host paths are just unknown roots.
    for p in ["/etc/passwd", "/outside/secret.txt", "/nope"] {
        assert!(matches!(f.stat(p), Err(FsError::NotFound)), "{p}");
    }
}

#[test]
fn symlinks_out_of_the_root_fail_closed() {
    let fx = fixture();
    let f = &fx.files;
    for p in [
        "/r/abs_out",
        "/r/rel_out",
        "/r/dir_out",
        "/r/dir_out/secret.txt",
    ] {
        assert!(denied(f.stat(p)), "stat {p}");
        assert!(denied(f.open(p, 0, 0)), "open {p}");
        assert!(denied(f.real_path(p)), "realpath {p}");
        assert!(denied(names(f, p)), "readdir {p}");
    }
    // Lstat sees the link itself, never what it points at.
    let l = f.lstat("/r/abs_out").unwrap();
    assert_eq!(l.kind, i32::from(pb::FileKind::Symlink));
    assert_eq!(l.name, "abs_out");
    assert!(
        denied(f.lstat("/r/dir_out/secret.txt")),
        "lstat through a link out"
    );
    // A loop is refused, not followed forever.
    assert!(f.stat("/r/loop").is_err());
    // Links that stay inside work, and resolve to their target.
    assert_eq!(read_all(f, "/r/link_in").unwrap(), "inside");
    assert_eq!(f.real_path("/r/link_in").unwrap(), "/r/sub/b.txt");
    assert_eq!(f.stat("/r/link_in").unwrap().name, "link_in");
}

#[test]
fn deny_globs_apply_to_requested_and_resolved_paths() {
    let fx = fixture();
    let f = &fx.files;
    for p in ["/r/.ssh", "/r/.ssh/id", "/r/k.pem", "/r/link_ssh"] {
        assert!(denied(f.stat(p)), "stat {p}");
        assert!(denied(f.open(p, 0, 0)), "open {p}");
    }
    let (ls, _) = names(f, "/r").unwrap();
    assert!(!ls.iter().any(|n| n == ".ssh" || n == "k.pem"), "{ls:?}");
    assert!(ls.iter().any(|n| n == "a.txt"));
}

#[test]
fn special_files_and_the_agent_key_are_refused() {
    let fx = fixture();
    let f = &fx.files;
    // A FIFO must fail fast, not block the thread waiting for a writer.
    let (tx, rx) = std::sync::mpsc::channel();
    let path = fx.root.clone();
    std::thread::spawn(move || {
        let files = Files::load(&policy(&path), &[]).unwrap();
        tx.send(matches!(files.open("/r/fifo", 0, 0), Err(FsError::NotFile)))
            .unwrap();
    });
    assert!(
        rx.recv_timeout(Duration::from_secs(5)).unwrap(),
        "fifo open"
    );
    assert_eq!(
        f.lstat("/r/fifo").unwrap().kind,
        i32::from(pb::FileKind::Other)
    );
    // A hard link to the key is the same inode: refused.
    assert!(denied(f.open("/r/key_link", 0, 0)));
    assert!(matches!(f.open("/r/sub", 0, 0), Err(FsError::NotFile)));
    assert!(matches!(f.open("/r", 0, 0), Err(FsError::NotFile)));
    assert!(matches!(f.open("/", 0, 0), Err(FsError::NotFile)));
    assert!(matches!(names(f, "/r/a.txt"), Err(FsError::NotDir)));
    assert!(std::fs::read_to_string(&fx.key).is_ok(), "key untouched");
}

#[test]
fn unrepresentable_names_are_skipped() {
    let fx = fixture();
    write(&fx.root.join("ctl\nname"), "x");
    let mut expect_skipped = 1;
    {
        use std::os::unix::ffi::OsStrExt;
        let bad = std::ffi::OsStr::from_bytes(b"not-utf8-\xff");
        // APFS refuses non-UTF-8 names; Linux filesystems accept them.
        if std::fs::write(fx.root.join(bad), "x").is_ok() {
            expect_skipped += 1;
        }
    }
    write(&fx.root.join("a".repeat(255)), "x");
    let (ls, skipped) = names(&fx.files, "/r").unwrap();
    assert_eq!(skipped, expect_skipped);
    assert!(ls.contains(&"a".repeat(255)));
    assert!(!ls.iter().any(|n| n.contains('\n')));
}

#[test]
fn virtual_top_lists_roots_only() {
    let fx = fixture();
    let (ls, _) = names(&fx.files, "/").unwrap();
    assert_eq!(ls, vec!["r".to_string()]);
    assert_eq!(
        fx.files.stat("/").unwrap().kind,
        i32::from(pb::FileKind::Dir)
    );
    assert_eq!(fx.files.real_path("/").unwrap(), "/");
    assert_eq!(fx.files.real_path("/r").unwrap(), "/r");
    assert_eq!(fx.files.lstat("/r").unwrap().name, "r");
    let p = fx.files.policy();
    assert_eq!(p.roots[0].name, "r");
    assert_eq!(p.roots[0].mode, "ro");
    assert!(Files::empty().stat("/r").is_err());
}

/// A local writer swaps a directory for a symlink out of the root while
/// reads go on. No read may ever return the outside file.
#[test]
fn symlink_swap_race_never_escapes() {
    let fx = fixture();
    let real = fx.root.join("d_in");
    std::fs::create_dir(&real).unwrap();
    write(&real.join("f.txt"), "INSIDE");
    let link = fx.root.join("l_out");
    symlink(&fx.outside, &link).unwrap();
    let swap = fx.root.join("swap");
    let stop = Arc::new(AtomicBool::new(false));
    let racer = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let _ = std::fs::rename(&real, &swap);
                let _ = std::fs::rename(&swap, &real);
                let _ = std::fs::rename(&link, &swap);
                let _ = std::fs::rename(&swap, &link);
            }
        })
    };
    let (mut inside, mut refused) = (0, 0);
    for _ in 0..5000 {
        match read_all(&fx.files, "/r/swap/f.txt") {
            Ok(s) => {
                assert_ne!(s, SECRET, "read escaped the root");
                assert_eq!(s, "INSIDE");
                inside += 1;
            }
            Err(_) => refused += 1,
        }
        if let Ok(st) = fx.files.stat("/r/swap/f.txt") {
            assert_eq!(st.size, 6, "stat escaped the root");
        }
    }
    stop.store(true, Ordering::Relaxed);
    racer.join().unwrap();
    assert_eq!(inside + refused, 5000);
    assert!(refused > 0, "the racer never moved the link into place");
}

#[test]
fn dangerous_and_self_exporting_roots_are_refused() {
    let fx = fixture();
    let mk = |path: &str, allow: bool| Policy {
        roots: vec![Root {
            name: "x".into(),
            path: path.into(),
            mode: Mode::Ro,
            allow_dangerous_root: allow,
            chmod: false,
            max_file_bytes: filebrowser_agent::config::DEFAULT_MAX_FILE_BYTES,
            delete: Default::default(),
            overwrite: Default::default(),
            rename: Default::default(),
        }],
        ..Policy::default()
    };
    for p in ["/", "/etc", "/usr", "/var"] {
        let e = Files::load(&mk(p, false), &[]).unwrap_err().to_string();
        assert!(e.contains("allow_dangerous_root"), "{p}: {e}");
    }
    Files::load(&mk("/etc", true), &[]).expect("explicitly allowed");
    // Containing the agent's own key is refused even when allowed.
    let parent = fx.key.parent().unwrap().parent().unwrap().to_str().unwrap();
    let e = Files::load(&mk(parent, true), &[&fx.key])
        .unwrap_err()
        .to_string();
    assert!(e.contains("own key"), "{e}");
    assert!(Files::load(&mk("/nonexistent-root-xyz", false), &[]).is_err());
}

// --- service level -------------------------------------------------------

fn service(fx: &Fixture, limits: Limits) -> AgentService {
    let mut p = policy(&fx.root);
    p.limits = limits;
    let files = Files::load(&p, &[&fx.key]).unwrap();
    AgentService::new("id".into(), "v".into()).with_files(Arc::new(files))
}

async fn collect(
    s: &AgentService,
    path: &str,
    offset: u64,
    limit: u64,
) -> Result<(pb::FileInfo, Vec<u8>, pb::OpenTrailer), tonic::Status> {
    let mut st = s
        .open(Request::new(OpenRequest {
            path: path.into(),
            offset,
            limit,
        }))
        .await?
        .into_inner();
    let (mut info, mut data, mut trailer) = (None, Vec::new(), None);
    while let Some(m) = st.next().await {
        match m?.part.unwrap() {
            open_chunk::Part::Info(i) => info = Some(i),
            open_chunk::Part::Data(d) => {
                assert!(d.len() <= fbagent_core::limits::MAX_CHUNK_BYTES);
                data.extend(d);
            }
            open_chunk::Part::Trailer(t) => trailer = Some(t),
        }
    }
    Ok((info.unwrap(), data, trailer.unwrap()))
}

#[tokio::test]
async fn open_streams_info_chunks_and_a_verified_trailer() {
    let fx = fixture();
    let big: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(fx.root.join("big.bin"), &big).unwrap();
    let s = service(
        &fx,
        Limits {
            max_bandwidth_bps: 0,
            ..Limits::default()
        },
    );
    let (info, data, t) = collect(&s, "/r/big.bin", 0, 0).await.unwrap();
    assert_eq!(info.size, 700_000);
    assert_eq!(data, big);
    assert_eq!(t.bytes, 700_000);
    let want = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &big);
    assert_eq!(t.sha256, want.as_ref());

    let (_, part, t) = collect(&s, "/r/big.bin", 10, 5).await.unwrap();
    assert_eq!(part, &big[10..15]);
    assert_eq!(t.bytes, 5);
    let (_, empty, t) = collect(&s, "/r/big.bin", 10_000_000, 0).await.unwrap();
    assert!(empty.is_empty() && t.bytes == 0, "offset past the end");

    let e = collect(&s, "/r/abs_out", 0, 0).await.unwrap_err();
    assert_eq!(e.code(), Code::PermissionDenied);
    assert!(
        !e.message().contains(fx.outside.to_str().unwrap()),
        "no host paths"
    );
    let e = collect(&s, "/r/missing", 0, 0).await.unwrap_err();
    assert_eq!(e.code(), Code::NotFound);
    let e = collect(&s, "/r/../x", 0, 0).await.unwrap_err();
    assert_eq!(e.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn unary_rpcs_and_readdir_stream() {
    let fx = fixture();
    let s = service(&fx, Limits::default());
    let req = |p: &str| Request::new(PathRequest { path: p.into() });
    let st = s.stat(req("/r/a.txt")).await.unwrap().into_inner();
    assert_eq!((st.size, st.kind), (5, i32::from(pb::FileKind::File)));
    let l = s.lstat(req("/r/rel_out")).await.unwrap().into_inner();
    assert_eq!(l.kind, i32::from(pb::FileKind::Symlink));
    let rp = s.real_path(req("/r/link_in")).await.unwrap().into_inner();
    assert_eq!(rp.path, "/r/sub/b.txt");
    assert_eq!(
        s.stat(req("/r/.ssh/id")).await.unwrap_err().code(),
        Code::PermissionDenied
    );
    assert_eq!(
        s.stat(req("/r/a.txt/x")).await.unwrap_err().code(),
        Code::FailedPrecondition
    );

    for i in 0..1200 {
        write(&fx.root.join("sub").join(format!("f{i}")), "");
    }
    let mut st = s.read_dir(req("/r/sub")).await.unwrap().into_inner();
    let (mut n, mut msgs) = (0, 0);
    while let Some(c) = st.next().await {
        let c = c.unwrap();
        assert!(c.entries.len() <= fbagent_core::limits::DIR_BATCH);
        n += c.entries.len();
        msgs += 1;
        assert!(!c.truncated);
    }
    assert_eq!(n, 1201, "1200 files + b.txt");
    assert!(msgs >= 3, "batched");
    let mut st = s.read_dir(req("/r/nope")).await.unwrap().into_inner();
    assert_eq!(st.next().await.unwrap().unwrap_err().code(), Code::NotFound);
}

#[tokio::test]
async fn concurrency_cap_and_enrollment_refusal() {
    let fx = fixture();
    let big = vec![7u8; 4 << 20];
    std::fs::write(fx.root.join("big.bin"), &big).unwrap();
    // 1 stream, slow bandwidth: the first Open holds the only slot.
    let s = service(
        &fx,
        Limits {
            max_streams: 1,
            max_bandwidth_bps: 1 << 20,
            rpc_timeout_secs: 30,
        },
    );
    let held = s
        .open(Request::new(OpenRequest {
            path: "/r/big.bin".into(),
            offset: 0,
            limit: 0,
        }))
        .await
        .unwrap();
    let e = s
        .stat(Request::new(PathRequest {
            path: "/r/a.txt".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(e.code(), Code::ResourceExhausted);
    drop(held); // the reader notices and frees the slot
    let mut ok = false;
    for _ in 0..100 {
        if s.stat(Request::new(PathRequest {
            path: "/r/a.txt".into(),
        }))
        .await
        .is_ok()
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ok, "slot freed after the stream was dropped");

    let token = fbagent_core::enroll::EnrollToken::new(
        fbagent_core::enroll::generate_token_id().unwrap(),
        *fbagent_core::enroll::generate_secret().unwrap(),
        fbagent_core::identity::NodeKey::generate().unwrap().pin(),
        "127.0.0.1:1".into(),
    );
    let enrolling = service(&fx, Limits::default()).enrolling(token);
    let e = enrolling
        .stat(Request::new(PathRequest {
            path: "/r/a.txt".into(),
        }))
        .await
        .unwrap_err();
    assert_eq!(
        e.code(),
        Code::FailedPrecondition,
        "no files on enrollment connections"
    );
}
