//! P5 overwrite and rename gates (the passkey check itself is unit-tested
//! in approve.rs; this is what the file ops do with or without one).
//!
//! overwrite = "passkey": replacing an existing file (Put or Rename with
//! replace) needs an approval; without one, replace is treated as false, so
//! a file that appears during an unapproved upload is never clobbered.
//! rename = "passkey": every rename needs one. Refusals leave files as
//! they were. BeginApproval's checks refuse to issue a challenge for an
//! operation that is not gated or not allowed.

#![allow(clippy::unwrap_used)]

use std::path::Path;

use filebrowser_agent::config::{Gate, Limits, Mode, Policy, Root};
use filebrowser_agent::files::{Files, FsError};

fn root(name: &str, path: &Path, overwrite: Gate, rename: Gate) -> Root {
    Root {
        name: name.into(),
        path: path.to_path_buf(),
        mode: Mode::Rw,
        allow_dangerous_root: false,
        chmod: false,
        max_file_bytes: 1 << 20,
        delete: Default::default(),
        overwrite,
        rename,
    }
}

fn sha(d: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, d)
        .as_ref()
        .to_vec()
}

fn put(f: &Files, p: &str, data: &[u8], replace: bool, approved: bool) -> Result<(), FsError> {
    let mut up = f.begin_put(p, replace, 0, approved)?;
    up.write(data)?;
    up.commit(data.len() as u64, &sha(data), 0).map(|_| ())
}

fn needs_approval(r: Result<(), FsError>) -> bool {
    matches!(r, Err(FsError::Approval(ref m)) if m.contains("needs a passkey approval"))
}

struct Fx {
    _tmp: tempfile::TempDir,
    /// overwrite = rename = "passkey".
    g: std::path::PathBuf,
    /// overwrite = "passkey", rename = "allow".
    o: std::path::PathBuf,
    files: Files,
}

fn fx() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (g, o, open) = (base.join("g"), base.join("o"), base.join("open"));
    for d in [&g, &o, &open, &g.join("dir"), &o.join("dir")] {
        std::fs::create_dir_all(d).unwrap();
    }
    for d in [&g, &o, &open] {
        std::fs::write(d.join("a.txt"), "old").unwrap();
        std::fs::write(d.join("b.txt"), "bbb").unwrap();
    }
    let files = Files::load(
        &Policy {
            roots: vec![
                root("g", &g, Gate::Passkey, Gate::Passkey),
                root("o", &o, Gate::Passkey, Gate::Allow),
                root("open", &open, Gate::Allow, Gate::Allow),
            ],
            limits: Limits::default(),
            deny_globs: vec![],
        },
        &[],
    )
    .unwrap();
    Fx {
        _tmp: tmp,
        g,
        o,
        files,
    }
}

#[test]
fn overwrite_needs_an_approval_new_files_dont() {
    let fx = fx();
    let f = &fx.files;
    let read = |p: &Path| std::fs::read_to_string(p).unwrap();

    put(f, "/g/new.txt", b"new", false, false).unwrap();
    put(f, "/g/new2.txt", b"new", true, false).unwrap();
    assert_eq!(read(&fx.g.join("new2.txt")), "new", "replace of nothing");
    assert!(needs_approval(put(f, "/g/a.txt", b"evil", true, false)));
    assert_eq!(read(&fx.g.join("a.txt")), "old", "untouched");
    assert!(
        matches!(put(f, "/g/a.txt", b"x", false, false), Err(FsError::Exists)),
        "no replace asked: exists, as before"
    );
    put(f, "/g/a.txt", b"approved", true, true).unwrap();
    assert_eq!(read(&fx.g.join("a.txt")), "approved");
    put(f, "/open/a.txt", b"free", true, false).unwrap();
    assert_eq!(read(&fx.g.join("../open/a.txt")), "free", "allow root");
}

/// The file appears after an unapproved upload started: the commit's
/// no-replace rename refuses it, atomically.
#[test]
fn an_unapproved_upload_never_replaces_a_file_that_appears() {
    let fx = fx();
    let mut up = fx.files.begin_put("/o/late.txt", true, 0, false).unwrap();
    up.write(b"upload").unwrap();
    std::fs::write(fx.o.join("late.txt"), "theirs").unwrap();
    assert!(matches!(
        up.commit(6, &sha(b"upload"), 0),
        Err(FsError::Exists)
    ));
    assert_eq!(
        std::fs::read_to_string(fx.o.join("late.txt")).unwrap(),
        "theirs"
    );
    // Approved, the same race replaces (that is what was approved).
    let mut up = fx.files.begin_put("/o/late2.txt", true, 0, true).unwrap();
    up.write(b"upload").unwrap();
    std::fs::write(fx.o.join("late2.txt"), "theirs").unwrap();
    up.commit(6, &sha(b"upload"), 0).unwrap();
    assert_eq!(
        std::fs::read_to_string(fx.o.join("late2.txt")).unwrap(),
        "upload"
    );
}

#[test]
fn rename_gates() {
    let fx = fx();
    let f = &fx.files;
    let ok = |r: Result<filebrowser_agent::service::pb::FileInfo, FsError>| r.map(|_| ());

    // rename = "passkey": every rename.
    assert!(needs_approval(ok(
        f.rename("/g/a.txt", "/g/c.txt", false, false)
    )));
    assert!(needs_approval(ok(f.rename(
        "/g/a.txt",
        "/g/dir/a.txt",
        false,
        false
    ))));
    assert!(fx.g.join("a.txt").exists(), "not moved");
    f.rename("/g/a.txt", "/g/c.txt", false, true).unwrap();
    assert!(fx.g.join("c.txt").exists());

    // rename = "allow", overwrite = "passkey": only replacing a file.
    f.rename("/o/a.txt", "/o/c.txt", false, false).unwrap();
    f.rename("/o/c.txt", "/o/d.txt", true, false).unwrap();
    assert!(
        fx.o.join("d.txt").exists(),
        "replace of nothing is a plain rename"
    );
    assert!(needs_approval(ok(
        f.rename("/o/d.txt", "/o/b.txt", true, false)
    )));
    assert_eq!(std::fs::read_to_string(fx.o.join("b.txt")).unwrap(), "bbb");
    assert!(fx.o.join("d.txt").exists(), "source kept");
    f.rename("/o/d.txt", "/o/b.txt", true, true).unwrap();
    assert_eq!(std::fs::read_to_string(fx.o.join("b.txt")).unwrap(), "old");
    assert!(
        matches!(
            f.rename("/o/b.txt", "/o/dir", true, true),
            Err(FsError::Invalid(_))
        ),
        "an approval never lets a directory be replaced"
    );

    // rename = overwrite = "allow": as in P3.
    f.rename("/open/a.txt", "/open/b.txt", true, false).unwrap();
}

#[test]
fn challenges_only_for_gated_allowed_operations() {
    let fx = fx();
    let f = &fx.files;
    let invalid = |r: Result<(), FsError>| matches!(r, Err(FsError::Invalid(_)));

    f.overwrite_target("/g/a.txt").unwrap();
    assert!(invalid(f.overwrite_target("/open/a.txt")), "not gated");
    assert!(matches!(
        f.overwrite_target("/g/nope.txt"),
        Err(FsError::NotFound)
    ));
    assert!(matches!(
        f.overwrite_target("/g/dir"),
        Err(FsError::NotFile)
    ));

    f.rename_approval_target("/g/a.txt", "/g/c.txt", false)
        .unwrap();
    assert!(
        matches!(
            f.rename_approval_target("/g/a.txt", "/g/b.txt", false),
            Err(FsError::Exists)
        ),
        "would fail anyway"
    );
    f.rename_approval_target("/o/a.txt", "/o/b.txt", true)
        .unwrap();
    assert!(
        invalid(f.rename_approval_target("/o/a.txt", "/o/c.txt", false)),
        "a plain rename on o needs none"
    );
    assert!(
        invalid(f.rename_approval_target("/o/a.txt", "/o/c.txt", true)),
        "nothing to replace"
    );
    assert!(invalid(f.rename_approval_target(
        "/open/a.txt",
        "/open/b.txt",
        true
    )));
    assert!(
        invalid(f.rename_approval_target("/g/a.txt", "/o/a.txt", false)),
        "two roots"
    );
    assert!(matches!(
        f.rename_approval_target("/g/nope", "/g/c.txt", false),
        Err(FsError::NotFound)
    ));

    let p = f.policy();
    let g = p.roots.iter().find(|r| r.name == "g").unwrap();
    assert_eq!(
        (g.overwrite.as_str(), g.rename.as_str()),
        ("passkey", "passkey")
    );
    let open = p.roots.iter().find(|r| r.name == "open").unwrap();
    assert_eq!(
        (open.overwrite.as_str(), open.rename.as_str()),
        ("allow", "allow")
    );
}
