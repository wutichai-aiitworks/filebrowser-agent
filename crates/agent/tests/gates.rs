//! P5 overwrite and rename gates (the passkey check itself is unit-tested
//! in approve.rs; this is what the file ops do with or without one).
//!
//! overwrite = "passkey": replacing an existing file (Put or Rename with
//! replace) needs an approval; without one, replace is treated as false, so
//! a file that appears during an unapproved upload is never clobbered.
//! rename = "passkey": every rename needs one. Refusals leave files as
//! they were. BeginApproval's checks refuse to issue a challenge for an
//! operation that is not gated or not allowed.
//!
//! B4: an approval is bound to the object found when it was issued (and a
//! recursive delete to its whole tree); renaming another file into its
//! place, or changing it, makes the approval useless.

#![allow(clippy::unwrap_used)]

use std::path::Path;

use filebrowser_agent::approve::Bound;
use filebrowser_agent::config::{Delete, Gate, Limits, Mode, Policy, Root};
use filebrowser_agent::files::{Files, FsError};

fn root(name: &str, path: &Path, overwrite: Gate, rename: Gate) -> Root {
    root_d(name, path, overwrite, rename, Delete::default())
}

fn root_d(name: &str, path: &Path, overwrite: Gate, rename: Gate, delete: Delete) -> Root {
    Root {
        name: name.into(),
        path: path.to_path_buf(),
        mode: Mode::Rw,
        allow_dangerous_root: false,
        chmod: false,
        max_file_bytes: 1 << 20,
        delete,
        overwrite,
        rename,
    }
}

fn sha(d: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, d)
        .as_ref()
        .to_vec()
}

/// `approved`: with what an overwrite approval issued just before binds.
fn put(f: &Files, p: &str, data: &[u8], replace: bool, approved: bool) -> Result<(), FsError> {
    let b = if approved {
        Some(f.overwrite_target(p)?)
    } else {
        None
    };
    let mut up = f.begin_put(p, replace, 0, b.as_ref())?;
    up.write(data)?;
    up.commit(data.len() as u64, &sha(data), 0).map(|_| ())
}

fn needs_approval(r: Result<(), FsError>) -> bool {
    matches!(r, Err(FsError::Approval(ref m)) if m.contains("needs a passkey approval"))
}

fn changed<T>(r: Result<T, FsError>) -> bool {
    matches!(r, Err(FsError::Approval(ref m)) if m.contains("changed since it was approved"))
}

/// A rename with what an approval issued just before binds.
fn approved_rename(
    f: &Files,
    from: &str,
    to: &str,
    replace: bool,
) -> Result<filebrowser_agent::service::pb::FileInfo, FsError> {
    let b = f.rename_approval_target(from, to, replace)?;
    f.rename(from, to, replace, Some(&b))
}

struct Fx {
    _tmp: tempfile::TempDir,
    /// overwrite = rename = "passkey".
    g: std::path::PathBuf,
    /// overwrite = "passkey", rename = "allow".
    o: std::path::PathBuf,
    /// delete = "passkey", overwrite = rename = "allow".
    d: std::path::PathBuf,
    files: Files,
}

fn fx() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (g, o, open, d) = (
        base.join("g"),
        base.join("o"),
        base.join("open"),
        base.join("d"),
    );
    for x in [
        &g,
        &o,
        &open,
        &g.join("dir"),
        &o.join("dir"),
        &d.join("tmp"),
        &d.join("tree/sub"),
    ] {
        std::fs::create_dir_all(x).unwrap();
    }
    std::fs::write(d.join("tmp/junk.txt"), "junk").unwrap();
    std::fs::write(d.join("db.sqlite"), "precious").unwrap();
    std::fs::write(d.join("tree/sub/x"), "x").unwrap();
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
                root_d("d", &d, Gate::Allow, Gate::Allow, Delete::Passkey),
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
        d,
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
    let mut up = fx.files.begin_put("/o/late.txt", true, 0, None).unwrap();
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
    // Approved: the approved file is replaced; one swapped in during the
    // upload is not (B4).
    let b = fx.files.overwrite_target("/o/a.txt").unwrap();
    let mut up = fx.files.begin_put("/o/a.txt", true, 0, Some(&b)).unwrap();
    up.write(b"upload").unwrap();
    up.commit(6, &sha(b"upload"), 0).unwrap();
    assert_eq!(
        std::fs::read_to_string(fx.o.join("a.txt")).unwrap(),
        "upload"
    );
    let b = fx.files.overwrite_target("/o/b.txt").unwrap();
    let mut up = fx.files.begin_put("/o/b.txt", true, 0, Some(&b)).unwrap();
    up.write(b"upload").unwrap();
    std::fs::rename(fx.o.join("a.txt"), fx.o.join("b.txt")).unwrap();
    assert!(changed(up.commit(6, &sha(b"upload"), 0)));
    assert_eq!(
        std::fs::read_to_string(fx.o.join("b.txt")).unwrap(),
        "upload",
        "the swapped-in file kept"
    );
}

#[test]
fn rename_gates() {
    let fx = fx();
    let f = &fx.files;
    let ok = |r: Result<filebrowser_agent::service::pb::FileInfo, FsError>| r.map(|_| ());

    // rename = "passkey": every rename.
    assert!(needs_approval(ok(
        f.rename("/g/a.txt", "/g/c.txt", false, None)
    )));
    assert!(needs_approval(ok(f.rename(
        "/g/a.txt",
        "/g/dir/a.txt",
        false,
        None
    ))));
    assert!(fx.g.join("a.txt").exists(), "not moved");
    approved_rename(f, "/g/a.txt", "/g/c.txt", false).unwrap();
    assert!(fx.g.join("c.txt").exists());

    // rename = "allow", overwrite = "passkey": only replacing a file.
    f.rename("/o/a.txt", "/o/c.txt", false, None).unwrap();
    f.rename("/o/c.txt", "/o/d.txt", true, None).unwrap();
    assert!(
        fx.o.join("d.txt").exists(),
        "replace of nothing is a plain rename"
    );
    assert!(needs_approval(ok(
        f.rename("/o/d.txt", "/o/b.txt", true, None)
    )));
    assert_eq!(std::fs::read_to_string(fx.o.join("b.txt")).unwrap(), "bbb");
    assert!(fx.o.join("d.txt").exists(), "source kept");
    approved_rename(f, "/o/d.txt", "/o/b.txt", true).unwrap();
    assert_eq!(std::fs::read_to_string(fx.o.join("b.txt")).unwrap(), "old");
    assert!(
        matches!(
            approved_rename(f, "/o/b.txt", "/o/dir", true),
            Err(FsError::Invalid(_))
        ),
        "an approval never lets a directory be replaced"
    );

    // rename = overwrite = "allow": as in P3.
    f.rename("/open/a.txt", "/open/b.txt", true, None).unwrap();
}

#[test]
fn challenges_only_for_gated_allowed_operations() {
    let fx = fx();
    let f = &fx.files;
    let invalid = |r: Result<Bound, FsError>| matches!(r, Err(FsError::Invalid(_)));

    assert!(f.overwrite_target("/g/a.txt").unwrap().object.is_some());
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

/// B4: renaming another file into an approved name doesn't move the
/// approval with it: delete, recursive delete, overwrite and rename all
/// re-check the object (and a tree) before acting.
#[test]
fn approvals_are_bound_to_the_object_not_the_name() {
    let fx = fx();
    let f = &fx.files;
    let d = &fx.d;
    let precious = |p: &str| std::fs::read_to_string(d.join(p)).unwrap() == "precious";

    // Delete: the approver saw tmp/junk.txt; db.sqlite is renamed there
    // (rename needs no approval on this root) before the delete is sent.
    let b = f.delete_bound("/d/tmp/junk.txt", false).unwrap();
    f.rename("/d/tmp/junk.txt", "/d/tmp/old.txt", false, None)
        .unwrap();
    f.rename("/d/db.sqlite", "/d/tmp/junk.txt", false, None)
        .unwrap();
    assert!(changed(f.delete("/d/tmp/junk.txt", false, &b)));
    assert!(precious("tmp/junk.txt"), "not deleted");

    // A recursive delete binds the whole tree: anything moved in below.
    let b = f.delete_bound("/d/tree", true).unwrap();
    assert_eq!(b.tree.map(|t| t.0), Some(3), "tree, sub, x");
    f.rename("/d/tmp/junk.txt", "/d/tree/sub/db.sqlite", false, None)
        .unwrap();
    assert!(changed(f.delete("/d/tree", true, &b)));
    assert!(precious("tree/sub/db.sqlite"));
    // ... and a changed file below (same name, new content).
    f.rename("/d/tree/sub/db.sqlite", "/d/db.sqlite", false, None)
        .unwrap();
    let b = f.delete_bound("/d/tree", true).unwrap();
    std::fs::write(d.join("tree/sub/x"), "longer content").unwrap();
    assert!(changed(f.delete("/d/tree", true, &b)));
    // Unchanged, it goes.
    let b = f.delete_bound("/d/tree", true).unwrap();
    assert_eq!(f.delete("/d/tree", true, &b).unwrap(), 3);
    assert!(!d.join("tree").exists());

    // Overwrite: approved for g/a.txt, another file renamed into its place.
    let b = f.overwrite_target("/g/a.txt").unwrap();
    std::fs::rename(fx.g.join("b.txt"), fx.g.join("a.txt")).unwrap();
    assert!(changed(
        f.begin_put("/g/a.txt", true, 0, Some(&b)).map(|_| ())
    ));
    assert_eq!(std::fs::read_to_string(fx.g.join("a.txt")).unwrap(), "bbb");

    // Rename: the source swapped, or a file appearing where nothing was
    // to be replaced.
    let b = f
        .rename_approval_target("/g/a.txt", "/g/c.txt", false)
        .unwrap();
    std::fs::write(fx.g.join("a.txt"), "different").unwrap();
    assert!(changed(f.rename("/g/a.txt", "/g/c.txt", false, Some(&b))));
    let b = f
        .rename_approval_target("/g/a.txt", "/g/c.txt", true)
        .unwrap();
    assert!(b.replaces.is_none());
    std::fs::write(fx.g.join("c.txt"), "appeared").unwrap();
    assert!(changed(f.rename("/g/a.txt", "/g/c.txt", true, Some(&b))));
    assert_eq!(
        std::fs::read_to_string(fx.g.join("c.txt")).unwrap(),
        "appeared"
    );
}
