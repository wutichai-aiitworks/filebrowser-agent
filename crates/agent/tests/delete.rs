//! P5 delete rules (the passkey check itself is unit-tested in approve.rs):
//! only roots with delete = "passkey", never a root itself, symlinks removed
//! as links, a recursive delete refused (and nothing removed) if anything
//! inside is denied or is the agent's own key, links out of the root never
//! followed.

#![allow(clippy::unwrap_used)]

use std::os::unix::fs::symlink;
use std::path::Path;

use filebrowser_agent::config::{Delete, Limits, Mode, Policy, Root};
use filebrowser_agent::files::{Files, FsError};

fn root(name: &str, path: &Path, mode: Mode, delete: Delete) -> Root {
    Root {
        name: name.into(),
        path: path.to_path_buf(),
        mode,
        allow_dangerous_root: false,
        chmod: false,
        max_file_bytes: 1 << 20,
        delete,
        overwrite: Default::default(),
        rename: Default::default(),
    }
}

#[test]
fn delete_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let b = tmp.path().canonicalize().unwrap();
    for d in [
        "del",
        "keep",
        "outside",
        "own",
        "del/dir/sub",
        "del/empty",
        "del/tree/.ssh",
        "del/tree/x",
    ] {
        std::fs::create_dir_all(b.join(d)).unwrap();
    }
    for f in [
        "del/a.txt",
        "del/dir/sub/f",
        "keep/k.txt",
        "outside/secret.txt",
        "del/tree/.ssh/id",
        "del/tree/x/y",
        "del/k.pem",
    ] {
        std::fs::write(b.join(f), "x").unwrap();
    }
    let key = b.join("own/agent.key");
    std::fs::write(&key, "key").unwrap();
    std::fs::create_dir(b.join("del/haskey")).unwrap();
    std::fs::hard_link(&key, b.join("del/haskey/key")).unwrap();
    symlink(b.join("outside"), b.join("del/out")).unwrap();
    symlink(b.join("outside/secret.txt"), b.join("del/secret_link")).unwrap();
    let f = Files::load(
        &Policy {
            roots: vec![
                root("del", &b.join("del"), Mode::Rw, Delete::Passkey),
                root("keep", &b.join("keep"), Mode::Rw, Delete::Never),
            ],
            limits: Limits::default(),
            deny_globs: vec!["**/.ssh".into(), "**/.ssh/**".into(), "**/*.pem".into()],
        },
        &[&key],
    )
    .unwrap();
    // An approval binds what is there when it's issued; delete re-checks it.
    let del =
        |f: &Files, p: &str, rec: bool| f.delete_bound(p, rec).and_then(|b| f.delete(p, rec, &b));
    let denied = |r: Result<u64, FsError>| matches!(r, Err(FsError::Denied(_)));

    assert!(denied(del(&f, "/keep/k.txt", false)), "delete = never");
    assert!(
        matches!(del(&f, "/del", true), Err(FsError::Invalid(_))),
        "a root itself"
    );
    assert!(matches!(
        del(&f, "/del/../keep/k.txt", false),
        Err(FsError::Path(_))
    ));
    assert!(denied(del(&f, "/del/k.pem", false)), "deny glob");
    assert!(
        denied(del(&f, "/del/out/secret.txt", false)),
        "parent links out"
    );
    assert!(
        denied(del(&f, "/del/haskey", true)),
        "tree holds the agent's key"
    );
    assert!(b.join("del/haskey/key").exists());
    assert!(
        denied(del(&f, "/del/tree", true)),
        "tree holds a denied path"
    );
    assert!(
        b.join("del/tree/x/y").exists(),
        "nothing removed when refused"
    );
    assert!(
        matches!(del(&f, "/del/dir", false), Err(FsError::Invalid(_))),
        "non-empty without recursive"
    );
    assert!(matches!(
        del(&f, "/del/missing", false),
        Err(FsError::NotFound)
    ));

    assert_eq!(del(&f, "/del/a.txt", false).unwrap(), 1);
    assert_eq!(del(&f, "/del/empty", false).unwrap(), 1);
    assert_eq!(del(&f, "/del/dir", true).unwrap(), 3, "dir, sub and f");
    assert_eq!(del(&f, "/del/secret_link", false).unwrap(), 1);
    assert_eq!(
        del(&f, "/del/out", true).unwrap(),
        1,
        "a link to a dir is removed as a link"
    );
    for gone in ["del/a.txt", "del/empty", "del/dir"] {
        assert!(!b.join(gone).exists(), "{gone}");
    }
    assert!(std::fs::symlink_metadata(b.join("del/secret_link")).is_err());
    assert_eq!(
        std::fs::read_to_string(b.join("outside/secret.txt")).unwrap(),
        "x",
        "target untouched"
    );
    assert!(b.join("keep/k.txt").exists() && key.exists());
}
