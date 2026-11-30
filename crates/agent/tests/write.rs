//! P3 write suite. Every refused or failed write must leave no trace:
//! nothing outside the root, no temporary file, existing files untouched.
//! Covers read-only roots, the path grammar, symlinked parents and targets
//! pointing out, deny globs, size limits, trailer mismatches, abandoned
//! uploads, no-replace semantics, rename and chmod rules, and a live
//! parent-swap race.

// Test-only crate: failures should panic loudly.
#![allow(clippy::unwrap_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use filebrowser_agent::config::{Limits, Mode, Policy, Root};
use filebrowser_agent::files::{Files, FsError};
use filebrowser_agent::service::pb;
use filebrowser_agent::write::TEMP_PREFIX;

struct Fx {
    _tmp: tempfile::TempDir,
    rw: PathBuf,
    ro: PathBuf,
    outside: PathBuf,
    files: Files,
}

fn root(name: &str, path: &Path, mode: Mode, chmod: bool, max: u64) -> Root {
    Root {
        name: name.into(),
        path: path.to_path_buf(),
        mode,
        allow_dangerous_root: false,
        chmod,
        max_file_bytes: max,
        delete: Default::default(),
        overwrite: Default::default(),
        rename: Default::default(),
    }
}

fn fx_with(chmod: bool, max: u64) -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let (rw, ro, outside) = (base.join("rw"), base.join("ro"), base.join("outside"));
    for d in [&rw, &ro, &outside, &rw.join("sub"), &rw.join(".ssh")] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(rw.join("a.txt"), "old").unwrap();
    std::fs::set_permissions(rw.join("a.txt"), std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::write(ro.join("r.txt"), "ro").unwrap();
    std::fs::write(outside.join("secret.txt"), "SECRET").unwrap();
    symlink(&outside, rw.join("dir_out")).unwrap();
    symlink(outside.join("secret.txt"), rw.join("file_out")).unwrap();
    symlink("sub", rw.join("sub_link")).unwrap();
    symlink(".ssh", rw.join("ssh_link")).unwrap();
    let files = Files::load(
        &Policy {
            roots: vec![
                root("rw", &rw, Mode::Rw, chmod, max),
                root("ro", &ro, Mode::Ro, false, max),
            ],
            limits: Limits::default(),
            deny_globs: vec!["**/.ssh".into(), "**/.ssh/**".into(), "**/*.pem".into()],
        },
        &[],
    )
    .unwrap();
    Fx {
        _tmp: tmp,
        rw,
        ro,
        outside,
        files,
    }
}

fn fx() -> Fx {
    fx_with(false, 1 << 20)
}

fn sha(d: &[u8]) -> Vec<u8> {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, d)
        .as_ref()
        .to_vec()
}

fn put(f: &Files, p: &str, data: &[u8], replace: bool) -> Result<pb::FileInfo, FsError> {
    let mut up = f.begin_put(p, replace, 0, false)?;
    for c in data.chunks(7) {
        up.write(c)?;
    }
    up.commit(data.len() as u64, &sha(data), 1_600_000_000_000)
}

/// No temporary upload file anywhere under `dir`.
fn no_temp(dir: &Path) {
    for e in walk(dir) {
        let n = e.file_name().unwrap().to_string_lossy().to_string();
        assert!(!n.starts_with(TEMP_PREFIX), "temp left: {}", e.display());
    }
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if std::fs::symlink_metadata(&p).unwrap().is_dir() {
            out.extend(walk(&p));
        }
        out.push(p);
    }
    out
}

fn outside_untouched(fx: &Fx) {
    let names: Vec<_> = walk(&fx.outside);
    assert_eq!(names.len(), 1, "something was written outside: {names:?}");
    assert_eq!(
        std::fs::read_to_string(fx.outside.join("secret.txt")).unwrap(),
        "SECRET"
    );
}

fn is<T: std::fmt::Debug>(r: Result<T, FsError>, want: fn(&FsError) -> bool) -> bool {
    match r {
        Err(e) => want(&e),
        Ok(v) => panic!("expected an error, got {v:?}"),
    }
}

#[test]
fn put_writes_atomically_with_mode_and_mtime() {
    let fx = fx();
    let info = put(&fx.files, "/rw/sub/new.txt", b"hello world", false).unwrap();
    assert_eq!((info.name.as_str(), info.size), ("new.txt", 11));
    let p = fx.rw.join("sub/new.txt");
    assert_eq!(std::fs::read(&p).unwrap(), b"hello world");
    let md = std::fs::metadata(&p).unwrap();
    assert_eq!(md.mode() & 0o777, 0o644);
    assert_eq!(md.mtime(), 1_600_000_000);
    // Replacing keeps the old file's mode.
    put(&fx.files, "/rw/a.txt", b"new", true).unwrap();
    assert_eq!(std::fs::read_to_string(fx.rw.join("a.txt")).unwrap(), "new");
    assert_eq!(
        std::fs::metadata(fx.rw.join("a.txt")).unwrap().mode() & 0o777,
        0o640
    );
    // Through a symlinked parent that stays inside.
    put(&fx.files, "/rw/sub_link/via.txt", b"x", false).unwrap();
    assert!(fx.rw.join("sub/via.txt").exists());
    no_temp(&fx.rw);
}

#[test]
fn put_never_overwrites_by_accident() {
    let fx = fx();
    assert!(is(
        put(&fx.files, "/rw/a.txt", b"clobber", false),
        |e| matches!(e, FsError::Exists)
    ));
    assert_eq!(std::fs::read_to_string(fx.rw.join("a.txt")).unwrap(), "old");
    // The no-replace rename is the real guarantee: a file appearing after
    // the early check still isn't overwritten.
    let mut up = fx.files.begin_put("/rw/late.txt", false, 0, false).unwrap();
    up.write(b"mine").unwrap();
    std::fs::write(fx.rw.join("late.txt"), "theirs").unwrap();
    assert!(is(up.commit(4, &sha(b"mine"), 0), |e| matches!(
        e,
        FsError::Exists
    )));
    assert_eq!(
        std::fs::read_to_string(fx.rw.join("late.txt")).unwrap(),
        "theirs"
    );
    assert!(is(put(&fx.files, "/rw/sub", b"x", true), |e| matches!(
        e,
        FsError::NotFile
    )));
    no_temp(&fx.rw);
}

#[test]
fn bad_trailers_sizes_and_abandoned_uploads_leave_nothing() {
    let fx = fx_with(false, 10);
    let mut up = fx.files.begin_put("/rw/h.txt", false, 0, false).unwrap();
    up.write(b"abc").unwrap();
    assert!(is(up.commit(3, &sha(b"abd"), 0), |e| matches!(
        e,
        FsError::Integrity
    )));
    let mut up = fx.files.begin_put("/rw/n.txt", false, 0, false).unwrap();
    up.write(b"abc").unwrap();
    assert!(is(up.commit(4, &sha(b"abc"), 0), |e| matches!(
        e,
        FsError::Integrity
    )));
    // Root cap (10 bytes) and a smaller per-request limit.
    let mut up = fx.files.begin_put("/rw/big.txt", false, 0, false).unwrap();
    assert!(is(up.write(&[0u8; 11]), |e| matches!(e, FsError::TooLarge)));
    drop(up);
    let mut up = fx.files.begin_put("/rw/lim.txt", false, 4, false).unwrap();
    up.write(b"1234").unwrap();
    assert!(is(up.write(b"5"), |e| matches!(e, FsError::TooLarge)));
    drop(up);
    // Abandoned mid-way (the stream ended): dropped without commit.
    let mut up = fx.files.begin_put("/rw/gone.txt", false, 0, false).unwrap();
    up.write(b"partial").unwrap();
    drop(up);
    for n in ["h.txt", "n.txt", "big.txt", "lim.txt", "gone.txt"] {
        assert!(!fx.rw.join(n).exists(), "{n} was created");
    }
    no_temp(&fx.rw);
}

#[test]
fn read_only_roots_top_and_roots_themselves_refuse_writes() {
    let fx = fx_with(true, 1 << 20);
    let f = &fx.files;
    let denied = |e: &FsError| matches!(e, FsError::Denied(_));
    assert!(is(
        f.begin_put("/ro/x", false, 0, false).map(|_| ()),
        denied
    ));
    assert!(is(f.create_excl("/ro/x"), denied));
    assert!(is(f.mkdir_all("/ro/d"), denied));
    assert!(is(f.rename("/ro/r.txt", "/ro/s.txt", false, false), denied));
    assert!(is(f.chmod("/ro/r.txt", 0o600), denied));
    assert_eq!(std::fs::read_dir(&fx.ro).unwrap().count(), 1);
    let invalid = |e: &FsError| matches!(e, FsError::Invalid(_));
    assert!(is(f.begin_put("/", false, 0, false).map(|_| ()), invalid));
    assert!(is(f.begin_put("/rw", true, 0, false).map(|_| ()), invalid));
    assert!(is(f.chmod("/rw", 0o700), invalid));
    for p in ["/rw/../outside/x", "/rw//x", "/rw/a\0", "rw/x", "/nope/x"] {
        assert!(f.begin_put(p, false, 0, false).is_err(), "{p:?}");
        assert!(f.mkdir_all(p).is_err(), "{p:?}");
    }
}

#[test]
fn symlinks_and_deny_globs_never_redirect_a_write() {
    let fx = fx();
    let f = &fx.files;
    let denied = |e: &FsError| matches!(e, FsError::Denied(_));
    // Parent is a link out of the root.
    assert!(is(put(f, "/rw/dir_out/x.txt", b"x", false), denied));
    assert!(is(f.create_excl("/rw/dir_out/x.txt"), denied));
    assert!(is(f.mkdir_all("/rw/dir_out/d"), denied));
    assert!(is(
        f.rename("/rw/a.txt", "/rw/dir_out/a.txt", false, false),
        denied
    ));
    // Target is a link out: no-replace refuses; replace swaps the link
    // itself and the outside file stays as it was.
    assert!(is(put(f, "/rw/file_out", b"x", false), |e| matches!(
        e,
        FsError::Exists
    )));
    put(f, "/rw/file_out", b"replaced link", true).unwrap();
    assert!(
        !std::fs::symlink_metadata(fx.rw.join("file_out"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // Deny globs on the requested and the resolved path.
    for p in ["/rw/k.pem", "/rw/.ssh/x", "/rw/ssh_link/x"] {
        assert!(is(put(f, p, b"x", false), denied), "{p}");
        assert!(is(f.mkdir_all(&format!("{p}/d")), denied), "{p}");
    }
    assert!(is(f.rename("/rw/a.txt", "/rw/a.pem", false, false), denied));
    outside_untouched(&fx);
    no_temp(&fx.rw);
}

#[test]
fn create_and_mkdir() {
    let fx = fx();
    let f = &fx.files;
    let i = f.create_excl("/rw/empty").unwrap();
    assert_eq!((i.size, i.kind), (0, i32::from(pb::FileKind::File)));
    assert!(is(f.create_excl("/rw/empty"), |e| matches!(
        e,
        FsError::Exists
    )));
    let d = f.mkdir_all("/rw/x/y/z").unwrap();
    assert_eq!(
        (d.name.as_str(), d.kind),
        ("z", i32::from(pb::FileKind::Dir))
    );
    assert_eq!(
        std::fs::metadata(fx.rw.join("x/y")).unwrap().mode() & 0o777,
        0o755
    );
    f.mkdir_all("/rw/x/y/z").unwrap(); // idempotent
    f.mkdir_all("/rw/sub_link/deeper").unwrap(); // a link to a dir inside
    assert!(fx.rw.join("sub/deeper").is_dir());
    assert!(is(f.mkdir_all("/rw/a.txt/d"), |e| matches!(
        e,
        FsError::NotDir
    )));
    assert!(is(f.mkdir_all("/rw/file_out/d"), |e| matches!(
        e,
        FsError::Denied(_)
    )));
    outside_untouched(&fx);
}

#[test]
fn rename_rules() {
    let fx = fx();
    let f = &fx.files;
    std::fs::write(fx.rw.join("b.txt"), "b").unwrap();
    assert!(is(
        f.rename("/rw/a.txt", "/rw/b.txt", false, false),
        |e| matches!(e, FsError::Exists)
    ));
    assert_eq!(std::fs::read_to_string(fx.rw.join("b.txt")).unwrap(), "b");
    f.rename("/rw/a.txt", "/rw/b.txt", true, false).unwrap();
    assert_eq!(std::fs::read_to_string(fx.rw.join("b.txt")).unwrap(), "old");
    let i = f
        .rename("/rw/b.txt", "/rw/sub/c.txt", false, false)
        .unwrap();
    assert_eq!(i.name, "c.txt");
    f.mkdir_all("/rw/d1/inner").unwrap();
    assert!(is(
        f.rename("/rw/sub/c.txt", "/rw/d1", true, false),
        |e| matches!(e, FsError::Invalid(_))
    ));
    assert!(is(
        f.rename("/rw/d1", "/rw/d1/inner/self", false, false),
        |e| matches!(e, FsError::Invalid(_))
    ));
    assert!(is(
        f.rename("/rw/sub/c.txt", "/ro/c.txt", false, false),
        |e| matches!(e, FsError::Invalid(_))
    ));
    assert!(is(
        f.rename("/rw/nope", "/rw/x", false, false),
        |e| matches!(e, FsError::NotFound)
    ));
    // A link is moved itself, not what it points to.
    f.rename("/rw/file_out", "/rw/moved_link", false, false)
        .unwrap();
    assert!(
        std::fs::symlink_metadata(fx.rw.join("moved_link"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(is(
        f.rename("/rw/.ssh", "/rw/open", false, false),
        |e| matches!(e, FsError::Denied(_))
    ));
    outside_untouched(&fx);
}

#[test]
fn chmod_rules() {
    let off = fx();
    assert!(is(off.files.chmod("/rw/a.txt", 0o600), |e| matches!(
        e,
        FsError::Denied(_)
    )));
    let fx = fx_with(true, 1 << 20);
    let f = &fx.files;
    let mode_out = || {
        std::fs::metadata(fx.outside.join("secret.txt"))
            .unwrap()
            .mode()
    };
    let before = mode_out();
    let i = f.chmod("/rw/a.txt", 0o600).unwrap();
    assert_eq!(i.mode, 0o600);
    assert!(is(f.chmod("/rw/a.txt", 0o4755), |e| matches!(
        e,
        FsError::Invalid(_)
    )));
    assert!(is(f.chmod("/rw/file_out", 0o777), |e| matches!(
        e,
        FsError::Denied(_)
    )));
    f.chmod("/rw/sub_link", 0o700).unwrap(); // resolves to /rw/sub, inside
    assert_eq!(
        std::fs::metadata(fx.rw.join("sub")).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(mode_out(), before, "chmod reached outside the root");
    outside_untouched(&fx);
}

/// A local writer swaps the upload's parent between a real directory and
/// a link out of the root. No upload may ever land outside.
#[test]
fn parent_swap_race_never_writes_outside() {
    let fx = fx();
    let real = fx.rw.join("d_in");
    std::fs::create_dir(&real).unwrap();
    let link = fx.rw.join("l_out");
    symlink(&fx.outside, &link).unwrap();
    let swap = fx.rw.join("swap");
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
    let (mut ok, mut refused) = (0, 0);
    for i in 0..1500 {
        match put(&fx.files, &format!("/rw/swap/f{i}"), b"x", false) {
            Ok(_) => ok += 1,
            Err(_) => refused += 1,
        }
        let _ = fx.files.mkdir_all(&format!("/rw/swap/m{i}"));
    }
    stop.store(true, Ordering::Relaxed);
    racer.join().unwrap();
    outside_untouched(&fx);
    no_temp(&fx.rw);
    assert!(
        ok > 0 && refused > 0,
        "the race never hit both states ({ok} ok, {refused} refused)"
    );
}
