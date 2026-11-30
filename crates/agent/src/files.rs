//! P2 read-only file access, jailed per exported root.
//!
//! Each root is a `cap_std::fs::Dir` opened once at start. Every operation
//! is relative to that capability. On Linux, cap-std resolves paths with
//! `openat2(RESOLVE_BENEATH)`, so the kernel refuses `..` and symlink
//! escapes. Elsewhere it walks one component at a time with `O_NOFOLLOW`.
//! No path string ever reaches an ambient `open`.
//!
//! Order of checks for every request:
//!   1. the virtual path grammar (`fbagent_core::path`), before anything
//!      touches the filesystem;
//!   2. the root exists in the local policy;
//!   3. deny globs on the requested path;
//!   4. resolution inside the root (symlinks followed only where the
//!      operation's semantics say so, and only beneath the root);
//!   5. deny globs again on the *resolved* path, so a symlink can't point
//!      around a deny rule;
//!   6. the operation itself, on the resolved path with the last component
//!      not followed. `Open` also refuses non-regular files (opened
//!      `O_NONBLOCK`, so a FIFO can't hang the thread) and the agent's own
//!      key and config by device and inode, so a hard link can't export
//!      them either.
//!
//! Residual risk, documented in the spec: a local user who can write inside
//! a root can race intermediate components between steps 4 and 6. The
//! kernel jail still holds, so the race reaches only other paths inside the
//! same root; deny globs are a policy convenience, not the jail.

use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{Dir, File, Metadata, MetadataExt, OpenOptions, OpenOptionsExt};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use fbagent_core::limits::{DIR_BATCH, MAX_DIR_ENTRIES};
use fbagent_core::path::{self, MAX_PATH_BYTES, PathError, VPath, valid_name};

use crate::config::{Limits, Mode, Policy};
use crate::service::pb;

/// Directories that may only be exported with `allow_dangerous_root`, along
/// with any of their ancestors (so `/` and `/private` count too).
pub const DANGEROUS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
    "/Library",
    "/System",
    "/Users",
    "/private/etc",
    "/private/var",
];

/// Why the agent refused to start with its policy.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct PolicyError(String);

/// Why one file operation was refused. Messages never carry host paths.
#[derive(Debug, thiserror::Error)]
pub enum FsError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error("no such file or directory")]
    NotFound,
    #[error("refused by the agent policy: {0}")]
    Denied(&'static str),
    #[error("not a directory")]
    NotDir,
    #[error("not a regular file")]
    NotFile,
    #[error("already exists")]
    Exists,
    #[error("the file exceeds the size limit")]
    TooLarge,
    #[error("the upload does not match its trailer (byte count or SHA-256)")]
    Integrity,
    #[error("the upload ended before its trailer")]
    Aborted,
    #[error("{0}")]
    Invalid(&'static str),
    #[error("{0}")]
    Approval(String),
    #[error("i/o error on the agent")]
    Io(#[source] io::Error),
}

pub(crate) fn io_err(e: io::Error) -> FsError {
    match e.kind() {
        io::ErrorKind::NotFound => FsError::NotFound,
        // Also cap-std's "a path led outside of the filesystem".
        io::ErrorKind::PermissionDenied => {
            FsError::Denied("outside the root, or not readable by the agent")
        }
        io::ErrorKind::NotADirectory => FsError::NotDir,
        io::ErrorKind::IsADirectory => FsError::NotFile,
        io::ErrorKind::AlreadyExists => FsError::Exists,
        io::ErrorKind::DirectoryNotEmpty => FsError::Exists,
        _ if e.raw_os_error() == Some(libc::ELOOP) => FsError::Denied("symbolic link not followed"),
        _ => FsError::Io(e),
    }
}

/// Compiles deny globs. They match the virtual path (`/<root>/…`), with `/`
/// as a literal separator: `*` stays within one component, `**` spans any.
pub fn compile_deny(globs: &[String]) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for g in globs {
        let glob = GlobBuilder::new(g)
            .literal_separator(true)
            .backslash_escape(true)
            .build()
            .map_err(|e| format!("{g:?}: {e}"))?;
        b.add(glob);
    }
    b.build().map_err(|e| e.to_string())
}

/// Spreads reads over time to honour a shared bandwidth cap.
#[derive(Debug)]
pub struct Pacer {
    bps: u64,
    next: Mutex<Instant>,
}

impl Pacer {
    pub fn new(bps: u64) -> Self {
        Self {
            bps,
            next: Mutex::new(Instant::now()),
        }
    }

    /// How long to wait before sending `n` bytes; reserves their slot.
    pub fn delay(&self, n: usize) -> Duration {
        if self.bps == 0 {
            return Duration::ZERO;
        }
        let cost = Duration::from_secs_f64(n as f64 / self.bps as f64);
        let mut next = self.next.lock().unwrap_or_else(PoisonError::into_inner);
        let now = Instant::now();
        let start = (*next).max(now);
        *next = start + cost;
        start - now
    }
}

pub(crate) struct Root {
    pub(crate) name: String,
    shown: String,
    pub(crate) mode: Mode,
    pub(crate) chmod: bool,
    pub(crate) max_file_bytes: u64,
    pub(crate) delete: crate::config::Delete,
    pub(crate) overwrite: crate::config::Gate,
    pub(crate) rename: crate::config::Gate,
    pub(crate) dir: Dir,
}

/// A path resolved inside a root.
pub(crate) struct Resolved<'a> {
    pub(crate) root: &'a Root,
    /// Relative to the root, no symlinks; empty for the root itself.
    pub(crate) canon: PathBuf,
    /// The virtual path of `canon`.
    pub(crate) vpath: String,
}

/// A file opened for streaming by [`Files::open`].
pub struct Opened {
    pub info: pb::FileInfo,
    pub file: File,
    /// Bytes to send from the current position.
    pub len: u64,
}

/// The exported roots and the rules around them.
pub struct Files {
    roots: Vec<Root>,
    deny: GlobSet,
    deny_src: Vec<String>,
    limits: Limits,
    /// (device, inode) of the agent's own key and config.
    pub(crate) protected: Vec<(u64, u64)>,
    permits: Arc<Semaphore>,
    pacer: Pacer,
    /// What the sandbox achieved (P4), reported in Hello.
    isolation: String,
    /// P5: passkey approvers and challenges in flight.
    approvals: crate::approve::Approvals,
}

impl std::fmt::Debug for Files {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Files")
            .field(
                "roots",
                &self.roots.iter().map(|r| &r.name).collect::<Vec<_>>(),
            )
            .field("deny", &self.deny_src)
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl Files {
    /// No roots: every path but `/` is not found.
    pub fn empty() -> Self {
        Self::build(Vec::new(), &Policy::default(), Vec::new())
            .unwrap_or_else(|_| unreachable!("the empty policy compiles"))
    }

    fn build(
        roots: Vec<Root>,
        p: &Policy,
        protected: Vec<(u64, u64)>,
    ) -> Result<Self, PolicyError> {
        let deny = compile_deny(&p.deny_globs).map_err(PolicyError)?;
        Ok(Self {
            roots,
            deny,
            deny_src: p.deny_globs.clone(),
            limits: p.limits,
            protected,
            permits: Arc::new(Semaphore::new(p.limits.max_streams as usize)),
            pacer: Pacer::new(p.limits.max_bandwidth_bps),
            isolation: "none: not sandboxed".into(),
            approvals: crate::approve::Approvals::default(),
        })
    }

    /// Opens every root of `p`. `own` lists the agent's key and config:
    /// a root containing either is refused outright, and a root that is (or
    /// contains) a [`DANGEROUS`] directory needs `allow_dangerous_root`.
    pub fn load(p: &Policy, own: &[&Path]) -> Result<Self, PolicyError> {
        use std::os::unix::fs::MetadataExt as _;
        let mut protected = Vec::new();
        let mut own_canon = Vec::new();
        for o in own {
            if let Ok(c) = std::fs::canonicalize(o) {
                if let Ok(m) = std::fs::metadata(&c) {
                    protected.push((m.dev(), m.ino()));
                }
                own_canon.push(c);
            }
        }
        let dangerous: Vec<PathBuf> = DANGEROUS
            .iter()
            .filter_map(|d| std::fs::canonicalize(d).ok())
            .collect();
        let mut roots = Vec::new();
        for r in &p.roots {
            let err =
                |m: String| PolicyError(format!("root {:?} ({}): {m}", r.name, r.path.display()));
            let canon = std::fs::canonicalize(&r.path).map_err(|e| err(e.to_string()))?;
            if own_canon.iter().any(|o| o.starts_with(&canon)) {
                return Err(err(
                    "contains the agent's own key or config; export a narrower directory".into(),
                ));
            }
            if !r.allow_dangerous_root && dangerous.iter().any(|d| d.starts_with(&canon)) {
                return Err(err(
                    "is a system directory or contains one; set allow_dangerous_root = true if this is intended".into(),
                ));
            }
            let dir = Dir::open_ambient_dir(&canon, cap_std::ambient_authority())
                .map_err(|e| err(e.to_string()))?;
            roots.push(Root {
                name: r.name.clone(),
                shown: canon.display().to_string(),
                mode: r.mode,
                chmod: r.chmod,
                max_file_bytes: r.max_file_bytes,
                delete: r.delete,
                overwrite: r.overwrite,
                rename: r.rename,
                dir,
            });
        }
        Self::build(roots, p, protected)
    }

    /// The effective policy, as reported to the hub in Hello.
    pub fn policy(&self) -> pb::Policy {
        pb::Policy {
            roots: self
                .roots
                .iter()
                .map(|r| pb::RootInfo {
                    name: r.name.clone(),
                    path: r.shown.clone(),
                    mode: r.mode.as_str().to_string(),
                    chmod: r.chmod,
                    max_file_bytes: r.max_file_bytes,
                    delete: r.delete.as_str().to_string(),
                    overwrite: r.overwrite.as_str().to_string(),
                    rename: r.rename.as_str().to_string(),
                })
                .collect(),
            max_streams: self.limits.max_streams,
            max_bandwidth_bps: self.limits.max_bandwidth_bps,
            rpc_timeout_secs: self.limits.rpc_timeout_secs,
            deny_globs: self.deny_src.clone(),
            isolation: self.isolation.clone(),
            approvers: self.approvals.names(),
        }
    }

    /// P5: the passkey approvers (delete, and gated overwrite and rename).
    pub fn set_approvals(&mut self, a: crate::approve::Approvals) {
        self.approvals = a;
    }

    pub fn approvals(&self) -> &crate::approve::Approvals {
        &self.approvals
    }

    /// Records what the sandbox achieved, for Hello.
    pub fn set_isolation(&mut self, summary: String) {
        self.isolation = summary;
    }

    /// Each root's directory handle and mode, for the sandbox rules.
    pub fn root_dirs(&self) -> impl Iterator<Item = (&Dir, Mode)> {
        self.roots.iter().map(|r| (&r.dir, r.mode))
    }

    /// A slot for one file RPC, or `None` when all are in use.
    pub fn permit(&self) -> Option<OwnedSemaphorePermit> {
        self.permits.clone().try_acquire_owned().ok()
    }

    /// Deadline of one RPC, and of each message of a stream.
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(u64::from(self.limits.rpc_timeout_secs))
    }

    pub fn pacer(&self) -> &Pacer {
        &self.pacer
    }

    pub(crate) fn root(&self, name: &str) -> Result<&Root, FsError> {
        self.roots
            .iter()
            .find(|r| r.name == name)
            .ok_or(FsError::NotFound)
    }

    pub(crate) fn check_deny(&self, vpath: &str) -> Result<(), FsError> {
        if self.deny.is_match(vpath) {
            Err(FsError::Denied("matches a deny glob"))
        } else {
            Ok(())
        }
    }

    /// Resolves `rel` (every symlink followed, beneath the root only) and
    /// checks the result against the deny globs.
    pub(crate) fn resolve<'a>(
        &'a self,
        root: &'a Root,
        rel: &[&str],
    ) -> Result<Resolved<'a>, FsError> {
        let canon = resolve_beneath(&root.dir, rel)?;
        let vpath = virtual_path(&root.name, &canon)?;
        self.check_deny(&vpath)?;
        Ok(Resolved { root, canon, vpath })
    }

    /// Parses `p`, finds its root and checks the requested path.
    pub(crate) fn request<'p>(&self, p: &'p str) -> Result<Option<(&Root, Vec<&'p str>)>, FsError> {
        match path::parse(p)? {
            VPath::Top => Ok(None),
            VPath::InRoot { root, rel } => {
                let r = self.root(root)?;
                self.check_deny(p)?;
                Ok(Some((r, rel)))
            }
        }
    }

    fn top_info() -> pb::FileInfo {
        pb::FileInfo {
            name: String::new(),
            kind: pb::FileKind::Dir.into(),
            mode: 0o555,
            ..Default::default()
        }
    }

    /// `Stat`: follows symlinks (beneath the root).
    pub fn stat(&self, p: &str) -> Result<pb::FileInfo, FsError> {
        let name = path::parse(p)?.name().to_string();
        let Some((root, rel)) = self.request(p)? else {
            return Ok(Self::top_info());
        };
        let r = self.resolve(root, &rel)?;
        Ok(info(&name, &metadata(&r)?))
    }

    /// `Lstat`: the last component is never followed.
    pub fn lstat(&self, p: &str) -> Result<pb::FileInfo, FsError> {
        let Some((root, rel)) = self.request(p)? else {
            return Ok(Self::top_info());
        };
        let Some((last, parent)) = rel.split_last() else {
            return self.stat(p);
        };
        let dir = self.resolve(root, parent)?;
        let target = dir.canon.join(last);
        self.check_deny(&path::join(&dir.vpath, last))?;
        let md = root.dir.symlink_metadata(&target).map_err(io_err)?;
        Ok(info(last, &md))
    }

    /// `RealPath`: the virtual path with every component resolved.
    pub fn real_path(&self, p: &str) -> Result<String, FsError> {
        match self.request(p)? {
            None => Ok("/".into()),
            Some((root, rel)) => Ok(self.resolve(root, &rel)?.vpath),
        }
    }

    /// `ReadDir`: hands batches of entries (Lstat semantics, unsorted) to
    /// `sink`, which returns false to stop. The last batch carries
    /// `truncated` and `skipped`.
    pub fn read_dir(
        &self,
        p: &str,
        mut sink: impl FnMut(pb::DirChunk) -> bool,
    ) -> Result<(), FsError> {
        let Some((root, rel)) = self.request(p)? else {
            let entries = self
                .roots
                .iter()
                .map(|r| {
                    let md = r.dir.dir_metadata().map_err(io_err)?;
                    Ok(info(&r.name, &md))
                })
                .collect::<Result<_, FsError>>()?;
            sink(pb::DirChunk {
                entries,
                ..Default::default()
            });
            return Ok(());
        };
        let r = self.resolve(root, &rel)?;
        let mut entries = if r.canon.as_os_str().is_empty() {
            r.root.dir.entries()
        } else {
            r.root.dir.read_dir(&r.canon)
        }
        .map_err(io_err)?;
        let (mut batch, mut count, mut skipped, mut truncated) = (Vec::new(), 0usize, 0u32, false);
        for ent in entries.by_ref() {
            if count == MAX_DIR_ENTRIES {
                truncated = true;
                break;
            }
            let Ok(ent) = ent else {
                skipped += 1;
                continue;
            };
            let os = ent.file_name();
            let Some(name) = os.to_str().filter(|n| valid_name(n)) else {
                skipped += 1;
                continue;
            };
            let (resolved, requested) = (path::join(&r.vpath, name), path::join(p, name));
            if resolved.len() > MAX_PATH_BYTES || requested.len() > MAX_PATH_BYTES {
                skipped += 1;
                continue;
            }
            // Hidden without a count: the policy doesn't reveal what it hides.
            if self.deny.is_match(&resolved) || self.deny.is_match(&requested) {
                continue;
            }
            let Ok(md) = ent.metadata() else {
                skipped += 1;
                continue;
            };
            batch.push(info(name, &md));
            count += 1;
            if batch.len() == DIR_BATCH
                && !sink(pb::DirChunk {
                    entries: std::mem::take(&mut batch),
                    ..Default::default()
                })
            {
                return Ok(());
            }
        }
        sink(pb::DirChunk {
            entries: batch,
            truncated,
            skipped,
        });
        Ok(())
    }

    /// `Open`: a regular file, positioned at `offset`, with the number of
    /// bytes to send (`limit` 0 means to the end).
    pub fn open(&self, p: &str, offset: u64, limit: u64) -> Result<Opened, FsError> {
        let name = path::parse(p)?.name().to_string();
        let Some((root, rel)) = self.request(p)? else {
            return Err(FsError::NotFile);
        };
        let r = self.resolve(root, &rel)?;
        if r.canon.as_os_str().is_empty() {
            return Err(FsError::NotFile);
        }
        let mut opts = OpenOptions::new();
        opts.read(true)
            .follow(FollowSymlinks::No)
            .custom_flags(libc::O_NONBLOCK);
        let mut file = r.root.dir.open_with(&r.canon, &opts).map_err(io_err)?;
        let md = file.metadata().map_err(io_err)?;
        if !md.is_file() {
            return Err(FsError::NotFile);
        }
        if self.protected.contains(&(md.dev(), md.ino())) {
            return Err(FsError::Denied("the agent's own key or config"));
        }
        let size = md.len();
        let start = offset.min(size);
        let avail = size - start;
        let len = if limit == 0 { avail } else { limit.min(avail) };
        file.seek(SeekFrom::Start(start)).map_err(io_err)?;
        Ok(Opened {
            info: info(&name, &md),
            file,
            len,
        })
    }
}

/// Reads at most `buf.len()` bytes, retrying on EINTR.
pub fn read_some(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match f.read(buf) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => return r,
        }
    }
}

/// Symbolic links followed in one resolution, as Linux's `MAXSYMLINKS`.
pub const MAX_SYMLINKS: u32 = 40;

/// Resolves `rel` beneath `dir`, following symlinks, **without opening
/// anything**: one `lstat` per component and `readlink` per link, both
/// relative to the capability. (`Dir::canonicalize` opens the final
/// component on platforms without `O_PATH`, which blocks on a FIFO.)
/// Absolute link targets and `..` above the root are refused, as
/// `RESOLVE_BENEATH` would.
pub(crate) fn resolve_beneath(dir: &Dir, rel: &[&str]) -> Result<PathBuf, FsError> {
    let mut todo: std::collections::VecDeque<std::ffi::OsString> =
        rel.iter().map(Into::into).collect();
    let mut cur = PathBuf::new();
    let mut links = 0u32;
    while let Some(c) = todo.pop_front() {
        if c == "." || c.is_empty() {
            continue;
        }
        if c == ".." {
            if !cur.pop() {
                return Err(FsError::Denied("outside the root"));
            }
            continue;
        }
        let next = cur.join(&c);
        let md = dir.symlink_metadata(&next).map_err(io_err)?;
        if !md.file_type().is_symlink() {
            cur = next;
            continue;
        }
        links += 1;
        if links > MAX_SYMLINKS {
            return Err(FsError::Denied("too many symbolic links"));
        }
        // cap-std's read_link refuses absolute targets itself.
        let target = dir.read_link(&next).map_err(io_err)?;
        for p in link_parts(&target)?.into_iter().rev() {
            todo.push_front(p);
        }
    }
    Ok(cur)
}

/// A relative symlink target as components to resolve next; an absolute
/// one is refused.
fn link_parts(target: &Path) -> Result<Vec<std::ffi::OsString>, FsError> {
    let mut parts = Vec::new();
    for comp in target.components() {
        match comp {
            Component::Normal(n) => parts.push(n.to_os_string()),
            Component::ParentDir => parts.push("..".into()),
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => {
                return Err(FsError::Denied("outside the root"));
            }
        }
    }
    Ok(parts)
}

fn metadata(r: &Resolved<'_>) -> Result<Metadata, FsError> {
    if r.canon.as_os_str().is_empty() {
        r.root.dir.dir_metadata()
    } else {
        r.root.dir.symlink_metadata(&r.canon)
    }
    .map_err(io_err)
}

/// The virtual path of `canon` (relative, from `Dir::canonicalize`) in
/// `root`. Anything that can't be represented is refused.
pub(crate) fn virtual_path(root: &str, canon: &Path) -> Result<String, FsError> {
    let mut v = format!("/{root}");
    for c in canon.components() {
        match c {
            Component::Normal(n) => {
                let n = n
                    .to_str()
                    .filter(|n| valid_name(n))
                    .ok_or(FsError::Denied("a path component can't cross the protocol"))?;
                v = path::join(&v, n);
            }
            Component::CurDir => {}
            _ => return Err(FsError::Denied("outside the root")),
        }
    }
    if v.len() > MAX_PATH_BYTES {
        return Err(FsError::Path(PathError::TooLong));
    }
    Ok(v)
}

pub(crate) fn info(name: &str, md: &Metadata) -> pb::FileInfo {
    let ft = md.file_type();
    let kind = if ft.is_dir() {
        pb::FileKind::Dir
    } else if ft.is_file() {
        pb::FileKind::File
    } else if ft.is_symlink() {
        pb::FileKind::Symlink
    } else {
        pb::FileKind::Other
    };
    pb::FileInfo {
        name: name.to_string(),
        kind: kind.into(),
        size: md.len(),
        mode: md.mode() & 0o7777,
        mtime_unix_ms: md
            .mtime()
            .saturating_mul(1000)
            .saturating_add(md.mtime_nsec() / 1_000_000),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_globs_match_virtual_paths() {
        let g = compile_deny(&[
            "**/.ssh".into(),
            "**/.ssh/**".into(),
            "**/*.pem".into(),
            "/logs/secret/**".into(),
        ])
        .unwrap();
        for hit in [
            "/r/.ssh",
            "/r/a/.ssh/id",
            "/r/k.pem",
            "/r/a/b/k.pem",
            "/logs/secret/x",
        ] {
            assert!(g.is_match(hit), "{hit}");
        }
        for miss in [
            "/r/ssh",
            "/r/a.pem.txt",
            "/logs/secret",
            "/other/secret/x",
            "/r/a/b",
        ] {
            assert!(!g.is_match(miss), "{miss}");
        }
        assert!(compile_deny(&["a[".into()]).is_err());
    }

    #[test]
    fn pacer_spreads_bytes() {
        let p = Pacer::new(1000);
        assert_eq!(p.delay(500), Duration::ZERO, "first slot is free");
        let d = p.delay(500);
        assert!(
            d > Duration::from_millis(400) && d <= Duration::from_millis(500),
            "{d:?}"
        );
        assert_eq!(Pacer::new(0).delay(1 << 30), Duration::ZERO);
    }

    #[test]
    fn errors_never_show_host_paths() {
        let e = io_err(io::Error::other("/secret/host/path"));
        assert_eq!(e.to_string(), "i/o error on the agent");
        assert!(matches!(
            io_err(io::ErrorKind::NotFound.into()),
            FsError::NotFound
        ));
        assert!(matches!(
            io_err(io::ErrorKind::NotADirectory.into()),
            FsError::NotDir
        ));
        assert!(matches!(
            io_err(io::ErrorKind::IsADirectory.into()),
            FsError::NotFile
        ));
        assert!(matches!(
            io_err(io::Error::from_raw_os_error(libc::ELOOP)),
            FsError::Denied(_)
        ));
        assert!(virtual_path("r", Path::new("../x")).is_err());
        assert!(virtual_path("r", Path::new("/abs")).is_err());
        assert_eq!(virtual_path("r", Path::new("./a/b")).unwrap(), "/r/a/b");
        assert!(link_parts(Path::new("/etc")).is_err());
        assert_eq!(link_parts(Path::new("./a/../b")).unwrap().len(), 3);
    }
}
