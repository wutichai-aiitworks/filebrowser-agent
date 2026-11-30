//! P3 writes on roots the local policy marks `mode = "rw"`. Delete (P5,
//! passkey-approved) is at the end of this file.
//!
//! P5: on a root with `overwrite = "passkey"`, replacing an existing file
//! (Put or Rename with `replace`) needs a verified passkey approval;
//! without one `replace` is treated as false, so the kernel's no-replace
//! rename refuses a file that appears meanwhile. On a root with
//! `rename = "passkey"`, every rename needs one. The approval itself is
//! checked by the caller (`service.rs`) before these run.
//!
//! Every write resolves the *parent* directory inside the root (the same
//! non-opening resolver and deny checks as reads), opens it as its own
//! capability, and then names a single component inside it. A symlink
//! swapped into the path after resolution can't redirect the write: the
//! final step never traverses a path.
//!
//! `Put` writes `.fbagent-put-<random>` beside the target (created
//! exclusively, mode 0600), checks the byte count and SHA-256 against the
//! trailer, sets the mode (the replaced file's, or 0644) and mtime, syncs,
//! and renames it into place: `renameat2(RENAME_NOREPLACE)` (macOS:
//! `renameatx_np(RENAME_EXCL)`) unless `replace`, so an existing file is
//! never overwritten by accident. A failed or abandoned upload removes its
//! temporary file.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use aws_lc_rs::digest;
use cap_fs_ext::{DirExt, FollowSymlinks, OpenOptionsFollowExt};
use cap_std::fs::{
    Dir, File, MetadataExt, OpenOptions, OpenOptionsExt, Permissions, PermissionsExt,
};
use rustix::fs::{RenameFlags, renameat_with};

use fbagent_core::path::{self, VPath};

use crate::config::{Gate, Mode};
use crate::files::{Files, FsError, Root, info, io_err, resolve_beneath, virtual_path};
use crate::service::pb;

/// Prefix of in-progress upload files.
pub const TEMP_PREFIX: &str = ".fbagent-put-";
/// Mode of a new file (a replaced file keeps its own).
pub const NEW_FILE_MODE: u32 = 0o644;
/// Mode of a new directory.
pub const NEW_DIR_MODE: u32 = 0o755;

/// A write target: the opened parent directory and the final name.
struct Target<'a> {
    root: &'a Root,
    parent: Dir,
    name: String,
    /// Virtual path of the target (parent resolved).
    vpath: String,
}

fn open_dir(root: &Dir, canon: &Path) -> Result<Dir, FsError> {
    if canon.as_os_str().is_empty() {
        root.try_clone()
    } else {
        root.open_dir(canon)
    }
    .map_err(io_err)
}

fn rename_err(e: rustix::io::Errno) -> FsError {
    match e {
        rustix::io::Errno::INVAL => FsError::Invalid("a directory can't be moved into itself"),
        rustix::io::Errno::XDEV => FsError::Invalid("rename across filesystems is not supported"),
        e => io_err(e.into()),
    }
}

fn random_hex() -> String {
    let mut b = [0u8; 12];
    let _ = aws_lc_rs::rand::fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Files {
    /// The writable root of `p`, refusing "/" and read-only roots.
    fn writable<'p>(&self, p: &'p str) -> Result<(&Root, Vec<&'p str>), FsError> {
        let (root, rel) = self
            .request(p)?
            .ok_or(FsError::Invalid("can't write to /"))?;
        if root.mode != Mode::Rw {
            return Err(FsError::Denied("this root is read-only"));
        }
        Ok((root, rel))
    }

    /// Resolves the parent of `p` in an "rw" root and opens it.
    fn target(&self, p: &str) -> Result<Target<'_>, FsError> {
        let (root, rel) = self.writable(p)?;
        let (last, parent) = rel
            .split_last()
            .ok_or(FsError::Invalid("a root itself can't be written"))?;
        let r = self.resolve(root, parent)?;
        let vpath = path::join(&r.vpath, last);
        self.check_deny(&vpath)?;
        Ok(Target {
            root,
            parent: open_dir(&root.dir, &r.canon)?,
            name: (*last).to_string(),
            vpath,
        })
    }

    fn not_protected(&self, md: &cap_std::fs::Metadata) -> Result<(), FsError> {
        if self.protected.contains(&(md.dev(), md.ino())) {
            return Err(FsError::Denied("the agent's own key or config"));
        }
        Ok(())
    }

    /// Starts a `Put`; finish it with [`Upload::commit`]. `approved`: a
    /// passkey approved overwriting `p` (needed for `replace` on a root
    /// with overwrite = "passkey").
    pub fn begin_put(
        &self,
        p: &str,
        replace: bool,
        limit: u64,
        approved: bool,
    ) -> Result<Upload, FsError> {
        let t = self.target(p)?;
        let gated = t.root.overwrite == Gate::Passkey && !approved;
        let mut mode = NEW_FILE_MODE;
        match t.parent.symlink_metadata(&t.name) {
            Ok(md) => {
                if !replace {
                    return Err(FsError::Exists);
                }
                if gated {
                    return Err(needs_approval("replacing an existing file"));
                }
                if md.is_dir() {
                    return Err(FsError::NotFile);
                }
                self.not_protected(&md)?;
                if md.is_file() {
                    mode = md.mode() & 0o777;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(e)),
        }
        let max = t.root.max_file_bytes;
        let limit = if limit == 0 { max } else { limit.min(max) };
        let tmp = format!("{TEMP_PREFIX}{}", random_hex());
        let mut o = OpenOptions::new();
        o.write(true)
            .create_new(true)
            .follow(FollowSymlinks::No)
            .mode(0o600);
        let file = t.parent.open_with(&tmp, &o).map_err(io_err)?;
        Ok(Upload {
            parent: t.parent,
            name: t.name,
            tmp,
            file: Some(file),
            written: 0,
            limit,
            hash: Some(digest::Context::new(&digest::SHA256)),
            // Unapproved on a gated root: never replace whatever appears.
            replace: replace && !gated,
            mode,
            done: false,
            vpath: t.vpath,
        })
    }

    /// `CreateExcl`: an empty file; [`FsError::Exists`] if `p` exists.
    pub fn create_excl(&self, p: &str) -> Result<pb::FileInfo, FsError> {
        let t = self.target(p)?;
        let mut o = OpenOptions::new();
        o.write(true)
            .create_new(true)
            .follow(FollowSymlinks::No)
            .mode(NEW_FILE_MODE);
        let f = t.parent.open_with(&t.name, &o).map_err(io_err)?;
        f.set_permissions(Permissions::from_mode(NEW_FILE_MODE))
            .map_err(io_err)?;
        let md = f.metadata().map_err(io_err)?;
        Ok(info(&t.name, &md))
    }

    /// `MkdirAll`: creates `p` and missing parents. Existing directories
    /// (and symlinks to directories inside the root) are kept; anything
    /// else in the way is [`FsError::NotDir`].
    pub fn mkdir_all(&self, p: &str) -> Result<pb::FileInfo, FsError> {
        let (root, rel) = self.writable(p)?;
        let mut cur = PathBuf::new();
        for (i, c) in rel.iter().enumerate() {
            let next = cur.join(c);
            match root.dir.symlink_metadata(&next) {
                Ok(md) if md.is_dir() => cur = next,
                Ok(md) if md.file_type().is_symlink() => {
                    cur = resolve_beneath(&root.dir, &rel[..=i])?;
                    let target = root.dir.symlink_metadata(&cur).map_err(io_err)?;
                    if !target.is_dir() {
                        return Err(FsError::NotDir);
                    }
                }
                Ok(_) => return Err(FsError::NotDir),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let parent = open_dir(&root.dir, &cur)?;
                    self.check_deny(&path::join(&virtual_path(&root.name, &cur)?, c))?;
                    match parent.create_dir(c) {
                        Ok(()) => parent
                            .set_permissions(c, Permissions::from_mode(NEW_DIR_MODE))
                            .map_err(io_err)?,
                        // Raced with another creator: fine if it's a directory.
                        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                        Err(e) => return Err(io_err(e)),
                    }
                    if !parent.symlink_metadata(c).map_err(io_err)?.is_dir() {
                        return Err(FsError::NotDir);
                    }
                    cur = next;
                }
                Err(e) => return Err(io_err(e)),
            }
        }
        self.check_deny(&virtual_path(&root.name, &cur)?)?;
        let md = if cur.as_os_str().is_empty() {
            root.dir.dir_metadata()
        } else {
            root.dir.symlink_metadata(&cur)
        }
        .map_err(io_err)?;
        Ok(info(path::parse(p)?.name(), &md))
    }

    /// The source and destination of a rename within one root, checked
    /// (source present and not protected; a destination to replace is a
    /// file, not protected). Returns them and whether the destination
    /// exists.
    fn rename_targets(
        &self,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<(Target<'_>, Target<'_>, bool), FsError> {
        let same_root = match (path::parse(from)?, path::parse(to)?) {
            (VPath::InRoot { root: a, .. }, VPath::InRoot { root: b, .. }) => a == b,
            _ => false,
        };
        if !same_root {
            return Err(FsError::Invalid("rename must stay within one root"));
        }
        let src = self.target(from)?;
        let dst = self.target(to)?;
        let md = src.parent.symlink_metadata(&src.name).map_err(io_err)?;
        self.not_protected(&md)?;
        let exists = match dst.parent.symlink_metadata(&dst.name) {
            Ok(d) if replace && d.is_dir() => {
                return Err(FsError::Invalid("only a file can be replaced"));
            }
            Ok(d) => {
                self.not_protected(&d)?;
                true
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(io_err(e)),
        };
        Ok((src, dst, exists))
    }

    /// `Rename` within one root. The source's last component is moved
    /// itself (a symlink is moved, not followed). Without `replace`, an
    /// existing target is [`FsError::Exists`], atomically. `approved`: a
    /// passkey approved exactly this rename (needed on a root with
    /// rename = "passkey", and to replace on one with overwrite = "passkey").
    pub fn rename(
        &self,
        from: &str,
        to: &str,
        replace: bool,
        approved: bool,
    ) -> Result<pb::FileInfo, FsError> {
        let (src, dst, exists) = self.rename_targets(from, to, replace)?;
        if src.root.rename == Gate::Passkey && !approved {
            return Err(needs_approval("renaming on this root"));
        }
        let gated = src.root.overwrite == Gate::Passkey && !approved;
        if replace && gated && exists {
            return Err(needs_approval("replacing an existing file"));
        }
        // Unapproved on a gated root: never replace whatever appears.
        let flags = if replace && !gated {
            RenameFlags::empty()
        } else {
            RenameFlags::NOREPLACE
        };
        renameat_with(
            &src.parent,
            src.name.as_str(),
            &dst.parent,
            dst.name.as_str(),
            flags,
        )
        .map_err(rename_err)?;
        let md = dst.parent.symlink_metadata(&dst.name).map_err(io_err)?;
        Ok(info(&dst.name, &md))
    }

    /// `Chmod`: permission bits 0-0777 on a root with `chmod = true`. The
    /// path is resolved (symlinks followed inside the root); the change is
    /// applied to the resolved entry, never through a link.
    pub fn chmod(&self, p: &str, mode: u32) -> Result<pb::FileInfo, FsError> {
        if mode > 0o777 {
            return Err(FsError::Invalid(
                "mode must be 0-0777 (no setuid, setgid or sticky bits)",
            ));
        }
        let (root, rel) = self.writable(p)?;
        if !root.chmod {
            return Err(FsError::Denied("chmod is not enabled for this root"));
        }
        let r = self.resolve(root, &rel)?;
        let (Some(name), Some(parent)) = (r.canon.file_name(), r.canon.parent()) else {
            return Err(FsError::Invalid("a root's own mode can't be changed"));
        };
        let dir = open_dir(&root.dir, parent)?;
        let md = dir.symlink_metadata(name).map_err(io_err)?;
        if md.file_type().is_symlink() {
            return Err(FsError::Denied("symbolic link not followed"));
        }
        self.not_protected(&md)?;
        dir.set_permissions(name, Permissions::from_mode(mode))
            .map_err(io_err)?;
        let md = dir.symlink_metadata(name).map_err(io_err)?;
        Ok(info(path::parse(p)?.name(), &md))
    }
}

/// The refusal of a gated operation without an approval.
fn needs_approval(what: &str) -> FsError {
    FsError::Approval(format!("{what} needs a passkey approval"))
}

impl Files {
    /// P5: refuses to issue a challenge for an overwrite the policy doesn't
    /// gate or wouldn't allow: `p` must be an existing file (not protected)
    /// on an "rw" root with overwrite = "passkey".
    pub fn overwrite_target(&self, p: &str) -> Result<(), FsError> {
        let t = self.target(p)?;
        if t.root.overwrite != Gate::Passkey {
            return Err(FsError::Invalid(
                "overwriting on this root needs no approval",
            ));
        }
        let md = t.parent.symlink_metadata(&t.name).map_err(io_err)?;
        if md.is_dir() {
            return Err(FsError::NotFile);
        }
        self.not_protected(&md)
    }

    /// P5: the same for a rename: it must be allowed, and gated (rename =
    /// "passkey", or replacing an existing file on overwrite = "passkey").
    pub fn rename_approval_target(
        &self,
        from: &str,
        to: &str,
        replace: bool,
    ) -> Result<(), FsError> {
        let (src, _, exists) = self.rename_targets(from, to, replace)?;
        let gated = src.root.rename == Gate::Passkey
            || (replace && exists && src.root.overwrite == Gate::Passkey);
        if !gated {
            return Err(FsError::Invalid("this rename needs no approval"));
        }
        if exists && !replace {
            return Err(FsError::Exists);
        }
        Ok(())
    }
}

/// Cap on entries a recursive delete may remove (walked first).
pub const MAX_DELETE_ENTRIES: u64 = 100_000;

impl Files {
    /// P5: where `p` may be deleted from: an "rw" root with
    /// delete = "passkey", not a root itself, not denied. Checked before a
    /// challenge is issued and again (with the tree walk) before deleting.
    pub fn delete_target(&self, p: &str) -> Result<(Dir, String, String), FsError> {
        let t = self.target(p)?;
        if t.root.delete != crate::config::Delete::Passkey {
            return Err(FsError::Denied("delete is disabled for this root"));
        }
        let md = t.parent.symlink_metadata(&t.name).map_err(io_err)?;
        self.not_protected(&md)?;
        Ok((t.parent, t.name, t.vpath))
    }

    /// Counts what a recursive delete of `name` would remove, refusing
    /// anything denied or protected. Symlinks are counted, never followed.
    fn walk_for_delete(
        &self,
        dir: &Dir,
        name: &str,
        vpath: &str,
        seen: &mut u64,
    ) -> Result<(), FsError> {
        *seen += 1;
        if *seen > MAX_DELETE_ENTRIES {
            return Err(FsError::Invalid("too many entries to delete at once"));
        }
        self.check_deny(vpath)?;
        let md = dir.symlink_metadata(name).map_err(io_err)?;
        self.not_protected(&md)?;
        if !md.is_dir() {
            return Ok(());
        }
        let sub = dir.open_dir_nofollow(name).map_err(io_err)?;
        for e in sub.entries().map_err(io_err)? {
            let e = e.map_err(io_err)?;
            let n = e.file_name();
            let n = n.to_str().ok_or(FsError::Denied(
                "a name inside can't be shown; delete refused",
            ))?;
            self.walk_for_delete(&sub, n, &path::join(vpath, n), seen)?;
        }
        Ok(())
    }

    /// P5: deletes `p` (a directory only if empty, unless `recursive`).
    /// Call only after the passkey approval verified. Returns the number
    /// of entries removed.
    pub fn delete(&self, p: &str, recursive: bool) -> Result<u64, FsError> {
        let (parent, name, vpath) = self.delete_target(p)?;
        let md = parent.symlink_metadata(&name).map_err(io_err)?;
        let mut n = 1;
        let res = if md.is_dir() && recursive {
            n = 0;
            self.walk_for_delete(&parent, &name, &vpath, &mut n)?;
            parent.remove_dir_all(&name)
        } else if md.is_dir() {
            parent.remove_dir(&name)
        } else {
            parent.remove_file(&name)
        };
        match res {
            Ok(()) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => Err(FsError::Invalid(
                "the directory is not empty; delete it with its contents",
            )),
            Err(e) => Err(io_err(e)),
        }
    }
}

/// An upload in progress. Dropping it without [`Upload::commit`] removes
/// the temporary file.
pub struct Upload {
    parent: Dir,
    name: String,
    tmp: String,
    file: Option<File>,
    written: u64,
    limit: u64,
    hash: Option<digest::Context>,
    replace: bool,
    mode: u32,
    done: bool,
    vpath: String,
}

impl Upload {
    /// The virtual path being written.
    pub fn vpath(&self) -> &str {
        &self.vpath
    }

    /// Appends `d`, refusing to grow past the limit.
    pub fn write(&mut self, d: &[u8]) -> Result<(), FsError> {
        let n = d.len() as u64;
        if self.written.saturating_add(n) > self.limit {
            return Err(FsError::TooLarge);
        }
        let (Some(f), Some(h)) = (self.file.as_mut(), self.hash.as_mut()) else {
            return Err(FsError::Aborted);
        };
        f.write_all(d).map_err(io_err)?;
        h.update(d);
        self.written += n;
        Ok(())
    }

    /// Checks the trailer, then sets mode and mtime, syncs and renames the
    /// file into place.
    pub fn commit(
        mut self,
        bytes: u64,
        sha256: &[u8],
        mtime_unix_ms: i64,
    ) -> Result<pb::FileInfo, FsError> {
        let (Some(file), Some(hash)) = (self.file.take(), self.hash.take()) else {
            return Err(FsError::Aborted);
        };
        if bytes != self.written || sha256 != hash.finish().as_ref() {
            return Err(FsError::Integrity);
        }
        file.set_permissions(Permissions::from_mode(self.mode))
            .map_err(io_err)?;
        let std = file.into_std();
        if let Ok(ms) = u64::try_from(mtime_unix_ms) {
            if ms > 0 {
                std.set_modified(UNIX_EPOCH + Duration::from_millis(ms))
                    .map_err(io_err)?;
            }
        }
        std.sync_all().map_err(io_err)?;
        drop(std);
        let flags = if self.replace {
            RenameFlags::empty()
        } else {
            RenameFlags::NOREPLACE
        };
        renameat_with(
            &self.parent,
            self.tmp.as_str(),
            &self.parent,
            self.name.as_str(),
            flags,
        )
        .map_err(rename_err)?;
        self.done = true;
        // Make the rename durable (best effort: not every fs supports it).
        if let Ok(d) = self.parent.try_clone() {
            let _ = d.into_std_file().sync_all();
        }
        let md = self.parent.symlink_metadata(&self.name).map_err(io_err)?;
        Ok(info(&self.name, &md))
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        if !self.done {
            self.file = None;
            let _ = self.parent.remove_file(&self.tmp);
        }
    }
}
