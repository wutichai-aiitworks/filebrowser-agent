//! P3: forwards writes from the control API to one agent. There is no
//! delete. fbhub re-checks the agent's reported policy first (read-only
//! roots, chmod, max_file_bytes), so a refusal costs no agent round trip;
//! the agent enforces its own policy regardless.
//!
//! `Put` streams through fbhub: chunk sizes, the size limit and the
//! trailer's byte count and SHA-256 are re-checked on the way. The trailer
//! is forwarded only if it matches; otherwise fbhub drops the agent stream
//! before the trailer, and the agent discards the upload.

use std::time::Duration;

use aws_lc_rs::digest;
use fbagent_core::limits::MAX_CHUNK_BYTES;
use fbagent_core::path::{self, VPath};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Status, Streaming};

use crate::files::{
    Caller, Files, STREAM_IDLE, Target, UNARY_TIMEOUT, check_info, code_name, data_loss, relay,
};
use crate::pb::agent as ap;
use crate::pb::hub as hp;

/// Deadline for the agent to answer a finished upload (sync + rename).
pub const COMMIT_TIMEOUT: Duration = Duration::from_secs(120);

/// The agent's reported policy must allow writing (and chmod) on `t`'s
/// root. Returns the root's max_file_bytes.
fn writable(t: &Target, chmod: bool) -> Result<u64, Status> {
    let root = t
        .root
        .as_deref()
        .ok_or_else(|| Status::invalid_argument("can't write to /"))?;
    let r = t
        .session
        .hello
        .policy
        .as_ref()
        .and_then(|p| p.roots.iter().find(|r| r.name == root))
        .ok_or_else(|| Status::not_found("agent: no such root"))?;
    if r.mode != "rw" {
        return Err(Status::permission_denied(
            "agent: refused by the agent policy: this root is read-only",
        ));
    }
    if chmod && !r.chmod {
        return Err(Status::permission_denied(
            "agent: refused by the agent policy: chmod is not enabled for this root",
        ));
    }
    Ok(r.max_file_bytes)
}

fn outcome<T>(r: &Result<T, Status>) -> &'static str {
    r.as_ref().map_or_else(|s| code_name(s.code()), |_| "ok")
}

impl Files {
    pub async fn create_excl(
        &self,
        caller: &Caller,
        r: hp::FileRequest,
    ) -> Result<hp::FileInfo, Status> {
        let res = async {
            let t = self.target(&r.agent_id, &r.path)?;
            writable(&t, false)?;
            let req = caller.request(
                ap::PathRequest {
                    path: r.path.clone(),
                },
                UNARY_TIMEOUT,
            );
            let i = t.session.client().create_excl(req).await;
            check_info(
                i.map_err(|s| relay(&r.agent_id, &s))?.into_inner(),
                Some(&t.name),
            )
        }
        .await;
        caller.audit(&r.agent_id, "create", &r.path, outcome(&res), 0);
        res
    }

    pub async fn mkdir_all(
        &self,
        caller: &Caller,
        r: hp::FileRequest,
    ) -> Result<hp::FileInfo, Status> {
        let res = async {
            let t = self.target(&r.agent_id, &r.path)?;
            writable(&t, false)?;
            let req = caller.request(
                ap::PathRequest {
                    path: r.path.clone(),
                },
                UNARY_TIMEOUT,
            );
            let i = t.session.client().mkdir_all(req).await;
            check_info(
                i.map_err(|s| relay(&r.agent_id, &s))?.into_inner(),
                Some(&t.name),
            )
        }
        .await;
        caller.audit(&r.agent_id, "mkdir", &r.path, outcome(&res), 0);
        res
    }

    pub async fn rename(
        &self,
        caller: &Caller,
        r: hp::RenameFileRequest,
    ) -> Result<hp::FileInfo, Status> {
        let shown = format!("{} -> {}", r.from, r.to);
        let res = async {
            let src = self.target(&r.agent_id, &r.from)?;
            let dst = self.target(&r.agent_id, &r.to)?;
            if src.root.is_none() || src.root != dst.root {
                return Err(Status::invalid_argument("rename must stay within one root"));
            }
            writable(&dst, false)?;
            let msg = ap::RenameRequest {
                from: r.from.clone(),
                to: r.to.clone(),
                replace: r.replace,
            };
            let i = dst
                .session
                .client()
                .rename(caller.request(msg, UNARY_TIMEOUT))
                .await;
            check_info(
                i.map_err(|s| relay(&r.agent_id, &s))?.into_inner(),
                Some(&dst.name),
            )
        }
        .await;
        caller.audit(&r.agent_id, "rename", &shown, outcome(&res), 0);
        res
    }

    pub async fn chmod(
        &self,
        caller: &Caller,
        r: hp::ChmodFileRequest,
    ) -> Result<hp::FileInfo, Status> {
        let res = async {
            if r.mode > 0o777 {
                return Err(Status::invalid_argument("mode must be 0-0777"));
            }
            let t = self.target(&r.agent_id, &r.path)?;
            writable(&t, true)?;
            let msg = ap::ChmodRequest {
                path: r.path.clone(),
                mode: r.mode,
            };
            let i = t
                .session
                .client()
                .chmod(caller.request(msg, UNARY_TIMEOUT))
                .await;
            check_info(
                i.map_err(|s| relay(&r.agent_id, &s))?.into_inner(),
                Some(&t.name),
            )
        }
        .await;
        caller.audit(
            &r.agent_id,
            "chmod",
            &format!("{} {:o}", r.path, r.mode),
            outcome(&res),
            0,
        );
        res
    }

    /// Streams an upload from filebrowser to the agent, checking it on the way.
    pub async fn put(
        &self,
        caller: Caller,
        mut st: Streaming<hp::PutFileMsg>,
    ) -> Result<hp::FileInfo, Status> {
        let header = match next(&mut st).await {
            Ok(hp::put_file_msg::Part::Header(h)) => h,
            Ok(_) => Err(Status::invalid_argument("a put must start with its header"))?,
            Err(e) => {
                caller.audit("-", "put", "-", code_name(e.code()), 0);
                return Err(e);
            }
        };
        let res = self.forward_put(&caller, &header, &mut st).await;
        let bytes = res.as_ref().map_or(0, |i| i.size);
        caller.audit(&header.agent_id, "put", &header.path, outcome(&res), bytes);
        res
    }

    async fn forward_put(
        &self,
        caller: &Caller,
        h: &hp::PutFileHeader,
        st: &mut Streaming<hp::PutFileMsg>,
    ) -> Result<hp::FileInfo, Status> {
        let t = self.target(&h.agent_id, &h.path)?;
        if matches!(path::parse(&h.path), Ok(VPath::InRoot { ref rel, .. }) if rel.is_empty()) {
            return Err(Status::invalid_argument("a root itself can't be written"));
        }
        let max = writable(&t, false)?;
        let limit = if h.limit == 0 { max } else { h.limit.min(max) };
        let (tx, rx) = mpsc::channel::<ap::PutMsg>(2);
        let header = ap::put_msg::Part::Header(ap::PutHeader {
            path: h.path.clone(),
            replace: h.replace,
            limit,
            mtime_unix_ms: h.mtime_unix_ms,
        });
        let _ = tx.send(ap::PutMsg { part: Some(header) }).await;
        let mut client = t.session.client();
        let req = caller.request(ReceiverStream::new(rx), Duration::from_secs(24 * 3600));
        let call = tokio::spawn(async move { client.put(req).await });
        let fed = feed(st, &tx, limit).await;
        drop(tx); // without a trailer, the agent discards the upload
        let answer = tokio::time::timeout(COMMIT_TIMEOUT, call).await;
        fed?;
        let info = match answer {
            Err(_) => return Err(Status::deadline_exceeded("agent did not finish the upload")),
            Ok(Err(_)) => return Err(Status::internal("upload task failed")),
            Ok(Ok(r)) => r.map_err(|s| relay(&h.agent_id, &s))?.into_inner(),
        };
        check_info(info, Some(&t.name))
    }
}

/// The next part of filebrowser's upload stream.
async fn next(st: &mut Streaming<hp::PutFileMsg>) -> Result<hp::put_file_msg::Part, Status> {
    match tokio::time::timeout(STREAM_IDLE, st.message()).await {
        Err(_) => Err(Status::deadline_exceeded("the upload stalled")),
        Ok(Err(e)) => Err(e),
        Ok(Ok(None)) => Err(Status::cancelled("the upload ended before its trailer")),
        Ok(Ok(Some(hp::PutFileMsg { part: None }))) => {
            Err(Status::invalid_argument("empty put message"))
        }
        Ok(Ok(Some(hp::PutFileMsg { part: Some(p) }))) => Ok(p),
    }
}

/// Relays data and, if it matches, the trailer. Stops early (Ok) when the
/// agent stopped listening: its own answer explains why.
async fn feed(
    st: &mut Streaming<hp::PutFileMsg>,
    tx: &mpsc::Sender<ap::PutMsg>,
    limit: u64,
) -> Result<(), Status> {
    use hp::put_file_msg::Part as H;
    let mut hash = digest::Context::new(&digest::SHA256);
    let mut sent: u64 = 0;
    loop {
        let part = match next(st).await? {
            H::Data(d) => {
                if d.len() > MAX_CHUNK_BYTES {
                    return Err(Status::invalid_argument("chunk too large"));
                }
                sent += d.len() as u64;
                if sent > limit {
                    return Err(Status::out_of_range("the file exceeds the size limit"));
                }
                hash.update(&d);
                ap::put_msg::Part::Data(d)
            }
            H::Trailer(tr) => {
                let sum =
                    std::mem::replace(&mut hash, digest::Context::new(&digest::SHA256)).finish();
                if tr.bytes != sent || tr.sha256.as_slice() != sum.as_ref() {
                    return Err(data_loss("upload checksum mismatch"));
                }
                let t = ap::put_msg::Part::Trailer(ap::PutTrailer {
                    bytes: tr.bytes,
                    sha256: tr.sha256,
                });
                let _ = tx.send(ap::PutMsg { part: Some(t) }).await;
                return Ok(());
            }
            H::Header(_) => return Err(Status::invalid_argument("second header")),
        };
        if tx.send(ap::PutMsg { part: Some(part) }).await.is_err() {
            return Ok(());
        }
    }
}
