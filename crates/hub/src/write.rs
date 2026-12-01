//! P3: forwards writes from the control API to one agent. fbhub re-checks
//! the agent's reported policy first (read-only roots, chmod,
//! max_file_bytes, P5 passkey gates), so a refusal costs no agent round
//! trip; the agent enforces its own policy regardless, and only the agent
//! verifies passkey approvals (fbhub relays them untouched).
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

/// The agent's reported policy for `t`'s root.
fn root_info(t: &Target) -> Result<&ap::RootInfo, Status> {
    let root = t
        .root
        .as_deref()
        .ok_or_else(|| Status::invalid_argument("can't write to /"))?;
    t.session
        .hello
        .policy
        .as_ref()
        .and_then(|p| p.roots.iter().find(|r| r.name == root))
        .ok_or_else(|| Status::not_found("agent: no such root"))
}

/// P5: an approval, relayed as is (only the agent can check it).
fn relay_approval(a: Option<hp::Approval>) -> Option<ap::Approval> {
    a.map(|a| ap::Approval {
        credential_id: a.credential_id,
        authenticator_data: a.authenticator_data,
        client_data_json: a.client_data_json,
        signature: a.signature,
    })
}

/// The agent's reported policy must allow writing (and chmod) on `t`'s
/// root. Returns the root's max_file_bytes.
fn writable(t: &Target, chmod: bool) -> Result<u64, Status> {
    let r = root_info(t)?;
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
            if r.nonce.is_empty() && root_info(&dst)?.rename == "passkey" {
                return Err(Status::permission_denied(
                    "agent: refused by the agent policy: renaming on this root needs a passkey approval",
                ));
            }
            let msg = ap::RenameRequest {
                from: r.from.clone(),
                to: r.to.clone(),
                replace: r.replace,
                nonce: r.nonce.clone(),
                approval: relay_approval(r.approval.clone()),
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
            nonce: h.nonce.clone(),
            approval: relay_approval(h.approval.clone()),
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

/// Deadline of a delete (a recursive one walks and removes a tree).
pub const DELETE_TIMEOUT: Duration = Duration::from_secs(120);

/// P5: the agent's reported policy must gate `op` on `t`'s root (a delete
/// also needs delete = "passkey"; the agent checks the rest, such as
/// whether there is a file to replace).
fn gated(t: &Target, op: &ap::begin_approval_request::Op) -> Result<(), Status> {
    use ap::begin_approval_request::Op as A;
    if let A::Delete(_) = op {
        return deletable(t);
    }
    let r = root_info(t)?;
    let ok = r.mode == "rw"
        && match op {
            A::Overwrite(_) => r.overwrite == "passkey",
            A::Rename(m) => r.rename == "passkey" || (m.replace && r.overwrite == "passkey"),
            A::Delete(_) => false,
        };
    if ok {
        Ok(())
    } else {
        Err(Status::invalid_argument(
            "agent: this operation needs no passkey approval on this root",
        ))
    }
}

/// P5: checks the agent's challenge before passing it on.
fn challenge(c: ap::ApprovalChallenge) -> Result<hp::ApprovalChallenge, Status> {
    if c.nonce.len() != 32 || c.challenge.len() != 32 || c.allow.is_empty() || c.allow.len() > 64 {
        return Err(data_loss("malformed challenge"));
    }
    // B1: relayed untouched for the client to check; here only its shape
    // and that it is what the challenge commits to.
    let intent_ok = c.intent.len() <= 8192
        && c.intent.starts_with("fbagent-approve/2\n")
        && c.intent
            .bytes()
            .all(|b| b == b'\n' || (0x20..0x7f).contains(&b) || b >= 0x80)
        && aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, c.intent.as_bytes()).as_ref()
            == c.challenge.as_slice();
    if !intent_ok {
        return Err(data_loss("malformed approval intent"));
    }
    let mut allow = Vec::with_capacity(c.allow.len());
    for a in c.allow {
        let rp_ok = !a.rp_id.is_empty()
            && a.rp_id.len() <= 253
            && a.rp_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !rp_ok || a.credential_id.is_empty() || a.credential_id.len() > 1023 {
            return Err(data_loss("malformed allowed credential"));
        }
        allow.push(hp::AllowedCredential {
            rp_id: a.rp_id,
            credential_id: a.credential_id,
        });
    }
    Ok(hp::ApprovalChallenge {
        intent: c.intent,
        nonce: c.nonce,
        challenge: c.challenge,
        expires_unix_ms: c.expires_unix_ms,
        allow,
    })
}

/// P5: the root of `t` must allow passkey deletes (as the agent reported).
fn deletable(t: &Target) -> Result<(), Status> {
    let root = t
        .root
        .as_deref()
        .ok_or_else(|| Status::invalid_argument("can't delete /"))?;
    let ok = t
        .session
        .hello
        .policy
        .as_ref()
        .and_then(|p| p.roots.iter().find(|r| r.name == root))
        .is_some_and(|r| r.mode == "rw" && r.delete == "passkey");
    if ok {
        Ok(())
    } else {
        Err(Status::permission_denied(
            "agent: refused by the agent policy: delete is disabled for this root",
        ))
    }
}

impl Files {
    /// P5: asks the agent for an approval challenge for one gated delete,
    /// overwrite or rename. fbhub only relays it; the approval is checked
    /// by the agent.
    pub async fn begin_approval(
        &self,
        caller: &Caller,
        r: hp::BeginApprovalFileRequest,
    ) -> Result<hp::ApprovalChallenge, Status> {
        use hp::begin_approval_file_request::Op as H;
        let shown = match &r.op {
            Some(H::Delete(d)) => format!("delete {} recursive={}", d.path, d.recursive),
            Some(H::Overwrite(o)) => format!("overwrite {}", o.path),
            Some(H::Rename(m)) => format!("rename {} -> {} replace={}", m.from, m.to, m.replace),
            None => "-".into(),
        };
        let res = async {
            let (path, op) = match r.op.clone() {
                Some(H::Delete(d)) => (
                    d.path.clone(),
                    ap::begin_approval_request::Op::Delete(ap::DeleteOp {
                        path: d.path,
                        recursive: d.recursive,
                    }),
                ),
                Some(H::Overwrite(o)) => (
                    o.path.clone(),
                    ap::begin_approval_request::Op::Overwrite(ap::OverwriteOp { path: o.path }),
                ),
                Some(H::Rename(m)) => {
                    let dst = self.target(&r.agent_id, &m.to)?;
                    let src = self.target(&r.agent_id, &m.from)?;
                    if src.root.is_none() || src.root != dst.root {
                        return Err(Status::invalid_argument("rename must stay within one root"));
                    }
                    (
                        m.from.clone(),
                        ap::begin_approval_request::Op::Rename(ap::RenameOp {
                            from: m.from,
                            to: m.to,
                            replace: m.replace,
                        }),
                    )
                }
                None => return Err(Status::invalid_argument("no operation to approve")),
            };
            let t = self.target(&r.agent_id, &path)?;
            gated(&t, &op)?;
            let msg = ap::BeginApprovalRequest { op: Some(op) };
            let c = t
                .session
                .client()
                .begin_approval(caller.request(msg, UNARY_TIMEOUT))
                .await
                .map_err(|s| relay(&r.agent_id, &s))?
                .into_inner();
            challenge(c)
        }
        .await;
        caller.audit(&r.agent_id, "approve-begin", &shown, outcome(&res), 0);
        res
    }

    /// P5: forwards a passkey-approved delete to the agent.
    pub async fn delete(
        &self,
        caller: &Caller,
        r: hp::DeleteFileRequest,
    ) -> Result<hp::DeleteFileResponse, Status> {
        let res = async {
            let t = self.target(&r.agent_id, &r.path)?;
            deletable(&t)?;
            let msg = ap::DeleteRequest {
                path: r.path.clone(),
                recursive: r.recursive,
                nonce: r.nonce.clone(),
                approval: Some(relay_approval(r.approval.clone()).unwrap_or_default()),
            };
            let d = t
                .session
                .client()
                .delete(caller.request(msg, DELETE_TIMEOUT))
                .await
                .map_err(|s| relay(&r.agent_id, &s))?
                .into_inner();
            let who: String = d
                .approved_by
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            Ok(hp::DeleteFileResponse { approved_by: who })
        }
        .await;
        caller.audit(
            &r.agent_id,
            "delete",
            &format!("{} recursive={}", r.path, r.recursive),
            outcome(&res),
            0,
        );
        res
    }
}
