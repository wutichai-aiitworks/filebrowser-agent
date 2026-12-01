//! P2: forwards the control API's read-only file RPCs to exactly one
//! agent session, and distrusts everything that comes back.
//!
//! A compromised agent must not be able to attack the control plane, so
//! fbhub re-validates each answer before passing it on:
//! - names must be [`valid_name`] (no `/`, `..`, control characters), and
//!   `Stat`/`Lstat` must echo the requested name;
//! - kinds must be known, modes are masked to permission bits;
//! - `RealPath` must stay inside the requested root;
//! - listings are capped at [`MAX_DIR_ENTRIES`]; invalid entries are
//!   dropped and counted as skipped;
//! - `Open` must start with the info of a regular file, send chunks of at
//!   most [`MAX_CHUNK_BYTES`] and no more than it announced, and end with a
//!   trailer whose byte count and SHA-256 fbhub recomputes. Anything else
//!   ends the stream with `DATA_LOSS`.
//!
//! Agent refusals keep their code but get a sanitised message; transport
//! failures become `UNAVAILABLE`. Every call writes one `agent-op` line.

use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::digest;
use fbagent_core::limits::{MAX_CHUNK_BYTES, MAX_DIR_ENTRIES};
use fbagent_core::path::{self, VPath, valid_name};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::metadata::MetadataValue;
use tonic::{Code, Request, Status};

use crate::hub::{Hub, Session};
use crate::pb::agent as ap;
use crate::pb::hub as hp;

/// Deadline of a forwarded unary call.
pub const UNARY_TIMEOUT: Duration = Duration::from_secs(30);
/// Longest wait for the next message of a forwarded stream.
pub const STREAM_IDLE: Duration = Duration::from_secs(60);
/// Cap on a relayed agent message.
pub const MAX_MESSAGE_CHARS: usize = 200;

/// Who is asking, from the control call's metadata (audit only: the
/// control socket's uid check is the authorization).
#[derive(Debug, Clone)]
pub struct Caller {
    pub user: String,
    pub req: String,
}

fn clean_meta(v: Option<&str>) -> String {
    let v: String = v
        .unwrap_or("")
        .chars()
        .filter(char::is_ascii_graphic)
        .take(64)
        .collect();
    if v.is_empty() { "-".into() } else { v }
}

impl Caller {
    pub fn of<T>(req: &Request<T>) -> Self {
        let get = |k| req.metadata().get(k).and_then(|v| v.to_str().ok());
        Self {
            user: clean_meta(get("x-fb-user")),
            req: clean_meta(get("x-fb-req")),
        }
    }

    /// Wraps `msg` for the agent, carrying the audit metadata along.
    pub(crate) fn request<T>(&self, msg: T, timeout: Duration) -> Request<T> {
        let mut r = Request::new(msg);
        r.set_timeout(timeout);
        for (k, v) in [("x-fb-user", &self.user), ("x-fb-req", &self.req)] {
            if let Ok(v) = MetadataValue::try_from(v.as_str()) {
                r.metadata_mut().insert(k, v);
            }
        }
        r
    }

    pub(crate) fn audit(&self, agent: &str, op: &str, path: &str, result: &str, bytes: u64) {
        tracing::info!(
            target: "agent-op", agent, op, path, user = %self.user, req = %self.req,
            result, n = bytes, "file operation"
        );
    }
}

/// Printable, bounded text for a message that came from an agent.
fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_MESSAGE_CHARS)
        .collect()
}

/// What filebrowser sees when the agent refused or failed.
pub(crate) fn relay(agent: &str, st: &Status) -> Status {
    let msg = sanitize(st.message());
    match st.code() {
        c @ (Code::NotFound
        | Code::PermissionDenied
        | Code::InvalidArgument
        | Code::FailedPrecondition
        | Code::ResourceExhausted
        | Code::DeadlineExceeded
        | Code::AlreadyExists
        | Code::OutOfRange
        | Code::DataLoss) => Status::new(c, format!("agent: {msg}")),
        Code::Unavailable | Code::Cancelled | Code::Unknown => {
            Status::unavailable(format!("agent {agent}: connection lost"))
        }
        _ => Status::internal(format!("agent error: {msg}")),
    }
}

pub(crate) fn data_loss(why: &str) -> Status {
    Status::data_loss(format!("agent answer rejected: {why}"))
}

pub(crate) fn code_name(c: Code) -> &'static str {
    match c {
        Code::Ok => "ok",
        Code::NotFound => "not_found",
        Code::PermissionDenied => "denied",
        Code::InvalidArgument => "invalid",
        Code::FailedPrecondition => "precondition",
        Code::ResourceExhausted => "busy",
        Code::DeadlineExceeded => "timeout",
        Code::Unavailable => "unavailable",
        Code::DataLoss => "data_loss",
        Code::AlreadyExists => "exists",
        Code::OutOfRange => "too_large",
        Code::Cancelled => "cancelled",
        _ => "error",
    }
}

/// An agent `FileInfo`, checked. `name` is the name it must carry, or
/// `None` for a listing entry (any [`valid_name`]).
pub(crate) fn check_info(i: ap::FileInfo, name: Option<&str>) -> Result<hp::FileInfo, Status> {
    match name {
        Some(want) if i.name != want => return Err(data_loss("name does not match the request")),
        None if !valid_name(&i.name) => return Err(data_loss("invalid name")),
        _ => {}
    }
    let kind = match ap::FileKind::try_from(i.kind) {
        Ok(ap::FileKind::File) => hp::FileKind::File,
        Ok(ap::FileKind::Dir) => hp::FileKind::Dir,
        Ok(ap::FileKind::Symlink) => hp::FileKind::Symlink,
        Ok(ap::FileKind::Other) => hp::FileKind::Other,
        _ => return Err(data_loss("unknown file kind")),
    };
    if i64::try_from(i.size).is_err() {
        return Err(data_loss("size out of range"));
    }
    Ok(hp::FileInfo {
        name: i.name,
        kind: kind.into(),
        size: i.size,
        mode: i.mode & 0o7777,
        mtime_unix_ms: i.mtime_unix_ms,
    })
}

/// The agent's reported policy, bounded for display.
pub fn policy(p: Option<&ap::Policy>) -> Option<hp::Policy> {
    let cut = |s: &str| sanitize(s).chars().take(256).collect::<String>();
    p.map(|p| hp::Policy {
        roots: p
            .roots
            .iter()
            .take(64)
            .map(|r| hp::RootInfo {
                name: cut(&r.name),
                path: cut(&r.path),
                mode: cut(&r.mode),
                chmod: r.chmod,
                max_file_bytes: r.max_file_bytes,
                delete: cut(&r.delete),
                overwrite: cut(&r.overwrite),
                rename: cut(&r.rename),
            })
            .collect(),
        max_streams: p.max_streams,
        max_bandwidth_bps: p.max_bandwidth_bps,
        rpc_timeout_secs: p.rpc_timeout_secs,
        deny_globs: p.deny_globs.iter().take(256).map(|g| cut(g)).collect(),
        isolation: cut(&p.isolation),
        approvers: p.approvers.iter().take(64).map(|a| cut(a)).collect(),
    })
}

/// Forwards file RPCs; one per control service.
#[derive(Clone)]
pub struct Files {
    hub: Arc<Hub>,
}

/// A validated request: the session and the parsed path's name.
pub(crate) struct Target {
    pub(crate) session: Arc<Session>,
    pub(crate) name: String,
    pub(crate) root: Option<String>,
}

impl Files {
    pub fn new(hub: Arc<Hub>) -> Self {
        Self { hub }
    }

    pub(crate) fn target(&self, agent_id: &str, p: &str) -> Result<Target, Status> {
        let ok_id = agent_id.len() == 26
            && agent_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b));
        if !ok_id {
            return Err(Status::invalid_argument(
                "agent_id must be a 26-character agent ID",
            ));
        }
        let v = path::parse(p).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let session = self
            .hub
            .session(agent_id)
            .ok_or_else(|| Status::unavailable(format!("agent {agent_id} is not connected")))?;
        // B7: a session whose key was revoked or retired gets nothing.
        if !self.hub.registry().is_active(&session.pin) {
            return Err(Status::unavailable(format!(
                "agent {agent_id} is not connected"
            )));
        }
        let root = match &v {
            VPath::Top => None,
            VPath::InRoot { root, .. } => Some((*root).to_string()),
        };
        Ok(Target {
            session,
            name: v.name().to_string(),
            root,
        })
    }

    async fn stat_like(
        &self,
        op: &str,
        caller: &Caller,
        r: hp::FileRequest,
    ) -> Result<hp::FileInfo, Status> {
        let res = async {
            let t = self.target(&r.agent_id, &r.path)?;
            let mut c = t.session.client();
            let req = caller.request(
                ap::PathRequest {
                    path: r.path.clone(),
                },
                UNARY_TIMEOUT,
            );
            let call = if op == "stat" {
                c.stat(req).await
            } else {
                c.lstat(req).await
            };
            let info = call.map_err(|s| relay(&r.agent_id, &s))?.into_inner();
            check_info(info, Some(&t.name))
        }
        .await;
        caller.audit(
            &r.agent_id,
            op,
            &r.path,
            res.as_ref().map_or_else(|s| code_name(s.code()), |_| "ok"),
            0,
        );
        res
    }

    pub async fn stat(&self, caller: &Caller, r: hp::FileRequest) -> Result<hp::FileInfo, Status> {
        self.stat_like("stat", caller, r).await
    }

    pub async fn lstat(&self, caller: &Caller, r: hp::FileRequest) -> Result<hp::FileInfo, Status> {
        self.stat_like("lstat", caller, r).await
    }

    pub async fn real_path(
        &self,
        caller: &Caller,
        r: hp::FileRequest,
    ) -> Result<hp::RealPathResponse, Status> {
        let res = async {
            let t = self.target(&r.agent_id, &r.path)?;
            let req = caller.request(
                ap::PathRequest {
                    path: r.path.clone(),
                },
                UNARY_TIMEOUT,
            );
            let got = t
                .session
                .client()
                .real_path(req)
                .await
                .map_err(|s| relay(&r.agent_id, &s))?
                .into_inner()
                .path;
            let same_root = match (path::parse(&got), &t.root) {
                (Ok(VPath::Top), None) => true,
                (Ok(VPath::InRoot { root, .. }), Some(want)) => root == want,
                _ => false,
            };
            if !same_root {
                return Err(data_loss("resolved path leaves the requested root"));
            }
            Ok(hp::RealPathResponse { path: got })
        }
        .await;
        caller.audit(
            &r.agent_id,
            "realpath",
            &r.path,
            res.as_ref().map_or_else(|s| code_name(s.code()), |_| "ok"),
            0,
        );
        res
    }

    pub async fn read_dir(
        &self,
        caller: Caller,
        r: hp::FileRequest,
    ) -> Result<ReceiverStream<Result<hp::DirChunk, Status>>, Status> {
        let t = match self.target(&r.agent_id, &r.path) {
            Ok(t) => t,
            Err(e) => {
                caller.audit(&r.agent_id, "readdir", &r.path, code_name(e.code()), 0);
                return Err(e);
            }
        };
        let (tx, rx) = mpsc::channel(2);
        tokio::spawn(async move {
            let (n, result) = forward_dir(&t, &caller, &r, &tx).await;
            caller.audit(&r.agent_id, "readdir", &r.path, result, n);
        });
        Ok(ReceiverStream::new(rx))
    }

    pub async fn open(
        &self,
        caller: Caller,
        r: hp::OpenFileRequest,
    ) -> Result<ReceiverStream<Result<hp::OpenChunk, Status>>, Status> {
        let t = match self.target(&r.agent_id, &r.path) {
            Ok(t) => t,
            Err(e) => {
                caller.audit(&r.agent_id, "open", &r.path, code_name(e.code()), 0);
                return Err(e);
            }
        };
        let (tx, rx) = mpsc::channel(2);
        tokio::spawn(async move {
            let (n, result) = forward_open(&t, &caller, &r, &tx).await;
            caller.audit(&r.agent_id, "open", &r.path, result, n);
        });
        Ok(ReceiverStream::new(rx))
    }
}

/// Sends `m`; false once filebrowser has gone.
async fn send<T>(tx: &mpsc::Sender<Result<T, Status>>, m: Result<T, Status>) -> bool {
    tx.send(m).await.is_ok()
}

/// Ends a forward with `st`: tells filebrowser and names the outcome.
async fn fail<T>(tx: &mpsc::Sender<Result<T, Status>>, st: Status) -> &'static str {
    let name = code_name(st.code());
    let _ = tx.send(Err(st)).await;
    name
}

/// Waits for an agent's stream to open.
async fn start<T>(
    call: impl std::future::Future<Output = Result<tonic::Response<tonic::Streaming<T>>, Status>>,
    agent: &str,
) -> Result<tonic::Streaming<T>, Status> {
    match tokio::time::timeout(STREAM_IDLE, call).await {
        Err(_) => Err(Status::deadline_exceeded("agent did not answer")),
        Ok(r) => r
            .map(tonic::Response::into_inner)
            .map_err(|s| relay(agent, &s)),
    }
}

/// The next message of an agent stream, within [`STREAM_IDLE`].
async fn recv<T>(s: &mut tonic::Streaming<T>, agent: &str) -> Result<Option<T>, Status> {
    match tokio::time::timeout(STREAM_IDLE, s.message()).await {
        Err(_) => Err(Status::deadline_exceeded("agent stalled")),
        Ok(r) => r.map_err(|st| relay(agent, &st)),
    }
}

/// One listing batch, re-validated: invalid entries dropped and counted,
/// the total capped at [`MAX_DIR_ENTRIES`].
fn filter_dir(msg: ap::DirChunk, total: &mut u64) -> hp::DirChunk {
    let mut out = hp::DirChunk {
        entries: Vec::with_capacity(msg.entries.len()),
        truncated: msg.truncated,
        skipped: msg.skipped,
    };
    for e in msg.entries {
        if *total as usize >= MAX_DIR_ENTRIES {
            out.truncated = true;
            break;
        }
        match check_info(e, None) {
            Ok(i) => {
                out.entries.push(i);
                *total += 1;
            }
            Err(_) => out.skipped = out.skipped.saturating_add(1),
        }
    }
    out
}

async fn forward_dir(
    t: &Target,
    caller: &Caller,
    r: &hp::FileRequest,
    tx: &mpsc::Sender<Result<hp::DirChunk, Status>>,
) -> (u64, &'static str) {
    let req = caller.request(
        ap::PathRequest {
            path: r.path.clone(),
        },
        Duration::from_secs(3600),
    );
    let mut stream = match start(t.session.client().read_dir(req), &r.agent_id).await {
        Ok(s) => s,
        Err(e) => return (0, fail(tx, e).await),
    };
    let mut total: u64 = 0;
    loop {
        let msg = match recv(&mut stream, &r.agent_id).await {
            Ok(Some(m)) => m,
            Ok(None) => return (total, "ok"),
            Err(e) => return (total, fail(tx, e).await),
        };
        let out = filter_dir(msg, &mut total);
        let cut = out.truncated;
        if !send(tx, Ok(out)).await {
            return (total, "cancelled");
        }
        if cut {
            return (total, "ok"); // dropping `stream` cancels the agent side
        }
    }
}

/// Checks an agent's `Open` stream message by message: info first (a
/// regular file with the requested name), then data within what it
/// announced, then a trailer matching the recomputed count and SHA-256.
struct OpenCheck {
    name: String,
    offset: u64,
    limit: u64,
    /// Bytes the stream may carry, once the info has arrived.
    expect: Option<u64>,
    hash: digest::Context,
    sent: u64,
}

/// What to do with a checked message.
enum Step {
    Forward(hp::open_chunk::Part),
    Last(hp::open_chunk::Part),
}

impl OpenCheck {
    fn new(name: &str, r: &hp::OpenFileRequest) -> Self {
        Self {
            name: name.to_string(),
            offset: r.offset,
            limit: r.limit,
            expect: None,
            hash: digest::Context::new(&digest::SHA256),
            sent: 0,
        }
    }

    fn next(&mut self, part: Option<ap::open_chunk::Part>) -> Result<Step, Status> {
        use ap::open_chunk::Part as A;
        match (part, self.expect) {
            (Some(A::Info(i)), None) => self.info(i).map(Step::Forward),
            (Some(A::Data(d)), Some(max)) => self.data(d, max).map(Step::Forward),
            (Some(A::Trailer(tr)), Some(_)) => self.trailer(tr).map(Step::Last),
            _ => Err(data_loss("messages out of order")),
        }
    }

    fn info(&mut self, i: ap::FileInfo) -> Result<hp::open_chunk::Part, Status> {
        let info = check_info(i, Some(&self.name))?;
        if info.kind != i32::from(hp::FileKind::File) {
            return Err(data_loss("not a regular file"));
        }
        let avail = info.size.saturating_sub(self.offset);
        self.expect = Some(if self.limit == 0 {
            avail
        } else {
            self.limit.min(avail)
        });
        Ok(hp::open_chunk::Part::Info(info))
    }

    fn data(&mut self, d: Vec<u8>, max: u64) -> Result<hp::open_chunk::Part, Status> {
        if d.len() > MAX_CHUNK_BYTES {
            return Err(data_loss("chunk too large"));
        }
        let n = d.len() as u64;
        if self.sent + n > max {
            return Err(data_loss("more data than announced"));
        }
        self.hash.update(&d);
        self.sent += n;
        Ok(hp::open_chunk::Part::Data(d))
    }

    fn trailer(&mut self, tr: ap::OpenTrailer) -> Result<hp::open_chunk::Part, Status> {
        let hash = std::mem::replace(&mut self.hash, digest::Context::new(&digest::SHA256));
        let sum = hash.finish();
        if tr.bytes != self.sent || tr.sha256.as_slice() != sum.as_ref() {
            return Err(data_loss("checksum mismatch"));
        }
        Ok(hp::open_chunk::Part::Trailer(hp::OpenTrailer {
            bytes: self.sent,
            sha256: tr.sha256,
        }))
    }
}

async fn forward_open(
    t: &Target,
    caller: &Caller,
    r: &hp::OpenFileRequest,
    tx: &mpsc::Sender<Result<hp::OpenChunk, Status>>,
) -> (u64, &'static str) {
    let msg = ap::OpenRequest {
        path: r.path.clone(),
        offset: r.offset,
        limit: r.limit,
    };
    let req = caller.request(msg, Duration::from_secs(24 * 3600));
    let mut stream = match start(t.session.client().open(req), &r.agent_id).await {
        Ok(s) => s,
        Err(e) => return (0, fail(tx, e).await),
    };
    let mut check = OpenCheck::new(&t.name, r);
    loop {
        let m = match recv(&mut stream, &r.agent_id).await {
            Ok(Some(m)) => check.next(m.part),
            Ok(None) => Err(data_loss("stream ended without a trailer")),
            Err(e) => Err(e),
        };
        let (part, last) = match m {
            Ok(Step::Forward(p)) => (p, false),
            Ok(Step::Last(p)) => (p, true),
            Err(e) => return (check.sent, fail(tx, e).await),
        };
        let ok = send(tx, Ok(hp::OpenChunk { part: Some(part) })).await;
        match (ok, last) {
            (false, _) => return (check.sent, "cancelled"),
            (true, true) => return (check.sent, "ok"),
            (true, false) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relays_codes_and_sanitises_messages() {
        let s = relay("a", &Status::not_found("no such file\n\u{1b}[31m"));
        assert_eq!(s.code(), Code::NotFound);
        assert!(
            !s.message().chars().any(char::is_control),
            "{:?}",
            s.message()
        );
        assert!(s.message().starts_with("agent: "));
        let long = relay("a", &Status::permission_denied("x".repeat(5000)));
        assert!(long.message().len() <= MAX_MESSAGE_CHARS + 10);
        assert_eq!(
            relay("a", &Status::unavailable("x")).code(),
            Code::Unavailable
        );
        assert_eq!(
            relay("a", &Status::cancelled("x")).code(),
            Code::Unavailable
        );
        assert_eq!(relay("a", &Status::data_loss("x")).code(), Code::DataLoss);
        assert_eq!(relay("a", &Status::aborted("x")).code(), Code::Internal);
    }

    #[test]
    fn checks_agent_file_info() {
        let ok = ap::FileInfo {
            name: "a.txt".into(),
            kind: ap::FileKind::File.into(),
            size: 3,
            mode: 0o100_644,
            mtime_unix_ms: 1,
        };
        let i = check_info(ok.clone(), Some("a.txt")).unwrap();
        assert_eq!(i.mode, 0o644, "type bits masked");
        assert!(check_info(ok.clone(), None).is_ok());
        assert_eq!(
            check_info(ok.clone(), Some("b")).unwrap_err().code(),
            Code::DataLoss
        );
        for name in ["", ".", "..", "a/b", "a\nb"] {
            let bad = ap::FileInfo {
                name: name.into(),
                ..ok.clone()
            };
            assert!(check_info(bad, None).is_err(), "{name:?}");
        }
        let bad_kind = ap::FileInfo {
            kind: 99,
            ..ok.clone()
        };
        assert!(check_info(bad_kind, None).is_err());
        let unspecified = ap::FileInfo {
            kind: 0,
            ..ok.clone()
        };
        assert!(check_info(unspecified, None).is_err());
        let huge = ap::FileInfo {
            size: u64::MAX,
            ..ok
        };
        assert!(check_info(huge, None).is_err());
    }

    #[test]
    fn caller_metadata_is_bounded() {
        let mut r = Request::new(());
        r.metadata_mut()
            .insert("x-fb-user", "alice bob".parse().unwrap());
        r.metadata_mut()
            .insert("x-fb-req", "x".repeat(100).parse().unwrap());
        let c = Caller::of(&r);
        assert_eq!(c.user, "alicebob");
        assert_eq!(c.req.len(), 64);
        assert_eq!(Caller::of(&Request::new(())).user, "-");
        let p = policy(Some(&ap::Policy {
            roots: vec![
                ap::RootInfo {
                    name: "r\n".into(),
                    path: "/p".into(),
                    mode: "ro".into(),
                    ..Default::default()
                };
                100
            ],
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(p.roots.len(), 64);
        assert_eq!(p.roots[0].name, "r ");
        assert!(policy(None).is_none());
    }
}
