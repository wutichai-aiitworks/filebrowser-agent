//! The Agent gRPC service. P0: `Hello` and `Heartbeat`. P1: `Enroll` and
//! `EnrollResult` (only on an enrollment connection) and `Revoke`. P2: the
//! read-only file RPCs `Stat`, `Lstat`, `RealPath`, `ReadDir` and `Open`,
//! served from [`Files`] on session connections only. Writes are P3 (no
//! delete in v1).
//!
//! Every RPC here is called by the hub; the agent only answers. Outcomes
//! the connection loop must act on (revoked, enrollment result) leave the
//! service as [`Event`]s.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use fbagent_core::enroll::EnrollToken;
use fbagent_core::identity::{NodeKey, Pin};
use fbagent_core::limits::MAX_CHUNK_BYTES;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

/// Generated protocol types (server side only; see build.rs).
pub mod pb {
    tonic::include_proto!("fbagent.v1");
}

use pb::agent_server::Agent;
use pb::{
    ApprovalChallenge, BeginApprovalRequest, ChmodRequest, DeleteRequest, DeleteResponse, DirChunk,
    EnrollRequest, EnrollResponse, EnrollResultRequest, EnrollResultResponse, FileInfo,
    HeartbeatEvent, HeartbeatRequest, HelloRequest, HelloResponse, OpenChunk, OpenRequest,
    OpenTrailer, PathRequest, PutMsg, PutTrailer, RealPathResponse, RenameRequest, RevokeRequest,
    RevokeResponse, RotateCommitRequest, RotateCommitResponse, RotateRequest, RotateResponse,
    TrustHubKeyRequest, TrustHubKeyResponse, open_chunk,
};

use crate::files::{self, Files, FsError};
use crate::write::Upload;

pub use fbagent_core::limits::PROTOCOL_VERSION;
/// Heartbeat interval bounds; the CP's request is clamped into them.
pub const MIN_HEARTBEAT: Duration = Duration::from_secs(1);
pub const MAX_HEARTBEAT: Duration = Duration::from_secs(60);

/// Clamps a requested heartbeat interval (milliseconds).
pub fn clamp_heartbeat(ms: u32) -> Duration {
    Duration::from_millis(u64::from(ms)).clamp(MIN_HEARTBEAT, MAX_HEARTBEAT)
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Something the hub told the agent that ends the connection's purpose.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The hub revoked this agent.
    Revoked,
    /// P4: the key was replaced; reconnect with the new one.
    Rotated,
    /// The hub's answer to an enrollment.
    EnrollResult {
        accepted: bool,
        agent_id: String,
        reason: String,
        /// B5: the hub's rotation keys, for agent.toml.
        rotation_keys: Vec<String>,
    },
}

/// What the service may do on this connection.
#[derive(Debug, Clone)]
enum Mode {
    /// A normal session of an active agent.
    Session,
    /// A one-shot enrollment: the token is handed out at most once.
    Enroll(Arc<Mutex<Option<EnrollToken>>>),
}

/// Implements the Agent service.
#[derive(Debug, Clone)]
pub struct AgentService {
    agent_id: String,
    version: String,
    mode: Mode,
    events: Option<mpsc::Sender<Event>>,
    files: Arc<Files>,
    /// Where the key lives, for rotation (P4).
    key_path: Option<std::path::PathBuf>,
    /// The hub pin from agent.toml (P5 hub key rotation).
    hub_pin: Option<Pin>,
    /// B5: offline keys that may authorize a new hub key.
    rotation_keys: Vec<Pin>,
}

impl AgentService {
    /// A session service with no event listener.
    pub fn new(agent_id: String, version: String) -> Self {
        Self {
            agent_id,
            version,
            mode: Mode::Session,
            events: None,
            files: Arc::new(Files::empty()),
            key_path: None,
            hub_pin: None,
            rotation_keys: Vec::new(),
        }
    }

    /// The agent.toml hub pin, for retiring it on an exclusive announcement.
    #[must_use]
    pub fn with_hub_pin(mut self, pin: Pin) -> Self {
        self.hub_pin = Some(pin);
        self
    }

    /// B5: the rotation keys an announced hub key must be authorized by.
    #[must_use]
    pub fn with_rotation_keys(mut self, keys: Vec<Pin>) -> Self {
        self.rotation_keys = keys;
        self
    }

    /// Allows key rotation of the key stored at `path`.
    #[must_use]
    pub fn with_key_path(mut self, path: std::path::PathBuf) -> Self {
        self.key_path = Some(path);
        self
    }

    /// The key path and its pending-next path, on session connections.
    fn rotation_paths(&self) -> Result<(std::path::PathBuf, std::path::PathBuf), Status> {
        if matches!(self.mode, Mode::Enroll(_)) {
            return Err(Status::failed_precondition("not enrolled yet"));
        }
        let key = self
            .key_path
            .clone()
            .ok_or_else(|| Status::failed_precondition("this agent can't rotate its key"))?;
        Ok((key.clone(), next_key_path(&key)))
    }

    /// Serves file RPCs from `files` (sessions only).
    #[must_use]
    pub fn with_files(mut self, files: Arc<Files>) -> Self {
        self.files = files;
        self
    }

    /// Serves an enrollment connection presenting `token`.
    #[must_use]
    pub fn enrolling(mut self, token: EnrollToken) -> Self {
        self.mode = Mode::Enroll(Arc::new(Mutex::new(Some(token))));
        self
    }

    /// Sends [`Event`]s to `tx`.
    #[must_use]
    pub fn with_events(mut self, tx: mpsc::Sender<Event>) -> Self {
        self.events = Some(tx);
        self
    }

    fn emit(&self, ev: Event) {
        if let Some(tx) = &self.events {
            // Capacity is ample: each event ends the connection's purpose.
            let _ = tx.try_send(ev);
        }
    }

    fn not_enrolling() -> Status {
        Status::failed_precondition("this connection is not enrolling")
    }

    /// Admits one file RPC: never on an enrollment connection, and only
    /// while a slot is free.
    fn admit<T>(&self, op: &'static str, req: &Request<T>) -> Result<Admitted, Status> {
        let audit = Audit::new(op, req);
        if matches!(self.mode, Mode::Enroll(_)) {
            audit.done("", "refused: enrolling", 0);
            return Err(Status::failed_precondition(
                "file operations are not served while enrolling",
            ));
        }
        let Some(permit) = self.files.permit() else {
            audit.done("", "refused: busy", 0);
            return Err(Status::resource_exhausted(
                "the agent is serving its maximum of file operations",
            ));
        };
        Ok(Admitted {
            audit,
            permit,
            files: self.files.clone(),
        })
    }

    /// Runs a unary file op on the blocking pool within the RPC deadline.
    /// `shown` names the request's path(s) for the audit line.
    async fn unary<M: Send + 'static, T: Send + 'static>(
        &self,
        op: &'static str,
        req: Request<M>,
        shown: impl FnOnce(&M) -> String,
        f: impl FnOnce(&Files, M) -> Result<T, FsError> + Send + 'static,
    ) -> Result<Response<T>, Status> {
        let a = self.admit(op, &req)?;
        let msg = req.into_inner();
        let p = shown(&msg);
        let timeout = a.files.timeout();
        let files = a.files.clone();
        let permit = a.permit;
        let job = tokio::task::spawn_blocking(move || {
            let _slot = permit;
            f(&files, msg)
        });
        let res = match tokio::time::timeout(timeout, job).await {
            Err(_) => Err(Status::deadline_exceeded(
                "file operation timed out on the agent",
            )),
            Ok(Err(_)) => Err(Status::internal("file operation failed on the agent")),
            Ok(Ok(r)) => r.map_err(status_of),
        };
        a.audit.done(&p, outcome(&res), 0);
        res.map(Response::new)
    }
}

/// Where a pending next key is kept: beside the key, `<key>.next`.
pub fn next_key_path(key: &std::path::Path) -> std::path::PathBuf {
    let mut s = key.as_os_str().to_owned();
    s.push(".next");
    s.into()
}

/// What the async side of a Put hands the blocking writer.
enum PutCmd {
    Data(Vec<u8>),
    Commit(PutTrailer),
}

/// The next message of a Put stream, within `t`.
async fn next_put(
    st: &mut tonic::Streaming<PutMsg>,
    t: std::time::Duration,
) -> Result<pb::put_msg::Part, Status> {
    match tokio::time::timeout(t, st.message()).await {
        Err(_) => Err(Status::deadline_exceeded("the upload stalled")),
        Ok(Err(e)) => Err(e),
        Ok(Ok(None)) => Err(Status::cancelled("the upload ended before its trailer")),
        Ok(Ok(Some(PutMsg { part: None }))) => Err(Status::invalid_argument("empty put message")),
        Ok(Ok(Some(PutMsg { part: Some(p) }))) => Ok(p),
    }
}

/// Passes data and the trailer to the writer until the trailer, an error,
/// or the writer stopping (it has its own error to report).
async fn feed_upload(
    st: &mut tonic::Streaming<PutMsg>,
    tx: &mpsc::Sender<PutCmd>,
    t: std::time::Duration,
) -> Result<(), Status> {
    loop {
        let cmd = match next_put(st, t).await? {
            pb::put_msg::Part::Data(d) if d.len() <= MAX_CHUNK_BYTES => PutCmd::Data(d),
            pb::put_msg::Part::Data(_) => return Err(Status::invalid_argument("chunk too large")),
            pb::put_msg::Part::Trailer(tr) => PutCmd::Commit(tr),
            pb::put_msg::Part::Header(_) => return Err(Status::invalid_argument("second header")),
        };
        let last = matches!(cmd, PutCmd::Commit(_));
        if tx.send(cmd).await.is_err() || last {
            return Ok(());
        }
    }
}

/// The blocking side of a Put: writes chunks, commits on the trailer.
/// The channel closing first drops `up`, which removes its temp file.
fn run_upload(
    mut up: Upload,
    mut rx: mpsc::Receiver<PutCmd>,
    mtime_unix_ms: i64,
) -> Result<FileInfo, FsError> {
    while let Some(cmd) = rx.blocking_recv() {
        match cmd {
            PutCmd::Data(d) => up.write(&d)?,
            PutCmd::Commit(tr) => return up.commit(tr.bytes, &tr.sha256, mtime_unix_ms),
        }
    }
    Err(FsError::Aborted)
}

/// An admitted file RPC: its audit record, slot and files.
struct Admitted {
    audit: Audit,
    permit: tokio::sync::OwnedSemaphorePermit,
    files: Arc<Files>,
}

/// Who asked (from the hub's `x-fb-user` / `x-fb-req` metadata, for the
/// audit log only: the hub is the authenticated caller).
struct Audit {
    op: &'static str,
    user: String,
    req: String,
}

/// Metadata values are untrusted text in a log line: keep printable ASCII,
/// at most 64 characters.
fn meta<T>(req: &Request<T>, key: &str) -> String {
    let v: String = req
        .metadata()
        .get(key)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    if v.is_empty() { "-".into() } else { v }
}

impl Audit {
    fn new<T>(op: &'static str, req: &Request<T>) -> Self {
        Self {
            op,
            user: meta(req, "x-fb-user"),
            req: meta(req, "x-fb-req"),
        }
    }

    /// `bytes` is bytes sent for `open`, entries listed for `readdir`
    /// (logged as `n`).
    fn done(&self, path: &str, result: &str, bytes: u64) {
        tracing::info!(
            target: "agent-op", op = self.op, path, user = %self.user, req = %self.req,
            result, n = bytes, "file operation"
        );
    }
}

fn outcome<T>(r: &Result<T, Status>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(s) => code_name(s.code()),
    }
}

fn code_name(c: tonic::Code) -> &'static str {
    match c {
        tonic::Code::Ok => "ok",
        tonic::Code::NotFound => "not_found",
        tonic::Code::PermissionDenied => "denied",
        tonic::Code::InvalidArgument => "invalid",
        tonic::Code::FailedPrecondition => "precondition",
        tonic::Code::ResourceExhausted => "busy",
        tonic::Code::DeadlineExceeded => "timeout",
        tonic::Code::Cancelled => "cancelled",
        tonic::Code::AlreadyExists => "exists",
        tonic::Code::OutOfRange => "too_large",
        tonic::Code::DataLoss => "data_loss",
        _ => "error",
    }
}

/// P5: the assertion carried by a request.
fn assertion(a: Option<pb::Approval>) -> crate::approve::Assertion {
    let a = a.unwrap_or_default();
    crate::approve::Assertion {
        credential_id: a.credential_id,
        authenticator_data: a.authenticator_data,
        client_data_json: a.client_data_json,
        signature: a.signature,
    }
}

/// P5: verifies the approval a request carries for `op`, if it carries
/// one (a nonce). `Ok(None)`: none was sent; the file op then decides
/// whether it needed one. Returns the approver and what the approval is
/// bound to.
fn approval(
    files: &Files,
    op: &crate::approve::Op,
    nonce: &[u8],
    a: Option<pb::Approval>,
) -> Result<Option<crate::approve::Approved>, FsError> {
    if nonce.is_empty() {
        return Ok(None);
    }
    files
        .approvals()
        .verify(op, nonce, &assertion(a))
        .map(Some)
        .map_err(|e| FsError::Approval(e.to_string()))
}

/// Maps a refused file op to the code the hub passes on.
pub fn status_of(e: FsError) -> Status {
    let msg = e.to_string();
    match e {
        FsError::Path(_) => Status::invalid_argument(msg),
        FsError::NotFound => Status::not_found(msg),
        FsError::Denied(_) => Status::permission_denied(msg),
        FsError::NotDir | FsError::NotFile => Status::failed_precondition(msg),
        FsError::Exists => Status::already_exists(msg),
        FsError::TooLarge => Status::out_of_range(msg),
        FsError::Integrity => Status::data_loss(msg),
        FsError::Aborted => Status::cancelled(msg),
        FsError::Invalid(_) => Status::invalid_argument(msg),
        FsError::Approval(_) => Status::permission_denied(msg),
        FsError::Io(err) => {
            tracing::warn!(error = %err, "file operation i/o error");
            Status::internal(msg)
        }
    }
}

#[tonic::async_trait]
impl Agent for AgentService {
    async fn hello(&self, req: Request<HelloRequest>) -> Result<Response<HelloResponse>, Status> {
        let v = req.get_ref().protocol_version;
        if v != PROTOCOL_VERSION {
            tracing::warn!(rpc = "Hello", protocol = v, "unsupported protocol version");
            return Err(Status::failed_precondition(format!(
                "unsupported protocol version {v}"
            )));
        }
        tracing::info!(rpc = "Hello", "ok");
        Ok(Response::new(HelloResponse {
            protocol_version: PROTOCOL_VERSION,
            agent_id: self.agent_id.clone(),
            agent_version: self.version.clone(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            hostname: gethostname::gethostname().to_string_lossy().into_owned(),
            time_unix_ms: now_ms(),
            policy: Some(self.files.policy()),
        }))
    }

    type HeartbeatStream = ReceiverStream<Result<HeartbeatEvent, Status>>;

    /// Sends one event immediately, then one per interval, until the CP
    /// cancels the stream (the receiver is dropped) or the session ends.
    async fn heartbeat(
        &self,
        req: Request<HeartbeatRequest>,
    ) -> Result<Response<Self::HeartbeatStream>, Status> {
        let period = clamp_heartbeat(req.get_ref().interval_ms);
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut seq: u64 = 0;
            loop {
                tokio::select! {
                    () = tx.closed() => break,
                    _ = tick.tick() => {}
                }
                seq += 1;
                let tasks = tokio::runtime::Handle::current()
                    .metrics()
                    .num_alive_tasks();
                let ev = HeartbeatEvent {
                    seq,
                    time_unix_ms: now_ms(),
                    tasks: u32::try_from(tasks).unwrap_or(u32::MAX),
                };
                if tx.send(Ok(ev)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn enroll(&self, _: Request<EnrollRequest>) -> Result<Response<EnrollResponse>, Status> {
        let Mode::Enroll(slot) = &self.mode else {
            tracing::warn!(rpc = "Enroll", "refused: not enrolling");
            return Err(Self::not_enrolling());
        };
        let token = slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| Status::failed_precondition("token already presented"))?;
        tracing::info!(rpc = "Enroll", token = %token.id, "presenting enrollment token");
        Ok(Response::new(EnrollResponse {
            token_id: token.id.clone(),
            secret: token.secret().to_vec(),
        }))
    }

    async fn enroll_result(
        &self,
        req: Request<EnrollResultRequest>,
    ) -> Result<Response<EnrollResultResponse>, Status> {
        let Mode::Enroll(slot) = &self.mode else {
            return Err(Self::not_enrolling());
        };
        if slot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
        {
            return Err(Status::failed_precondition("no token was presented"));
        }
        let r = req.into_inner();
        self.emit(Event::EnrollResult {
            accepted: r.accepted,
            agent_id: r.agent_id,
            reason: r.reason,
            rotation_keys: r.rotation_keys,
        });
        Ok(Response::new(EnrollResultResponse {}))
    }

    async fn revoke(&self, _: Request<RevokeRequest>) -> Result<Response<RevokeResponse>, Status> {
        if matches!(self.mode, Mode::Enroll(_)) {
            return Err(Status::failed_precondition("not enrolled yet"));
        }
        tracing::warn!(rpc = "Revoke", "revoked by the control plane");
        self.emit(Event::Revoked);
        Ok(Response::new(RevokeResponse {}))
    }

    async fn stat(&self, req: Request<PathRequest>) -> Result<Response<FileInfo>, Status> {
        self.unary("stat", req, |m| m.path.clone(), |f, m| f.stat(&m.path))
            .await
    }

    async fn lstat(&self, req: Request<PathRequest>) -> Result<Response<FileInfo>, Status> {
        self.unary("lstat", req, |m| m.path.clone(), |f, m| f.lstat(&m.path))
            .await
    }

    async fn real_path(
        &self,
        req: Request<PathRequest>,
    ) -> Result<Response<RealPathResponse>, Status> {
        self.unary(
            "realpath",
            req,
            |m| m.path.clone(),
            |f, m| f.real_path(&m.path).map(|path| RealPathResponse { path }),
        )
        .await
    }

    type ReadDirStream = ReceiverStream<Result<DirChunk, Status>>;

    /// Lists on the blocking pool; each batch must be taken by the hub
    /// within the RPC deadline, or the listing stops.
    async fn read_dir(
        &self,
        req: Request<PathRequest>,
    ) -> Result<Response<Self::ReadDirStream>, Status> {
        let a = self.admit("readdir", &req)?;
        let p = req.into_inner().path;
        let (tx, rx) = mpsc::channel(2);
        let rt = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let Admitted {
                audit,
                permit,
                files,
            } = a;
            let _slot = permit;
            let t = files.timeout();
            let send = |m| {
                rt.block_on(tokio::time::timeout(t, tx.send(m)))
                    .is_ok_and(|r| r.is_ok())
            };
            let mut n = 0u64;
            let res = files.read_dir(&p, |chunk| {
                n += chunk.entries.len() as u64;
                send(Ok(chunk))
            });
            let result = match res {
                Ok(()) => "ok",
                Err(e) => {
                    let st = status_of(e);
                    let name = code_name(st.code());
                    send(Err(st));
                    name
                }
            };
            audit.done(&p, result, n);
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type OpenStream = ReceiverStream<Result<OpenChunk, Status>>;

    /// Streams the file from the blocking pool: info, paced chunks of at
    /// most [`MAX_CHUNK_BYTES`], and a trailer with the SHA-256 of exactly
    /// the bytes sent.
    async fn open(&self, req: Request<OpenRequest>) -> Result<Response<Self::OpenStream>, Status> {
        let a = self.admit("open", &req)?;
        let r = req.into_inner();
        let (tx, rx) = mpsc::channel(2);
        let rt = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let Admitted {
                audit,
                permit,
                files,
            } = a;
            let _slot = permit;
            let t = files.timeout();
            let send = |part| {
                let m = Ok(OpenChunk { part: Some(part) });
                rt.block_on(tokio::time::timeout(t, tx.send(m)))
                    .is_ok_and(|r| r.is_ok())
            };
            let mut opened = match files.open(&r.path, r.offset, r.limit) {
                Ok(o) => o,
                Err(e) => {
                    let st = status_of(e);
                    audit.done(&r.path, code_name(st.code()), 0);
                    let _ = rt.block_on(tokio::time::timeout(t, tx.send(Err(st))));
                    return;
                }
            };
            if !send(open_chunk::Part::Info(opened.info.clone())) {
                audit.done(&r.path, "cancelled", 0);
                return;
            }
            let mut hash = digest::Context::new(&digest::SHA256);
            let mut buf = vec![0u8; MAX_CHUNK_BYTES];
            let (mut left, mut sent) = (opened.len, 0u64);
            while left > 0 {
                let want = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
                let n = match files::read_some(&mut opened.file, &mut buf[..want]) {
                    Ok(0) => break, // the file shrank; the trailer says how much was sent
                    Ok(n) => n,
                    Err(e) => {
                        tracing::warn!(error = %e, "read failed");
                        audit.done(&r.path, "error", sent);
                        let st = Status::internal("i/o error on the agent");
                        let _ = rt.block_on(tokio::time::timeout(t, tx.send(Err(st))));
                        return;
                    }
                };
                hash.update(&buf[..n]);
                std::thread::sleep(files.pacer().delay(n));
                if !send(open_chunk::Part::Data(buf[..n].to_vec())) {
                    audit.done(&r.path, "cancelled", sent);
                    return;
                }
                left -= n as u64;
                sent += n as u64;
            }
            let trailer = OpenTrailer {
                bytes: sent,
                sha256: hash.finish().as_ref().to_vec(),
            };
            let ok = send(open_chunk::Part::Trailer(trailer));
            audit.done(&r.path, if ok { "ok" } else { "cancelled" }, sent);
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn put(
        &self,
        req: Request<tonic::Streaming<PutMsg>>,
    ) -> Result<Response<FileInfo>, Status> {
        let a = self.admit("put", &req)?;
        let mut st = req.into_inner();
        let t = a.files.timeout();
        let header = match next_put(&mut st, t).await {
            Ok(pb::put_msg::Part::Header(h)) => h,
            Ok(_) => Err(Status::invalid_argument("a put must start with its header"))?,
            Err(e) => {
                a.audit.done("", code_name(e.code()), 0);
                return Err(e);
            }
        };
        let path = header.path.clone();
        let (tx, rx) = mpsc::channel::<PutCmd>(2);
        let (files, permit) = (a.files.clone(), a.permit);
        let job = tokio::task::spawn_blocking(move || {
            let _slot = permit;
            let op = crate::approve::Op::Overwrite {
                path: header.path.clone(),
            };
            let who = approval(&files, &op, &header.nonce, header.approval)?;
            let up = files.begin_put(
                &header.path,
                header.replace,
                header.limit,
                who.as_ref().map(|w| &w.bound),
            )?;
            if let Some(who) = who {
                tracing::warn!(target: "agent-op", op = "overwrite", path = %header.path, approved_by = %who.by, "overwrite with passkey approval");
            }
            run_upload(up, rx, header.mtime_unix_ms)
        });
        let fed = feed_upload(&mut st, &tx, t).await;
        drop(tx);
        let done = match job.await {
            Ok(r) => r.map_err(status_of),
            Err(_) => Err(Status::internal("file operation failed on the agent")),
        };
        // A stream failure explains an aborted upload better than "aborted".
        let res = match (fed, done) {
            (Err(e), Err(_)) => Err(e),
            (_, d) => d,
        };
        let bytes = res.as_ref().map_or(0, |i| i.size);
        a.audit.done(&path, outcome(&res), bytes);
        res.map(Response::new)
    }

    async fn create_excl(&self, req: Request<PathRequest>) -> Result<Response<FileInfo>, Status> {
        self.unary(
            "create",
            req,
            |m| m.path.clone(),
            |f, m| f.create_excl(&m.path),
        )
        .await
    }

    async fn mkdir_all(&self, req: Request<PathRequest>) -> Result<Response<FileInfo>, Status> {
        self.unary(
            "mkdir",
            req,
            |m| m.path.clone(),
            |f, m| f.mkdir_all(&m.path),
        )
        .await
    }

    async fn rename(&self, req: Request<RenameRequest>) -> Result<Response<FileInfo>, Status> {
        self.unary(
            "rename",
            req,
            |m| format!("{} -> {}", m.from, m.to),
            |f, m| {
                let op = crate::approve::Op::Rename {
                    from: m.from.clone(),
                    to: m.to.clone(),
                    replace: m.replace,
                };
                let who = approval(f, &op, &m.nonce, m.approval)?;
                let i = f.rename(&m.from, &m.to, m.replace, who.as_ref().map(|w| &w.bound))?;
                if let Some(who) = who {
                    tracing::warn!(target: "agent-op", op = "rename", from = %m.from, to = %m.to, replace = m.replace, approved_by = %who.by, "renamed with passkey approval");
                }
                Ok(i)
            },
        )
        .await
    }

    async fn chmod(&self, req: Request<ChmodRequest>) -> Result<Response<FileInfo>, Status> {
        self.unary(
            "chmod",
            req,
            |m| format!("{} {:o}", m.path, m.mode),
            |f, m| f.chmod(&m.path, m.mode),
        )
        .await
    }

    /// P4: creates the next key (or returns the pending one) and its pin.
    async fn rotate(&self, _: Request<RotateRequest>) -> Result<Response<RotateResponse>, Status> {
        let (_, next) = self.rotation_paths()?;
        let key = match NodeKey::load_file(&next) {
            Ok(k) => k,
            Err(_) => {
                let _ = std::fs::remove_file(&next); // unreadable leftovers
                let k = NodeKey::generate()
                    .map_err(|_| Status::internal("could not generate a key"))?;
                k.write_file(&next)
                    .map_err(|e| Status::internal(format!("could not store the next key: {e}")))?;
                k
            }
        };
        tracing::warn!(rpc = "Rotate", next = %key.pin(), "next key ready");
        Ok(Response::new(RotateResponse {
            next_pin: key.pin().to_string(),
        }))
    }

    /// P4: replaces the key with the pending next key whose pin the hub
    /// recorded, then reconnects with it.
    async fn rotate_commit(
        &self,
        req: Request<RotateCommitRequest>,
    ) -> Result<Response<RotateCommitResponse>, Status> {
        let (key, next) = self.rotation_paths()?;
        let pending = NodeKey::load_file(&next)
            .map_err(|_| Status::failed_precondition("no pending next key"))?;
        if pending.pin().to_string() != req.get_ref().next_pin {
            return Err(Status::failed_precondition(
                "the pending key does not match",
            ));
        }
        std::fs::rename(&next, &key)
            .map_err(|e| Status::internal(format!("could not replace the key: {e}")))?;
        if let Some(dir) = key.parent().filter(|p| !p.as_os_str().is_empty()) {
            let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
        }
        tracing::warn!(rpc = "RotateCommit", key = %pending.pin(), "key rotated");
        self.emit(Event::Rotated);
        Ok(Response::new(RotateCommitResponse {}))
    }

    /// P5: a challenge for one gated operation, after checking it would be
    /// allowed at all (so nobody is asked to approve a refusal).
    async fn begin_approval(
        &self,
        req: Request<BeginApprovalRequest>,
    ) -> Result<Response<ApprovalChallenge>, Status> {
        use crate::approve::Op;
        use pb::begin_approval_request::Op as P;
        let id = self.agent_id.clone();
        self.unary(
            "approve-begin",
            req,
            |m| match &m.op {
                Some(P::Delete(d)) => format!("delete {}", d.path),
                Some(P::Overwrite(o)) => format!("overwrite {}", o.path),
                Some(P::Rename(r)) => format!("rename {} -> {}", r.from, r.to),
                None => String::new(),
            },
            move |f, m| {
                let (op, bound) = match m.op {
                    Some(P::Delete(d)) => {
                        let b = f.delete_bound(&d.path, d.recursive)?;
                        let op = Op::Delete {
                            path: d.path,
                            recursive: d.recursive,
                        };
                        (op, b)
                    }
                    Some(P::Overwrite(o)) => {
                        let b = f.overwrite_target(&o.path)?;
                        (Op::Overwrite { path: o.path }, b)
                    }
                    Some(P::Rename(r)) => {
                        let b = f.rename_approval_target(&r.from, &r.to, r.replace)?;
                        let op = Op::Rename {
                            from: r.from,
                            to: r.to,
                            replace: r.replace,
                        };
                        (op, b)
                    }
                    None => return Err(FsError::Invalid("no operation to approve")),
                };
                let c = f
                    .approvals()
                    .begin(&id, op, bound)
                    .map_err(|e| FsError::Approval(e.to_string()))?;
                Ok(ApprovalChallenge {
                    intent: c.intent,
                    nonce: c.nonce.to_vec(),
                    challenge: c.challenge.to_vec(),
                    expires_unix_ms: c.expires_unix_ms,
                    allow: c
                        .allow
                        .into_iter()
                        .map(|(rp_id, credential_id)| pb::AllowedCredential {
                            rp_id,
                            credential_id,
                        })
                        .collect(),
                })
            },
        )
        .await
    }

    /// P5: deletes `path` once a listed approver's passkey approved exactly
    /// this operation.
    async fn delete(
        &self,
        req: Request<DeleteRequest>,
    ) -> Result<Response<DeleteResponse>, Status> {
        self.unary(
            "delete",
            req,
            |m| format!("{} recursive={}", m.path, m.recursive),
            |f, m| {
                let op = crate::approve::Op::Delete {
                    path: m.path.clone(),
                    recursive: m.recursive,
                };
                let who = f
                    .approvals()
                    .verify(&op, &m.nonce, &assertion(m.approval))
                    .map_err(|e| FsError::Approval(e.to_string()))?;
                let n = f.delete(&m.path, m.recursive, &who.bound)?;
                tracing::warn!(target: "agent-op", op = "delete", path = %m.path, approved_by = %who.by, n, "deleted with passkey approval");
                Ok(DeleteResponse { approved_by: who.by })
            },
        )
        .await
    }

    /// P5: records a hub key fbhub announced (see `hubpins`).
    async fn trust_hub_key(
        &self,
        req: Request<TrustHubKeyRequest>,
    ) -> Result<Response<TrustHubKeyResponse>, Status> {
        let (key, _) = self.rotation_paths()?;
        let config_pin = self
            .hub_pin
            .clone()
            .ok_or_else(|| Status::failed_precondition("this agent can't record hub keys"))?;
        let r = req.into_inner();
        let pin = Pin::parse(&r.pin).map_err(|_| Status::invalid_argument("malformed hub pin"))?;
        if self.rotation_keys.is_empty() {
            tracing::warn!(rpc = "TrustHubKey", pin = %pin, "refused: no [hub] rotation_keys");
            return Err(Status::failed_precondition(
                "hub key rotation is not enabled on this agent ([hub] rotation_keys is empty)",
            ));
        }
        let auth = fbagent_core::hubkey::Authorization {
            authorizer: r.authorizer,
            signature: r.signature,
        };
        let by = auth.verify(&pin, &self.rotation_keys).map_err(|e| {
            tracing::warn!(rpc = "TrustHubKey", pin = %pin, error = %e, "refused: not authorized");
            Status::permission_denied(format!("hub key not authorized: {e}"))
        })?;
        let mut hp = crate::hubpins::HubPins::load(&key).map_err(Status::internal)?;
        hp.trust(pin.clone(), r.exclusive, &config_pin)
            .map_err(Status::failed_precondition)?;
        hp.save(&key).map_err(Status::internal)?;
        tracing::warn!(rpc = "TrustHubKey", pin = %pin, exclusive = r.exclusive, authorized_by = %by, "hub key recorded");
        Ok(Response::new(TrustHubKeyResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_stream::StreamExt;

    #[test]
    fn clamps() {
        assert_eq!(clamp_heartbeat(0), MIN_HEARTBEAT);
        assert_eq!(clamp_heartbeat(5_000), Duration::from_secs(5));
        assert_eq!(clamp_heartbeat(u32::MAX), MAX_HEARTBEAT);
    }

    #[tokio::test]
    async fn hello_checks_protocol() {
        let s = AgentService::new("id".into(), "v".into());
        let err = s
            .hello(Request::new(HelloRequest {
                protocol_version: 2,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        let ok = s
            .hello(Request::new(HelloRequest {
                protocol_version: 1,
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(ok.agent_id, "id");
        assert_eq!(ok.agent_version, "v");
        assert_eq!(ok.os, std::env::consts::OS);
        assert!(ok.time_unix_ms > 0);
    }

    #[tokio::test]
    async fn heartbeat_streams_and_stops() {
        let s = AgentService::new("id".into(), "v".into());
        let mut st = s
            .heartbeat(Request::new(HeartbeatRequest { interval_ms: 1 }))
            .await
            .unwrap()
            .into_inner();
        let first = st.next().await.unwrap().unwrap();
        assert_eq!(first.seq, 1);
        assert!(first.tasks >= 1);
        drop(st); // the sender task must notice and exit
    }

    fn token() -> EnrollToken {
        use fbagent_core::enroll;
        use fbagent_core::identity::NodeKey;
        EnrollToken::new(
            enroll::generate_token_id().unwrap(),
            *enroll::generate_secret().unwrap(),
            NodeKey::generate().unwrap().pin(),
            "10.8.0.1:8443".into(),
        )
    }

    #[tokio::test]
    async fn session_mode_refuses_enroll_and_reports_revoke() {
        let (tx, mut rx) = mpsc::channel(4);
        let s = AgentService::new("id".into(), "v".into()).with_events(tx);
        let e = s.enroll(Request::new(EnrollRequest {})).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::FailedPrecondition);
        let e = s
            .enroll_result(Request::new(EnrollResultRequest::default()))
            .await
            .unwrap_err();
        assert_eq!(e.code(), tonic::Code::FailedPrecondition);
        s.revoke(Request::new(RevokeRequest {})).await.unwrap();
        assert_eq!(rx.recv().await, Some(Event::Revoked));
        // Without a listener, Revoke still answers.
        AgentService::new("id".into(), "v".into())
            .revoke(Request::new(RevokeRequest {}))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn enroll_mode_presents_token_once() {
        let t = token();
        let (tx, mut rx) = mpsc::channel(4);
        let s = AgentService::new("id".into(), "v".into())
            .enrolling(t.clone())
            .with_events(tx);
        let early = s
            .enroll_result(Request::new(EnrollResultRequest::default()))
            .await
            .unwrap_err();
        assert_eq!(
            early.code(),
            tonic::Code::FailedPrecondition,
            "result before token"
        );
        let got = s
            .enroll(Request::new(EnrollRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(got.token_id, t.id);
        assert_eq!(got.secret, t.secret().to_vec());
        let again = s.enroll(Request::new(EnrollRequest {})).await.unwrap_err();
        assert_eq!(
            again.code(),
            tonic::Code::FailedPrecondition,
            "token presented twice"
        );
        let e = s.revoke(Request::new(RevokeRequest {})).await.unwrap_err();
        assert_eq!(e.code(), tonic::Code::FailedPrecondition);
        s.enroll_result(Request::new(EnrollResultRequest {
            accepted: true,
            agent_id: "id".into(),
            reason: String::new(),
            rotation_keys: vec!["k".into()],
        }))
        .await
        .unwrap();
        assert_eq!(
            rx.recv().await,
            Some(Event::EnrollResult {
                accepted: true,
                agent_id: "id".into(),
                reason: String::new(),
                rotation_keys: vec!["k".into()],
            })
        );
    }

    /// B5: a hub key is recorded only with an authorization by a listed
    /// rotation key, for exactly that key.
    #[tokio::test]
    async fn hub_keys_need_an_authorization() {
        use fbagent_core::hubkey::Authorization;
        use fbagent_core::identity::NodeKey;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("agent.key");
        let (rot, other) = (NodeKey::generate().unwrap(), NodeKey::generate().unwrap());
        let (config, next, evil) = (
            NodeKey::generate().unwrap().pin(),
            NodeKey::generate().unwrap().pin(),
            NodeKey::generate().unwrap().pin(),
        );
        let svc = |keys: Vec<Pin>| {
            AgentService::new("id".into(), "v".into())
                .with_key_path(key.clone())
                .with_hub_pin(config.clone())
                .with_rotation_keys(keys)
        };
        let req = |pin: &Pin, a: Authorization, exclusive| {
            Request::new(TrustHubKeyRequest {
                pin: pin.to_string(),
                exclusive,
                authorizer: a.authorizer,
                signature: a.signature,
            })
        };
        let code = |r: Result<Response<TrustHubKeyResponse>, Status>| r.unwrap_err().code();
        let good = Authorization::sign(&rot, &next);

        assert_eq!(
            code(
                svc(vec![])
                    .trust_hub_key(req(&next, good.clone(), true))
                    .await
            ),
            tonic::Code::FailedPrecondition,
            "no rotation keys: rotation disabled"
        );
        let s = svc(vec![rot.pin()]);
        for (pin, a, why) in [
            (&evil, Authorization::default(), "unsigned"),
            (&evil, good.clone(), "authorization of another key"),
            (&evil, Authorization::sign(&other, &evil), "unlisted signer"),
        ] {
            assert_eq!(
                code(s.trust_hub_key(req(pin, a, true)).await),
                tonic::Code::PermissionDenied,
                "{why}"
            );
        }
        let pins = crate::hubpins::HubPins::load(&key).unwrap();
        assert_eq!(
            pins.effective(&config),
            vec![config.clone()],
            "nothing recorded"
        );
        s.trust_hub_key(req(&next, good, true)).await.unwrap();
        let pins = crate::hubpins::HubPins::load(&key).unwrap();
        assert_eq!(pins.effective(&config), vec![next]);
    }
}
