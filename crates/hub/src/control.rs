//! The local control API (`fbhub.v1.Hub`) that filebrowser calls. It is
//! served only on a Unix socket, never on a network. Three layers guard it:
//!
//!   1. **Kernel peer credentials.** Every connection's uid (`SO_PEERCRED` /
//!      `getpeereid`) must be in `allow_uids`, or the connection is dropped
//!      before a single HTTP/2 byte. This is the actual authorization.
//!   2. **Directory.** The socket's parent directory must exist, must not be
//!      accessible by "other", and must not be writable by group, so no
//!      unprivileged user can reach the socket or swap it for their own.
//!   3. **Socket mode 0660.** filebrowser may run under a different uid that
//!      shares the directory's group.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fbagent_core::limits::{MAX_CONCURRENT_STREAMS, MAX_HEADER_BYTES, MAX_MSG_BYTES};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;
use tonic::codegen::http::Uri;
use tonic::{Request, Response, Status};

use fbagent_core::identity::Pin;

use crate::files::{self, Caller};
use crate::h2::{self, H2Channel};
use crate::hub::{Hub, HubError};
use crate::pb::hub as fbhub_pb;
use crate::pb::hub::hub_client::HubClient;
use crate::pb::hub::hub_server::{Hub as HubApi, HubServer};
use crate::pb::hub::{
    AgentInfo, AgentState as PbState, ApproveRequest, ApproveResponse, CancelTokenRequest,
    CancelTokenResponse, ChmodFileRequest, DirChunk, DisconnectRequest, DisconnectResponse,
    Enrollment, FileInfo, FileRequest, IssueTokenRequest, IssueTokenResponse, ListAgentsRequest,
    ListAgentsResponse, ListEnrollmentsRequest, ListEnrollmentsResponse, OpenChunk,
    OpenFileRequest, PutFileMsg, RealPathResponse, RenameFileRequest, RevokeRequest,
    RevokeResponse, RotateKeyRequest, RotateKeyResponse, StatusRequest, StatusResponse, TokenInfo,
};
use crate::registry::{AgentRecord, AgentState, MAX_TOKEN_TTL, RegistryError};
use tokio_stream::wrappers::ReceiverStream;

/// How long RotateKey waits for the agent to reconnect with its new key.
pub const ROTATE_WAIT: Duration = Duration::from_secs(10);

/// Where and to whom the control API is served.
#[derive(Debug, Clone)]
pub struct ControlConfig {
    pub socket: PathBuf,
    /// Uids allowed to connect (filebrowser's): status, listings, file ops.
    pub allow_uids: Vec<u32>,
    /// B3: uids that may also change the fleet (issue a token, approve,
    /// revoke, rotate an agent's or fbhub's key). Default `[0]`: root via
    /// the `fbhub` CLI. filebrowser's uid belongs here only if its UI
    /// should do those, accepting that a compromised filebrowser could.
    pub admin_uids: Vec<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("control.allow_uids must list at least one uid")]
    NoUids,
    #[error(
        "{0}: the socket directory must exist, be closed to other users and not group-writable (e.g. chmod 750)"
    )]
    DirPerms(String),
    #[error("{0} exists and is not a socket; refusing to replace it")]
    NotSocket(String),
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    #[error("http/2: {0}")]
    Http(#[from] hyper::Error),
}

/// A bound control socket; serve it with [`ControlListener::serve`].
#[derive(Debug)]
pub struct ControlListener {
    ln: UnixListener,
    cfg: ControlConfig,
}

/// Binds the control socket after checking `cfg`. Done before the hub
/// accepts agents, so a misconfiguration stops startup.
pub fn bind(cfg: ControlConfig) -> Result<ControlListener, ControlError> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    if cfg.allow_uids.is_empty() {
        return Err(ControlError::NoUids);
    }
    let shown = cfg.socket.display().to_string();
    let io = |e| ControlError::Io(shown.clone(), e);
    let parent = cfg
        .socket
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir_ok =
        std::fs::metadata(parent).is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o027 == 0);
    if !dir_ok {
        return Err(ControlError::DirPerms(parent.display().to_string()));
    }
    match std::fs::symlink_metadata(&cfg.socket) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(&cfg.socket).map_err(io)?,
        Ok(_) => return Err(ControlError::NotSocket(shown)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io(e)),
    }
    let ln = UnixListener::bind(&cfg.socket).map_err(io)?;
    std::fs::set_permissions(&cfg.socket, std::fs::Permissions::from_mode(0o660)).map_err(io)?;
    Ok(ControlListener { ln, cfg })
}

impl ControlListener {
    /// Serves the control API until `cancel`, then removes the socket.
    pub async fn serve(self, hub: Arc<Hub>, cancel: CancellationToken) {
        let files = files::Files::new(hub.clone());
        loop {
            let stream = tokio::select! {
                () = cancel.cancelled() => break,
                r = self.ln.accept() => match r {
                    Ok((s, _)) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "control accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                },
            };
            let uid = match stream.peer_cred() {
                Ok(c)
                    if self.cfg.allow_uids.contains(&c.uid())
                        || self.cfg.admin_uids.contains(&c.uid()) =>
                {
                    c.uid()
                }
                Ok(c) => {
                    tracing::warn!(uid = c.uid(), "control connection refused: uid not allowed");
                    continue;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "control connection refused: no peer credentials");
                    continue;
                }
            };
            let svc = HubServer::new(ControlService {
                files: files.clone(),
                hub: hub.clone(),
                uid,
                admin: self.cfg.admin_uids.contains(&uid),
            })
            .max_decoding_message_size(MAX_MSG_BYTES)
            .max_encoding_message_size(MAX_MSG_BYTES);
            let cancel = cancel.clone();
            tokio::spawn(async move {
                let mut http2 = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                http2
                    .timer(TokioTimer::new())
                    .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
                    .max_header_list_size(MAX_HEADER_BYTES);
                let conn =
                    http2.serve_connection(TokioIo::new(stream), TowerToHyperService::new(svc));
                tokio::select! {
                    () = cancel.cancelled() => {}
                    r = conn => if let Err(e) = r {
                        tracing::debug!(error = %e, "control connection ended");
                    },
                }
            });
        }
        let _ = std::fs::remove_file(&self.cfg.socket);
    }
}

/// Connects a control client (used by the `fbhub` CLI and tests;
/// filebrowser uses its own client generated from `proto/hub/v1`).
pub async fn connect(socket: &Path) -> Result<HubClient<H2Channel>, ControlError> {
    let s = UnixStream::connect(socket)
        .await
        .map_err(|e| ControlError::Io(socket.display().to_string(), e))?;
    let (chan, conn) = h2::handshake(s).await?;
    tokio::spawn(conn); // ends when the last client clone is dropped
    Ok(HubClient::with_origin(
        chan,
        Uri::from_static("http://fbhub"),
    ))
}

struct ControlService {
    hub: Arc<Hub>,
    files: files::Files,
    /// The peer's uid (kernel-checked).
    uid: u32,
    /// B3: whether it is in `admin_uids`.
    admin: bool,
}

impl ControlService {
    /// B3: refuses a fleet-changing RPC to a non-admin peer; logs every
    /// attempt with the peer uid and filebrowser's caller metadata.
    fn admin<T>(&self, rpc: &'static str, req: &Request<T>) -> Result<(), Status> {
        let c = Caller::of(req);
        if self.admin {
            tracing::warn!(target: "hub-admin", uid = self.uid, rpc, user = %c.user, req = %c.req, "admin request");
            return Ok(());
        }
        tracing::warn!(target: "hub-admin", uid = self.uid, rpc, user = %c.user, req = %c.req, "refused: not an admin uid");
        Err(Status::permission_denied(format!(
            "{rpc} needs an fbhub admin: run it with the fbhub CLI as root \
             (or list this uid in control.admin_uids)"
        )))
    }
}

/// Maps hub errors to gRPC codes filebrowser can act on.
fn status(e: HubError) -> Status {
    match &e {
        HubError::Registry(r) => match r {
            RegistryError::Name | RegistryError::Host | RegistryError::Ttl => {
                Status::invalid_argument(e.to_string())
            }
            RegistryError::NameTaken(_) => Status::already_exists(e.to_string()),
            RegistryError::TooManyTokens | RegistryError::TooManyAgents => {
                Status::resource_exhausted(e.to_string())
            }
            RegistryError::UnknownAgent(_) => Status::not_found(e.to_string()),
            RegistryError::NotPending(..)
            | RegistryError::AlreadyRevoked(_)
            | RegistryError::NotActive(..)
            | RegistryError::WrongPin(_)
            | RegistryError::Conflict(_) => Status::failed_precondition(e.to_string()),
            RegistryError::KeyInUse => Status::already_exists(e.to_string()),
            _ => {
                tracing::error!(error = %e, "registry failure");
                Status::internal("registry failure; see the fbhub log")
            }
        },
        HubError::NotServing | HubError::Offline(_) => Status::unavailable(e.to_string()),
        HubError::Rotation(_) => Status::failed_precondition(e.to_string()),
        _ => Status::internal(e.to_string()),
    }
}

fn pb_state(s: AgentState) -> i32 {
    match s {
        AgentState::Pending => PbState::Pending,
        AgentState::Active => PbState::Active,
        AgentState::Revoked => PbState::Revoked,
    }
    .into()
}

impl ControlService {
    fn enrollment(&self, a: AgentRecord) -> Enrollment {
        // B3: a pending agent's pin is what an admin compares to approve
        // it; only admins see it (an approval needs the paste otherwise).
        let pin = if a.state == AgentState::Pending && !self.admin {
            String::new()
        } else {
            a.pin
        };
        Enrollment {
            connected: self.hub.session(&a.agent_id).is_some(),
            agent_id: a.agent_id,
            pin,
            name: a.name,
            state: pb_state(a.state),
            expected_host: a.expected_host,
            reported_host: a.reported_host,
            enrolled_from: a.enrolled_from,
            created_unix_ms: a.created_unix_ms,
            approved_unix_ms: a.approved_unix_ms,
            revoked_unix_ms: a.revoked_unix_ms,
            rotated_unix_ms: a.rotated_unix_ms,
            rotation_pending: a.next_pin.is_some(),
        }
    }
}

impl ControlService {
    fn unacked(&self) -> Vec<String> {
        self.hub
            .registry()
            .hub_rotation_unacked()
            .into_iter()
            .map(|a| a.name)
            .collect()
    }
}

#[tonic::async_trait]
impl HubApi for ControlService {
    async fn status(&self, _: Request<StatusRequest>) -> Result<Response<StatusResponse>, Status> {
        Ok(Response::new(StatusResponse {
            hub_pin: self.hub.pin().to_string(),
            version: crate::VERSION.to_string(),
            sessions: u32::try_from(self.hub.sessions().len()).unwrap_or(u32::MAX),
            next_hub_pin: self.hub.registry().hub_keys().next_pin.unwrap_or_default(),
            unacked_agents: self.unacked(),
        }))
    }

    async fn list_agents(
        &self,
        _: Request<ListAgentsRequest>,
    ) -> Result<Response<ListAgentsResponse>, Status> {
        let agents = self
            .hub
            .sessions()
            .iter()
            .map(|s| AgentInfo {
                agent_id: s.agent_id.clone(),
                pin: s.pin.to_string(),
                remote_addr: s.remote.to_string(),
                agent_version: s.hello.agent_version.clone(),
                os: s.hello.os.clone(),
                arch: s.hello.arch.clone(),
                hostname: s.hello.hostname.clone(),
                connected_unix_ms: s.connected_unix_ms,
                last_heartbeat_unix_ms: s.last_heartbeat_unix_ms(),
                policy: files::policy(s.hello.policy.as_ref()),
            })
            .collect();
        Ok(Response::new(ListAgentsResponse { agents }))
    }

    async fn disconnect(
        &self,
        req: Request<DisconnectRequest>,
    ) -> Result<Response<DisconnectResponse>, Status> {
        let id = &req.get_ref().agent_id;
        let was_connected = self.hub.disconnect(id);
        tracing::info!(agent = %id, was_connected, "disconnect requested over control API");
        Ok(Response::new(DisconnectResponse { was_connected }))
    }

    async fn issue_token(
        &self,
        req: Request<IssueTokenRequest>,
    ) -> Result<Response<IssueTokenResponse>, Status> {
        self.admin("IssueToken", &req)?;
        let r = req.into_inner();
        let ttl = match r.ttl_secs {
            0 => MAX_TOKEN_TTL,
            s => Duration::from_secs(u64::from(s)),
        };
        let (token, expires_unix_ms) = self
            .hub
            .issue_token(&r.name, &r.expected_host, ttl)
            .map_err(status)?;
        Ok(Response::new(IssueTokenResponse {
            token_id: token.id.clone(),
            enrollment: token.to_string(),
            expires_unix_ms,
        }))
    }

    async fn cancel_token(
        &self,
        req: Request<CancelTokenRequest>,
    ) -> Result<Response<CancelTokenResponse>, Status> {
        let id = &req.get_ref().token_id;
        let was_outstanding = self
            .hub
            .registry()
            .cancel(id)
            .map_err(|e| status(e.into()))?;
        tracing::warn!(token = %id, was_outstanding, "enrollment token cancelled");
        Ok(Response::new(CancelTokenResponse { was_outstanding }))
    }

    async fn list_enrollments(
        &self,
        _: Request<ListEnrollmentsRequest>,
    ) -> Result<Response<ListEnrollmentsResponse>, Status> {
        let reg = self.hub.registry();
        let agents = reg
            .agents()
            .into_iter()
            .map(|a| self.enrollment(a))
            .collect();
        let tokens = reg
            .tokens()
            .into_iter()
            .map(|t| TokenInfo {
                token_id: t.id,
                name: t.name,
                expected_host: t.expected_host,
                issued_unix_ms: t.issued_unix_ms,
                expires_unix_ms: t.expires_unix_ms,
            })
            .collect();
        Ok(Response::new(ListEnrollmentsResponse { agents, tokens }))
    }

    async fn approve(
        &self,
        req: Request<ApproveRequest>,
    ) -> Result<Response<ApproveResponse>, Status> {
        self.admin("Approve", &req)?;
        let r = req.into_inner();
        let pin = Pin::parse(r.pin.trim())
            .map_err(|_| Status::invalid_argument("pin must be a sha256:… fingerprint"))?;
        let rec = self.hub.approve(&r.agent_id, &pin).map_err(status)?;
        Ok(Response::new(ApproveResponse {
            agent: Some(self.enrollment(rec)),
        }))
    }

    async fn revoke(
        &self,
        req: Request<RevokeRequest>,
    ) -> Result<Response<RevokeResponse>, Status> {
        self.admin("Revoke", &req)?;
        let (rec, was_connected) = self
            .hub
            .revoke(&req.get_ref().agent_id)
            .await
            .map_err(status)?;
        Ok(Response::new(RevokeResponse {
            agent: Some(self.enrollment(rec)),
            was_connected,
        }))
    }

    async fn stat(&self, req: Request<FileRequest>) -> Result<Response<FileInfo>, Status> {
        let c = Caller::of(&req);
        self.files
            .stat(&c, req.into_inner())
            .await
            .map(Response::new)
    }

    async fn lstat(&self, req: Request<FileRequest>) -> Result<Response<FileInfo>, Status> {
        let c = Caller::of(&req);
        self.files
            .lstat(&c, req.into_inner())
            .await
            .map(Response::new)
    }

    async fn real_path(
        &self,
        req: Request<FileRequest>,
    ) -> Result<Response<RealPathResponse>, Status> {
        let c = Caller::of(&req);
        self.files
            .real_path(&c, req.into_inner())
            .await
            .map(Response::new)
    }

    type ReadDirStream = ReceiverStream<Result<DirChunk, Status>>;

    async fn read_dir(
        &self,
        req: Request<FileRequest>,
    ) -> Result<Response<Self::ReadDirStream>, Status> {
        let c = Caller::of(&req);
        self.files
            .read_dir(c, req.into_inner())
            .await
            .map(Response::new)
    }

    type OpenStream = ReceiverStream<Result<OpenChunk, Status>>;

    async fn open(
        &self,
        req: Request<OpenFileRequest>,
    ) -> Result<Response<Self::OpenStream>, Status> {
        let c = Caller::of(&req);
        self.files
            .open(c, req.into_inner())
            .await
            .map(Response::new)
    }

    async fn rotate_key(
        &self,
        req: Request<RotateKeyRequest>,
    ) -> Result<Response<RotateKeyResponse>, Status> {
        self.admin("RotateKey", &req)?;
        let id = req.into_inner().agent_id;
        let (pin, completed) = self.hub.rotate(&id, ROTATE_WAIT).await.map_err(status)?;
        tracing::warn!(agent = %id, new_agent = %pin.agent_id(), completed, "key rotation requested over control API");
        Ok(Response::new(RotateKeyResponse {
            new_agent_id: pin.agent_id(),
            new_pin: pin.to_string(),
            completed,
        }))
    }

    async fn begin_hub_rotation(
        &self,
        req: Request<fbhub_pb::BeginHubRotationRequest>,
    ) -> Result<Response<fbhub_pb::HubRotationResponse>, Status> {
        self.admin("BeginHubRotation", &req)?;
        let r = req.into_inner();
        let auth = (!r.signature.is_empty()).then_some(fbagent_core::hubkey::Authorization {
            authorizer: r.authorizer,
            signature: r.signature,
        });
        let (next, authorized) = self.hub.begin_hub_rotation(auth).await.map_err(status)?;
        Ok(Response::new(fbhub_pb::HubRotationResponse {
            hub_pin: self.hub.pin().to_string(),
            next_hub_pin: next.to_string(),
            unacked_agents: self.unacked(),
            statement: fbagent_core::hubkey::statement(&next),
            authorized,
        }))
    }

    async fn finish_hub_rotation(
        &self,
        req: Request<fbhub_pb::FinishHubRotationRequest>,
    ) -> Result<Response<fbhub_pb::HubRotationResponse>, Status> {
        self.admin("FinishHubRotation", &req)?;
        let force = req.into_inner().force;
        let (pin, behind) = self.hub.finish_hub_rotation(force).await.map_err(status)?;
        Ok(Response::new(fbhub_pb::HubRotationResponse {
            hub_pin: pin.to_string(),
            next_hub_pin: String::new(),
            unacked_agents: behind,
            statement: String::new(),
            authorized: true,
        }))
    }

    async fn begin_approval(
        &self,
        req: Request<fbhub_pb::BeginApprovalFileRequest>,
    ) -> Result<Response<fbhub_pb::ApprovalChallenge>, Status> {
        let c = Caller::of(&req);
        self.files
            .begin_approval(&c, req.into_inner())
            .await
            .map(Response::new)
    }

    async fn delete(
        &self,
        req: Request<fbhub_pb::DeleteFileRequest>,
    ) -> Result<Response<fbhub_pb::DeleteFileResponse>, Status> {
        let c = Caller::of(&req);
        self.files
            .delete(&c, req.into_inner())
            .await
            .map(Response::new)
    }

    async fn put(
        &self,
        req: Request<tonic::Streaming<PutFileMsg>>,
    ) -> Result<Response<FileInfo>, Status> {
        let c = Caller::of(&req);
        self.files.put(c, req.into_inner()).await.map(Response::new)
    }

    async fn create_excl(&self, req: Request<FileRequest>) -> Result<Response<FileInfo>, Status> {
        let c = Caller::of(&req);
        self.files
            .create_excl(&c, req.into_inner())
            .await
            .map(Response::new)
    }

    async fn mkdir_all(&self, req: Request<FileRequest>) -> Result<Response<FileInfo>, Status> {
        let c = Caller::of(&req);
        self.files
            .mkdir_all(&c, req.into_inner())
            .await
            .map(Response::new)
    }

    async fn rename(&self, req: Request<RenameFileRequest>) -> Result<Response<FileInfo>, Status> {
        let c = Caller::of(&req);
        self.files
            .rename(&c, req.into_inner())
            .await
            .map(Response::new)
    }

    async fn chmod(&self, req: Request<ChmodFileRequest>) -> Result<Response<FileInfo>, Status> {
        let c = Caller::of(&req);
        self.files
            .chmod(&c, req.into_inner())
            .await
            .map(Response::new)
    }
}
