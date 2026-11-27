//! The Agent gRPC service. P0: `Hello` and `Heartbeat`. P1: `Enroll` and
//! `EnrollResult` (only on an enrollment connection) and `Revoke`. File
//! operations arrive in P2 (read-only) and P3 (write, no delete in v1).
//!
//! Every RPC here is called by the hub; the agent only answers. Outcomes
//! the connection loop must act on (revoked, enrollment result) leave the
//! service as [`Event`]s.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fbagent_core::enroll::EnrollToken;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

/// Generated protocol types (server side only; see build.rs).
pub mod pb {
    tonic::include_proto!("fbagent.v1");
}

use pb::agent_server::Agent;
use pb::{
    EnrollRequest, EnrollResponse, EnrollResultRequest, EnrollResultResponse, HeartbeatEvent,
    HeartbeatRequest, HelloRequest, HelloResponse, RevokeRequest, RevokeResponse,
};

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
    /// The hub's answer to an enrollment.
    EnrollResult {
        accepted: bool,
        agent_id: String,
        reason: String,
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
}

impl AgentService {
    /// A session service with no event listener.
    pub fn new(agent_id: String, version: String) -> Self {
        Self {
            agent_id,
            version,
            mode: Mode::Session,
            events: None,
        }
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
        }))
        .await
        .unwrap();
        assert_eq!(
            rx.recv().await,
            Some(Event::EnrollResult {
                accepted: true,
                agent_id: "id".into(),
                reason: String::new()
            })
        );
    }
}
