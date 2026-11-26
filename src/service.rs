//! The Agent gRPC service. P0: `Hello` and `Heartbeat` only. File
//! operations arrive in P2 (read-only) and P3 (write, no delete in v1).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

/// Generated protocol types (server side only; see build.rs).
pub mod pb {
    tonic::include_proto!("fbagent.v1");
}

use pb::agent_server::Agent;
use pb::{HeartbeatEvent, HeartbeatRequest, HelloRequest, HelloResponse};

/// Major protocol version carried in Hello.
pub const PROTOCOL_VERSION: u32 = 1;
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

/// Implements the Agent service.
#[derive(Debug, Clone)]
pub struct AgentService {
    agent_id: String,
    version: String,
}

impl AgentService {
    pub fn new(agent_id: String, version: String) -> Self {
        Self { agent_id, version }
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
}
