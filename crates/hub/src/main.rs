//! fbhub CLI.
//!
//! ```text
//! fbhub keygen      [--key /var/lib/fbhub/hub.key]
//! fbhub fingerprint [--key /var/lib/fbhub/hub.key]
//! fbhub run         [--config /etc/fbhub/hub.toml]
//!
//! # control API clients (all take [--socket /run/fbhub/control.sock])
//! fbhub status
//! fbhub agents                          live sessions
//! fbhub disconnect   AGENT_ID
//! fbhub token        NAME [--host EXPECTED_HOSTNAME] [--ttl SECS]
//! fbhub cancel-token TOKEN_ID
//! fbhub enrollments                     every agent (any state) + outstanding tokens
//! fbhub approve      AGENT_ID FINGERPRINT
//! fbhub revoke       AGENT_ID
//! fbhub version
//! ```

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use fbagent_core::identity::{NodeKey, Pin};
use fbhub::config::Config;
use fbhub::hub::{Hub, HubConfig};
use fbhub::pb::hub::{
    AgentState, ApproveRequest, CancelTokenRequest, DisconnectRequest, Enrollment,
    IssueTokenRequest, ListAgentsRequest, ListEnrollmentsRequest, RevokeRequest, StatusRequest,
};
use fbhub::registry::Registry;
use fbhub::{VERSION, control};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const DEFAULT_KEY: &str = "/var/lib/fbhub/hub.key";
const DEFAULT_CONFIG: &str = "/etc/fbhub/hub.toml";
const DEFAULT_SOCKET: &str = "/run/fbhub/control.sock";
const USAGE: &str = "usage: fbhub <keygen|fingerprint|rotation-keygen|run|status|agents|disconnect ID|\
                     token NAME|cancel-token ID|enrollments|approve ID FINGERPRINT|revoke ID|\
                     ls ID PATH|mkdir ID PATH|rotate ID|rotate-hub begin|finish|force-finish|version> \
                     [--key PATH | --config PATH | --socket PATH | --host NAME | --ttl SECS | \
                     --rotation-key PATH]";

type Res = Result<(), Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args, &mut std::io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fbhub: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `n` positionals, then `--flag value` pairs drawn from `allowed`, each
/// at most once.
struct Args {
    pos: Vec<String>,
    flags: HashMap<String, String>,
}

impl Args {
    fn parse(rest: &[String], n: usize, allowed: &[&str]) -> Result<Self, String> {
        let bad = || format!("bad arguments\n{USAGE}");
        if rest.len() < n {
            return Err(bad());
        }
        let (pos, mut tail) = rest.split_at(n);
        let mut flags = HashMap::new();
        while let [name, value, more @ ..] = tail {
            if !allowed.contains(&name.as_str())
                || flags.insert(name.clone(), value.clone()).is_some()
            {
                return Err(bad());
            }
            tail = more;
        }
        if !tail.is_empty() {
            return Err(bad());
        }
        Ok(Self {
            pos: pos.to_vec(),
            flags,
        })
    }

    fn path(&self, name: &str, default: &str) -> PathBuf {
        PathBuf::from(self.flags.get(name).map_or(default, String::as_str))
    }

    fn socket(&self) -> PathBuf {
        self.path("--socket", DEFAULT_SOCKET)
    }
}

/// A control-API command and its arguments.
enum Ctl {
    Status,
    Agents,
    Disconnect(String),
    Token {
        name: String,
        host: String,
        ttl: u32,
    },
    CancelToken(String),
    Enrollments,
    Approve(String, String),
    Revoke(String),
    /// List an agent directory (operators, smoke tests).
    Ls(String, String),
    /// Create a directory on an agent's rw root.
    Mkdir(String, String),
    /// Rotate an agent's key (P4).
    Rotate(String),
    /// Begin (`None`, authorized with the rotation key at the path, B5) or
    /// finish (`Some(force)`) rotating fbhub's key (P5).
    RotateHub(Option<bool>, Option<PathBuf>),
}

fn dispatch(args: &[String], out: &mut dyn Write) -> Res {
    let (cmd, rest) = args.split_first().ok_or(USAGE)?;
    let sock = &["--socket"];
    let (ctl, a) = match cmd.as_str() {
        "keygen" => {
            let path = Args::parse(rest, 0, &["--key"])?.path("--key", DEFAULT_KEY);
            let key = NodeKey::generate()?;
            key.write_file(&path)?;
            return print_identity(out, &key.pin());
        }
        "fingerprint" => {
            let path = Args::parse(rest, 0, &["--key"])?.path("--key", DEFAULT_KEY);
            return print_identity(out, &NodeKey::load_file(&path)?.pin());
        }
        "rotation-keygen" => {
            let a = Args::parse(rest, 0, &["--key"])?;
            let path = a
                .flags
                .get("--key")
                .map(PathBuf::from)
                .ok_or("rotation-keygen needs --key PATH (offline media, not the hub host)")?;
            let key = NodeKey::generate()?;
            key.write_file(&path)?;
            writeln!(
                out,
                "rotation key: {}\n\
                 List it in hub.toml (rotation_keys = [\"{0}\"]) so new agents get it at\n\
                 enrollment; existing agents need it in agent.toml [hub] rotation_keys.\n\
                 Keep {} offline: whoever holds it can authorize a new hub key.",
                key.pin(),
                path.display()
            )?;
            return Ok(());
        }
        "run" => return run(&Args::parse(rest, 0, &["--config"])?.path("--config", DEFAULT_CONFIG)),
        "version" => {
            writeln!(out, "{VERSION}")?;
            return Ok(());
        }
        "status" => (Ctl::Status, Args::parse(rest, 0, sock)?),
        "agents" => (Ctl::Agents, Args::parse(rest, 0, sock)?),
        "enrollments" => (Ctl::Enrollments, Args::parse(rest, 0, sock)?),
        "rotate" => {
            let a = Args::parse(rest, 1, sock)?;
            (Ctl::Rotate(a.pos[0].clone()), a)
        }
        "rotate-hub" => {
            let a = Args::parse(rest, 1, &["--socket", "--rotation-key"])?;
            let step = match a.pos[0].as_str() {
                "begin" => None,
                "finish" => Some(false),
                "force-finish" => Some(true),
                o => {
                    return Err(format!(
                        "rotate-hub {o:?}: expected begin, finish or force-finish"
                    )
                    .into());
                }
            };
            let rk = a.flags.get("--rotation-key").map(PathBuf::from);
            (Ctl::RotateHub(step, rk), a)
        }
        "disconnect" | "cancel-token" | "revoke" => {
            let a = Args::parse(rest, 1, sock)?;
            let id = a.pos[0].clone();
            let c = match cmd.as_str() {
                "disconnect" => Ctl::Disconnect(id),
                "revoke" => Ctl::Revoke(id),
                _ => Ctl::CancelToken(id),
            };
            (c, a)
        }
        "ls" | "mkdir" => {
            let a = Args::parse(rest, 2, sock)?;
            let (id, p) = (a.pos[0].clone(), a.pos[1].clone());
            let c = if cmd == "ls" {
                Ctl::Ls(id, p)
            } else {
                Ctl::Mkdir(id, p)
            };
            (c, a)
        }
        "approve" => {
            let a = Args::parse(rest, 2, sock)?;
            (Ctl::Approve(a.pos[0].clone(), a.pos[1].clone()), a)
        }
        "token" => {
            let a = Args::parse(rest, 1, &["--socket", "--host", "--ttl"])?;
            let ttl = match a.flags.get("--ttl") {
                None => 0,
                Some(s) => s
                    .parse()
                    .map_err(|_| format!("--ttl {s:?} is not a number"))?,
            };
            let c = Ctl::Token {
                name: a.pos[0].clone(),
                host: a.flags.get("--host").cloned().unwrap_or_default(),
                ttl,
            };
            (c, a)
        }
        _ => return Err(format!("unknown command {cmd:?}\n{USAGE}").into()),
    };
    client(ctl, &a.socket(), out)
}

fn print_identity(out: &mut dyn Write, pin: &Pin) -> Res {
    writeln!(out, "hub pin: {pin}")?;
    Ok(())
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

fn state_name(s: i32) -> &'static str {
    match AgentState::try_from(s) {
        Ok(AgentState::Pending) => "pending",
        Ok(AgentState::Active) => "active",
        Ok(AgentState::Revoked) => "revoked",
        _ => "unknown",
    }
}

fn print_enrollment(out: &mut dyn Write, a: &Enrollment) -> std::io::Result<()> {
    writeln!(
        out,
        "{}  {:<8} {:<20} {}  host={} from={}{}",
        a.agent_id,
        state_name(a.state),
        a.name,
        a.pin,
        a.reported_host,
        a.enrolled_from,
        if a.connected { "  [connected]" } else { "" }
    )
}

type Client = fbhub::pb::hub::hub_client::HubClient<fbhub::h2::H2Channel>;

async fn rotate_hub(
    c: &mut Client,
    step: Option<bool>,
    rotation_key: Option<&Path>,
    out: &mut dyn Write,
) -> Res {
    use fbhub::pb::hub::{BeginHubRotationRequest, FinishHubRotationRequest};
    let Some(force) = step else {
        let mut r = c
            .begin_hub_rotation(BeginHubRotationRequest::default())
            .await?
            .into_inner();
        if let (false, Some(path)) = (r.authorized, rotation_key) {
            let rk = NodeKey::load_file(path)?;
            let next = Pin::parse(&r.next_hub_pin)?;
            let a = fbagent_core::hubkey::Authorization::sign(&rk, &next);
            r = c
                .begin_hub_rotation(BeginHubRotationRequest {
                    authorizer: a.authorizer,
                    signature: a.signature,
                })
                .await?
                .into_inner();
        }
        writeln!(
            out,
            "hub pin:      {}\nnext hub pin: {}",
            r.hub_pin, r.next_hub_pin
        )?;
        if !r.authorized {
            writeln!(
                out,
                "NOT authorized yet, so not announced. Run again with --rotation-key PATH\n\
                 (the offline key listed in rotation_keys); it signs:\n{}",
                r.statement
            )?;
            return Ok(());
        }
        if r.unacked_agents.is_empty() {
            writeln!(
                out,
                "every active agent has the next key: run `fbhub rotate-hub finish`"
            )?;
        } else {
            writeln!(
                out,
                "waiting for: {} (they record it when they connect)",
                r.unacked_agents.join(", ")
            )?;
        }
        writeln!(
            out,
            "update `hub.pin` in agent.toml for new enrollments after the finish"
        )?;
        return Ok(());
    };
    let r = c
        .finish_hub_rotation(FinishHubRotationRequest { force })
        .await?
        .into_inner();
    writeln!(out, "hub pin: {} (old key retired)", r.hub_pin)?;
    if !r.unacked_agents.is_empty() {
        writeln!(
            out,
            "left behind (must re-enroll): {}",
            r.unacked_agents.join(", ")
        )?;
    }
    Ok(())
}

fn client(ctl: Ctl, socket: &Path, out: &mut dyn Write) -> Res {
    runtime()?.block_on(async {
        let mut c = control::connect(socket).await?;
        match ctl {
            Ctl::Status | Ctl::Agents | Ctl::Disconnect(_) => sessions(&mut c, ctl, out).await,
            Ctl::Ls(id, p) => list_dir(&mut c, id, p, out).await,
            Ctl::Rotate(id) => {
                let r = c
                    .rotate_key(fbhub::pb::hub::RotateKeyRequest { agent_id: id })
                    .await?
                    .into_inner();
                let state = if r.completed {
                    "the agent reconnected with its new key"
                } else {
                    "pending: completes when the agent reconnects"
                };
                writeln!(
                    out,
                    "new agent id: {}\nfingerprint:  {}\n{state}",
                    r.new_agent_id, r.new_pin
                )?;
                Ok(())
            }
            Ctl::RotateHub(step, rk) => rotate_hub(&mut c, step, rk.as_deref(), out).await,
            Ctl::Mkdir(id, p) => {
                let i = c
                    .mkdir_all(fbhub::pb::hub::FileRequest {
                        agent_id: id,
                        path: p.clone(),
                    })
                    .await?
                    .into_inner();
                writeln!(out, "created {p} ({:o})", i.mode)?;
                Ok(())
            }
            _ => enrollment(&mut c, ctl, out).await,
        }
    })
}

/// `ls`: one line per entry: kind, size, name.
async fn list_dir(c: &mut Client, agent_id: String, path: String, out: &mut dyn Write) -> Res {
    use fbhub::pb::hub::FileKind;
    let req = fbhub::pb::hub::FileRequest { agent_id, path };
    let mut st = c.read_dir(req).await?.into_inner();
    while let Some(m) = st.message().await? {
        for e in m.entries {
            let k = match FileKind::try_from(e.kind) {
                Ok(FileKind::Dir) => 'd',
                Ok(FileKind::Symlink) => 'l',
                Ok(FileKind::File) => '-',
                _ => '?',
            };
            writeln!(out, "{k} {:>12} {}", e.size, e.name)?;
        }
        if m.truncated {
            writeln!(out, "(truncated)")?;
        }
        if m.skipped > 0 {
            writeln!(out, "({} entries skipped)", m.skipped)?;
        }
    }
    Ok(())
}

/// Live-session commands.
async fn sessions(c: &mut Client, ctl: Ctl, out: &mut dyn Write) -> Res {
    match ctl {
        Ctl::Status => {
            let s = c.status(StatusRequest {}).await?.into_inner();
            writeln!(
                out,
                "hub pin:  {}\nversion:  {}\nsessions: {}",
                s.hub_pin, s.version, s.sessions
            )?;
            if !s.next_hub_pin.is_empty() {
                writeln!(
                    out,
                    "rotating: next hub pin {}\nwaiting for: {}",
                    s.next_hub_pin,
                    if s.unacked_agents.is_empty() {
                        "nobody (ready to finish)".to_string()
                    } else {
                        s.unacked_agents.join(", ")
                    }
                )?;
            }
        }
        Ctl::Agents => {
            let list = c.list_agents(ListAgentsRequest {}).await?.into_inner();
            for a in list.agents {
                writeln!(
                    out,
                    "{}  {}  {}  {}/{}  {}",
                    a.agent_id, a.remote_addr, a.hostname, a.os, a.arch, a.agent_version
                )?;
            }
        }
        Ctl::Disconnect(agent_id) => {
            let r = c
                .disconnect(DisconnectRequest {
                    agent_id: agent_id.clone(),
                })
                .await?
                .into_inner();
            let what = if r.was_connected {
                "disconnected"
            } else {
                "not connected"
            };
            writeln!(out, "{agent_id}: {what}")?;
        }
        _ => {}
    }
    Ok(())
}

/// Enrollment commands.
async fn enrollment(c: &mut Client, ctl: Ctl, out: &mut dyn Write) -> Res {
    match ctl {
        Ctl::Token { name, host, ttl } => {
            let r = c
                .issue_token(IssueTokenRequest {
                    name,
                    expected_host: host,
                    ttl_secs: ttl,
                })
                .await?
                .into_inner();
            writeln!(
                out,
                "token id:   {}\nexpires:    {} (unix ms)\nenrollment: {}\n\n\
                 Shown once. On the target, as root:\n  filebrowser-agent enroll '{}'",
                r.token_id, r.expires_unix_ms, r.enrollment, r.enrollment
            )?;
        }
        Ctl::CancelToken(token_id) => {
            let r = c
                .cancel_token(CancelTokenRequest {
                    token_id: token_id.clone(),
                })
                .await?
                .into_inner();
            let what = if r.was_outstanding {
                "cancelled"
            } else {
                "not outstanding"
            };
            writeln!(out, "{token_id}: {what}")?;
        }
        Ctl::Enrollments => {
            let r = c
                .list_enrollments(ListEnrollmentsRequest {})
                .await?
                .into_inner();
            for a in &r.agents {
                print_enrollment(out, a)?;
            }
            for t in &r.tokens {
                writeln!(
                    out,
                    "token {}  {:<20} host={} expires={}",
                    t.token_id, t.name, t.expected_host, t.expires_unix_ms
                )?;
            }
        }
        Ctl::Approve(agent_id, pin) => {
            let r = c
                .approve(ApproveRequest { agent_id, pin })
                .await?
                .into_inner();
            if let Some(a) = r.agent {
                print_enrollment(out, &a)?;
            }
        }
        Ctl::Revoke(agent_id) => {
            let r = c.revoke(RevokeRequest { agent_id }).await?.into_inner();
            if let Some(a) = r.agent {
                print_enrollment(out, &a)?;
            }
            if r.was_connected {
                writeln!(out, "live session told Revoked and closed")?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn run(config: &Path) -> Res {
    let cfg = Config::load(config)?;
    let key = NodeKey::load_file(&cfg.key)?;
    let registry = Arc::new(Registry::open(&cfg.state)?);
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_current_span(false)
        .init();
    let hub = Hub::new(HubConfig {
        key,
        registry: registry.clone(),
        allow: cfg.allow,
        max_handshakes: cfg.max_handshakes,
        per_ip_per_min: cfg.per_ip_per_min,
        key_path: Some(cfg.key.clone()),
        heartbeat: Some(cfg.heartbeat),
        rotation_keys: cfg.rotation_keys.clone(),
    })?;
    runtime()?.block_on(async move {
        // Bind both sockets before accepting anything: a bad control socket
        // setup must stop startup, not leave agents connected to a hub
        // filebrowser cannot reach.
        let ctl = control::bind(cfg.control)?;
        let ln = TcpListener::bind(cfg.listen).await?;
        tracing::info!(
            pin = %hub.pin(), listen = %ln.local_addr()?, agents = registry.agents().len(),
            state = %cfg.state.display(), version = VERSION, "starting"
        );
        let cancel = CancellationToken::new();
        let control = tokio::spawn(ctl.serve(hub.clone(), cancel.clone()));
        tokio::select! {
            r = hub.serve(ln) => r?,
            () = shutdown_signal() => {}
        }
        hub.close();
        cancel.cancel();
        control.await?;
        tracing::info!("stopped");
        Ok(())
    })
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn keygen_then_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("hub.key");
        let k = key.to_str().unwrap();
        let (mut a, mut b) = (Vec::new(), Vec::new());
        dispatch(&s(&["keygen", "--key", k]), &mut a).unwrap();
        dispatch(&s(&["fingerprint", "--key", k]), &mut b).unwrap();
        assert_eq!(a, b);
        assert!(
            String::from_utf8(a)
                .unwrap()
                .starts_with("hub pin: sha256:")
        );
        assert!(dispatch(&s(&["keygen", "--key", k]), &mut Vec::new()).is_err());
    }

    #[test]
    fn state_names() {
        assert_eq!(state_name(AgentState::Pending.into()), "pending");
        assert_eq!(state_name(AgentState::Active.into()), "active");
        assert_eq!(state_name(AgentState::Revoked.into()), "revoked");
        assert_eq!(state_name(0), "unknown");
        assert_eq!(state_name(99), "unknown");
    }

    #[test]
    fn rejects_bad_invocations() {
        let mut out = Vec::new();
        dispatch(&s(&["version"]), &mut out).unwrap();
        assert!(!out.is_empty());
        for args in [
            vec![],
            vec!["bogus"],
            vec!["keygen", "--nope", "x"],
            vec!["fingerprint", "--key", "/nonexistent"],
            vec!["run", "--config", "/nonexistent"],
            vec!["disconnect"],
            vec!["agents", "--socket", "/nonexistent/control.sock"],
            vec!["status", "--config", "x"],
            vec!["token"],
            vec!["token", "a", "--ttl", "soon"],
            vec!["token", "a", "--host", "x", "--host", "y"],
            vec!["approve", "id"],
            vec!["revoke"],
            vec!["cancel-token"],
            vec!["enrollments", "extra"],
            vec!["enrollments", "--socket", "/nonexistent/control.sock"],
        ] {
            assert!(dispatch(&s(&args), &mut Vec::new()).is_err(), "{args:?}");
        }
    }
}
