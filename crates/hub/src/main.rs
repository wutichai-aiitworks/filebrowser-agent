//! fbhub CLI.
//!
//! ```text
//! fbhub keygen      [--key /var/lib/fbhub/hub.key]
//! fbhub fingerprint [--key /var/lib/fbhub/hub.key]
//! fbhub run         [--config /etc/fbhub/hub.toml]
//! fbhub status      [--socket /run/fbhub/control.sock]
//! fbhub agents      [--socket /run/fbhub/control.sock]
//! fbhub disconnect  AGENT_ID [--socket /run/fbhub/control.sock]
//! fbhub version
//! ```

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use fbagent_core::identity::{NodeKey, Pin};
use fbagent_core::tls::Authorizer;
use fbhub::config::Config;
use fbhub::hub::{Hub, HubConfig};
use fbhub::pb::hub::{DisconnectRequest, ListAgentsRequest, StatusRequest};
use fbhub::{VERSION, control};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

const DEFAULT_KEY: &str = "/var/lib/fbhub/hub.key";
const DEFAULT_CONFIG: &str = "/etc/fbhub/hub.toml";
const DEFAULT_SOCKET: &str = "/run/fbhub/control.sock";
const USAGE: &str = "usage: fbhub <keygen|fingerprint|run|status|agents|disconnect ID|version> \
                     [--key PATH | --config PATH | --socket PATH]";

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

fn dispatch(args: &[String], out: &mut dyn Write) -> Res {
    let (cmd, rest) = args.split_first().ok_or(USAGE)?;
    match cmd.as_str() {
        "keygen" => {
            let path = flag(rest, "--key", DEFAULT_KEY)?;
            let key = NodeKey::generate()?;
            key.write_file(&path)?;
            print_identity(out, &key.pin())
        }
        "fingerprint" => {
            let key = NodeKey::load_file(&flag(rest, "--key", DEFAULT_KEY)?)?;
            print_identity(out, &key.pin())
        }
        "run" => run(&flag(rest, "--config", DEFAULT_CONFIG)?),
        "status" | "agents" => client(cmd, &flag(rest, "--socket", DEFAULT_SOCKET)?, None, out),
        "disconnect" => {
            let (id, rest) = rest.split_first().ok_or(USAGE)?;
            client(cmd, &flag(rest, "--socket", DEFAULT_SOCKET)?, Some(id), out)
        }
        "version" => {
            writeln!(out, "{VERSION}")?;
            Ok(())
        }
        _ => Err(format!("unknown command {cmd:?}\n{USAGE}").into()),
    }
}

/// Accepts either no arguments (default) or exactly `<name> <value>`.
fn flag(rest: &[String], name: &str, default: &str) -> Result<PathBuf, String> {
    match rest {
        [] => Ok(PathBuf::from(default)),
        [n, v] if n == name => Ok(PathBuf::from(v)),
        _ => Err(format!("expected optional {name} PATH\n{USAGE}")),
    }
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

fn client(cmd: &str, socket: &Path, id: Option<&String>, out: &mut dyn Write) -> Res {
    runtime()?.block_on(async {
        let mut c = control::connect(socket).await?;
        match (cmd, id) {
            ("status", _) => {
                let s = c.status(StatusRequest {}).await?.into_inner();
                writeln!(
                    out,
                    "hub pin:  {}\nversion:  {}\nsessions: {}",
                    s.hub_pin, s.version, s.sessions
                )?;
            }
            ("disconnect", Some(id)) => {
                let r = c
                    .disconnect(DisconnectRequest {
                        agent_id: id.clone(),
                    })
                    .await?
                    .into_inner();
                writeln!(
                    out,
                    "{id}: {}",
                    if r.was_connected {
                        "disconnected"
                    } else {
                        "not connected"
                    }
                )?;
            }
            _ => {
                let list = c.list_agents(ListAgentsRequest {}).await?.into_inner();
                for a in list.agents {
                    writeln!(
                        out,
                        "{}  {}  {}  {}/{}  {}",
                        a.agent_id, a.remote_addr, a.hostname, a.os, a.arch, a.agent_version
                    )?;
                }
            }
        }
        Ok(())
    })
}

fn run(config: &Path) -> Res {
    let cfg = Config::load(config)?;
    let key = NodeKey::load_file(&cfg.key)?;
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_current_span(false)
        .init();
    let enrolled = cfg.agents.clone();
    let authorize: Authorizer = Arc::new(move |p: &Pin| enrolled.iter().any(|q| q.ct_eq(p)));
    let hub = Hub::new(HubConfig {
        key,
        authorize,
        allow: cfg.allow,
        max_handshakes: cfg.max_handshakes,
        heartbeat: Some(cfg.heartbeat),
    })?;
    runtime()?.block_on(async move {
        // Bind both sockets before accepting anything: a bad control socket
        // setup must stop startup, not leave agents connected to a hub
        // filebrowser cannot reach.
        let ctl = control::bind(cfg.control)?;
        let ln = TcpListener::bind(cfg.listen).await?;
        tracing::info!(
            pin = %hub.pin(), listen = %ln.local_addr()?, enrolled = cfg.agents.len(),
            version = VERSION, "starting"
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
        ] {
            assert!(dispatch(&s(&args), &mut Vec::new()).is_err(), "{args:?}");
        }
    }
}
