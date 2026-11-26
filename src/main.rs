//! filebrowser-agent CLI.
//!
//! ```text
//! filebrowser-agent keygen      [--key /var/lib/filebrowser-agent/agent.key]
//! filebrowser-agent fingerprint [--key /var/lib/filebrowser-agent/agent.key]
//! filebrowser-agent run         [--config /etc/filebrowser-agent/agent.toml]
//! filebrowser-agent version
//! ```

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use filebrowser_agent::agent::Agent;
use filebrowser_agent::config::Config;
use filebrowser_agent::identity::AgentKey;
use tokio_util::sync::CancellationToken;

const DEFAULT_KEY: &str = "/var/lib/filebrowser-agent/agent.key";
const DEFAULT_CONFIG: &str = "/etc/filebrowser-agent/agent.toml";
const USAGE: &str =
    "usage: filebrowser-agent <keygen|fingerprint|run|version> [--key PATH | --config PATH]";

type Res = Result<(), Box<dyn std::error::Error>>;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args, &mut std::io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("filebrowser-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(args: &[String], out: &mut dyn Write) -> Res {
    let (cmd, rest) = args.split_first().ok_or(USAGE)?;
    match cmd.as_str() {
        "keygen" => {
            let path = flag(rest, "--key", DEFAULT_KEY)?;
            let key = AgentKey::generate()?;
            key.write_file(&path)?;
            print_identity(out, &key)
        }
        "fingerprint" => {
            let key = AgentKey::load_file(&flag(rest, "--key", DEFAULT_KEY)?)?;
            print_identity(out, &key)
        }
        "run" => run(&flag(rest, "--config", DEFAULT_CONFIG)?),
        "version" => {
            writeln!(out, "{}", filebrowser_agent::VERSION)?;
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

fn print_identity(out: &mut dyn Write, key: &AgentKey) -> Res {
    let pin = key.pin();
    writeln!(out, "agent id:    {}\nfingerprint: {pin}", pin.agent_id())?;
    Ok(())
}

fn run(config: &std::path::Path) -> Res {
    let cfg = Config::load(config)?;
    let key = AgentKey::load_file(&cfg.key)?;
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_current_span(false)
        .init();
    let agent = Agent::new(
        cfg.cp_address.clone(),
        cfg.cp_pin,
        &key,
        filebrowser_agent::VERSION.to_string(),
    )?;
    drop(key); // the TLS config holds what it needs
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            c.cancel();
        });
        tracing::info!(agent = agent.id(), version = filebrowser_agent::VERSION, cp = %cfg.cp_address, "starting");
        agent.run(cancel).await;
        tracing::info!("stopped");
    });
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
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
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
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
        let key = dir.path().join("a.key");
        let k = key.to_str().unwrap();
        let (mut a, mut b) = (Vec::new(), Vec::new());
        dispatch(&s(&["keygen", "--key", k]), &mut a).unwrap();
        dispatch(&s(&["fingerprint", "--key", k]), &mut b).unwrap();
        assert_eq!(a, b);
        assert!(String::from_utf8(a).unwrap().contains("sha256:"));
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
            vec!["keygen", "--key"],
            vec!["fingerprint", "--key", "/nonexistent"],
            vec!["run", "--config", "/nonexistent"],
        ] {
            assert!(dispatch(&s(&args), &mut Vec::new()).is_err(), "{args:?}");
        }
    }
}
