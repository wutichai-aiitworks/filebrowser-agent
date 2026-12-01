//! filebrowser-agent CLI.
//!
//! ```text
//! filebrowser-agent enroll 'fbe1.…' [--key PATH] [--config PATH]
//! filebrowser-agent keygen      [--key /var/lib/filebrowser-agent/agent.key]
//! filebrowser-agent fingerprint [--key /var/lib/filebrowser-agent/agent.key]
//! filebrowser-agent status      [--config /etc/filebrowser-agent/agent.toml]
//! filebrowser-agent run         [--config /etc/filebrowser-agent/agent.toml]
//! filebrowser-agent version
//! ```
//!
//! `run` exits with status 3 after the hub revokes the agent (its key is
//! deleted first); the systemd unit sets `RestartPreventExitStatus=3`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fbagent_core::enroll::EnrollToken;
use fbagent_core::identity::Pin;
use filebrowser_agent::agent::{Agent, Stopped};
use filebrowser_agent::config::Config;
use filebrowser_agent::files::Files;
use filebrowser_agent::identity::NodeKey;
use filebrowser_agent::sandbox;
use tokio_util::sync::CancellationToken;

const DEFAULT_KEY: &str = "/var/lib/filebrowser-agent/agent.key";
const DEFAULT_CONFIG: &str = "/etc/filebrowser-agent/agent.toml";
const USAGE: &str = "usage: filebrowser-agent <enroll TOKEN|keygen|fingerprint|status|run|version> \
                     [--key PATH] [--config PATH]";
/// Appended to a freshly enrolled config: nothing is exported until root
/// uncomments a root, so enrolling never exposes files by itself.
const ROOTS_TEMPLATE: &str = "
# Exported trees (none yet). filebrowser sees each as /<name>/...
# [[roots]]
# name = \"logs\"
# path = \"/var/log/app\"
# mode = \"ro\"                    # the default; P2 serves reads only
#
# [limits]
# max_streams = 4
# max_bandwidth_bps = 52428800
# rpc_timeout_secs = 120

[deny]
globs = [\"**/.ssh\", \"**/.ssh/**\", \"**/*.pem\", \"**/*.key\", \"**/.env\", \"**/.env.*\"]
";
/// Exit status after revocation.
const EXIT_REVOKED: u8 = 3;

type Res = Result<(), Box<dyn std::error::Error>>;

#[derive(Debug, thiserror::Error)]
#[error("revoked by the control plane; the key was deleted. Re-enroll with a new token.")]
struct Revoked;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args, &mut std::io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("filebrowser-agent: {e}");
            if e.is::<Revoked>() {
                ExitCode::from(EXIT_REVOKED)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

/// Parsed arguments: positionals, then `--name value` pairs from `allowed`.
struct Args {
    pos: Vec<String>,
    key: Option<PathBuf>,
    config: Option<PathBuf>,
}

fn parse(rest: &[String], positionals: usize, allowed: &[&str]) -> Result<Args, String> {
    let bad = || format!("bad arguments\n{USAGE}");
    if rest.len() < positionals {
        return Err(bad());
    }
    let (pos, mut flags) = rest.split_at(positionals);
    let mut a = Args {
        pos: pos.to_vec(),
        key: None,
        config: None,
    };
    while let [name, value, tail @ ..] = flags {
        if !allowed.contains(&name.as_str()) {
            return Err(bad());
        }
        let slot = match name.as_str() {
            "--key" => &mut a.key,
            _ => &mut a.config,
        };
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err(bad());
        }
        flags = tail;
    }
    if flags.is_empty() { Ok(a) } else { Err(bad()) }
}

impl Args {
    fn key(&self) -> PathBuf {
        self.key.clone().unwrap_or_else(|| DEFAULT_KEY.into())
    }
    fn config(&self) -> PathBuf {
        self.config.clone().unwrap_or_else(|| DEFAULT_CONFIG.into())
    }
}

fn dispatch(args: &[String], out: &mut dyn Write) -> Res {
    let (cmd, rest) = args.split_first().ok_or(USAGE)?;
    match cmd.as_str() {
        "enroll" => {
            let a = parse(rest, 1, &["--key", "--config"])?;
            enroll(&a.pos[0], &a.key(), &a.config(), out)
        }
        "keygen" => {
            let path = parse(rest, 0, &["--key"])?.key();
            let key = NodeKey::generate()?;
            key.write_file(&path)?;
            print_identity(out, &key)
        }
        "fingerprint" => {
            let key = NodeKey::load_file(&parse(rest, 0, &["--key"])?.key())?;
            print_identity(out, &key)
        }
        "status" => {
            let cfg = Config::load(&parse(rest, 0, &["--config"])?.config())?;
            let key = NodeKey::load_file(&cfg.key)?;
            print_identity(out, &key)?;
            writeln!(
                out,
                "hub:         {}\nhub pin:     {}",
                cfg.hub_address, cfg.hub_pin
            )?;
            print_policy(out, &cfg)?;
            // P5: the running agent's view, if it has an admin socket.
            if let Some(s) = &cfg.ctl_socket {
                match filebrowser_agent::ctl::query(s) {
                    Ok(v) => filebrowser_agent::ctl::print(out, &v)?,
                    Err(e) => writeln!(out, "running:     unknown ({e})")?,
                }
            }
            Ok(())
        }
        "run" => run(&parse(rest, 0, &["--config"])?.config()),
        "version" => {
            writeln!(out, "{}", filebrowser_agent::VERSION)?;
            Ok(())
        }
        _ => Err(format!("unknown command {cmd:?}\n{USAGE}").into()),
    }
}

/// The exported roots as configured, and whether the agent would accept
/// them (the same check `run` does).
fn print_policy(out: &mut dyn Write, cfg: &Config) -> Res {
    let p = &cfg.policy;
    if p.roots.is_empty() {
        writeln!(
            out,
            "roots:       none (nothing is exported; add [[roots]] to the config)"
        )?;
    }
    for r in &p.roots {
        writeln!(
            out,
            "root:        /{} -> {} ({})",
            r.name,
            r.path.display(),
            r.mode.as_str()
        )?;
    }
    let l = &p.limits;
    writeln!(
        out,
        "limits:      {} streams, {} B/s, {} s per call\ndeny:        {}",
        l.max_streams,
        l.max_bandwidth_bps,
        l.rpc_timeout_secs,
        if p.deny_globs.is_empty() {
            "-".to_string()
        } else {
            p.deny_globs.join(" ")
        }
    )?;
    Ok(())
}

fn print_identity(out: &mut dyn Write, key: &NodeKey) -> Res {
    let pin = key.pin();
    writeln!(out, "agent id:    {}\nfingerprint: {pin}", pin.agent_id())?;
    Ok(())
}

fn runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
}

/// A TOML basic string. Control characters are refused rather than
/// escaped: no sane path contains them.
fn toml_str(s: &str) -> Result<String, String> {
    if s.chars().any(char::is_control) {
        return Err(format!("{s:?} contains control characters"));
    }
    Ok(format!(
        "\"{}\"",
        s.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// Enrolls this host: pins the hub from the token, presents the token
/// once, and on acceptance writes the config. The agent is then pending
/// until an admin approves it after comparing the fingerprint printed here.
fn enroll(token: &str, key_path: &Path, config: &Path, out: &mut dyn Write) -> Res {
    let token = EnrollToken::parse(token)?;
    if config.exists() {
        return Err(format!(
            "{} already exists; this host is configured. Remove it (and the key) to enroll again.",
            config.display()
        )
        .into());
    }
    let key = if key_path.exists() {
        writeln!(out, "using existing key {}", key_path.display())?;
        NodeKey::load_file(key_path)?
    } else {
        let k = NodeKey::generate()?;
        k.write_file(key_path)?;
        writeln!(out, "generated key {}", key_path.display())?;
        k
    };
    let key_text = key_path
        .to_str()
        .ok_or("key path must be UTF-8")
        .map(toml_str)??;
    let address = toml_str(&token.address)?;
    let hub_pin = token.hub_pin.clone();
    let config_text = |rotation: &[Pin]| {
        let keys = rotation
            .iter()
            .map(|p| format!("\"{p}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "# Written by `filebrowser-agent enroll`. Owner root:root, mode 0644.\n\
             key = {key_text}\n\n[hub]\naddress = {address}\npin = \"{hub_pin}\"\n\
             # Offline keys that may authorize a new hub key (hub key rotation).\n\
             rotation_keys = [{keys}]\n{ROOTS_TEMPLATE}"
        )
    };
    Config::parse(&config_text(&[]))?; // never write a config `run` would refuse

    let agent = Agent::enrolling(token, &key, filebrowser_agent::VERSION.to_string())?;
    let rotation = runtime()?.block_on(async {
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            c.cancel();
        });
        agent.enroll(&cancel).await
    })?;
    let text = config_text(&rotation);
    Config::parse(&text)?;

    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(config)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    print_identity(out, &key)?;
    writeln!(
        out,
        "wrote {}\n\n\
         PENDING approval. In filebrowser (Settings > Agents), paste the fingerprint\n\
         above into this agent's card and approve it; filebrowser does not show it,\n\
         so the paste proves this host enrolled. (CLI: fbhub approve ID FINGERPRINT.)\n\
         Then start the agent: systemctl enable --now filebrowser-agent",
        config.display()
    )?;
    Ok(())
}

fn run(config: &Path) -> Res {
    let cfg = Config::load(config)?;
    let key = NodeKey::load_file(&cfg.key)?;
    // Refuse to start on a dangerous or unreadable root, before connecting.
    let mut files = Files::load(&cfg.policy, &[cfg.key.as_path(), config])?;
    files.set_approvals(filebrowser_agent::approve::Approvals::new(
        cfg.approvers.clone(),
    ));
    // P5: the admin socket is bound before the sandbox (no socket-creation
    // right needed afterwards).
    let ctl = cfg
        .ctl_socket
        .as_deref()
        .map(filebrowser_agent::ctl::bind)
        .transpose()
        .map_err(|e| format!("ctl socket: {e}"))?;
    // Sandbox before any thread exists: the runtime's workers inherit it.
    let iso = sandbox::apply(&cfg, config, &files)?;
    files.set_isolation(iso.summary.clone());
    let files = std::sync::Arc::new(files);
    tracing_subscriber::fmt()
        .json()
        .with_writer(std::io::stderr)
        .with_current_span(false)
        .init();
    let agent = Agent::new(
        cfg.hub_address.clone(),
        cfg.hub_pin,
        &key,
        filebrowser_agent::VERSION.to_string(),
    )?
    .with_files(files.clone())
    .with_key_path(cfg.key.clone())
    .with_rotation_keys(cfg.hub_rotation_keys.clone());
    drop(key); // the TLS config holds what it needs
    for r in &files.policy().roots {
        tracing::info!(root = %r.name, path = %r.path, mode = %r.mode, "exporting");
    }
    if agent.hub_pins_differ_from_config() {
        tracing::warn!(pins = ?agent.trusted_hub_pins(), "trusting hub keys other than agent.toml's pin (a hub key rotation)");
    }
    if cfg.hub_rotation_keys.is_empty() {
        tracing::info!("hub key rotation disabled: [hub] rotation_keys is empty");
    }
    if iso.enforced {
        tracing::info!(isolation = %iso.summary, "sandboxed");
    } else {
        tracing::warn!(isolation = %iso.summary, "reduced isolation: running without Landlock");
    }
    let agent = std::sync::Arc::new(agent);
    let stopped = runtime()?.block_on(async move {
        let cancel = CancellationToken::new();
        if let Some(l) = ctl {
            let (a, f) = (agent.clone(), files.clone());
            tokio::spawn(filebrowser_agent::ctl::serve(
                l,
                move || status_json(&a, &f),
                cancel.clone(),
            ));
        }
        let c = cancel.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            c.cancel();
        });
        tracing::info!(agent = agent.id(), version = filebrowser_agent::VERSION, hub = %cfg.hub_address, "starting");
        agent.run(cancel).await
    });
    match stopped {
        Stopped::Cancelled => {
            tracing::info!("stopped");
            Ok(())
        }
        Stopped::Revoked => {
            // The key is useless now; delete it so it can't be reused.
            match std::fs::remove_file(&cfg.key) {
                Ok(()) => tracing::warn!(key = %cfg.key.display(), "revoked: key deleted"),
                Err(e) => {
                    tracing::error!(key = %cfg.key.display(), error = %e, "revoked: could not delete key")
                }
            }
            Err(Revoked.into())
        }
    }
}

/// The admin socket's answer (P5).
fn status_json(agent: &Agent, files: &Files) -> serde_json::Value {
    let p = files.policy();
    let mut v = agent.live().json();
    v["version"] = filebrowser_agent::VERSION.into();
    v["agent_id"] = agent.id().into();
    v["hub"] = agent.hub_address().into();
    v["isolation"] = p.isolation.clone().into();
    v["hub_pins"] = agent
        .trusted_hub_pins()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .into();
    v["hub_pins_differ_from_config"] = agent.hub_pins_differ_from_config().into();
    v["roots"] = p
        .roots
        .iter()
        .map(|r| serde_json::json!({"name": r.name, "path": r.path, "mode": r.mode, "delete": r.delete}))
        .collect::<Vec<_>>()
        .into();
    v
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
    fn toml_strings_escape_and_refuse_controls() {
        assert_eq!(toml_str(r#"/a"b\c"#).unwrap(), r#""/a\"b\\c""#);
        assert!(toml_str("/a\nb").is_err());
    }

    #[test]
    fn status_reads_config_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("a.key");
        let k = NodeKey::generate().unwrap();
        k.write_file(&key).unwrap();
        let cfg = dir.path().join("agent.toml");
        std::fs::write(
            &cfg,
            format!(
                "key = {}\n[hub]\naddress = \"10.8.0.1:8443\"\npin = \"{}\"\n",
                toml_str(key.to_str().unwrap()).unwrap(),
                k.pin()
            ),
        )
        .unwrap();
        let mut out = Vec::new();
        dispatch(&s(&["status", "--config", cfg.to_str().unwrap()]), &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains(&k.pin().agent_id()) && out.contains("10.8.0.1:8443"),
            "{out}"
        );
        assert!(out.contains("roots:       none"), "{out}");
        assert!(!out.contains("running:"), "no ctl socket configured");

        // P5: with an admin socket configured but no agent behind it.
        let sock = dir.path().join("ctl.sock");
        let mut text = std::fs::read_to_string(&cfg).unwrap();
        text.push_str(&format!(
            "[ctl]\nsocket = {}\n",
            toml_str(sock.to_str().unwrap()).unwrap()
        ));
        std::fs::write(&cfg, text).unwrap();
        let mut out = Vec::new();
        dispatch(&s(&["status", "--config", cfg.to_str().unwrap()]), &mut out).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("running:     unknown ("), "{out}");
    }

    #[test]
    fn enroll_refuses_existing_config_before_connecting() {
        use fbagent_core::enroll;
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("agent.toml");
        std::fs::write(&cfg, "x").unwrap();
        let token = EnrollToken::new(
            enroll::generate_token_id().unwrap(),
            *enroll::generate_secret().unwrap(),
            NodeKey::generate().unwrap().pin(),
            "127.0.0.1:1".into(),
        )
        .to_string();
        let key = dir.path().join("a.key");
        let err = dispatch(
            &s(&[
                "enroll",
                &token,
                "--key",
                key.to_str().unwrap(),
                "--config",
                cfg.to_str().unwrap(),
            ]),
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err}");
        assert!(!key.exists(), "no key generated when refusing");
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
            vec!["run", "--key", "x"],
            vec!["status", "--config", "/nonexistent"],
            vec!["keygen", "--key", "a", "--key", "b"],
            vec!["enroll"],
            vec!["enroll", "not-a-token"],
            vec!["enroll", "fbe1.x", "--bogus", "y"],
        ] {
            assert!(dispatch(&s(&args), &mut Vec::new()).is_err(), "{args:?}");
        }
    }
}
