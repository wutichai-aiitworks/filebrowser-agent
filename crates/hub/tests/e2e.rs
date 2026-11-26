//! End to end with the real binaries as separate processes: `fbhub run`
//! and `filebrowser-agent run`, configured through files and driven only
//! through the CLI (`fbhub agents|status|disconnect`) and signals.
//!
//! The agent binary is the workspace sibling of `fbhub`; `cargo test
//! --workspace` builds both. This test fails rather than skips when it is
//! missing.

#![allow(clippy::unwrap_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);

fn hub_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_fbhub"))
}

fn agent_bin() -> PathBuf {
    let p = hub_bin().with_file_name("filebrowser-agent");
    assert!(
        p.exists(),
        "{} missing: build the workspace (cargo test --workspace)",
        p.display()
    );
    p
}

/// Kills the process on drop, so a failed assertion leaves nothing behind.
struct Proc(Child, PathBuf);

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Proc {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.1).unwrap_or_default()
    }

    fn signal(&self, sig: &str) {
        let ok = Command::new("kill")
            .args([sig, &self.0.id().to_string()])
            .status()
            .unwrap()
            .success();
        assert!(ok, "kill {sig} failed");
    }

    fn wait_exit(&mut self) -> std::process::ExitStatus {
        let start = Instant::now();
        loop {
            if let Some(st) = self.0.try_wait().unwrap() {
                return st;
            }
            assert!(
                start.elapsed() < WAIT,
                "process did not exit:\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn spawn(bin: &Path, args: &[&str], log: PathBuf) -> Proc {
    let f = std::fs::File::create(&log).unwrap();
    let child = Command::new(bin)
        .args(args)
        .stdout(Stdio::null())
        .stderr(f)
        .spawn()
        .unwrap();
    Proc(child, log)
}

fn cli(bin: &Path, args: &[&str]) -> String {
    let out = Command::new(bin).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{} {args:?}: {}",
        bin.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < WAIT, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn write_private(p: &Path, text: &str) {
    std::fs::write(p, text).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn last_field(out: &str, label: &str) -> String {
    out.lines()
        .find(|l| l.starts_with(label))
        .and_then(|l| l.split_whitespace().last())
        .unwrap()
        .to_string()
}

struct Site {
    dir: tempfile::TempDir,
    hub_pin: String,
    socket: String,
    addr: String,
}

impl Site {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// A new agent key; returns (agent id, pin).
    fn agent_key(&self, name: &str) -> (String, String) {
        let key = self.path(&format!("{name}.key"));
        let out = cli(&agent_bin(), &["keygen", "--key", key.to_str().unwrap()]);
        (
            last_field(&out, "agent id:"),
            last_field(&out, "fingerprint:"),
        )
    }

    fn agent_config(&self, name: &str, hub_pin: &str) -> PathBuf {
        let cfg = self.path(&format!("{name}.toml"));
        let key = self.path(&format!("{name}.key"));
        write_private(
            &cfg,
            &format!(
                "key = {key:?}\n[hub]\naddress = \"{}\"\npin = \"{hub_pin}\"\n",
                self.addr
            ),
        );
        cfg
    }

    fn run_agent(&self, name: &str, cfg: &Path) -> Proc {
        spawn(
            &agent_bin(),
            &["run", "--config", cfg.to_str().unwrap()],
            self.path(&format!("{name}.log")),
        )
    }

    fn agents(&self) -> String {
        cli(&hub_bin(), &["agents", "--socket", &self.socket])
    }
}

/// Keys, config and a running hub that enrols `enrolled` pins.
fn site(enrolled: impl FnOnce(&Site) -> Vec<String>) -> (Site, Proc) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let hub_key = dir.path().join("hub.key");
    let out = cli(&hub_bin(), &["keygen", "--key", hub_key.to_str().unwrap()]);
    let s = Site {
        hub_pin: last_field(&out, "hub pin:"),
        socket: dir
            .path()
            .join("control.sock")
            .to_str()
            .unwrap()
            .to_string(),
        addr: format!("127.0.0.1:{}", free_port()),
        dir,
    };
    let pins = enrolled(&s)
        .iter()
        .map(|p| format!("{p:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(s.dir.path()).unwrap());
    let cfg = s.path("hub.toml");
    write_private(
        &cfg,
        &format!(
            "key = {hub_key:?}\nlisten = \"{}\"\nallow = [\"127.0.0.0/8\"]\nagents = [{pins}]\n\
             heartbeat_secs = 1\n[control]\nsocket = {:?}\nallow_uids = [{uid}]\n",
            s.addr, s.socket
        ),
    );
    let hub = spawn(
        &hub_bin(),
        &["run", "--config", cfg.to_str().unwrap()],
        s.path("hub.log"),
    );
    let socket = PathBuf::from(&s.socket);
    wait_until("control socket", || socket.exists());
    (s, hub)
}

#[test]
fn hub_and_agent_binaries_session_lifecycle() {
    let mut agent_id = String::new();
    let (s, mut hub) = site(|s| {
        let (id, pin) = s.agent_key("a");
        agent_id = id;
        vec![pin]
    });
    let status = cli(&hub_bin(), &["status", "--socket", &s.socket]);
    assert!(status.contains(&s.hub_pin), "{status}");

    let mut agent = s.run_agent("a", &s.agent_config("a", &s.hub_pin));
    wait_until("agent listed", || s.agents().contains(&agent_id));

    let out = cli(
        &hub_bin(),
        &["disconnect", &agent_id, "--socket", &s.socket],
    );
    assert!(out.contains("disconnected"), "{out}");
    wait_until("agent reconnected", || {
        hub.log().matches("\"agent connected\"").count() >= 2
    });
    wait_until("agent listed again", || s.agents().contains(&agent_id));

    agent.signal("-INT");
    assert!(agent.wait_exit().success(), "agent:\n{}", agent.log());
    wait_until("agent gone", || !s.agents().contains(&agent_id));

    hub.signal("-TERM");
    assert!(hub.wait_exit().success(), "hub:\n{}", hub.log());
    assert!(!Path::new(&s.socket).exists(), "control socket left behind");
}

#[test]
fn hub_and_agent_binaries_refuse_strangers() {
    let (s, hub) = site(|s| vec![s.agent_key("enrolled").1]);

    // An agent pinned to some other hub key refuses this hub.
    let (_, other_pin) = s.agent_key("other-hub");
    s.agent_key("pinned-wrong");
    let wrong = s.run_agent("pinned-wrong", &s.agent_config("pinned-wrong", &other_pin));
    // An agent the hub never enrolled is refused by the hub.
    let (stranger_id, _) = s.agent_key("stranger");
    let _stranger = s.run_agent("stranger", &s.agent_config("stranger", &s.hub_pin));

    wait_until("wrong pin refused", || {
        wrong.log().contains("does not match pinned")
    });
    wait_until("stranger refused", || hub.log().contains("is not enrolled"));
    let listed = s.agents();
    assert!(!listed.contains(&stranger_id), "{listed}");
    assert!(listed.trim().is_empty(), "{listed}");
}
