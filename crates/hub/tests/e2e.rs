//! End to end with the real binaries as separate processes: `fbhub run`,
//! `filebrowser-agent enroll` and `filebrowser-agent run`, configured
//! through files and driven only through the CLI and signals, exactly as
//! an operator would.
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
    /// B5: the offline rotation key's pin (hub.toml rotation_keys).
    rotation_pin: String,
    socket: String,
    config: PathBuf,
}

impl Site {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn hub(&self, args: &[&str]) -> String {
        let mut v = args.to_vec();
        v.extend(["--socket", &self.socket]);
        cli(&hub_bin(), &v)
    }

    fn start_hub(&self, log: &str) -> Proc {
        let hub = spawn(
            &hub_bin(),
            &["run", "--config", self.config.to_str().unwrap()],
            self.path(log),
        );
        let socket = PathBuf::from(&self.socket);
        wait_until("control socket", || socket.exists());
        hub
    }

    /// `fbhub token NAME` → the enrollment string.
    fn token(&self, name: &str) -> String {
        last_field(&self.hub(&["token", name]), "enrollment:")
    }

    /// `filebrowser-agent enroll` into `<name>.key` / `<name>.toml`.
    fn enroll(&self, name: &str, token: &str) -> std::process::Output {
        let key = self.path(&format!("{name}.key"));
        let cfg = self.path(&format!("{name}.toml"));
        Command::new(agent_bin())
            .args(["enroll", token, "--key", key.to_str().unwrap()])
            .args(["--config", cfg.to_str().unwrap()])
            .output()
            .unwrap()
    }

    fn run_agent(&self, name: &str) -> Proc {
        let cfg = self.path(&format!("{name}.toml"));
        spawn(
            &agent_bin(),
            &["run", "--config", cfg.to_str().unwrap()],
            self.path(&format!("{name}.log")),
        )
    }

    fn agents(&self) -> String {
        self.hub(&["agents"])
    }
}

/// Keys, config and a running hub with an empty registry.
fn site() -> (Site, Proc) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let hub_key = dir.path().join("hub.key");
    let out = cli(&hub_bin(), &["keygen", "--key", hub_key.to_str().unwrap()]);
    let rot_key = dir.path().join("rotation.key");
    let rot = cli(
        &hub_bin(),
        &["rotation-keygen", "--key", rot_key.to_str().unwrap()],
    );
    let rotation_pin = last_field(&rot, "rotation key:");
    let socket = dir.path().join("control.sock");
    let state = dir.path().join("state.json");
    let uid = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir.path()).unwrap());
    let config = dir.path().join("hub.toml");
    write_private(
        &config,
        &format!(
            "key = {hub_key:?}\nlisten = \"127.0.0.1:{}\"\nallow = [\"127.0.0.0/8\"]\n\
             state = {state:?}\nheartbeat_secs = 1\nrotation_keys = [\"{rotation_pin}\"]\n[control]\nsocket = {socket:?}\nallow_uids = [{uid}]\nadmin_uids = [{uid}]\n",
            free_port()
        ),
    );
    let s = Site {
        rotation_pin,
        hub_pin: last_field(&out, "hub pin:"),
        socket: socket.to_str().unwrap().to_string(),
        config,
        dir,
    };
    let hub = s.start_hub("hub.log");
    (s, hub)
}

#[test]
fn binaries_enroll_approve_session_revoke() {
    let (s, mut hub) = site();
    let status = s.hub(&["status"]);
    assert!(status.contains(&s.hub_pin), "{status}");

    // Admin issues a token; the target enrolls with it.
    let token = s.token("web-1");
    assert!(token.starts_with("fbe1."), "{token}");
    let out = s.enroll("a", &token);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "enroll: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("PENDING"), "{stdout}");
    // B5: the hub's rotation key is written to agent.toml.
    let written = std::fs::read_to_string(s.path("a.toml")).unwrap();
    assert!(
        written.contains(&format!("rotation_keys = [\"{}\"]", s.rotation_pin)),
        "{written}"
    );
    let id = last_field(&stdout, "agent id:");
    let fp = last_field(&stdout, "fingerprint:");
    let mode = std::fs::metadata(s.path("a.key"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "key file mode");

    // Pending, and the token is spent.
    let list = s.hub(&["enrollments"]);
    assert!(list.contains(&id) && list.contains("pending"), "{list}");
    assert!(!list.contains("token "), "{list}");
    let again = s.enroll("b", &token);
    assert!(
        !again.status.success(),
        "a spent token enrolled a second host"
    );
    assert!(!s.path("b.toml").exists());

    // Approve only with the fingerprint printed on the target.
    let wrong = Command::new(hub_bin())
        .args(["approve", &id, &s.hub_pin, "--socket", &s.socket])
        .output()
        .unwrap();
    assert!(
        !wrong.status.success(),
        "approved with the wrong fingerprint"
    );
    assert!(s.hub(&["approve", &id, &fp]).contains("active"));

    let mut agent = s.run_agent("a");
    wait_until("agent listed", || s.agents().contains(&id));
    assert!(s.hub(&["disconnect", &id]).contains("disconnected"));
    wait_until("agent reconnected", || {
        hub.log().matches("\"agent connected\"").count() >= 2
    });
    wait_until("agent listed again", || s.agents().contains(&id));

    // Revoke: the agent deletes its key and exits 3; nothing reconnects.
    let out = s.hub(&["revoke", &id]);
    assert!(
        out.contains("revoked") && out.contains("told Revoked"),
        "{out}"
    );
    let st = agent.wait_exit();
    assert_eq!(st.code(), Some(3), "agent:\n{}", agent.log());
    assert!(!s.path("a.key").exists(), "revoked key left on disk");
    wait_until("agent gone", || !s.agents().contains(&id));

    // Registry survives a restart.
    hub.signal("-TERM");
    assert!(hub.wait_exit().success(), "hub:\n{}", hub.log());
    assert!(!Path::new(&s.socket).exists(), "control socket left behind");
    let mut hub = s.start_hub("hub2.log");
    let list = s.hub(&["enrollments"]);
    assert!(list.contains(&id) && list.contains("revoked"), "{list}");
    hub.signal("-TERM");
    assert!(hub.wait_exit().success(), "hub:\n{}", hub.log());
}

#[test]
fn binaries_refuse_strangers() {
    let (s, hub) = site();
    let enrolled = s.token("enrolled");
    assert!(s.enroll("enrolled", &enrolled).status.success());

    // An agent configured by hand (never enrolled) is refused by the hub.
    let key = s.path("stranger.key");
    let out = cli(&agent_bin(), &["keygen", "--key", key.to_str().unwrap()]);
    let stranger_id = last_field(&out, "agent id:");
    write_private(
        &s.path("stranger.toml"),
        &format!(
            "key = {key:?}\n[hub]\naddress = \"{}\"\npin = \"{}\"\n",
            hub_address(&s),
            s.hub_pin
        ),
    );
    let _stranger = s.run_agent("stranger");
    wait_until("stranger refused", || hub.log().contains("is not enrolled"));

    // A token whose hub pin was tampered with is refused by the agent
    // before it sends anything.
    let token = s.token("tampered");
    let (_, other_pin) = {
        let k = s.path("other-hub.key");
        let o = cli(&hub_bin(), &["keygen", "--key", k.to_str().unwrap()]);
        ((), last_field(&o, "hub pin:"))
    };
    let tampered = token.replace(&s.hub_pin, &other_pin);
    let out = s.enroll("tampered", &tampered);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("does not match pinned"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!s.path("tampered.toml").exists());
    // The real token was not spent by the tampered attempt.
    assert!(s.hub(&["enrollments"]).contains("token "));

    let listed = s.agents();
    assert!(!listed.contains(&stranger_id), "{listed}");
    assert!(listed.trim().is_empty(), "{listed}");
}

fn hub_address(s: &Site) -> String {
    let text = std::fs::read_to_string(&s.config).unwrap();
    text.lines()
        .find_map(|l| l.strip_prefix("listen = "))
        .unwrap()
        .trim_matches('"')
        .to_string()
}
