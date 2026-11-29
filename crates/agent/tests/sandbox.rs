//! P4 Landlock suite (Linux only; `scripts/linux-check.sh` runs it in a
//! container). Landlock binds the calling thread, so each check sandboxes a
//! fresh thread and probes with plain `std::fs`/`std::net`, not the jail:
//! the kernel must refuse what the agent's own code would never ask for.
#![cfg(target_os = "linux")]
// Test-only crate: failures should panic loudly.
#![allow(clippy::unwrap_used)]

use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::path::Path;

use filebrowser_agent::config::Config;
use filebrowser_agent::files::Files;
use filebrowser_agent::identity::NodeKey;
use filebrowser_agent::sandbox;

fn denied<T: std::fmt::Debug>(r: std::io::Result<T>) -> bool {
    matches!(&r, Err(e) if e.kind() == ErrorKind::PermissionDenied)
}

#[test]
fn landlock_confines_the_agent_to_its_roots_key_config_and_hub() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    for d in ["ro", "rw", "key", "outside"] {
        std::fs::create_dir(base.join(d)).unwrap();
    }
    std::fs::write(base.join("ro/r.txt"), "ro").unwrap();
    std::fs::write(base.join("outside/secret.txt"), "SECRET").unwrap();
    let key = base.join("key/agent.key");
    NodeKey::generate().unwrap().write_file(&key).unwrap();
    let hub = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let hub_port = hub.local_addr().unwrap().port();
    let cfg_path = base.join("agent.toml");
    let text = format!(
        "key = {:?}\n[hub]\naddress = \"127.0.0.1:{hub_port}\"\npin = \"{}\"\n\
         [[roots]]\nname = \"ro\"\npath = {:?}\n\
         [[roots]]\nname = \"rw\"\npath = {:?}\nmode = \"rw\"\n\
         [sandbox]\nlandlock = \"required\"\n",
        key.to_str().unwrap(),
        NodeKey::generate().unwrap().pin(),
        base.join("ro").to_str().unwrap(),
        base.join("rw").to_str().unwrap(),
    );
    std::fs::write(&cfg_path, text).unwrap();
    let cfg = Config::parse(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
    let files = Files::load(&cfg.policy, &[&key, &cfg_path]).unwrap();
    let other_port = other.local_addr().unwrap().port();

    let report = std::thread::spawn(move || {
        let iso = sandbox::apply(&cfg, &cfg_path, &files).unwrap();
        assert!(iso.enforced, "{}", iso.summary);
        let b = |p: &str| base.join(p);
        let mut fails: Vec<String> = Vec::new();
        let mut check = |what: &str, ok: bool| {
            if !ok {
                fails.push(what.to_string());
            }
        };
        // Roots: read everywhere, write only on rw.
        check("read ro", std::fs::read_to_string(b("ro/r.txt")).is_ok());
        check("write ro refused", denied(std::fs::write(b("ro/new"), "x")));
        check("write rw", std::fs::write(b("rw/new"), "x").is_ok());
        check("mkdir rw", std::fs::create_dir(b("rw/d")).is_ok());
        check(
            "rename rw",
            std::fs::rename(b("rw/new"), b("rw/d/moved")).is_ok(),
        );
        // The jail still works inside the sandbox.
        check("jail stat", files.stat("/ro/r.txt").is_ok());
        // Everything else is the kernel's to refuse.
        check(
            "outside refused",
            denied(std::fs::read(b("outside/secret.txt"))),
        );
        check("/etc/passwd refused", denied(std::fs::read("/etc/passwd")));
        check("list / refused", denied(std::fs::read_dir("/")));
        check(
            "config readable",
            std::fs::read_to_string(b("agent.toml")).is_ok(),
        );
        check(
            "config not writable",
            denied(
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(b("agent.toml")),
            ),
        );
        check(
            "key dir writable",
            std::fs::write(b("key/agent.key.next"), "k").is_ok(),
        );
        check(
            "key deletable (revoke)",
            std::fs::remove_file(b("key/agent.key.next")).is_ok(),
        );
        // Network (ABI ≥ 4): only the hub's port; no listening at all.
        if iso.summary.contains("full") {
            check(
                "connect hub",
                TcpStream::connect(("127.0.0.1", hub_port)).is_ok(),
            );
            check(
                "connect elsewhere refused",
                denied(TcpStream::connect(("127.0.0.1", other_port))),
            );
            check(
                "bind refused",
                denied(TcpListener::bind("127.0.0.1:0").map(|_| ())),
            );
        }
        (iso.summary, fails)
    })
    .join()
    .unwrap();
    assert!(report.1.is_empty(), "{}: {:?}", report.0, report.1);
    // The test's own thread was never confined.
    assert!(std::fs::read_dir(Path::new("/")).is_ok());
    drop((hub, other));
}

#[test]
fn off_and_best_effort_report_what_they_got() {
    let tmp = tempfile::tempdir().unwrap();
    let key = tmp.path().join("agent.key");
    NodeKey::generate().unwrap().write_file(&key).unwrap();
    let cfg_path = tmp.path().join("agent.toml");
    let text = format!(
        "key = {:?}\n[hub]\naddress = \"127.0.0.1:1\"\npin = \"{}\"\n[sandbox]\nlandlock = \"off\"\n",
        key.to_str().unwrap(),
        NodeKey::generate().unwrap().pin()
    );
    std::fs::write(&cfg_path, &text).unwrap();
    let cfg = Config::parse(&text).unwrap();
    let files = Files::load(&cfg.policy, &[]).unwrap();
    let iso = std::thread::spawn(move || sandbox::apply(&cfg, &cfg_path, &files).unwrap())
        .join()
        .unwrap();
    assert!(
        !iso.enforced && iso.summary.contains("disabled"),
        "{}",
        iso.summary
    );
}
