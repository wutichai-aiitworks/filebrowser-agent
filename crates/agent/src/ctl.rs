//! P5: the agent's local admin socket (`[ctl] socket` in agent.toml).
//!
//! Read-only: a client connects and receives one JSON status line (is the
//! agent connected to fbhub, since when, the last error, its isolation, its
//! roots and the hub keys it trusts). Nothing can be changed through it.
//!
//! Only root and the agent's own user may connect (checked with the peer's
//! credentials, on top of the socket being 0600). The socket is bound
//! before the sandbox is applied, so the confined agent never needs the
//! right to create socket files.

use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

/// How long one client gets.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(3);
/// Cap on a status answer (it is small; this bounds a bad peer).
const MAX_ANSWER: u64 = 64 * 1024;

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The connection state the agent keeps for the socket.
#[derive(Debug, Default)]
pub struct Live(Mutex<LiveState>);

#[derive(Debug, Default, Clone)]
struct LiveState {
    connected_since_ms: Option<i64>,
    last_error: Option<String>,
    sessions: u64,
}

impl Live {
    fn lock(&self) -> std::sync::MutexGuard<'_, LiveState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A session to fbhub was established.
    pub fn connected(&self) {
        let mut s = self.lock();
        s.connected_since_ms = Some(now_ms());
        s.sessions += 1;
    }

    /// The session (or attempt) ended, with `error` if it failed.
    pub fn ended(&self, error: Option<String>) {
        let mut s = self.lock();
        s.connected_since_ms = None;
        if error.is_some() {
            s.last_error = error;
        }
    }

    /// The live part of the status answer.
    pub fn json(&self) -> Value {
        let s = self.lock().clone();
        json!({
            "connected": s.connected_since_ms.is_some(),
            "connected_since_unix_ms": s.connected_since_ms,
            "last_error": s.last_error,
            "sessions": s.sessions,
        })
    }
}

/// Binds the socket at `path` (0600). A stale socket there is replaced;
/// anything else is an error, so a misconfigured path can't clobber a file.
pub fn bind(path: &Path) -> std::io::Result<std::os::unix::net::UnixListener> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", path.display()),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let l = std::os::unix::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    l.set_nonblocking(true)?;
    Ok(l)
}

/// Whether a peer with `uid` may read the status.
fn allowed(uid: u32) -> bool {
    uid == 0 || uid == rustix::process::geteuid().as_raw()
}

/// Answers clients with `status()` until `cancel`.
pub async fn serve<F>(
    listener: std::os::unix::net::UnixListener,
    status: F,
    cancel: CancellationToken,
) where
    F: Fn() -> Value + Send + Sync + 'static,
{
    let listener = match tokio::net::UnixListener::from_std(listener) {
        Ok(l) => l,
        Err(e) => {
            tracing::error!(error = %e, "ctl socket unusable");
            return;
        }
    };
    loop {
        let (mut stream, _) = tokio::select! {
            () = cancel.cancelled() => return,
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "ctl accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let uid = stream.peer_cred().map(|c| c.uid()).ok();
        if !uid.is_some_and(allowed) {
            tracing::warn!(uid = ?uid, "ctl: refused a client that is neither root nor the agent user");
            continue;
        }
        let mut line = status().to_string();
        line.push('\n');
        let _ = tokio::time::timeout(CLIENT_TIMEOUT, async {
            stream.write_all(line.as_bytes()).await?;
            stream.shutdown().await
        })
        .await;
    }
}

/// Reads the status from the socket at `path` (the `status` command).
pub fn query(path: &Path) -> Result<Value, String> {
    let s = std::os::unix::net::UnixStream::connect(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    s.set_read_timeout(Some(CLIENT_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let mut text = String::new();
    s.take(MAX_ANSWER)
        .read_to_string(&mut text)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(text.trim())
        .map_err(|_| format!("{}: not an agent status", path.display()))
}

/// Writes a status answer for people.
pub fn print(out: &mut dyn Write, v: &Value) -> std::io::Result<()> {
    let conn = if v["connected"].as_bool() == Some(true) {
        let since = v["connected_since_unix_ms"].as_i64().unwrap_or(0);
        let secs = (now_ms() - since).max(0) / 1000;
        format!("connected to fbhub for {secs} s")
    } else {
        match v["last_error"].as_str() {
            Some(e) => format!("NOT connected to fbhub (last error: {e})"),
            None => "NOT connected to fbhub yet".into(),
        }
    };
    writeln!(out, "running:     yes, {conn}")?;
    writeln!(
        out,
        "isolation:   {}",
        v["isolation"].as_str().unwrap_or("?")
    )?;
    if let Some(pins) = v["hub_pins"].as_array() {
        let pins: Vec<&str> = pins.iter().filter_map(Value::as_str).collect();
        writeln!(out, "trusts hub:  {}", pins.join(" "))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn answers_the_owner_with_live_status() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ctl.sock");
        let live = std::sync::Arc::new(Live::default());
        let l = bind(&p).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let cancel = CancellationToken::new();
        let lv = live.clone();
        tokio::spawn(serve(
            l,
            move || {
                let mut v = lv.json();
                v["isolation"] = json!("test");
                v
            },
            cancel.clone(),
        ));
        let q = |p: std::path::PathBuf| tokio::task::spawn_blocking(move || query(&p));
        let v = q(p.clone()).await.unwrap().unwrap();
        assert_eq!(v["connected"], json!(false));
        assert_eq!(v["isolation"], json!("test"));

        live.connected();
        let v = q(p.clone()).await.unwrap().unwrap();
        assert_eq!(
            (v["connected"].clone(), v["sessions"].clone()),
            (json!(true), json!(1))
        );
        live.ended(Some("tls handshake: boom".into()));
        live.ended(None);
        let v = q(p.clone()).await.unwrap().unwrap();
        assert_eq!(v["connected"], json!(false));
        assert_eq!(
            v["last_error"],
            json!("tls handshake: boom"),
            "kept until the next error"
        );
        let mut out = Vec::new();
        print(&mut out, &v).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("NOT connected to fbhub (last error: tls handshake: boom)")
        );
        cancel.cancel();
    }

    #[test]
    fn bind_replaces_stale_sockets_only() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("ctl.sock");
        drop(bind(&p).unwrap());
        assert!(bind(&p).is_ok(), "stale socket replaced");
        let f = dir.path().join("file");
        std::fs::write(&f, "keep").unwrap();
        assert!(bind(&f).is_err());
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            "keep",
            "never clobbered"
        );
    }

    #[test]
    fn only_root_and_self() {
        assert!(allowed(0));
        assert!(allowed(rustix::process::geteuid().as_raw()));
        assert!(!allowed(
            rustix::process::geteuid().as_raw().wrapping_add(4242)
        ));
    }

    #[test]
    fn query_reports_absent_agents() {
        let e = query(Path::new("/nonexistent/ctl.sock")).unwrap_err();
        assert!(e.contains("/nonexistent/ctl.sock"));
    }
}
