# filebrowser-agent

Lets a filebrowser control plane reach the files on remote servers without
SSH, over an outbound, mutually pinned TLS 1.3 connection on WireGuard/VPN.
Everything in this repo is **Rust**. Design and threat model:
`filebrowser/docs/features/agents.md`.

```
 filebrowser ──unix socket──▶ fbhub ◀── pinned TLS 1.3 (agent dials out) ── filebrowser-agent
   (Go)      fbhub.v1.Hub     (CP)  ── HTTP/2 client: fbagent.v1.Agent ──▶   (each server)
```

| Crate | Binary | Role |
|---|---|---|
| `crates/core` (`fbagent-core`) | — | ed25519 node keys, SPKI pins, agent IDs; the `fbe1` enrollment string; TLS 1.3 policy and verifiers for **both** ends; shared limits; hardened config reader |
| `crates/agent` (`filebrowser-agent`) | `filebrowser-agent` | Runs on each target server. Dials fbhub and serves `fbagent.v1.Agent`. gRPC **server only** |
| `crates/hub` (`fbhub`) | `fbhub` | Runs next to filebrowser. Accepts agents and calls them (gRPC **client only** for the agent protocol). Keeps the enrollment registry. Serves filebrowser the local control API `fbhub.v1.Hub` on a Unix socket |

filebrowser is Go, so it doesn't link Rust code. It talks to fbhub through
a client generated from [`proto/hub/v1/hub.proto`](proto/hub/v1/hub.proto).

**Status: P1 (enrollment).** P0 delivered identity, mutual pinning, the
reverse gRPC session, Hello, Heartbeat with liveness enforcement and the
control API (`Status`, `ListAgents`, `Disconnect`). P1 adds one-time
enrollment tokens, the pending → approve → revoke lifecycle and the
persistent registry, which replaces P0's static pin list. File operations
are P2 (read-only) and P3 (write, with no delete in v1).

### Agent lifecycle

```
 admin: fbhub token web-1         ──▶ fbe1.<id>.<secret>.<hub pin>@<addr>   (shown once, 15 min, single use)
 target: filebrowser-agent enroll 'fbe1…'   ──▶ pins hub, presents token ──▶ PENDING (prints fingerprint)
 admin: fbhub approve ID FINGERPRINT        ──▶ ACTIVE   (fingerprint must match: forces the comparison)
 target: systemctl enable --now filebrowser-agent     ──▶ session
 admin: fbhub revoke ID           ──▶ REVOKED: key refused, live session told Revoke,
                                     agent deletes its key and exits 3 (systemd won't restart it)
```

## Security model in one screen

- **Outbound only, over WireGuard/VPN.** The agent never listens. fbhub
  listens only on a concrete VPN address (`0.0.0.0` is refused). It checks
  the source prefix before reading any TLS byte (a `/0` prefix is refused),
  and it bounds concurrent handshakes.
- **TLS 1.3 only, mutual, pinned, no CA.** rustls is built without TLS 1.2,
  and aws-lc-rs is the only crypto provider (`ring`, OpenSSL and native-tls
  are banned in `deny.toml`). There is no resumption, no 0-RTT and no SNI,
  and ALPN `fbagent/1` is required.
- **The verifiers do the whole job, on both ends.** They check identity (the
  pin, or enrollment for agents) *and* possession
  (`verify_tls13_signature`, Ed25519 only). Each end has a test that
  presents a real certificate without its private key:
  `agent/tests/tls.rs::rejects_cp_cert_without_its_key` and
  `hub/tests/hub.rs::rejects_agent_cert_without_its_key`. Both tests fail
  when the check is removed, which was verified by removing it. The same
  was done for the token secret comparison and the closed enrollment
  window.
- **Reverse gRPC over one connection.** The agent is the HTTP/2 *server*
  and fbhub the *client*, and HTTP/2 lets only clients open streams. The
  agent binary has no gRPC client code, and fbhub has no Agent-facing
  server, so `agent_cannot_call_hub` fails by construction.
- **Self-reported data is never trusted.** The agent ID comes from the TLS
  key, and `Hello` must match it.
- **Enrollment is closed by default.** The TLS gate admits an unknown key
  only while a token is outstanding, and only on ALPN `fbagent-enroll/1`,
  which never yields a session. Known keys (pending, revoked) never use the
  window. Tokens hold 256-bit secrets. The hub stores only their SHA-256,
  burns each token on its first attempt (persisted before any other
  check), compares in constant time, and caps the TTL at 15 minutes.
  Enrolling is still a call *from* the hub (`Agent.Enroll`), so the agent
  still can't call the hub.
- **A human compares fingerprints.** Approval requires the fingerprint the
  target printed, so a leaked token alone can't add a rogue agent.
- **The registry holds no secrets.** `state.json` (owner-only, written
  atomically) has public pins and token hashes only. A load-time check
  refuses a hand-edited file whose ID doesn't match its pin.
- **Liveness.** A session whose heartbeat stream ends or stays silent for
  3 intervals is closed, on top of HTTP/2 keepalive at 15 s / 10 s.
- **The control socket has three locks:**
  1. the kernel peer-credential uid check against `allow_uids`;
  2. a socket directory closed to "other" and not group-writable;
  3. socket mode 0660.
  fbhub never deletes anything at the socket path except a stale socket.
- **Caps.** 1 MiB messages, 16 KiB headers, 8 concurrent streams. Configs
  are TOML with unknown keys rejected, and files writable by group or other
  are refused. Release builds use `panic = "abort"` and overflow checks,
  and `unsafe_code` is forbidden.

## Try it locally

```bash
cargo build
d=$(mktemp -d) && chmod 700 "$d" && B=./target/debug
$B/fbhub keygen --key $d/hub.key
cat > $d/hub.toml <<EOT
key = "$d/hub.key"
listen = "127.0.0.1:8443"
allow = ["127.0.0.0/8"]
state = "$d/state.json"
[control]
socket = "$d/control.sock"
allow_uids = [$(id -u)]
EOT
chmod 600 $d/hub.toml
$B/fbhub run --config $d/hub.toml &
S="--socket $d/control.sock"

T=$($B/fbhub token web-1 $S | awk '/^enrollment:/{print $2}')
$B/filebrowser-agent enroll "$T" --key $d/a.key --config $d/agent.toml   # prints id + fingerprint
$B/fbhub enrollments $S                                                    # … pending
$B/fbhub approve <AGENT_ID> <FINGERPRINT> $S
$B/filebrowser-agent run --config $d/agent.toml &
$B/fbhub agents $S
$B/fbhub revoke <AGENT_ID> $S        # the agent deletes $d/a.key and exits 3
```

`deploy/` has documented config examples and hardened systemd units for
both daemons.

## Checks

`scripts/check.sh` runs all of the following and prints one summary block:

1. fmt and clippy `-D warnings`;
2. a build of both binaries;
3. the workspace tests with llvm-cov coverage, which include the
   binary-to-binary e2e test;
4. cargo-deny;
5. the e2e test on its own;
6. the SonarQube quality gate (`./sonar.sh`, which needs
   `SONAR_LOCAL_TOKEN`).
