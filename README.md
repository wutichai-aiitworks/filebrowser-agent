# filebrowser-agent

A small **Rust** agent that exposes a server's files to a filebrowser control
plane (CP). The CP side is the Go library in [`cp-go/`](cp-go), which
filebrowser imports. Design and threat model:
`filebrowser/docs/features/agents.md`.

**Status: P0 (protocol skeleton).** It covers identity, mutual pinning, the
reverse gRPC session, Hello and Heartbeat. There are no file operations yet
(P2 read-only, P3 write, no delete in v1), and enrollment is P1.

## Security model in one screen

- **Outbound only, over WireGuard/VPN.** The agent dials the CP and never
  listens on a network socket.
- **TLS 1.3 only, mutual, pinned.** rustls is built without TLS 1.2 support,
  with aws-lc-rs as the only crypto provider. `ring`, OpenSSL and native-tls
  are banned in `deny.toml`. Each side has an ed25519 key generated on its own
  host and checks the peer's SPKI SHA-256 on every handshake. There is no CA,
  no resumption, no 0-RTT and no SNI, and ALPN `fbagent/1` is required.
- **The custom verifier does the whole job.** It checks identity (the pin)
  *and* possession (`verify_tls13_signature`, Ed25519 only).
  `tests/tls.rs::rejects_cp_cert_without_its_key` fails if the possession
  check is removed; this was verified by deliberately removing it.
- **Reverse gRPC over one HTTP/2 connection.** The agent is the HTTP/2
  *server* and the CP the *client*. In HTTP/2 only clients open streams, so
  the agent can't invoke anything on the CP. The agent binary doesn't even
  contain gRPC client code (`build_client(false)`).
- **Caps.** 1 MiB messages, 16 KiB headers, 8 concurrent streams, HTTP/2
  keepalive at 15 s / 10 s. Release builds use `panic = "abort"` and overflow
  checks, and `unsafe_code` is forbidden.

## Layout

| Path | What |
|---|---|
| `proto/agent/v1` | Wire protocol, shared by both sides |
| `src/` | Rust agent: `identity`, `tls`, `service`, `agent`, `config`, CLI |
| `tests/tls.rs` | Agent against a fake rustls CP: session, every refusal path |
| `cp-go/` | Go CP library: `identity`, `wire`, `hub` (filebrowser imports this) |
| `cp-go/hub/interop_test.go` | Real Go hub against the real Rust binary |
| `cp-go/internal/testagent` | Go reference agent, used only as a peer in hub unit tests |
| `cp-go/cmd/fbhub-dev` | Development-only CP for manual runs |

Pins and agent IDs are byte-for-byte identical in both languages. A shared
test vector is asserted in `src/identity.rs` and
`cp-go/identity/vector_test.go`.

## Try it locally

```bash
cargo build && (cd cp-go && go build -o ../fbhub-dev ./cmd/fbhub-dev)
AP=$(./target/debug/filebrowser-agent keygen --key /tmp/a.key | awk '/fingerprint/{print $2}')
./fbhub-dev -key /tmp/hub.key -agent "$AP"        # prints "control plane pin: sha256:…"
# put that pin into agent.toml (see deploy/agent.toml.example), chmod 644
./target/debug/filebrowser-agent run --config agent.toml
```

## Checks

`scripts/check.sh` runs all of the following and prints one summary block:
- **Rust:** fmt, clippy `-D warnings`, tests with llvm-cov coverage, cargo-deny.
- **Go:** gofmt, vet, a proto codegen freshness check, race tests with
  coverage, a fuzz smoke test, govulncheck.
- **Interop:** the cross-language test.
- **SonarQube:** the quality gate over both languages (`./sonar.sh`, which
  needs `SONAR_LOCAL_TOKEN`).
