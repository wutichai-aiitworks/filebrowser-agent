# filebrowser-agent

A small agent that exposes a server's files to a [filebrowser](../filebrowser)
control plane (CP). Design and threat model:
`filebrowser/docs/features/agents.md`.

**Status: P0 (protocol skeleton).** It covers identity, mutual pinning, the
reverse gRPC session, Hello and Heartbeat. There are no file operations yet
(they arrive in P2 read-only and P3 write), and enrollment is P1.

## Security model in one screen

- **Outbound only.** The agent dials the CP over the VPN / WireGuard network
  and never listens on a network socket.
- **TLS 1.3 only, mutual, pinned.** Each side has an ed25519 key generated
  on its own host. Each side checks the peer's SPKI SHA-256 on every
  handshake. There is no CA, and there are no session tickets and no 0-RTT.
  ALPN `fbagent/1` is required.
- **Reverse gRPC over one HTTP/2 connection.** The agent is the HTTP/2
  *server* and the CP the *client*. In HTTP/2 only clients open streams, so
  the agent can't invoke anything on the CP. Even Heartbeat is a stream the
  CP calls.
- **CP refuses connections early.** Source IPs outside the `Allow` prefixes
  are dropped before TLS, and concurrent handshakes are capped. The
  self-reported agent ID must equal the ID derived from the key.
- **Caps.** 1 MiB messages, 16 KiB headers, 8 concurrent streams per agent,
  HTTP/2 keepalive at 15 s, deadlines on unary calls, panic recovery.

## Layout

| Path | What |
|---|---|
| `proto/agent/v1` | Wire protocol (`scripts/gen-proto.sh` regenerates `gen/`, which is committed) |
| `identity/` | Keys, pins, agent IDs, self-signed certs |
| `wire/` | TLS configs, single-connection listener/dialer, gRPC option sets |
| `agent/` | Agent runtime and service |
| `hub/` | CP side; filebrowser imports this |
| `cmd/filebrowser-agent` | The agent CLI |
| `cmd/fbhub-dev` | Development-only CP for manual testing |

## Try it locally

```bash
go build ./cmd/...
./fbhub-dev -key /tmp/hub.key -agent "$(./filebrowser-agent keygen --key /tmp/a.key | awk '/fingerprint/{print $2}')"
# prints "control plane pin: sha256:…", copy it into agent.yaml (see deploy/agent.yaml.example)
chmod 644 agent.yaml && ./filebrowser-agent run --config agent.yaml
```

## Checks

`scripts/check.sh` runs gofmt, vet, a codegen freshness check, race tests
with coverage, a fuzz smoke test, govulncheck and the SonarQube gate
(`./sonar.sh`, which needs `SONAR_LOCAL_TOKEN`).
