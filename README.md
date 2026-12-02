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

**Status: P5 (passkey-approved delete, overwrite and rename, and the remaining hardening).** P0 delivered identity, mutual
pinning, the reverse gRPC session, Hello, Heartbeat with liveness
enforcement and the control API (`Status`, `ListAgents`, `Disconnect`). P1
added one-time enrollment tokens, the pending → approve → revoke lifecycle
and the persistent registry. P2 adds `Stat`, `Lstat`, `RealPath`, `ReadDir`
and `Open` over a root-owned local policy (`[[roots]]`, `[limits]`,
`[deny]`), forwarded by fbhub to exactly one agent. P3 adds `Put`,
`CreateExcl`, `MkdirAll`, `Rename` and opt-in `Chmod` on roots marked
`mode = "rw"` (P3 has no delete; P5 adds passkey-approved delete and
optional passkey gates on overwrite and rename). P4 adds Landlock, hardened
systemd units with an exposure gate, a per-IP handshake limit, crash-safe
key rotation and signed release packages.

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
- **Two privilege levels on the socket.** `allow_uids` (filebrowser) may
  read status and enrollments and use files. Changing the fleet (issue a
  token, approve, revoke, rotate an agent's or fbhub's key) also needs the
  peer uid in `admin_uids`, default `[0]`: root with the `fbhub` CLI. A
  pending agent's fingerprint is shown only to admins. So a compromised
  filebrowser can't enroll a rogue agent, revoke the fleet or touch hub
  keys. Adding filebrowser's uid to `admin_uids` brings those actions back
  to the UI, and takes that protection away.
- **Stale sessions die.** When a key rotation completes or an agent is
  revoked, every session under a key that is no longer active is closed,
  and file calls refuse such a session even before it closes.
- **Caps.** 1 MiB messages, 16 KiB headers, 8 concurrent streams. Configs
  are TOML with unknown keys rejected, and files writable by group or other
  are refused. Release builds use `panic = "abort"` and overflow checks,
  and `unsafe_code` is forbidden.

## File access (P2)

The agent's root-owned `agent.toml` is the final authority: it lists the
exported roots, limits and deny globs, and nothing in the protocol can
widen it (see `deploy/agent.toml.example`). The control plane names files
by a virtual path, `/` for the list of roots and `/<root>/…` inside one.

- **One grammar, three checks.** `fbagent-core::path` refuses anything that
  `path.Clean` would change, control characters, over-long names or paths,
  and bad root names. The agent, fbhub and filebrowser all apply it. It is
  fuzzed with proptest (`crates/core/tests/path_fuzz.rs`).
- **Jail.** Each root is a `cap-std` directory capability opened at start.
  Symlinks are resolved by the agent's own resolver: one `lstat`/`readlink`
  at a time, through the capability, never opening anything, at most 40
  links, no absolute targets, no `..` above the root. `Dir::canonicalize`
  isn't used because it opens the final component on platforms without
  `O_PATH`, which blocks on a FIFO. The operation then runs on the resolved
  path with the last component not followed.
- **Deny globs** match the requested *and* the resolved path, so a symlink
  can't route around them. Denied entries are left out of listings without
  being counted.
- **Open** refuses non-regular files (opened `O_NONBLOCK`) and the agent's
  own key and config by device and inode, so a hard link can't export them.
  It streams 256 KiB chunks paced to `max_bandwidth_bps`, then a trailer
  with the byte count and SHA-256.
- **The control plane distrusts the agent.** fbhub re-validates every name,
  kind, size and `RealPath` result, caps listings at 100 000, and recomputes
  the trailer's count and hash, ending the stream with `DATA_LOSS` on any
  mismatch. filebrowser checks all of it again.
- **Limits.** `max_streams` concurrent file RPCs (one HTTP/2 stream stays
  free for the heartbeat), a deadline per call and per chunk, never on an
  enrollment connection.
- **Audit.** Every operation logs one `agent-op` line on the agent and one
  in fbhub, carrying filebrowser's user and request ID (`x-fb-user`,
  `x-fb-req`), so one click can be traced end to end.

The escape suite (`crates/agent/tests/files.rs`) covers `..`, absolute
paths, symlinks out (file and directory), a symlink swap race, NUL and
control characters, non-UTF-8 and long names, FIFOs, hard links to the
key, deny globs through symlinks and dangerous roots. The hostile-agent
tests (`crates/hub/tests/hub.rs`) cover bad names, wrong names, `RealPath`
into another root, bad hashes, extra data, missing trailers, non-files,
out-of-order and oversized chunks.

## Writes (P3)

Only roots the local policy marks `mode = "rw"` accept writes. Delete, and
the optional passkey gates on overwrite and rename, are P5 (below).

- **Parent handle, single name.** Every write resolves the parent
  directory inside the root (same resolver and deny checks as reads), opens
  it as its own capability, and names one component inside it. A symlink
  swapped into the path afterwards can't redirect the write.
- **Atomic, verified uploads.** `Put` streams a header, ≤256 KiB chunks and
  a trailer with the byte count and SHA-256. The agent writes
  `.fbagent-put-<random>` (0600, exclusive) beside the target, checks the
  trailer, sets the mode (the replaced file's, or 0644) and mtime, fsyncs,
  and renames with `RENAME_NOREPLACE` (macOS `RENAME_EXCL`) unless
  `replace`. Anything short of a verified trailer removes the temp file.
  `max_file_bytes` per root caps one upload.
- **fbhub re-checks the stream** (chunk sizes, the cap, the recomputed
  trailer) and forwards the trailer only if it matches, so a corrupted
  upload never commits. It also refuses writes to roots the agent reported
  as read-only before any round trip.
- **Rename** stays within one root and moves a symlink itself; with
  `replace` it only replaces a file. **Chmod** needs `chmod = true` on the
  root, takes 0-0777 only, and never acts through a link.
- **systemd:** list every rw root in `ReadWritePaths=` (see the unit).

The write suite (`crates/agent/tests/write.rs`) covers read-only roots,
symlinked parents and targets pointing out, deny globs, size caps, bad
trailers, abandoned uploads, no-replace races, rename and chmod rules, and
a live parent-swap race; none may leave a trace inside or outside the root.

## Hardening (P4)

- **Landlock.** Before its runtime starts, the agent confines itself
  (`[sandbox] landlock = "required" | "best-effort" | "off"`): each root
  through the jail's own directory handle (read-only, or the write rights
  for `rw`), its key directory, its config read-only, resolver files, TCP
  connect to the hub's port only and no bind (ABI ≥ 4), and no signals or
  abstract sockets outside (ABI ≥ 6). The result is reported in Hello and
  shown in filebrowser ("Landlock" or "reduced isolation", e.g. on macOS).
- **systemd.** Both units add the full hardening set (`ProtectProc`,
  `ProcSubset`, `ProtectClock`, `RestrictSUIDSGID`, `PrivateMounts`, a tight
  syscall filter, IP allow lists, …). `systemd-analyze security` scores
  them 1.2 (agent, 1.1 before the P5 admin socket added `AF_UNIX`) and 1.2 (hub), gated at ≤ 1.5. The agent unit allows the
  `landlock_*` syscalls explicitly: systemd 252's `@system-service` lacks
  them, which made the kernel look Landlock-less (found by the systemd smoke
  test). `PrivateUsers=` is deliberately off: it would remap filebrowser's
  uid in fbhub's control-socket check.
- **Handshake limit.** `handshakes_per_ip_per_min` (default 10) per source
  IP, before any TLS byte, on top of `allow` and `max_handshakes`.
- **Key rotation** (`fbhub rotate ID`, or Rotate key in filebrowser). The
  agent writes `agent.key.next`; fbhub records it (both keys admitted);
  then the agent renames it over its key and reconnects, which completes the
  rotation: the record takes the new key and ID, and the old key is retired
  (refused, even while an enrollment window is open). An agent that drops
  off mid-way finishes on reconnect; one that lost its next key keeps its old
  key and the rotation is abandoned.
- **Signed releases.** `RELEASE_KEY=… scripts/package.sh arm64|amd64` builds
  static musl binaries and signs the tarball with an SSH ed25519 key
  (`ssh-keygen -Y sign`, namespace `filebrowser-agent-release`). Targets
  verify it against an allowed-signers file you install out of band, before
  extracting: `deploy/verify-release.sh TARBALL SIGNERS`. The tarball's
  `install.sh` checks its internal manifest, installs binaries, users,
  units and example configs, never overwrites an edited file, and starts
  nothing.

## Passkey approvals: delete, overwrite, rename (P5)

Three per-root settings gate destructive operations behind a passkey:

| Setting | Values | Gated |
|---|---|---|
| `delete` | `"never"` (default), `"passkey"` | every delete |
| `overwrite` | `"allow"` (default), `"passkey"` | replacing an existing file: `Put` with `replace`, or `Rename` with `replace` onto a file |
| `rename` | `"allow"` (default), `"passkey"` | every `Rename` (rename or move) |

Each gated operation must be approved by a person whose passkey public key
root listed in agent.toml (`[[approvers]]`). The **agent** verifies the
approval; fbhub only relays it.

- `BeginApproval` (a delete, overwrite or rename op) returns a single-use
  nonce (2 min), the **intent** text and the WebAuthn challenge
  `SHA-256(intent)`. The intent names the agent, the operation and every
  argument (path and recursion; path; from, to and replace), the **object
  found there** (`object=kind:dev:ino:size:ctime_ns`, `replaces=` for a
  rename's destination, `entries=` and a `tree=` digest of everything under
  a recursive delete), the nonce and the expiry. It refuses to issue a
  challenge for an operation the root forbids or doesn't gate.
- **The client checks before anyone signs.** filebrowser (Go) and the
  browser both verify that the challenge is the SHA-256 of the intent and
  that the intent names exactly the agent, operation and arguments the
  person chose, so a compromised fbhub can't swap in the challenge of
  another operation (say, a recursive delete of the root).
- **An approval is bound to the object, not the name.** Just before acting
  the agent re-checks the object (and a recursive delete's tree) under the
  opened parent; renaming another file into the approved name, changing
  the file, or adding anything under an approved directory makes the
  approval fail with "changed since it was approved".
- `Delete`, `Put`'s header and `Rename` carry the nonce and assertion. The
  agent spends the nonce, then checks the credential is a listed
  approver, `clientDataJSON` (type, challenge, an allowed origin, not
  cross-origin), the authenticator data (RP ID hash; user present and user
  verified), and the ES256/Ed25519 signature over
  `authenticatorData ‖ SHA-256(clientDataJSON)`.
- A recursive delete walks the tree first (links not followed) and is
  refused, removing nothing, if anything inside is denied or is the agent's
  own key or config. Links are removed as links.
- **No clobber without approval.** On an `overwrite = "passkey"` root an
  unapproved `replace` is treated as no-replace: `PERMISSION_DENIED` if the
  file exists, and the final `RENAME_NOREPLACE` refuses a file that appears
  during the upload, so a race can't turn into an unapproved overwrite.
- An overwrite approval names the target file, not the new content: the
  approver allows replacing that file once. A rename onto an existing file
  is an overwrite too, so it needs an approval when either gate is on.
- The audit line names the approver.
- **What the passkey gate does not cover.** WebAuthn has no trusted
  display: the passkey prompt shows the site, not the operation. If
  filebrowser *itself* is compromised, the JavaScript it serves can show one
  operation and ask the passkey to sign another. The gate protects against
  a compromised fbhub (or a tampered relay), not a compromised filebrowser;
  that needs approvals on a separate origin or a local approver tool.

## fbhub key rotation (P5)

fbhub can replace its own key without re-enrolling a single agent
(`fbhub rotate-hub begin --rotation-key PATH`, then `finish` or
`force-finish`, as root).

**A new hub key needs an offline rotation key.** Agents record a hub key
only with an authorization: an ed25519 signature over
`fbagent-hubkey/1\npin=<new pin>\n` by a rotation key listed in agent.toml
(`[hub] rotation_keys`). Create one on offline media with
`fbhub rotation-keygen --key /media/usb/rotation.key`, list its pin in
hub.toml (`rotation_keys`; new agents get it at enrollment and
`filebrowser-agent enroll` writes it to agent.toml) and in agent.toml on
existing agents. Without rotation keys, hub key rotation is refused. So a
compromised fbhub can't make agents trust a key of its own or retire the
real one.

1. **Begin.** fbhub writes its next key beside the current one
   (`hub.key.next`, 0600) and returns the statement to sign;
   `--rotation-key` signs it and fbhub, after checking the signature
   against `rotation_keys`, announces the key with it (`TrustHubKey`) to
   every agent, live or as it connects. The agent records it in `<agent key>.hubpins`
   (0600; the root-owned agent.toml stays untouched) and from then on accepts
   either key. fbhub keeps serving the current key.
2. **Finish.** Refused while an active agent hasn't recorded the next key
   (it would have to re-enroll), unless forced. fbhub tells connected agents
   the new key is now their only one, replaces `hub.key`, swaps its TLS
   identity and closes sessions; agents reconnect within seconds. An agent
   that was offline at the finish but had recorded the key reconnects and is
   told then.
3. **Retire.** The exclusive announcement retires every other hub key on the
   agent, the agent.toml pin included, and a retired key is never trusted
   again: a leaked old hub key can't impersonate fbhub, and a replayed
   announcement can't undo the rotation. Retired keys are never forgotten
   (a full list of 256 refuses further rotations instead). Set `hub.pin` in
   agent.toml to the new pin for future enrollments; `status` reports
   `hub_pins_differ_from_config` until then.

A restart resumes a rotation in progress, completes a finish that crashed
after replacing the key file, and abandons one whose next key is gone.

## Local admin socket (P5)

With `[ctl] socket = "/run/filebrowser-agent/ctl.sock"` in agent.toml, the
running agent answers one JSON status line on that socket: connected since,
last error, sessions, isolation, roots and the hub keys it trusts.
`filebrowser-agent status` (as root) then adds the live view:

```
running:     yes, connected to fbhub for 1840 s
isolation:   landlock (abi 6, full)
trusts hub:  sha256:…
```

It is read-only (nothing can be changed through it), 0600, and checks the
peer's credentials: root and the agent's own user only. It is bound before
the Landlock sandbox, so the confined agent never needs the right to create
socket files. The unit allows `AF_UNIX` and provides `/run/filebrowser-agent`.

## Releases: SBOM and macOS (P5)

- Every release tarball carries a **CycloneDX 1.5 SBOM** per binary
  (`sbom/filebrowser-agent.cdx.json`, `sbom/fbhub.cdx.json`, made by
  `cargo-cyclonedx` for the release target, runtime dependencies only). They
  are in the tarball's `SHA256SUMS`, so the release signature covers them.
- **macOS** (reduced tier: path jail, no Landlock):
  `RELEASE_KEY=… scripts/package-macos.sh arm64|amd64` builds a signed
  tarball with the agent, a launchd job and `install-macos.sh` (hidden
  `_fbagent` user, `/usr/local/{etc,var}/filebrowser-agent`, never starts
  anything). launchd keeps the agent alive only while its key exists, so a
  revoked agent (which deletes its key) stays stopped. Verify it with
  `deploy/verify-release.sh` as on Linux. fbhub is Linux-only.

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
admin_uids = [$(id -u)]   # local try-out only; production keeps the default [0]
EOT
chmod 600 $d/hub.toml
$B/fbhub run --config $d/hub.toml &
S="--socket $d/control.sock"

T=$($B/fbhub token web-1 $S | awk '/^enrollment:/{print $2}')
$B/filebrowser-agent enroll "$T" --key $d/a.key --config $d/agent.toml   # prints id + fingerprint
$B/fbhub enrollments $S                                                    # … pending
$B/fbhub approve <AGENT_ID> <FINGERPRINT> $S
mkdir $d/data && echo hi > $d/data/a.txt
printf '\n[[roots]]\nname = "data"\npath = "%s"\n' "$d/data" >> $d/agent.toml
$B/filebrowser-agent status --config $d/agent.toml                       # shows the root
$B/filebrowser-agent run --config $d/agent.toml &
$B/fbhub agents $S                   # then browse it in filebrowser: Settings > Agents > Browse
$B/fbhub revoke <AGENT_ID> $S        # the agent deletes $d/a.key and exits 3
```

`deploy/` has documented config examples and hardened systemd units for
both daemons, and `deploy/macos/` the launchd job and installer.

## Checks

`scripts/check.sh` runs all of the following and prints one summary block:

1. fmt and clippy `-D warnings`;
2. a build of both binaries;
3. the workspace tests with llvm-cov coverage, which include the
   binary-to-binary e2e test;
4. cargo-deny;
5. the e2e test on its own;
6. the SonarQube quality gate (`./sonar.sh`, which needs
   `SONAR_LOCAL_TOKEN`);
7. with Docker, the Linux gates (`scripts/linux-check.sh`): clippy and all
   tests on Linux including the Landlock suite; `systemd-analyze security`
   ≤ 1.5 for both units; both daemons booted under the shipped units with
   systemd as PID 1, Landlock required, serving a read and a write; and a
   signed release that verifies (tampered, wrong-signer and foreign
   signatures refused) and installs. Without Docker these show as SKIP.

## CI (Woodpecker)

`.woodpecker/main-ci.yml` is the only pipeline. It runs on branch pushes
(not `main`), manual runs and `v*` tags, never on pull requests:

| Step | Gate |
|---|---|
| `test` | workspace tests with llvm-cov (`lcov.info` for Sonar), including the binary e2e test; fails unless the Landlock suite actually ran |
| `lint` | `cargo fmt --check`, clippy `-D warnings` |
| `cargo-deny` | advisories, licences, bans, sources (`deny.toml`) |
| `gitleaks` | secret scan (`.gitleaks.toml`) |
| `units` | `systemd-analyze security` ≤ 1.5 on both units (`scripts/ci/units-gate.sh`, shared with `linux-check.sh`) |
| `sonar` | SonarQube quality gate |
| `trivy` | HIGH/CRITICAL fixable vulnerabilities in both images (`.trivyignore`); binaries are built with `cargo auditable`, so the Rust crates are scanned too |
| `build-and-push` | multi-arch images, only after every gate passed |

Images (static musl on distroless, non-root 65532, tagged `latest` and
the version from `scripts/ci/image-version.sh`):
`$REGISTRY_NAMESPACE/fbhub` (sidecar next to filebrowser) and
`$REGISTRY_NAMESPACE/filebrowser-agent`. See `Dockerfile` for mounts.

CI never holds the release signing key. Signed tarballs for systemd hosts
are still built offline with `RELEASE_KEY=… scripts/package.sh`.

Secrets: `SONAR_TOKEN`, `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`,
`REGISTRY_NAMESPACE`, `DISCORD_WEBHOOK` (the same as filebrowser).

filebrowser's pipeline does not build this repo. Its Go client's contract
test against these binaries runs locally, from the filebrowser checkout:
`FBHUB_BIN=…/target/debug/fbhub FBAGENT_BIN=…/target/debug/filebrowser-agent
go test ./agents -run TestRealFbhub`.
