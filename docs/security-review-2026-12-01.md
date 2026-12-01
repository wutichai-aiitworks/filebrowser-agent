# Security review and production readiness: filebrowser-agent + fork agents feature

Date: 2026-12-01.

Scope:
- agent repo at `c4a6456` (agent, fbhub, core, protos, deploy);
- filebrowser fork branch `feat/agents-control-plane` at `3e52a06` (`agents/`, `http/agents*.go`, agents UI).

Method:
- Three independent read-only reviews: the agent, fbhub, and the fork. Each got the code and the threat model, not the author's conclusions.
- Every blocker below was then re-checked against the source by hand.
- Dependency scans: `cargo audit`, `cargo deny`, `govulncheck`.
- Secret scan of git history.

## Status update (2026-12-01, step 1)

Fixed, with tests that fail without each fix (mutation-checked):

- **B1** the agent returns the intent; filebrowser (Go) and the browser refuse to sign a challenge that isn't SHA-256 of an intent naming exactly the chosen agent, operation and arguments.
- **B3** fbhub `control.admin_uids` (default `[0]`) for IssueToken, Approve, Revoke, RotateKey and hub rotation; pending pins hidden from non-admins; admin requests logged with uid and caller.
- **B4** intents bind the object (dev, ino, type, size, ctime; replaced file; tree digest for recursive deletes); the agent re-checks it immediately before acting.
- **B5** hub key announcements need an offline rotation key's signature (`[hub] rotation_keys`, written at enrollment); retired hub keys are never dropped; begin/finish serialized; finish switches before announcing.
- **B7** sessions under revoked or retired keys are closed, and file calls refuse them.
- **B2** documented as a residual risk (README, agents.md threat model, UI copy); a full fix needs a separate approval origin or local approver tool.

Still open: B6, B8-B12 and the "should fix" list.

## Verdict: NOT ready for an enterprise production release

The core engineering is strong:
- path jail and resolver;
- TLS 1.3 / Ed25519 pinning;
- enrollment;
- registry crash-safety;
- answer re-validation;
- Landlock and systemd hardening.

No reviewer found a path escape, a panic reachable from remote input, or a leak of keys or tokens.

The headline security claim does not hold yet: a compromised control plane is *not* limited to agent policy.
- **Passkey gates.** A compromised fbhub or filebrowser can turn any honest approval into a different operation.
- **Admin RPCs.** A process running as filebrowser's uid can call every fleet-admin RPC on fbhub directly, which skips filebrowser's password re-check.

Fix the blockers below before an enterprise release.

A read-only deployment would be reasonable for an internal pilot today:
- every root `mode = "ro"`;
- filebrowser login method `json`;
- trusted admins only.

## Blockers (fix before release)

| # | Severity | Finding | Where | Fix |
|---|---|---|---|---|
| B1 | High | **Passkey challenge swap.** The challenge is an opaque SHA-256(intent). Neither filebrowser nor the browser recomputes it from the operation the user chose. fbhub can swap in a challenge for `Delete{/www, recursive}` while the user approves deleting `a.txt`, and the agent accepts it. | `crates/agent/src/approve.rs:257-268`, `service.rs:797-883`; fork `agents/approve.go:28-33`, `AgentFiles.vue:578` | The agent returns the intent fields. The browser and filebrowser rebuild the intent from the chosen op, hash it and compare it with the challenge, refusing on mismatch. The confirm dialog shows those exact fields. Add a hostile-fbhub test. |
| B2 | High (design) | **Compromised filebrowser JS can still choose what gets signed.** WebAuthn has no trusted display, and the origin check only proves the origin is filebrowser. | `approve.rs:363-376` | Short term, state in the threat model that the gates protect against fbhub-only compromise once B1 is fixed. For enterprise, approve on a separate statically hosted origin with its own `rp_id`, or with a local approver CLI. |
| B3 | High | **fbhub has one privilege level.** Anything with filebrowser's uid can call IssueToken, then Approve (pending pins are returned by ListEnrollments), Revoke on the whole fleet (agents delete their keys), and force-finish hub rotation. filebrowser's re-auth is skipped entirely. | `crates/hub/src/control.rs:130-140, 219-235, 295-471` | Add `admin_uids` (default `[0]`) or a root-only admin socket for enrollment, revoke and rotation RPCs. Withhold pending pins from non-admin callers. Fix the threat-model row in §8. |
| B4 | Medium-High | **An approval names a path, not an object.** The control plane can approve deleting `tmp/junk.txt`, then rename `db.sqlite` to that name (rename is ungated by default) and spend the approval on it. Overwrite and recursive delete work the same way. | `approve.rs:187-201`, `write.rs:276-307, 434-446` | Bind (dev, ino, type, size, mtime) into the intent and re-check it under the opened parent before acting. Refuse `delete/overwrite = "passkey"` unless `rename = "passkey"`. |
| B5 | Medium | **Hub-pin takeover persists.** An exclusive `TrustHubKey` from a compromised hub retires the real key and the config pin on every agent. The real hub can't reconnect after a rebuild. Separately, `retired` is capped at 16 and drops the oldest entry, so the config pin is trusted again after 16 rotations. | `crates/agent/src/hubpins.rs:88-109`, `service.rs:886-903` | Never drop the config pin; keep it as a flag. Require hub-key announcements to be signed by an offline rotation key whose public key is listed in `agent.toml`. Warn in `status` when the trusted pins differ from `agent.toml`. |
| B6 | Medium | **Deny globs are case-sensitive**, but APFS and casefold mounts are not. `/r/.SSH/id_ed25519`, `server.PEM` and `.ENV` are served past the shipped defaults. | `crates/agent/src/files.rs:122-133` | Use `.case_insensitive(true)`, NFC-normalise patterns and paths, or resolve each component to its on-disk name. |
| B7 | Medium | **A session under a retired key survives rotation and revoke.** A compromised agent keeps its old TLS connection; it still gets file ops for the old ID and is still listed. | `crates/hub/src/hub.rs:407-427, 604-619`; `files.rs:211-235` | Close sessions under retired pins when rotation completes. Have revoke close every session under the record's pins. `target()` refuses a session whose pin is no longer active. |
| B8 | Medium | **No fbhub-side deadline on calls forwarded to agents.** The custom H2 channel only sends a `grpc-timeout` header. A hung agent can tie up the 8 control streams, which stalls *all* agents. Streams can be held for up to 1 h (listings) or 24 h (downloads). | `crates/hub/src/files.rs:252-299`, `write.rs:90-478`, `control.rs:146` | `tokio::time::timeout` on every forwarded call; a per-agent semaphore; a higher control stream limit; a minimum-throughput deadline on streams. |
| B9 | Medium | **Agents routes don't check the login method.** Under `noauth`, every agent file route is open to anyone. Under proxy/SSO, enrollment, revoke and rotation can't be done from the UI. | fork `http/agents.go:32-49, 330-338` | Register the routes only for `json` login, or for proxy with an explicit opt-in. Add a step-up that works with SSO (passkey). |
| B10 | Medium | **Known-vulnerable dependencies.** govulncheck reports 24 reachable vulnerabilities: 21 in Go's standard library and 3 pinned in `go.mod` (`andybalholm/brotli` 1.2.2→1.2.7, `klauspost/compress` 1.19.1→1.20.2, `gorilla/websocket` 1.5.3). The standard-library ones are fixed only in 1.26.11, while the local toolchain is 1.26.4 and the build images float on `golang:1.26`. Rust: `sha2 0.11.2` is yanked. | fork `go.mod`, Dockerfiles, CI | Bump the modules and pin `GO_VERSION=1.26.11` or later in Dockerfiles and CI. `cargo update -p sha2`. Run govulncheck in CI. |
| B11 | Medium | **Release supply chain.** `install.sh` checks `SHA256SUMS` from inside the same tarball, not the signature. There is no anti-rollback (an older signed release still verifies) and no rollback binary. `-dirty` builds can be released, and base images are not pinned by digest. | `deploy/install.sh:24`, `deploy/verify-release.sh`, `scripts/package.sh:25`, `scripts/ci/linux.Dockerfile` | `install.sh` calls `verify-release.sh` against `/etc` allowed_signers. Sign a manifest with name, version and sha256, and refuse downgrades. Refuse dirty builds; pin images by digest; keep the signing key on a hardware token. |
| B12 | Release hygiene | **Not releasable as-is.** The fork's `main` has 124 uncommitted files, including the 8 GHSA fixes. The branch is unmerged and both repos are unpushed and untagged. amd64 packages and `install-macos.sh` have never been run. | | Land the fork WIP, rebase, tag `v0.1.0`, then run the staging pilot. |

## Should fix (before or shortly after release)

**Unsafe defaults:**
- `delete = "passkey"` combined with the default `overwrite = "allow"` lets the control plane zero every file.
- Fix: `delete = "passkey"` implies `overwrite` (and rename) `= "passkey"` unless explicitly opted out.
- Code: `crates/agent/src/config.rs:119-127, 356-361`.

**Writes need only the session token:**
- In the fork, uploads, new files, chmod and ungated overwrites need only the JWT.
- The JWT is in localStorage and in a cookie without HttpOnly or Secure, and the server can't revoke it.
- Fix: optional `create` / `chmod = "passkey"` gates, or a short-lived step-up token for agent writes.

**Approver registration trusts the control plane:**
- The `[[approvers]]` snippet is built by filebrowser JS. A compromised UI can plant its own key, and root pastes it.
- Fix: an agent-side `filebrowser-agent approver add` that shows a key fingerprint and checks a fresh assertion.
- Code: fork `Agents.vue:808-858`, `utils/agents.ts:231-246`.

**Rename of a parent directory skips deny globs:**
- `/logs/secret` renamed to `/logs/pub` exposes `/logs/secret/**`.
- Fix: walk the directory's descendants, as delete does.
- Code: `crates/agent/src/write.rs:240-269`.

**No disk quota on rw roots:**
- Fix: add `min_free_bytes` / quota.
- Sweep stale `.fbagent-put-*` temp files at startup.

**Hub key rotation race:**
- Concurrent begin and finish can leave a different key on disk from the one being served; the fleet breaks at the next restart.
- Fix: serialise them with a mutex; rename and persist before announcing exclusivity.
- Code: `crates/hub/src/hub.rs:713-792`.

**Logs and audit:**
- Paths up to 1 MiB are logged before validation (amplification).
- Hello fields are relayed unsanitised.
- Admin RPCs carry no attribution, and failed approvals are not logged.
- In the fork: overwrites on ungated roots are logged as uploads; chmod mode, rename replace and approver are not logged; hub messages are logged with `%s` (use `%q`).

**Password re-check has no rate limit:**
- Fix: share the limiter with login.
- Code: fork `http/agents.go:330`.

**Sandbox default is best-effort:**
- The `agent.toml` written by `enroll` falls back to `[sandbox] landlock = "best-effort"`.
- Fix: default to `required` on Linux.

**Enrollment token on the command line:**
- It is visible in `/proc` and shell history.
- Fix: accept it on stdin or from a file.

**WebAuthn hardening:**
- signCount check; optional `require_device_bound` (refuse synced passkeys).
- Per-root approver lists.
- Log the credential ID and nonce of every approval.

**Files and keys on disk:**
- Require `agent.toml` to be owned by root.
- Zeroize key bytes.
- Refuse `nlink > 1` for Open and Chmod on macOS.

**fork:**
- Reject Unicode Cf (bidi) characters in names.
- Check the fbhub socket's peer uid.
- Add `frame-ancestors 'none'`.

## Enterprise gaps (not vulnerabilities)

**Audit:**
- A structured, append-only audit sink with client IP, outcome and approver.
- Currently: plain `log.Printf` in the fork, journald or an unrotated file on the agent.

**Observability:**
- No metrics: sessions, refusals, approvals, forward latency, registry write latency.
- No health or readiness probe.

**HA and backup:**
- No `flock` on `state.json`.
- Restoring an old `state.json` brings revoked agents back.
- An old `hub.key` cuts off every agent.
- Document consistent backup and restore, and add a generation counter.

**Upgrade and rollback:**
- An older binary refuses a newer `state.json` (`deny_unknown_fields`, `FORMAT=1`).
- `install.sh` keeps changed units as `.new` and never restarts services.

**Separation of duties:**
- Any admin can issue a token, approve it, rotate keys and write files.
- There is no two-person rule.

**SSO:**
- The password re-check makes agent administration unusable behind proxy/SSO login.

**Scale:**
- `LimitNOFILE=4096` is below `MAX_AGENTS=10000`.
- Admin announcements to agents run one at a time.

**Key custody:**
- Plain PKCS#8 on disk; no TPM/KMS/HSM option.

## Checked and found sound

**Paths:**
- Path grammar and resolver: never opens anything, refuses absolute links, caps link depth.
- Deny checks run on both the requested and the resolved path.
- Open uses `O_NOFOLLOW|O_NONBLOCK` and refuses the protected inodes.

**Writes:**
- Each write opens the parent as its own `Dir` and names one component.
- Exclusive 0600 temp file; trailer byte count and SHA-256 checked before commit.
- Unapproved replaces are downgraded to NOREPLACE.

**TLS:**
- TLS 1.3 only, Ed25519 only, with proof of key possession.
- Exactly one certificate; no resumption, 0-RTT or SNI.
- ALPN is checked after the handshake.

**Enrollment:**
- 80-bit token ID, 256-bit secret, only a hash stored.
- Burned before any other check; constant-time compare; TTL capped.

**WebAuthn primitives:**
- Nonce single-use; type, origin, rpIdHash, UP/UV and signature checked.
- Strict SPKI parsing.

**fbhub:**
- Re-validates agent answers: names, kinds, sizes, RealPath, Open/Put trailers.
- Agent error text is sanitised and length-capped.

**Registry:**
- Persistence is atomic and crash-safe.
- Key files 0600, checked at load.

**Fork:**
- Every agents route goes through `withAdmin`, which loads the user from the DB.
- CSRF: the cookie is accepted for GET only and is SameSite=Strict.
- Downloads: attachment, nosniff, sandbox CSP.
- No `v-html`.
- 16 KiB body caps.

**Other:**
- systemd units are strongly hardened; Landlock rules match what the code needs.
- No secrets in the git history of either repo.

## Suggested order

1. **B1, B3, B4, B5 and B7** close the "compromised control plane" gaps. B2's threat-model text goes in the same change.
2. **B10 and B11**: dependencies and supply chain, which are mechanical.
3. **B6, B8 and B9**, then the unsafe defaults.
4. **B12**: land the fork WIP, tag, then the staging pilot.

After that, re-run this review on the changes.
