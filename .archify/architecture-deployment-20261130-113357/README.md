# Deployment diagram (Archify)

Code-backed deployment view of fbhub + filebrowser-agent with the filebrowser
control plane, pinned to revision c4a6456 (26 source references, checked by archify finalize --repo-root); P5 shown as built: passkey approvals verified on the agent for delete and, on roots that gate them, overwrite and rename; fbhub key rotation (hub.key.next, agent .hubpins); the agent's read-only ctl.sock.

Canonical copy, plus the API/core activity-flow document, lives in the
filebrowser fork: `docs/architect/filebrowser-agent-deployment.html` and
`docs/architect/filebrowser-agent-flows.html`.
