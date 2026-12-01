# Deployment diagram (Archify)

filebrowser-agent and fbhub with the filebrowser control plane, pinned to
commit f6ff449 (security review step 1: object-bound approvals with intent check,
fbhub admin tier, signed hub key rotation, stale sessions closed).

Open `deployment.html`. Regenerate from `candidate.json`:
`archify finalize architecture candidate.json deployment.html --repo-root . --quality showcase`.
