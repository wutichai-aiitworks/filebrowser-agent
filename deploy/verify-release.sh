#!/bin/sh
# Verifies a release tarball's signature BEFORE it is extracted:
#
#   verify-release.sh filebrowser-agent-<v>-linux-<arch>.tar.gz /etc/filebrowser-agent/release-signers
#
# The signers file is the trust anchor and must come from you, not from the
# download: one line per release key,
#   filebrowser-agent-release namespaces="filebrowser-agent-release" ssh-ed25519 AAAA…
# Needs only ssh-keygen (OpenSSH ≥ 8.1). Exits non-zero unless the
# signature is valid for that exact file.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 TARBALL ALLOWED_SIGNERS" >&2; exit 2; }
tarball=$1 signers=$2
[ -f "$tarball" ] && [ -f "$tarball.sig" ] && [ -f "$signers" ] || {
  echo "missing $tarball, $tarball.sig or $signers" >&2; exit 2; }
ssh-keygen -Y verify -f "$signers" -I filebrowser-agent-release \
  -n filebrowser-agent-release -s "$tarball.sig" < "$tarball"
