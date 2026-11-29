#!/usr/bin/env bash
# P5 macOS package gate (on a Mac, no root): builds a release with a
# throwaway key and checks it verifies, is complete, carries an SBOM, and
# that the launchd job and installer are well-formed. The installer itself
# (root, creates a user) is not executed here.
set -euo pipefail
cd "$(dirname "$0")/../.."
keys=$(mktemp -d)
trap 'rm -rf "$keys"' EXIT
ssh-keygen -q -t ed25519 -N '' -C release -f "$keys/release"
echo "filebrowser-agent-release namespaces=\"filebrowser-agent-release\" $(cat "$keys/release.pub")" > "$keys/signers"
arch=$(uname -m); [ "$arch" = x86_64 ] && arch=amd64
RELEASE_KEY="$keys/release" VERSION=0.0.0-ci ./scripts/package-macos.sh "$arch" >/dev/null
T="dist/filebrowser-agent-0.0.0-ci-macos-$arch.tar.gz"
sh deploy/verify-release.sh "$T" "$keys/signers" >/dev/null
cp "$T" "$keys/t.tar.gz"; cp "$T.sig" "$keys/t.tar.gz.sig"; printf x >> "$keys/t.tar.gz"
if sh deploy/verify-release.sh "$keys/t.tar.gz" "$keys/signers" >/dev/null 2>&1; then echo "tampered tarball accepted"; exit 1; fi
tar -xzf "$T" -C "$keys"
d="$keys/filebrowser-agent-0.0.0-ci-macos-$arch"
(cd "$d" && shasum -a 256 -c --quiet SHA256SUMS)
"$d/bin/filebrowser-agent" version >/dev/null
file "$d/bin/filebrowser-agent" | grep -q 'Mach-O'
plutil -lint "$d/deploy/macos/filebrowser-agent.plist" >/dev/null
sh -n "$d/install-macos.sh"
s="$d/sbom/filebrowser-agent.cdx.json"
grep -q '"bomFormat": *"CycloneDX"' "$s" && grep -q '"name": *"rustls"' "$s"
if grep -q '"name": *"landlock"' "$s"; then echo "macOS SBOM lists Linux-only landlock"; exit 1; fi
grep -q 'sbom/filebrowser-agent.cdx.json' "$d/SHA256SUMS"
echo "MACOS-PACKAGE-OK"
