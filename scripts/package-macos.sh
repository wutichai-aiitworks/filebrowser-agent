#!/usr/bin/env bash
# Builds a signed macOS release of filebrowser-agent (P5), on a Mac:
#
#   RELEASE_KEY=~/.ssh/fbagent-release scripts/package-macos.sh [arm64|amd64]
#
# Produces in dist/:
#   filebrowser-agent-<version>-macos-<arch>.tar.gz   the agent binary, the
#        launchd job, install-macos.sh, the example config, a CycloneDX SBOM
#        (sbom/) and a SHA256SUMS manifest inside
#   …tar.gz.sig     SSH signature (namespace filebrowser-agent-release)
#   …tar.gz.sha256  checksum, for convenience
#
# Verify on the target with deploy/verify-release.sh, as on Linux. fbhub is
# not packaged for macOS (it runs next to filebrowser, on Linux).
# Needs: cargo-cyclonedx (cargo install --locked cargo-cyclonedx).
set -euo pipefail
cd "$(dirname "$0")/.."
ARCH="${1:-arm64}"
case "$ARCH" in
  arm64) TARGET=aarch64-apple-darwin ;;
  amd64) TARGET=x86_64-apple-darwin ;;
  *) echo "arch must be arm64 or amd64" >&2; exit 2 ;;
esac
[ "$(uname -s)" = Darwin ] || { echo "build macOS releases on macOS" >&2; exit 2; }
: "${RELEASE_KEY:?set RELEASE_KEY to the ed25519 SSH release signing key}"
command -v cargo-cyclonedx >/dev/null || { echo "cargo-cyclonedx is required for the SBOM" >&2; exit 2; }
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
NAME="filebrowser-agent-$VERSION-macos-$ARCH"
OUT="dist/$NAME"
mkdir -p dist
rm -rf "$OUT" "$OUT.tar.gz"*

cargo build --locked --release --target "$TARGET" -p filebrowser-agent --quiet
mkdir -p "$OUT/bin" "$OUT/deploy/macos" "$OUT/sbom"
cp "target/$TARGET/release/filebrowser-agent" "$OUT/bin/"

# The SBOM is written beside the crate's Cargo.toml; generate it in a copy.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tar -cf - --exclude=./target --exclude=./dist --exclude=./.git . | tar -C "$tmp" -xf -
(cd "$tmp" && cargo cyclonedx -q --format json --spec-version 1.5 --target "$TARGET" --no-build-deps)
cp "$tmp/crates/agent/filebrowser-agent.cdx.json" "$OUT/sbom/"

cp deploy/agent.toml.example deploy/verify-release.sh "$OUT/deploy/"
cp deploy/macos/filebrowser-agent.plist "$OUT/deploy/macos/"
cp deploy/macos/install-macos.sh "$OUT/install-macos.sh"
echo "$VERSION" > "$OUT/VERSION"
( cd "$OUT" && find . -type f ! -name SHA256SUMS | sort | sed 's|^\./||' \
    | xargs shasum -a 256 > SHA256SUMS )
tar -czf "$OUT.tar.gz" -C dist "$NAME"
rm -rf "$OUT"
ssh-keygen -q -Y sign -f "$RELEASE_KEY" -n filebrowser-agent-release "$OUT.tar.gz"
( cd dist && shasum -a 256 "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
echo "$OUT.tar.gz (+ .sig, .sha256)"
