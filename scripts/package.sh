#!/usr/bin/env bash
# Builds a signed release for one Linux architecture (static musl binaries):
#
#   RELEASE_KEY=~/.ssh/fbagent-release scripts/package.sh [arm64|amd64]
#
# Produces in dist/:
#   filebrowser-agent-<version>-linux-<arch>.tar.gz       binaries, units,
#        example configs, install.sh, CycloneDX SBOMs (sbom/), and a
#        SHA256SUMS manifest inside
#   …tar.gz.sig     SSH signature (namespace filebrowser-agent-release)
#   …tar.gz.sha256  checksum, for convenience (the signature is what counts)
#
# RELEASE_KEY is an ed25519 SSH private key kept offline; publish its public
# half to targets out of band as an allowed_signers line (see
# deploy/verify-release.sh). The signing key never enters the repo.
set -euo pipefail
cd "$(dirname "$0")/.."
ARCH="${1:-arm64}"
case "$ARCH" in
  arm64) TARGET=aarch64-unknown-linux-musl ;;
  amd64) TARGET=x86_64-unknown-linux-musl ;;
  *) echo "arch must be arm64 or amd64" >&2; exit 2 ;;
esac
: "${RELEASE_KEY:?set RELEASE_KEY to the ed25519 SSH release signing key}"
VERSION="${VERSION:-$(git describe --tags --always --dirty 2>/dev/null || echo dev)}"
NAME="filebrowser-agent-$VERSION-linux-$ARCH"
IMAGE=fbagent-linux-ci
mkdir -p dist
rm -rf "dist/$NAME" "dist/$NAME.tar.gz"*

docker build -q --platform "linux/$ARCH" -t "$IMAGE-$ARCH" -f scripts/ci/linux.Dockerfile scripts/ci >/dev/null
docker run --rm --platform "linux/$ARCH" -v "$PWD":/src:ro -w /src \
  -v "fbagent-$ARCH-cargo":/usr/local/cargo/registry -v "fbagent-$ARCH-target":/target \
  -v "$PWD/dist":/dist -e CARGO_TARGET_DIR=/target -e VERSION="$VERSION" \
  "$IMAGE-$ARCH" sh -c "
    cargo build --locked --release --target $TARGET -p filebrowser-agent -p fbhub --quiet &&
    mkdir -p /dist/$NAME/bin /dist/$NAME/sbom &&
    cp /target/$TARGET/release/filebrowser-agent /target/$TARGET/release/fbhub /dist/$NAME/bin/ &&
    mkdir /tmp/s && tar -C /src --exclude=./target --exclude=./dist --exclude=./.git -cf - . | tar -C /tmp/s -xf - &&
    cd /tmp/s && cargo cyclonedx -q --format json --spec-version 1.5 \
      --target $TARGET --no-build-deps &&
    cp crates/agent/filebrowser-agent.cdx.json crates/hub/fbhub.cdx.json /dist/$NAME/sbom/"

mkdir -p "dist/$NAME/deploy"
cp deploy/filebrowser-agent.service deploy/fbhub.service deploy/agent.toml.example \
   deploy/hub.toml.example deploy/verify-release.sh "dist/$NAME/deploy/"
cp deploy/install.sh "dist/$NAME/install.sh"
echo "$VERSION" > "dist/$NAME/VERSION"
( cd "dist/$NAME" && find . -type f ! -name SHA256SUMS | sort | sed 's|^\./||' \
    | xargs shasum -a 256 > SHA256SUMS )
tar -czf "dist/$NAME.tar.gz" -C dist "$NAME"
rm -rf "dist/$NAME"
ssh-keygen -q -Y sign -f "$RELEASE_KEY" -n filebrowser-agent-release "dist/$NAME.tar.gz"
( cd dist && shasum -a 256 "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
echo "dist/$NAME.tar.gz (+ .sig, .sha256)"
