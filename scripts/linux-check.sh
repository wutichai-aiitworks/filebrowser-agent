#!/usr/bin/env bash
# Linux-only gates, in containers (works from macOS with Docker):
#   1. clippy -D warnings and the full test suite on Linux, which includes
#      the Landlock suite (crates/agent/tests/sandbox.rs);
#   2. systemd-analyze security on both shipped units, offline: exposure
#      must be <= 1.5 ("OK").
#   3. both daemons running under the shipped units with systemd as PID 1,
#      landlock = "required", serving a read and a write (systemd-smoke.sh).
#   4. a signed release: verification accepts only the genuine tarball, and
#      install.sh installs cleanly (scripts/ci/package-test.sh).
# Usage: scripts/linux-check.sh [rust|units|systemd|package]   (default: all)
set -euo pipefail
cd "$(dirname "$0")/.."
PLATFORM="${PLATFORM:-linux/arm64}"
IMAGE=fbagent-linux-ci
MAX_EXPOSURE="${MAX_EXPOSURE:-1.5}"
what="${1:-all}"
# Built once from scripts/ci/linux.Dockerfile (cached afterwards).
docker build -q --platform "$PLATFORM" -t "$IMAGE" -f scripts/ci/linux.Dockerfile scripts/ci >/dev/null

if [[ "$what" == all || "$what" == rust ]]; then
  docker run --rm --platform "$PLATFORM" \
    -v "$PWD":/src:ro -w /src \
    -v fbagent-linux-cargo:/usr/local/cargo/registry \
    -v fbagent-linux-target:/target -e CARGO_TARGET_DIR=/target \
    "$IMAGE" sh -c '
      cargo clippy --locked --workspace --all-targets -- -D warnings &&
      cargo test --locked --workspace 2>&1 | tee /tmp/t.log | grep -E "^test result|FAILED|panicked" &&
      ! grep -q FAILED /tmp/t.log &&
      grep -q "landlock_confines_the_agent_to_its_roots_key_config_and_hub ... ok" /tmp/t.log'
  echo "PASS linux: clippy + tests (incl. Landlock)"
fi

if [[ "$what" == all || "$what" == units ]]; then
  docker run --rm --platform "$PLATFORM" -v "$PWD/deploy":/deploy:ro "$IMAGE" sh -c "
    fail=0
    for u in filebrowser-agent fbhub; do
      line=\$(systemd-analyze security --offline=true /deploy/\$u.service 2>&1 | grep 'Overall exposure')
      echo \"\$line\"
      score=\$(echo \"\$line\" | sed -E 's/.*: ([0-9.]+) .*/\\1/')
      awk -v s=\"\$score\" -v m=$MAX_EXPOSURE 'BEGIN{exit !(s<=m)}' || fail=1
    done
    exit \$fail"
  echo "PASS units: systemd-analyze exposure <= $MAX_EXPOSURE"
fi

if [[ "$what" == all || "$what" == systemd ]]; then
  docker run --rm --platform "$PLATFORM" -v "$PWD":/src:ro -w /src \
    -v fbagent-linux-cargo:/usr/local/cargo/registry \
    -v fbagent-linux-target:/target -e CARGO_TARGET_DIR=/target \
    "$IMAGE" cargo build --locked --workspace --quiet
  c=$(docker run -d --platform "$PLATFORM" --privileged --cgroupns=host \
    -v /sys/fs/cgroup:/sys/fs/cgroup:rw --tmpfs /run --tmpfs /run/lock \
    -v "$PWD":/src:ro -v fbagent-linux-target:/target:ro \
    "$IMAGE" /lib/systemd/systemd)
  trap 'docker rm -f "$c" >/dev/null' EXIT
  for _ in $(seq 1 50); do
    docker exec "$c" systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break
    sleep 0.2
  done
  docker exec "$c" sh /src/scripts/ci/systemd-smoke.sh
  echo "PASS systemd: services run under the hardened units with Landlock required"
fi

if [[ "$what" == all || "$what" == package ]]; then
  keys=$(mktemp -d)
  ssh-keygen -q -t ed25519 -N '' -C release -f "$keys/release"
  ssh-keygen -q -t ed25519 -N '' -C other -f "$keys/other"
  echo "filebrowser-agent-release namespaces=\"filebrowser-agent-release\" $(cat "$keys/release.pub")" > "$keys/signers"
  echo "filebrowser-agent-release namespaces=\"filebrowser-agent-release\" $(cat "$keys/other.pub")" > "$keys/other-signers"
  echo test | ssh-keygen -q -Y sign -f "$keys/other" -n filebrowser-agent-release > "$keys/other.sig"
  rm -rf dist
  RELEASE_KEY="$keys/release" VERSION=0.0.0-ci ./scripts/package.sh "${PLATFORM##*/}" >/dev/null
  docker run --rm --platform "$PLATFORM" -v "$PWD":/src:ro -v "$PWD/dist":/dist:ro -v "$keys":/keys:ro \
    "$IMAGE" sh /src/scripts/ci/package-test.sh
  rm -rf "$keys"
  echo "PASS package: signed release verified and installed"
fi
