#!/usr/bin/env bash
# Full pre-commit check for the workspace (fbagent-core, filebrowser-agent, fbhub):
#   fmt · clippy -D warnings · build · tests + coverage (llvm-cov, includes the
#   binary-to-binary e2e test) · cargo-deny · e2e on its own · SonarQube gate.
set -uo pipefail
cd "$(dirname "$0")/.."
declare -a SUMMARY
fail=0
step() {
  local name=$1; shift
  local out
  if out=$("$@" 2>&1); then
    SUMMARY+=("PASS  $name")
  else
    SUMMARY+=("FAIL  $name"); fail=1
    echo "---- $name output ----"; echo "$out" | tail -40
  fi
}

step "cargo fmt --check"             cargo fmt --all --check
step "cargo clippy -D warnings"      cargo clippy --locked --workspace --all-targets -- -D warnings
step "cargo build (both binaries)"   cargo build --locked --workspace
step "cargo test + coverage"         cargo llvm-cov --locked --workspace --lcov --output-path lcov.info
step "cargo deny"                    cargo deny --locked check advisories licenses bans sources
step "e2e: fbhub <-> agent binaries" cargo test --locked -p fbhub --test e2e
step "sonar quality gate"            ./sonar.sh

tests=$(cargo test --locked --workspace 2>/dev/null | awk '/^test result:/{s+=$4} END{print s+0}')
e2e=$(cargo test --locked -p fbhub --test e2e 2>/dev/null | awk '/^test result:/{print $4}')
echo
echo "==== check summary ===="
printf '%s\n' "${SUMMARY[@]}"
echo "tests: $tests passed (core + agent + hub) · e2e binaries: ${e2e:-0} passed"
echo "coverage: $(cargo llvm-cov report --summary-only 2>/dev/null | awk '/^TOTAL/{print $10}') lines"
exit $fail
