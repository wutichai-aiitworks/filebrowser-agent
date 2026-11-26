#!/usr/bin/env bash
# Full pre-commit check for both halves of the protocol:
#   Rust agent  — fmt, clippy -D warnings, tests + coverage (llvm-cov), cargo-deny
#   Go CP (cp-go) — gofmt, vet, codegen freshness, race tests + coverage, fuzz, govulncheck
#   Interop     — real Go hub against the real Rust binary
#   SonarQube   — quality gate over both
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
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
in_go() { (cd "$ROOT/cp-go" && "$@"); }
gofmt_check() { local f; f=$(in_go gofmt -l .); [ -z "$f" ] || { echo "$f"; return 1; }; }
gen_check() {
  local tmp; tmp=$(mktemp -d); cp -R cp-go/gen "$tmp/gen"
  ./scripts/gen-proto.sh && diff -r "$tmp/gen" cp-go/gen; local rc=$?; rm -rf "$tmp"; return $rc
}

# Rust agent
step "cargo fmt --check"          cargo fmt --check
step "cargo clippy -D warnings"   cargo clippy --locked --all-targets -- -D warnings
step "cargo test + coverage"      cargo llvm-cov --locked --lcov --output-path lcov.info
step "cargo deny"                 cargo deny --locked check advisories licenses bans sources
step "cargo build (agent binary)" cargo build --locked

# Go control-plane library
step "gofmt"                      gofmt_check
step "go vet"                     in_go go vet ./...
step "proto codegen fresh"        gen_check
step "go test -race + coverage"   in_go go test -race -count=1 -coverpkg=./... -coverprofile=coverage.out ./...
step "fuzz smoke (ParsePin 10s)"  in_go go test -run='^$' -fuzz=FuzzParsePin -fuzztime=10s ./identity/
step "govulncheck"                in_go govulncheck ./...

# Cross-language
step "interop: Go hub <-> Rust agent" \
  env FBAGENT_BIN="$ROOT/target/debug/filebrowser-agent" bash -c 'cd cp-go && go test -race -count=1 -run Interop -v ./hub/ | tee /dev/stderr | grep -q "^--- PASS: TestInteropRustAgentSession" && ! go test -count=1 -run Interop ./hub/ 2>&1 | grep -q "^--- SKIP"'

step "sonar quality gate"         ./sonar.sh

rust_tests=$(cargo test --locked 2>/dev/null | awk '/^test result:/{s+=$4} END{print s+0}')
go_tests=$(in_go go test -count=1 -json ./... 2>/dev/null | grep -c '"Action":"pass","Package":"[^"]*","Test"')
interop=$(cd cp-go && FBAGENT_BIN="$ROOT/target/debug/filebrowser-agent" go test -count=1 -run Interop -v ./hub/ 2>/dev/null | grep -c '^--- PASS')
echo
echo "==== check summary ===="
printf '%s\n' "${SUMMARY[@]}"
echo "tests: rust $rust_tests passed · go $go_tests passed · interop (Go hub <-> Rust agent) $interop passed"
echo "coverage: rust $(cargo llvm-cov report --summary-only 2>/dev/null | awk '/^TOTAL/{print $10}') lines · go $(in_go go tool cover -func=coverage.out 2>/dev/null | awk '/^total:/{print $3}') statements"
exit $fail
