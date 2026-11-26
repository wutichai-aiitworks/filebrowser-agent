#!/usr/bin/env bash
# Full pre-commit check: format, vet, generated code freshness, race tests
# with coverage, fuzz smoke, govulncheck, SonarQube gate. Prints a summary.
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
fmtcheck() { local f; f=$(gofmt -l .); [ -z "$f" ] || { echo "$f"; return 1; }; }
gencheck() {
  local tmp; tmp=$(mktemp -d); cp -R gen "$tmp/gen"
  ./scripts/gen-proto.sh && diff -r "$tmp/gen" gen; local rc=$?; rm -rf "$tmp"; return $rc
}
step gofmt fmtcheck
step "go vet" go vet ./...
step "proto codegen fresh" gencheck
step "go test -race" go test -race -count=1 -coverpkg=./... -coverprofile=coverage.out ./...
step "fuzz smoke (ParsePin 10s)" go test -run='^$' -fuzz=FuzzParsePin -fuzztime=10s ./identity/
step govulncheck govulncheck ./...
step "sonar quality gate" ./sonar.sh

echo
echo "==== check summary ===="
printf '%s\n' "${SUMMARY[@]}"
echo "tests: $(go test -count=1 -json ./... 2>/dev/null | grep -c '"Action":"pass","Package":"[^"]*","Test"') passed"
echo "coverage: $(go tool cover -func=coverage.out 2>/dev/null | awk '/^total:/{print $3}')"
exit $fail
