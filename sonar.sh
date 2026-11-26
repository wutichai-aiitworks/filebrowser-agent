#!/bin/bash
# Local SonarQube scan (Rust agent + Go CP library) with quality gate.
# Needs SONAR_LOCAL_TOKEN. scripts/check.sh produces the coverage reports.
set -euo pipefail
cd "$(dirname "$0")"
[ -f lcov.info ] || cargo llvm-cov --locked --lcov --output-path lcov.info
[ -f cp-go/coverage.out ] || (cd cp-go && go test -race -count=1 -coverpkg=./... -coverprofile=coverage.out ./...)
npx @sonar/scan \
  -Dsonar.host.url="${SONAR_HOST_URL:-http://localhost:9900}" \
  -Dsonar.token="$SONAR_LOCAL_TOKEN" \
  -Dsonar.projectKey=filebrowser-agent-local \
  -Dsonar.projectName=filebrowser-agent-local \
  -Dsonar.qualitygate.wait=true
