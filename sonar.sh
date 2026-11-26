#!/bin/bash
# Local SonarQube scan of the Rust workspace, with quality gate.
# Needs SONAR_LOCAL_TOKEN. scripts/check.sh produces lcov.info first.
set -euo pipefail
cd "$(dirname "$0")"
[ -f lcov.info ] || cargo llvm-cov --locked --workspace --lcov --output-path lcov.info
npx @sonar/scan \
  -Dsonar.host.url="${SONAR_HOST_URL:-http://localhost:9900}" \
  -Dsonar.token="$SONAR_LOCAL_TOKEN" \
  -Dsonar.projectKey=filebrowser-agent-local \
  -Dsonar.projectName=filebrowser-agent-local \
  -Dsonar.qualitygate.wait=true
