#!/bin/bash
# Local SonarQube scan with quality gate. Needs SONAR_LOCAL_TOKEN.
set -euo pipefail
cd "$(dirname "$0")"
[ -f coverage.out ] || go test -race -count=1 -coverpkg=./... -coverprofile=coverage.out ./...
npx @sonar/scan \
  -Dsonar.host.url="${SONAR_HOST_URL:-http://localhost:9900}" \
  -Dsonar.token="$SONAR_LOCAL_TOKEN" \
  -Dsonar.projectKey=filebrowser-agent-local \
  -Dsonar.projectName=filebrowser-agent-local \
  -Dsonar.qualitygate.wait=true
