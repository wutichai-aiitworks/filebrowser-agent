#!/usr/bin/env bash
# Regenerates gen/ from proto/. Generated code is committed so builds never
# need protoc.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf cp-go/gen
mkdir -p cp-go/gen
protoc -I proto \
  --go_out=cp-go/gen --go_opt=paths=source_relative \
  --go-grpc_out=cp-go/gen --go-grpc_opt=paths=source_relative \
  proto/agent/v1/agent.proto
