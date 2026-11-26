#!/usr/bin/env bash
# Regenerates gen/ from proto/. Generated code is committed so builds never
# need protoc.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf gen
mkdir -p gen
protoc -I proto \
  --go_out=gen --go_opt=paths=source_relative \
  --go-grpc_out=gen --go-grpc_opt=paths=source_relative \
  proto/agent/v1/agent.proto
