# Container images of the two binaries, built and pushed by .woodpecker/main-ci.yml:
#
#   --target fbhub  -> $REGISTRY_NAMESPACE/fbhub              control-plane sidecar next to filebrowser
#   --target agent  -> $REGISTRY_NAMESPACE/filebrowser-agent  the agent, for hosts that run containers
#
# Hosts with systemd should prefer the signed release tarball (scripts/package.sh):
# its hardened units, install.sh and offline release signature are not part of
# these images. The images are built in CI and are not signed with the release key.
#
# Binaries are static musl like scripts/package.sh, compiled natively for each
# platform (buildx runs the other architecture under QEMU), so aws-lc needs no
# cross toolchain.
#
#   docker buildx build --platform linux/amd64,linux/arm64 --target fbhub \
#     --build-arg VERSION=v0.1.0 -t fbhub:local .

ARG RUST_VERSION=1.97

## 1. Build both binaries (protoc for the tonic build scripts, cmake + musl for aws-lc)
FROM rust:${RUST_VERSION}-bookworm AS builder
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler musl-tools cmake \
 && rm -rf /var/lib/apt/lists/* \
 && rustup target add "$(uname -m)-unknown-linux-musl" \
 && cargo install --locked cargo-auditable@0.7.4 \
 && rm -rf /usr/local/cargo/registry
WORKDIR /src
COPY . .
ARG TARGETARCH
# build.rs bakes VERSION into `fbhub version` / `filebrowser-agent version`.
ARG VERSION=dev
ENV VERSION=${VERSION}
RUN --mount=type=cache,id=fbagent-cargo-${TARGETARCH},target=/usr/local/cargo/registry \
    --mount=type=cache,id=fbagent-target-${TARGETARCH},target=/src/target \
    set -eu; \
    T="$(uname -m)-unknown-linux-musl"; \
    # `cargo auditable` embeds the crate list in each binary, so Trivy (CI image
    # scan) and other scanners see the Rust dependencies, not just the base image.
    cargo auditable build --locked --release --target "$T" -p filebrowser-agent -p fbhub; \
    mkdir -p /out; \
    cp "target/$T/release/filebrowser-agent" "target/$T/release/fbhub" /out/

## 2a. fbhub. Mount hub.toml, hub.key and the state/socket directories; the
##     process runs as the distroless nonroot user (65532), so those files must
##     be readable by it. filebrowser reaches it over the control socket, so the
##     socket directory is a volume shared with the filebrowser container, and
##     filebrowser's uid (1000 in its image) goes in [control] allow_uids.
FROM gcr.io/distroless/static-debian12:nonroot AS fbhub
ARG VERSION=dev
LABEL org.opencontainers.image.title="fbhub" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.description="filebrowser-agent control-plane hub (sidecar next to filebrowser)"
COPY --from=builder /out/fbhub /usr/local/bin/fbhub
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/fbhub"]
CMD ["run", "--config", "/etc/fbhub/hub.toml"]

## 2b. filebrowser-agent. Mount agent.toml, the key and each root. Landlock
##     (`[sandbox] landlock = "required"`) needs a kernel with Landlock and a
##     seccomp profile that allows its syscalls (Docker's default does).
FROM gcr.io/distroless/static-debian12:nonroot AS agent
ARG VERSION=dev
LABEL org.opencontainers.image.title="filebrowser-agent" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.description="filebrowser-agent: serves a target server's files to fbhub over pinned TLS 1.3"
COPY --from=builder /out/filebrowser-agent /usr/local/bin/filebrowser-agent
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/filebrowser-agent"]
CMD ["run", "--config", "/etc/filebrowser-agent/agent.toml"]
