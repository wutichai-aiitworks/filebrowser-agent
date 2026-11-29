# Linux CI image for scripts/linux-check.sh and scripts/package.sh: Rust,
# protoc (tonic build scripts), clippy, systemd (unit gate and smoke test),
# musl tools for the static release binaries, and cargo-cyclonedx for the
# SBOMs shipped in each release (P5).
FROM rust:1.97-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler systemd musl-tools cmake \
 && rm -rf /var/lib/apt/lists/* \
 && rustup component add clippy \
 && rustup target add aarch64-unknown-linux-musl x86_64-unknown-linux-musl \
 && cargo install --locked cargo-cyclonedx@0.5.10 \
 && rm -rf /usr/local/cargo/registry
