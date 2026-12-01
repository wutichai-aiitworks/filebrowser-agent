//! fbagent-core: what filebrowser-agent and fbhub must agree on.
//!
//! - [`identity`]: ed25519 node keys, SPKI pins, agent IDs.
//! - [`tls`]: the TLS 1.3 policy and pinning verifiers for both ends.
//! - [`limits`]: protocol constants and caps both ends enforce.
//! - [`enroll`]: the one-time enrollment string (`fbe1.…`).
//! - [`file`]: the hardened reader for root-owned config files.
//! - [`path`]: the virtual path grammar of file RPCs (P2).
//! - [`hubkey`]: authorizations of a new fbhub key by an offline rotation key.
//!
//! Design and threat model: `filebrowser/docs/features/agents.md`.

pub mod enroll;
pub mod file;
pub mod hubkey;
pub mod identity;
pub mod path;
pub mod tls;

/// Protocol constants and resource caps, identical on both ends.
pub mod limits {
    use std::time::Duration;

    /// Major protocol version carried in Hello.
    pub const PROTOCOL_VERSION: u32 = 1;
    /// Cap on every gRPC message, both directions.
    pub const MAX_MSG_BYTES: usize = 1 << 20;
    /// Cap on HTTP/2 header lists.
    pub const MAX_HEADER_BYTES: u32 = 16 << 10;
    /// Cap on concurrent RPCs per agent session (the agent enforces it).
    pub const MAX_CONCURRENT_STREAMS: u32 = 8;
    /// TCP connect and TLS handshake bound, each.
    pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
    /// HTTP/2 ping interval on both ends.
    pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
    /// A connection whose ping goes unanswered this long is dropped.
    pub const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
    /// Cap on one `Open` data chunk.
    pub const MAX_CHUNK_BYTES: usize = 256 << 10;
    /// Cap on the entries of one directory listing; more are truncated.
    pub const MAX_DIR_ENTRIES: usize = 100_000;
    /// Entries per `ReadDir` stream message.
    pub const DIR_BATCH: usize = 512;
}
