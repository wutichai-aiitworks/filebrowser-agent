//! fbhub: the control-plane hub. It runs next to filebrowser, accepts
//! filebrowser-agent connections on the VPN address, and gives filebrowser
//! a local control API over a Unix socket.
//!
//! ```text
//!  filebrowser ──unix socket (uid-checked)──▶ fbhub ◀──pinned TLS 1.3── agent
//!   (Go)            fbhub.v1.Hub              │        (agent dials out)
//!                                             └──HTTP/2 client: fbagent.v1.Agent──▶
//! ```
//!
//! Design and threat model: `filebrowser/docs/features/agents.md`.

pub mod config;
pub mod control;
pub mod files;
pub mod h2;
pub mod hub;
pub mod registry;
pub mod write;

pub use fbagent_core::{identity, limits, tls};

/// Generated protocol types.
pub mod pb {
    /// Agent protocol, client side only.
    pub mod agent {
        tonic::include_proto!("fbagent.v1");
    }
    /// Local control API, server and client.
    pub mod hub {
        tonic::include_proto!("fbhub.v1");
    }
}

/// Release version, baked in by build.rs from `VERSION` ("dev" locally).
pub const VERSION: &str = env!("APP_VERSION");
