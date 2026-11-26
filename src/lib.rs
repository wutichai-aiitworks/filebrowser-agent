//! filebrowser-agent: exposes this host's files to a filebrowser control
//! plane over an outbound, mutually pinned TLS 1.3 connection.
//!
//! Design and threat model: `filebrowser/docs/features/agents.md`.

pub mod agent;
pub mod config;
pub mod identity;
pub mod service;
pub mod tls;

/// Release version, baked in by build.rs from `VERSION` ("dev" locally).
pub const VERSION: &str = env!("APP_VERSION");
