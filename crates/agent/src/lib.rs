//! filebrowser-agent: exposes this host's files to a filebrowser control
//! plane (fbhub) over an outbound, mutually pinned TLS 1.3 connection.
//!
//! Design and threat model: `filebrowser/docs/features/agents.md`.

pub mod agent;
pub mod approve;
pub mod config;
#[cfg(unix)]
pub mod ctl;
pub mod files;
pub mod hubpins;
pub mod sandbox;
pub mod service;
pub mod write;

pub use fbagent_core::{identity, limits, tls};

/// Release version, baked in by build.rs from `VERSION` ("dev" locally).
pub const VERSION: &str = env!("APP_VERSION");
