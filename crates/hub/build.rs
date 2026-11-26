//! Compiles the two protocols for the hub's side of each, and bakes the
//! release version into the binary. CI sets `VERSION`; local builds get "dev".
//!
//! - Agent protocol: client only. The hub calls agents; it never serves
//!   them, so an agent has nothing on the hub it could invoke.
//! - Hub control API: server (for filebrowser) and client (the `fbhub` CLI).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let version = std::env::var("VERSION").unwrap_or_else(|_| "dev".to_string());
    println!("cargo:rustc-env=APP_VERSION={version}");
    println!("cargo:rerun-if-env-changed=VERSION");
    println!("cargo:rerun-if-changed=../../proto");

    tonic_prost_build::configure()
        .build_client(true)
        .build_server(false)
        // No `connect(addr)` helper: sessions only ever use the connection the
        // agent dialled (see h2.rs); the hub never dials agents.
        .build_transport(false)
        .compile_protos(&["../../proto/agent/v1/agent.proto"], &["../../proto"])?;
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .build_transport(false)
        .compile_protos(&["../../proto/hub/v1/hub.proto"], &["../../proto"])?;
    Ok(())
}
