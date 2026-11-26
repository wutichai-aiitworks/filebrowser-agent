//! Compiles the wire protocol (Agent server side only) and bakes the
//! release version into the binary. CI sets `VERSION`; local builds get "dev".

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let version = std::env::var("VERSION").unwrap_or_else(|_| "dev".to_string());
    println!("cargo:rustc-env=APP_VERSION={version}");
    println!("cargo:rerun-if-env-changed=VERSION");
    println!("cargo:rerun-if-changed=../../proto/agent/v1/agent.proto");

    tonic_prost_build::configure()
        // The agent only ever serves; it must not even contain client code
        // for its own service.
        .build_client(false)
        .build_server(true)
        .compile_protos(&["../../proto/agent/v1/agent.proto"], &["../../proto"])?;
    Ok(())
}
