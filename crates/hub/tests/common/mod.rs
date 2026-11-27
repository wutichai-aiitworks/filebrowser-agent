//! Shared test helpers.

#![allow(dead_code, clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use fbagent_core::identity::Pin;
use fbhub::registry::{Redeem, Registry};

/// Makes `pin` an active agent through the real path (token, redeem,
/// approve), so tests never need a back door into the registry.
pub fn activate(reg: &Registry, pin: &Pin) {
    let name = format!("t-{}", &pin.agent_id()[..10]);
    let t = reg.issue(&name, "", Duration::from_secs(60)).unwrap();
    reg.redeem(&Redeem {
        token_id: &t.id,
        secret: t.secret.as_slice(),
        pin,
        reported_host: "test",
        remote: "127.0.0.1:1".parse().unwrap(),
    })
    .unwrap();
    reg.approve(&pin.agent_id(), pin).unwrap();
}

/// An in-memory registry in which exactly `pins` are active.
pub fn registry(pins: &[Pin]) -> Arc<Registry> {
    let reg = Arc::new(Registry::memory());
    for p in pins {
        activate(&reg, p);
    }
    reg
}
