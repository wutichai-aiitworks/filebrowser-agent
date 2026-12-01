//! Authorizations of a new fbhub key (hub key rotation).
//!
//! An agent records a hub key fbhub announces only if it comes with an
//! authorization: an ed25519 signature over [`statement`] by a *rotation
//! key*, whose pin root listed in agent.toml (`[hub] rotation_keys`). The
//! rotation key is kept offline, never on the hub host. So a compromised
//! fbhub can't make agents trust a key of its choosing (or retire the real
//! one): it can only relay authorizations an operator made.
//!
//! A key once retired stays retired on the agent, so a replayed
//! authorization of an old key does nothing.

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};

use crate::identity::{ED25519_SPKI_PREFIX, NodeKey, Pin};

/// Cap on rotation keys listed in a config.
pub const MAX_ROTATION_KEYS: usize = 4;

/// The exact text a rotation key signs to authorize hub key `pin`.
pub fn statement(pin: &Pin) -> String {
    format!("fbagent-hubkey/1\npin={pin}\n")
}

/// An authorization: the rotation key's SPKI and its signature.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Authorization {
    pub authorizer: Vec<u8>,
    pub signature: Vec<u8>,
}

impl Authorization {
    /// Signs the authorization of `pin` with the rotation key `k`.
    pub fn sign(k: &NodeKey, pin: &Pin) -> Self {
        Self {
            authorizer: k.spki(),
            signature: k.sign(statement(pin).as_bytes()),
        }
    }

    /// Checks it authorizes `pin`, signed by one of `allowed`. Returns the
    /// rotation key's pin.
    pub fn verify(&self, pin: &Pin, allowed: &[Pin]) -> Result<Pin, String> {
        if allowed.is_empty() {
            return Err("no rotation keys are configured".into());
        }
        let who = Pin::of_spki(&self.authorizer)
            .map_err(|_| "the authorizer is not an ed25519 key".to_string())?;
        if !allowed.iter().any(|p| p.ct_eq(&who)) {
            return Err(format!("{who} is not a listed rotation key"));
        }
        let raw = &self.authorizer[ED25519_SPKI_PREFIX.len()..];
        UnparsedPublicKey::new(&ED25519, raw)
            .verify(statement(pin).as_bytes(), &self.signature)
            .map_err(|_| "the authorization's signature does not verify".to_string())?;
        Ok(who)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorizes_exactly_one_key_by_a_listed_signer() {
        let (rot, other, hub, hub2) = (
            NodeKey::generate().unwrap(),
            NodeKey::generate().unwrap(),
            NodeKey::generate().unwrap().pin(),
            NodeKey::generate().unwrap().pin(),
        );
        let a = Authorization::sign(&rot, &hub);
        assert_eq!(a.verify(&hub, &[rot.pin()]), Ok(rot.pin()));
        assert!(a.verify(&hub2, &[rot.pin()]).is_err(), "another key");
        assert!(a.verify(&hub, &[other.pin()]).is_err(), "unlisted signer");
        assert!(a.verify(&hub, &[]).is_err(), "nothing configured");
        let forged = Authorization {
            authorizer: rot.spki(),
            signature: other.sign(statement(&hub).as_bytes()),
        };
        assert!(forged.verify(&hub, &[rot.pin()]).is_err(), "wrong signer");
        let junk = Authorization {
            authorizer: vec![1, 2, 3],
            signature: vec![],
        };
        assert!(junk.verify(&hub, &[rot.pin()]).is_err());
        assert_eq!(statement(&hub), format!("fbagent-hubkey/1\npin={hub}\n"));
    }
}
