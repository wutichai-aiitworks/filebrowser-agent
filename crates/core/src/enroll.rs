//! The one-time enrollment string an admin hands to a new agent:
//!
//! ```text
//! fbe1.<token id>.<secret>.<hub pin>@<hub address>
//! ```
//!
//! - token id: 16 lower-case base32 chars (10 random bytes). Not secret; it
//!   names the token in logs and in `CancelToken`.
//! - secret: 256 random bits, unpadded base64url. The hub stores only
//!   [`hash_secret`] of it, burns the token on the first attempt and gives
//!   it a short TTL.
//! - hub pin: the agent pins the hub **before** it sends anything, so a
//!   MITM during enrollment learns nothing.
//! - hub address: `host:port` on the WireGuard/VPN network.
//!
//! None of the encodings can produce `.` or `@`, so the split is
//! unambiguous.

use std::fmt;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::identity::Pin;

/// Version prefix of the enrollment string.
pub const PREFIX: &str = "fbe1";
/// Length of a token ID.
pub const TOKEN_ID_LEN: usize = 16;
/// Upper bound on an enrollment string, so parsing is bounded.
pub const MAX_LEN: usize = 512;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EnrollError {
    #[error("enrollment string is malformed")]
    Malformed,
    #[error("enrollment string has an unsupported version (want {PREFIX})")]
    Version,
    #[error("enrollment string has a malformed token id")]
    TokenId,
    #[error("enrollment string has a malformed secret")]
    Secret,
    #[error("enrollment string has a malformed hub pin")]
    Pin,
    #[error("enrollment string has a malformed hub address (want host:port)")]
    Address,
    #[error("random: {0}")]
    Random(String),
}

/// A parsed enrollment string. `Debug` never prints the secret.
#[derive(Clone)]
pub struct EnrollToken {
    pub id: String,
    secret: Zeroizing<[u8; 32]>,
    pub hub_pin: Pin,
    pub address: String,
}

impl EnrollToken {
    pub fn new(id: String, secret: [u8; 32], hub_pin: Pin, address: String) -> Self {
        Self {
            id,
            secret: Zeroizing::new(secret),
            hub_pin,
            address,
        }
    }

    /// The raw secret. Handle with care: it is a bearer credential until
    /// the hub burns it.
    pub fn secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Strictly parses an enrollment string (surrounding whitespace is
    /// ignored, because it is usually pasted).
    pub fn parse(s: &str) -> Result<Self, EnrollError> {
        let s = s.trim();
        if s.len() > MAX_LEN {
            return Err(EnrollError::Malformed);
        }
        let (left, address) = s.rsplit_once('@').ok_or(EnrollError::Malformed)?;
        let parts: Vec<&str> = left.split('.').collect();
        let [prefix, id, secret, pin] = parts[..] else {
            return Err(EnrollError::Malformed);
        };
        if prefix != PREFIX {
            return Err(EnrollError::Version);
        }
        if !valid_token_id(id) {
            return Err(EnrollError::TokenId);
        }
        let raw = Zeroizing::new(
            BASE64URL_NOPAD
                .decode(secret.as_bytes())
                .map_err(|_| EnrollError::Secret)?,
        );
        let secret: [u8; 32] = raw.as_slice().try_into().map_err(|_| EnrollError::Secret)?;
        let hub_pin = Pin::parse(pin).map_err(|_| EnrollError::Pin)?;
        if !valid_address(address) {
            return Err(EnrollError::Address);
        }
        Ok(Self::new(
            id.to_string(),
            secret,
            hub_pin,
            address.to_string(),
        ))
    }
}

impl fmt::Display for EnrollToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{PREFIX}.{}.{}.{}@{}",
            self.id,
            BASE64URL_NOPAD.encode(self.secret.as_slice()),
            self.hub_pin,
            self.address
        )
    }
}

impl fmt::Debug for EnrollToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnrollToken")
            .field("id", &self.id)
            .field("secret", &"<redacted>")
            .field("hub_pin", &self.hub_pin)
            .field("address", &self.address)
            .finish()
    }
}

/// Whether `id` is a well-formed token ID.
pub fn valid_token_id(id: &str) -> bool {
    id.len() == TOKEN_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// Whether `a` looks like `host:port` with a non-zero port.
pub fn valid_address(a: &str) -> bool {
    a.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty()
            && !host.contains(['@', '/', ' '])
            && port.parse::<u16>().is_ok_and(|p| p != 0)
    })
}

/// A new random token ID.
pub fn generate_token_id() -> Result<String, EnrollError> {
    let mut b = [0u8; 10];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|e| EnrollError::Random(e.to_string()))?;
    Ok(BASE32_NOPAD.encode(&b).to_ascii_lowercase())
}

/// A new random 256-bit secret.
pub fn generate_secret() -> Result<Zeroizing<[u8; 32]>, EnrollError> {
    let mut s = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(s.as_mut_slice())
        .map_err(|e| EnrollError::Random(e.to_string()))?;
    Ok(s)
}

/// What the hub stores instead of the secret.
pub fn hash_secret(secret: &[u8]) -> [u8; 32] {
    Sha256::digest(secret).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::NodeKey;

    fn sample() -> EnrollToken {
        EnrollToken::new(
            generate_token_id().unwrap(),
            *generate_secret().unwrap(),
            NodeKey::generate().unwrap().pin(),
            "10.8.0.1:8443".into(),
        )
    }

    #[test]
    fn round_trips() {
        let t = sample();
        let s = t.to_string();
        assert!(s.starts_with("fbe1."), "{s}");
        let back = EnrollToken::parse(&format!("  {s}\n")).unwrap();
        assert_eq!(back.id, t.id);
        assert_eq!(back.secret(), t.secret());
        assert_eq!(back.hub_pin, t.hub_pin);
        assert_eq!(back.address, t.address);
        assert_eq!(back.to_string(), s);

        let v6 = EnrollToken::new(
            t.id.clone(),
            *t.secret(),
            t.hub_pin.clone(),
            "[fd00::1]:8443".into(),
        );
        assert_eq!(
            EnrollToken::parse(&v6.to_string()).unwrap().address,
            "[fd00::1]:8443"
        );
    }

    #[test]
    fn debug_redacts_secret() {
        let t = sample();
        let d = format!("{t:?}");
        assert!(d.contains("<redacted>"));
        assert!(!d.contains(&BASE64URL_NOPAD.encode(t.secret())));
    }

    #[test]
    fn rejects_malformed() {
        let t = sample();
        let s = t.to_string();
        let secret = BASE64URL_NOPAD.encode(t.secret());
        let pin = t.hub_pin.to_string();
        for (want, text) in [
            (EnrollError::Malformed, String::new()),
            (EnrollError::Malformed, s.replace('@', "#")),
            (
                EnrollError::Malformed,
                format!("{}@h:1", "a".repeat(MAX_LEN)),
            ),
            (EnrollError::Malformed, s.replacen('.', "..", 1)),
            (EnrollError::Version, s.replacen("fbe1", "fbe2", 1)),
            (
                EnrollError::TokenId,
                s.replacen(&t.id, "SHOUTING-TOKEN-1", 1),
            ),
            (EnrollError::TokenId, s.replacen(&t.id, "short", 1)),
            (EnrollError::Secret, s.replacen(&secret, "AAAA", 1)),
            (
                EnrollError::Secret,
                s.replacen(&secret, &format!("{secret}A"), 1),
            ),
            (EnrollError::Secret, s.replacen(&secret, "!!!", 1)),
            (EnrollError::Pin, s.replacen(&pin, "sha256:nope", 1)),
            (EnrollError::Address, s.replace("10.8.0.1:8443", "10.8.0.1")),
            (
                EnrollError::Address,
                s.replace("10.8.0.1:8443", "10.8.0.1:0"),
            ),
            (EnrollError::Address, s.replace("10.8.0.1:8443", ":8443")),
        ] {
            assert_eq!(EnrollToken::parse(&text).unwrap_err(), want, "{text}");
        }
    }

    #[test]
    fn ids_and_secrets_are_random_and_valid() {
        let (a, b) = (generate_token_id().unwrap(), generate_token_id().unwrap());
        assert!(valid_token_id(&a) && valid_token_id(&b));
        assert_ne!(a, b);
        assert_ne!(*generate_secret().unwrap(), *generate_secret().unwrap());
        assert_eq!(hash_secret(b"x"), hash_secret(b"x"));
        assert_ne!(hash_secret(b"x"), hash_secret(b"y"));
    }
}
