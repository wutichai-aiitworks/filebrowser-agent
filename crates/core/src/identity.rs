//! Key material: a node's ed25519 key (each agent and the hub generate their
//! own; it never leaves the host), SPKI pins and the self-signed certificate
//! that carries the key in TLS.
//!
//! Formats (stable; filebrowser displays them, so a fixed vector pins them):
//! - pin      = "sha256:" + unpadded std base64(SHA-256(SPKI DER))
//! - agent ID = lower-case unpadded base32(first 16 bytes of that hash)

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use data_encoding::{BASE32_NOPAD, BASE64_NOPAD};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};

/// Prefix naming a pin's hash algorithm.
pub const PIN_PREFIX: &str = "sha256:";

/// DER prefix of an ed25519 SubjectPublicKeyInfo (RFC 8410): SEQUENCE {
/// SEQUENCE { OID 1.3.101.112 }, BIT STRING (33 bytes) }. Followed by the
/// 32-byte key.
pub const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Errors from this module.
#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("malformed pin")]
    BadPin,
    #[error("key is not ed25519")]
    NotEd25519,
    #[error("{0} is readable or writable by group/other; chmod 600")]
    KeyPerms(String),
    #[error("key file must hold exactly one PKCS#8 PEM block")]
    BadPem,
    #[error("key: {0}")]
    Key(String),
    #[error("certificate: {0}")]
    Cert(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// An SPKI SHA-256 pin. Construct with [`Pin::parse`] or [`Pin::of_spki`];
/// the inner hash is always exactly 32 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Pin([u8; 32]);

impl Pin {
    /// Strictly parses "sha256:<43 chars>": the prefix, exactly 32 decoded
    /// bytes and canonical encoding (the decoder rejects non-zero trailing
    /// bits and padding).
    pub fn parse(s: &str) -> Result<Self, IdentityError> {
        let body = s.strip_prefix(PIN_PREFIX).ok_or(IdentityError::BadPin)?;
        let raw = BASE64_NOPAD
            .decode(body.as_bytes())
            .map_err(|_| IdentityError::BadPin)?;
        let hash: [u8; 32] = raw.try_into().map_err(|_| IdentityError::BadPin)?;
        let pin = Pin(hash);
        // Belt and braces: the canonical form must give the input back.
        if pin.to_string() != s {
            return Err(IdentityError::BadPin);
        }
        Ok(pin)
    }

    /// Pin of an SPKI DER blob. Only ed25519 SPKIs are accepted.
    pub fn of_spki(spki: &[u8]) -> Result<Self, IdentityError> {
        if spki.len() != ED25519_SPKI_PREFIX.len() + 32 || !spki.starts_with(&ED25519_SPKI_PREFIX) {
            return Err(IdentityError::NotEd25519);
        }
        Ok(Pin(Sha256::digest(spki).into()))
    }

    /// Pin of a raw 32-byte ed25519 public key.
    pub fn of_ed25519(public: &[u8]) -> Result<Self, IdentityError> {
        if public.len() != 32 {
            return Err(IdentityError::NotEd25519);
        }
        let mut spki = ED25519_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(public);
        Self::of_spki(&spki)
    }

    /// Constant-time comparison.
    pub fn ct_eq(&self, other: &Pin) -> bool {
        aws_lc_rs::constant_time::verify_slices_are_equal(&self.0, &other.0).is_ok()
    }

    /// The agent ID derived from this pin (26 lower-case base32 chars).
    pub fn agent_id(&self) -> String {
        BASE32_NOPAD.encode(&self.0[..16]).to_ascii_lowercase()
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PIN_PREFIX}{}", BASE64_NOPAD.encode(&self.0))
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pin({self})")
    }
}

/// A node's (agent or hub) private key, held as PKCS#8 DER.
pub struct NodeKey {
    pkcs8: Vec<u8>,
    pair: Ed25519KeyPair,
}

impl NodeKey {
    /// Generates a new key from the system CSPRNG.
    pub fn generate() -> Result<Self, IdentityError> {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .map_err(|e| IdentityError::Key(e.to_string()))?;
        Self::from_pkcs8(doc.as_ref())
    }

    /// Parses PKCS#8 (v1 or v2) DER.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, IdentityError> {
        let pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der)
            .map_err(|_| IdentityError::NotEd25519)?;
        Ok(Self {
            pkcs8: der.to_vec(),
            pair,
        })
    }

    /// The key's SPKI DER (ed25519).
    pub fn spki(&self) -> Vec<u8> {
        let mut v = ED25519_SPKI_PREFIX.to_vec();
        v.extend_from_slice(self.pair.public_key().as_ref());
        v
    }

    /// Signs `msg` (ed25519).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.pair.sign(msg).as_ref().to_vec()
    }

    /// The key's pin.
    pub fn pin(&self) -> Pin {
        Pin::of_ed25519(self.pair.public_key().as_ref()).expect("ed25519 public key is 32 bytes")
    }

    /// Writes the key as PKCS#8 PEM with mode 0600, refusing to overwrite
    /// an existing file.
    pub fn write_file(&self, path: &Path) -> Result<(), IdentityError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(path)?;
        let pem = pem_encode("PRIVATE KEY", &self.pkcs8);
        if let Err(e) = f.write_all(pem.as_bytes()).and_then(|()| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(path);
            return Err(e.into());
        }
        Ok(())
    }

    /// Loads a PKCS#8 PEM key. On Unix, files that group or other can read
    /// or write are refused.
    pub fn load_file(path: &Path) -> Result<Self, IdentityError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(path)?.permissions().mode();
            if mode & 0o077 != 0 {
                return Err(IdentityError::KeyPerms(format!(
                    "{} (mode {:o})",
                    path.display(),
                    mode & 0o777
                )));
            }
        }
        let text = fs::read_to_string(path)?;
        let der = pem_decode_single(&text, "PRIVATE KEY")?;
        Self::from_pkcs8(&der)
    }

    /// A self-signed certificate carrying this key, plus the key in rustls
    /// form. Certificate fields are irrelevant to trust (peers check the pin
    /// only).
    pub fn tls_identity(
        &self,
    ) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), IdentityError> {
        let key_der = PrivatePkcs8KeyDer::from(self.pkcs8.clone());
        let kp = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&key_der, &rcgen::PKCS_ED25519)
            .map_err(|e| IdentityError::Cert(e.to_string()))?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|e| IdentityError::Cert(e.to_string()))?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "filebrowser-agent-node");
        let now = std::time::SystemTime::now();
        params.not_before = (now - std::time::Duration::from_secs(3600)).into();
        params.not_after = (now + std::time::Duration::from_secs(20 * 365 * 86_400)).into();
        let cert = params
            .self_signed(&kp)
            .map_err(|e| IdentityError::Cert(e.to_string()))?;
        Ok((cert.der().clone(), PrivateKeyDer::Pkcs8(key_der)))
    }
}

fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = data_encoding::BASE64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).expect("base64 is ASCII"));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn pem_decode_single(text: &str, label: &str) -> Result<Vec<u8>, IdentityError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let t = text.trim();
    let inner = t
        .strip_prefix(&begin)
        .and_then(|r| r.strip_suffix(&end))
        .ok_or(IdentityError::BadPem)?;
    if inner.contains("-----") {
        return Err(IdentityError::BadPem);
    }
    let b64: String = inner.split_whitespace().collect();
    data_encoding::BASE64
        .decode(b64.as_bytes())
        .map_err(|_| IdentityError::BadPem)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed vector (the all-zero ed25519 public key). Changing the pin or
    /// ID format would orphan every enrolled agent.
    const ZERO_KEY_PIN: &str = "sha256:ciq9EumaU2fzda65ZyqOB3EuA8Kt0W+o1pFNHPou/gw";
    const ZERO_KEY_ID: &str = "oivl2exjtjjwp43vv24wokuoa4";

    #[test]
    fn known_vector() {
        let pin = Pin::of_ed25519(&[0u8; 32]).unwrap();
        assert_eq!(pin.to_string(), ZERO_KEY_PIN);
        assert_eq!(pin.agent_id(), ZERO_KEY_ID);
    }

    #[test]
    fn pin_round_trip_and_compare() {
        let a = NodeKey::generate().unwrap().pin();
        let b = NodeKey::generate().unwrap().pin();
        assert_eq!(Pin::parse(&a.to_string()).unwrap(), a);
        assert!(a.ct_eq(&a));
        assert!(!a.ct_eq(&b));
        let id = a.agent_id();
        assert!(
            id.chars()
                .all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c))
        );
    }

    #[test]
    fn parse_rejects_malformed() {
        let good = NodeKey::generate().unwrap().pin().to_string();
        let body = good.strip_prefix(PIN_PREFIX).unwrap();
        for bad in [
            String::new(),
            body.to_string(),
            format!("SHA256:{body}"),
            PIN_PREFIX.to_string(),
            format!("{PIN_PREFIX}{}", &body[..body.len() - 1]),
            format!("{good}A"),
            format!("{good}="),
            format!(" {good}"),
            format!("{PIN_PREFIX}!!{}", &body[2..]),
        ] {
            assert!(Pin::parse(&bad).is_err(), "accepted {bad:?}");
        }
    }

    /// Stable-toolchain stand-in for a fuzzer: random and near-valid inputs
    /// must never panic, and anything accepted must be canonical.
    #[test]
    fn parse_random_inputs() {
        let rng = SystemRandom::new();
        let good = NodeKey::generate().unwrap().pin().to_string();
        for i in 0..20_000usize {
            let mut b = [0u8; 64];
            aws_lc_rs::rand::SecureRandom::fill(&rng, &mut b).unwrap();
            let len = usize::from(b[0]) % 60;
            let candidate = if i % 2 == 0 {
                String::from_utf8_lossy(&b[1..=len]).into_owned()
            } else {
                // Mutate one byte of a valid pin, keeping it ASCII.
                let mut g = good.clone().into_bytes();
                let at = usize::from(b[1]) % g.len();
                g[at] = 0x20 + (b[2] % 0x5f);
                String::from_utf8(g).unwrap()
            };
            if let Ok(p) = Pin::parse(&candidate) {
                assert_eq!(p.to_string(), candidate, "non-canonical pin accepted");
            }
        }
    }

    #[test]
    fn spki_must_be_ed25519() {
        assert!(Pin::of_spki(&[0u8; 44]).is_err());
        assert!(Pin::of_ed25519(&[0u8; 31]).is_err());
    }

    #[test]
    fn key_file_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agent.key");
        let k = NodeKey::generate().unwrap();
        k.write_file(&path).unwrap();
        assert!(k.write_file(&path).is_err(), "overwrite must be refused");
        assert_eq!(NodeKey::load_file(&path).unwrap().pin(), k.pin());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
            assert!(matches!(
                NodeKey::load_file(&path),
                Err(IdentityError::KeyPerms(_))
            ));
        }
    }

    #[test]
    fn load_rejects_bad_pem() {
        let dir = tempfile::tempdir().unwrap();
        let k = NodeKey::generate().unwrap();
        let pem = pem_encode("PRIVATE KEY", &k.pkcs8);
        for (name, data) in [
            ("empty", String::new()),
            ("two blocks", format!("{pem}{pem}")),
            ("wrong label", pem.replace("PRIVATE KEY", "EC PRIVATE KEY")),
            ("garbage der", pem_encode("PRIVATE KEY", b"x")),
        ] {
            let p = dir.path().join(name);
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&p).unwrap().write_all(data.as_bytes()).unwrap();
            assert!(NodeKey::load_file(&p).is_err(), "{name} accepted");
        }
    }

    #[test]
    fn certificate_carries_key() {
        let k = NodeKey::generate().unwrap();
        let (cert, _) = k.tls_identity().unwrap();
        let parsed = webpki::EndEntityCert::try_from(&cert).unwrap();
        assert_eq!(
            Pin::of_spki(&parsed.subject_public_key_info()).unwrap(),
            k.pin()
        );
    }
}
