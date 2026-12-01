//! P5: passkey step-up for destructive operations, verified **on the
//! agent**. A compromised control plane (filebrowser + fbhub) can ask for a
//! delete, but can't approve one: the approval is a WebAuthn assertion made
//! by a person with a passkey whose public key root listed in agent.toml.
//!
//! Operations that can be gated ([`Op`]): delete (delete = "passkey"),
//! replacing an existing file (overwrite = "passkey") and rename
//! (rename = "passkey").
//!
//! 1. `begin` hands out a single-use nonce (2 minutes), the intent text and
//!    the challenge `SHA-256(intent)`. The intent names the agent, the
//!    operation and its arguments, the object found at the path ([`Bound`]:
//!    device, inode, type, size, ctime; for a recursive delete also the
//!    entry count and a digest of the tree), the nonce and the expiry. A
//!    signature is good for exactly one operation on exactly that object:
//!    the file op re-checks the object just before acting, so an approval
//!    can't be pointed at another file by renaming one into its place.
//!    The intent is returned so the client can check, before anyone signs,
//!    that the challenge is for the operation the person chose (a relay
//!    can't swap it for another).
//! 2. The browser calls `navigator.credentials.get` with that challenge and
//!    user verification required.
//! 3. `verify` consumes the nonce (even on failure), then checks, against
//!    the listed approver: the credential ID; `clientDataJSON` (type
//!    `webauthn.get`, challenge, an allowed origin, not cross-origin); the
//!    authenticator data (RP ID hash, user present and user verified); and
//!    the signature over `authenticatorData ‖ SHA-256(clientDataJSON)`
//!    (ES256 or Ed25519).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::{constant_time, digest, signature};
use data_encoding::{BASE64, BASE64URL_NOPAD};
use fbagent_core::identity::ED25519_SPKI_PREFIX;
use serde::Deserialize;

/// How long a challenge stays valid.
pub const APPROVAL_TTL: Duration = Duration::from_secs(120);
/// Pending challenges kept; the oldest is dropped beyond this.
pub const MAX_PENDING: usize = 32;
/// DER prefix of a P-256 SubjectPublicKeyInfo, before the 65-byte point.
pub const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApproveError {
    #[error("approvals need a passkey approver in agent.toml, and none is listed")]
    NoApprovers,
    #[error("unknown or expired approval; start again")]
    NoChallenge,
    #[error("the approval was for a different operation")]
    Mismatch,
    #[error("that passkey is not an approver on this agent")]
    UnknownCredential,
    #[error("passkey approval rejected: {0}")]
    Invalid(&'static str),
}

/// A passkey public key from `getPublicKey()` (SPKI DER).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApproverKey {
    /// Uncompressed P-256 point (65 bytes), COSE alg -7.
    Es256(Vec<u8>),
    /// Raw Ed25519 key (32 bytes), COSE alg -8.
    Ed25519(Vec<u8>),
}

impl ApproverKey {
    pub fn from_spki(der: &[u8]) -> Result<Self, String> {
        if let Some(pt) = der.strip_prefix(&P256_SPKI_PREFIX[..]) {
            if pt.len() == 65 && pt[0] == 0x04 {
                return Ok(Self::Es256(pt.to_vec()));
            }
        }
        if let Some(k) = der.strip_prefix(&ED25519_SPKI_PREFIX[..]) {
            if k.len() == 32 {
                return Ok(Self::Ed25519(k.to_vec()));
            }
        }
        Err("public_key must be a P-256 (ES256) or Ed25519 SubjectPublicKeyInfo".into())
    }

    fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        match self {
            Self::Es256(pt) => {
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, pt)
                    .verify(msg, sig)
                    .is_ok()
            }
            Self::Ed25519(k) => signature::UnparsedPublicKey::new(&signature::ED25519, k)
                .verify(msg, sig)
                .is_ok(),
        }
    }
}

/// A person allowed to approve destructive operations on this agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approver {
    pub name: String,
    pub credential_id: Vec<u8>,
    pub key: ApproverKey,
    /// The WebAuthn RP ID the passkey was registered for (filebrowser's host).
    pub rp_id: String,
    /// Page origins allowed to ask (e.g. `https://files.example.com`).
    pub origins: Vec<String>,
}

/// The raw form in agent.toml (`[[approvers]]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawApprover {
    pub name: String,
    /// base64url, as filebrowser shows it.
    pub credential_id: String,
    /// base64 SubjectPublicKeyInfo DER.
    pub public_key: String,
    pub rp_id: String,
    pub origins: Vec<String>,
}

impl RawApprover {
    pub fn parse(&self) -> Result<Approver, String> {
        let bad = |m: &str| format!("approver {:?}: {m}", self.name);
        let name_ok = !self.name.is_empty()
            && self.name.len() <= 64
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || " ._@-".contains(c));
        if !name_ok {
            return Err(bad("name must be 1-64 of letters, digits, space, . _ @ -"));
        }
        let credential_id = BASE64URL_NOPAD
            .decode(self.credential_id.trim_end_matches('=').as_bytes())
            .ok()
            .filter(|c| (16..=1023).contains(&c.len()))
            .ok_or_else(|| bad("credential_id must be base64url, 16-1023 bytes"))?;
        let der = BASE64
            .decode(self.public_key.as_bytes())
            .map_err(|_| bad("public_key must be base64"))?;
        let key = ApproverKey::from_spki(&der).map_err(|e| bad(&e))?;
        let rp_ok = !self.rp_id.is_empty()
            && self.rp_id.len() <= 253
            && self
                .rp_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
        if !rp_ok {
            return Err(bad("rp_id must be a host name"));
        }
        if self.origins.is_empty() || !self.origins.iter().all(|o| origin_ok(o, &self.rp_id)) {
            return Err(bad(
                "origins must be https://<host on rp_id>[:port] (http only for localhost)",
            ));
        }
        Ok(Approver {
            name: self.name.clone(),
            credential_id,
            key,
            rp_id: self.rp_id.clone(),
            origins: self.origins.clone(),
        })
    }
}

/// `https://host[:port]` whose host is the RP ID or a subdomain of it
/// (`http://` only for localhost, as browsers allow).
fn origin_ok(o: &str, rp_id: &str) -> bool {
    let (scheme, rest) = match o.split_once("://") {
        Some(p) => p,
        None => return false,
    };
    let host = rest.rsplit_once(':').map_or(
        rest,
        |(h, p)| {
            if p.parse::<u16>().is_ok() { h } else { rest }
        },
    );
    let on_rp = host == rp_id || host.ends_with(&format!(".{rp_id}"));
    let scheme_ok = scheme == "https" || (scheme == "http" && host == "localhost");
    on_rp && scheme_ok && !rest.contains('/')
}

/// An operation a passkey approves, with every argument that changes what
/// it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Delete {
        path: String,
        recursive: bool,
    },
    /// Replacing the existing file at `path` with an upload.
    Overwrite {
        path: String,
    },
    Rename {
        from: String,
        to: String,
        replace: bool,
    },
}

impl Op {
    /// Short name, for logs.
    pub fn name(&self) -> &'static str {
        match self {
            Op::Delete { .. } => "delete",
            Op::Overwrite { .. } => "overwrite",
            Op::Rename { .. } => "rename",
        }
    }
}

/// A file system object as found when a challenge was issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Object {
    /// "file", "dir", "link" or "other".
    pub kind: &'static str,
    pub dev: u64,
    pub ino: u64,
    /// Size and ctime (ns) for anything but a directory; 0 for one (a
    /// recursive delete binds its tree instead).
    pub size: u64,
    pub ctime_ns: i64,
}

impl Object {
    fn line(&self) -> String {
        format!(
            "{}:{}:{}:{}:{}",
            self.kind, self.dev, self.ino, self.size, self.ctime_ns
        )
    }
}

/// What an approval is bound to besides the request itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bound {
    /// The object acted on: the deleted or overwritten one, a rename's
    /// source.
    pub object: Option<Object>,
    /// A rename's destination it replaces, if any.
    pub replaces: Option<Object>,
    /// A recursive delete: entries and the SHA-256 over them.
    pub tree: Option<(u64, [u8; 32])>,
}

/// A verified approval: who approved, and what it is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approved {
    pub by: String,
    pub bound: Bound,
}

/// The operation a challenge is for.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    op: Op,
    bound: Bound,
    challenge: [u8; 32],
    expires_ms: i64,
    created: u64,
}

/// What the browser needs to ask for an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    /// The text approved; its SHA-256 is `challenge`.
    pub intent: String,
    pub nonce: [u8; 32],
    pub challenge: [u8; 32],
    pub expires_unix_ms: i64,
    /// `(rp_id, credential_id)` of every approver.
    pub allow: Vec<(String, Vec<u8>)>,
}

/// A WebAuthn assertion as the browser returns it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub signature: Vec<u8>,
}

/// The approvers and the challenges in flight.
#[derive(Debug, Default)]
pub struct Approvals {
    approvers: Vec<Approver>,
    pending: Mutex<HashMap<[u8; 32], Pending>>,
    seq: Mutex<u64>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// The exact text a passkey approves (its SHA-256 is the challenge).
pub fn intent(agent_id: &str, op: &Op, bound: &Bound, nonce: &[u8], expires_ms: i64) -> String {
    let mut args = match op {
        Op::Delete { path, recursive } => format!("path={path}\nrecursive={recursive}\n"),
        Op::Overwrite { path } => format!("path={path}\n"),
        Op::Rename { from, to, replace } => format!("from={from}\nto={to}\nreplace={replace}\n"),
    };
    if let Some(o) = &bound.object {
        args.push_str(&format!("object={}\n", o.line()));
    }
    if let Some(o) = &bound.replaces {
        args.push_str(&format!("replaces={}\n", o.line()));
    }
    if let Some((n, d)) = &bound.tree {
        args.push_str(&format!(
            "entries={n}\ntree={}\n",
            BASE64URL_NOPAD.encode(d)
        ));
    }
    format!(
        "fbagent-approve/2\nop={}\nagent={agent_id}\n{args}nonce={}\nexpires={expires_ms}\n",
        op.name(),
        BASE64URL_NOPAD.encode(nonce)
    )
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
}

impl Approvals {
    pub fn new(approvers: Vec<Approver>) -> Self {
        Self {
            approvers,
            ..Self::default()
        }
    }

    /// Approver names, for the policy report.
    pub fn names(&self) -> Vec<String> {
        self.approvers.iter().map(|a| a.name.clone()).collect()
    }

    /// Starts an approval for `op` on agent `agent_id`.
    pub fn begin(&self, agent_id: &str, op: Op, bound: Bound) -> Result<Challenge, ApproveError> {
        if self.approvers.is_empty() {
            return Err(ApproveError::NoApprovers);
        }
        let mut nonce = [0u8; 32];
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_| ApproveError::Invalid("no randomness"))?;
        let expires_ms = now_ms() + i64::try_from(APPROVAL_TTL.as_millis()).unwrap_or(120_000);
        let text = intent(agent_id, &op, &bound, &nonce, expires_ms);
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(digest::digest(&digest::SHA256, text.as_bytes()).as_ref());
        let created = {
            let mut s = self.seq.lock().unwrap_or_else(PoisonError::into_inner);
            *s += 1;
            *s
        };
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let now = now_ms();
        pending.retain(|_, p| p.expires_ms > now);
        if pending.len() >= MAX_PENDING {
            if let Some(oldest) = pending
                .iter()
                .min_by_key(|(_, p)| p.created)
                .map(|(k, _)| *k)
            {
                pending.remove(&oldest);
            }
        }
        pending.insert(
            nonce,
            Pending {
                op,
                bound,
                challenge,
                expires_ms,
                created,
            },
        );
        Ok(Challenge {
            intent: text,
            nonce,
            challenge,
            expires_unix_ms: expires_ms,
            allow: self
                .approvers
                .iter()
                .map(|a| (a.rp_id.clone(), a.credential_id.clone()))
                .collect(),
        })
    }

    /// Checks an approval for exactly `op`; returns the approver's name and
    /// what the approval is bound to (the caller re-checks that object
    /// before acting). The nonce is spent whatever the outcome.
    pub fn verify(&self, op: &Op, nonce: &[u8], a: &Assertion) -> Result<Approved, ApproveError> {
        let key: [u8; 32] = nonce.try_into().map_err(|_| ApproveError::NoChallenge)?;
        let p = self
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key)
            .ok_or(ApproveError::NoChallenge)?;
        if p.expires_ms <= now_ms() {
            return Err(ApproveError::NoChallenge);
        }
        if &p.op != op {
            return Err(ApproveError::Mismatch);
        }
        let ap = self
            .approvers
            .iter()
            .find(|x| x.credential_id == a.credential_id)
            .ok_or(ApproveError::UnknownCredential)?;
        let cd: ClientData = serde_json::from_slice(&a.client_data_json)
            .map_err(|_| ApproveError::Invalid("client data is malformed"))?;
        if cd.kind != "webauthn.get" {
            return Err(ApproveError::Invalid("not an assertion"));
        }
        let got = BASE64URL_NOPAD
            .decode(cd.challenge.trim_end_matches('=').as_bytes())
            .map_err(|_| ApproveError::Invalid("bad challenge encoding"))?;
        if constant_time::verify_slices_are_equal(&got, &p.challenge).is_err() {
            return Err(ApproveError::Invalid("challenge does not match"));
        }
        if cd.cross_origin || !ap.origins.contains(&cd.origin) {
            return Err(ApproveError::Invalid("origin not allowed"));
        }
        let ad = &a.authenticator_data;
        if ad.len() < 37 {
            return Err(ApproveError::Invalid("authenticator data too short"));
        }
        let rp_hash = digest::digest(&digest::SHA256, ap.rp_id.as_bytes());
        if constant_time::verify_slices_are_equal(&ad[..32], rp_hash.as_ref()).is_err() {
            return Err(ApproveError::Invalid("RP ID does not match"));
        }
        if ad[32] & FLAG_UP == 0 || ad[32] & FLAG_UV == 0 {
            return Err(ApproveError::Invalid(
                "user presence and verification are required",
            ));
        }
        let mut signed = ad.clone();
        signed.extend_from_slice(digest::digest(&digest::SHA256, &a.client_data_json).as_ref());
        if !ap.key.verify(&signed, &a.signature) {
            return Err(ApproveError::Invalid("signature does not verify"));
        }
        Ok(Approved {
            by: ap.name.clone(),
            bound: p.bound,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
    };

    /// A test passkey: signs like an authenticator would.
    pub(crate) enum TestKey {
        P256(EcdsaKeyPair),
        Ed(Ed25519KeyPair),
    }

    impl TestKey {
        pub(crate) fn p256() -> Self {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                    .unwrap();
            Self::P256(
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap(),
            )
        }
        pub(crate) fn ed() -> Self {
            Self::Ed(Ed25519KeyPair::generate().unwrap())
        }
        pub(crate) fn spki(&self) -> Vec<u8> {
            match self {
                Self::P256(k) => [&P256_SPKI_PREFIX[..], k.public_key().as_ref()].concat(),
                Self::Ed(k) => [&ED25519_SPKI_PREFIX[..], k.public_key().as_ref()].concat(),
            }
        }
        pub(crate) fn sign(&self, msg: &[u8]) -> Vec<u8> {
            match self {
                Self::P256(k) => k.sign(&SystemRandom::new(), msg).unwrap().as_ref().to_vec(),
                Self::Ed(k) => k.sign(msg).as_ref().to_vec(),
            }
        }
    }

    pub(crate) fn approver(name: &str, cred: &[u8], k: &TestKey) -> Approver {
        RawApprover {
            name: name.into(),
            credential_id: BASE64URL_NOPAD.encode(cred),
            public_key: BASE64.encode(&k.spki()),
            rp_id: "files.example.com".into(),
            origins: vec!["https://files.example.com".into()],
        }
        .parse()
        .unwrap()
    }

    /// What a browser would return; each field can be broken by `tweak`.
    pub(crate) struct Ceremony<'a> {
        pub key: &'a TestKey,
        pub cred: Vec<u8>,
        pub challenge: Vec<u8>,
        pub origin: String,
        pub kind: String,
        pub rp_id: String,
        pub flags: u8,
        pub cross_origin: bool,
    }

    impl<'a> Ceremony<'a> {
        pub(crate) fn new(key: &'a TestKey, cred: &[u8], challenge: &[u8]) -> Self {
            Self {
                key,
                cred: cred.to_vec(),
                challenge: challenge.to_vec(),
                origin: "https://files.example.com".into(),
                kind: "webauthn.get".into(),
                rp_id: "files.example.com".into(),
                flags: FLAG_UP | FLAG_UV,
                cross_origin: false,
            }
        }
        pub(crate) fn assertion(&self) -> Assertion {
            let cdj = serde_json::json!({
                "type": self.kind,
                "challenge": BASE64URL_NOPAD.encode(&self.challenge),
                "origin": self.origin,
                "crossOrigin": self.cross_origin,
            })
            .to_string()
            .into_bytes();
            let mut ad = digest::digest(&digest::SHA256, self.rp_id.as_bytes())
                .as_ref()
                .to_vec();
            ad.push(self.flags);
            ad.extend([0, 0, 0, 7]);
            let mut msg = ad.clone();
            msg.extend_from_slice(digest::digest(&digest::SHA256, &cdj).as_ref());
            Assertion {
                credential_id: self.cred.clone(),
                authenticator_data: ad,
                client_data_json: cdj,
                signature: self.key.sign(&msg),
            }
        }
    }

    const CRED: &[u8] = b"credential-0123456789";

    fn del(path: &str, recursive: bool) -> Op {
        Op::Delete {
            path: path.into(),
            recursive,
        }
    }

    #[test]
    fn approves_exactly_one_operation() {
        for key in [TestKey::p256(), TestKey::ed()] {
            let ap = Approvals::new(vec![approver("alice", CRED, &key)]);
            let c = ap
                .begin("agentid", del("/www/a.txt", false), Bound::default())
                .unwrap();
            assert_eq!(
                c.allow,
                vec![("files.example.com".to_string(), CRED.to_vec())]
            );
            let want = digest::digest(
                &digest::SHA256,
                intent(
                    "agentid",
                    &del("/www/a.txt", false),
                    &Bound::default(),
                    &c.nonce,
                    c.expires_unix_ms,
                )
                .as_bytes(),
            );
            assert_eq!(
                &c.challenge[..],
                want.as_ref(),
                "challenge = SHA-256(intent)"
            );
            let a = Ceremony::new(&key, CRED, &c.challenge).assertion();
            assert_eq!(
                ap.verify(&del("/www/a.txt", false), &c.nonce, &a)
                    .map(|x| x.by),
                Ok("alice".into())
            );
            assert_eq!(
                c.intent,
                intent(
                    "agentid",
                    &del("/www/a.txt", false),
                    &Bound::default(),
                    &c.nonce,
                    c.expires_unix_ms
                ),
                "the intent is handed out"
            );
            assert_eq!(
                ap.verify(&del("/www/a.txt", false), &c.nonce, &a),
                Err(ApproveError::NoChallenge),
                "replay"
            );
        }
    }

    #[test]
    fn refuses_every_broken_approval() {
        let key = TestKey::p256();
        let other = TestKey::p256();
        let ap = Approvals::new(vec![approver("alice", CRED, &key)]);
        type Tweak = fn(&mut Ceremony<'_>);
        let cases: Vec<(&str, Tweak)> = vec![
            ("wrong origin", |c| c.origin = "https://evil.example".into()),
            ("cross origin", |c| c.cross_origin = true),
            ("registration, not assertion", |c| {
                c.kind = "webauthn.create".into()
            }),
            ("other challenge", |c| c.challenge = vec![9; 32]),
            ("other rp", |c| c.rp_id = "evil.example".into()),
            ("no user verification", |c| c.flags = FLAG_UP),
            ("no user presence", |c| c.flags = FLAG_UV),
            ("unknown credential", |c| {
                c.cred = b"someone-elses-credential".to_vec()
            }),
        ];
        for (name, tweak) in cases {
            let c = ap
                .begin("id", del("/www/x", false), Bound::default())
                .unwrap();
            let mut cer = Ceremony::new(&key, CRED, &c.challenge);
            tweak(&mut cer);
            assert!(
                ap.verify(&del("/www/x", false), &c.nonce, &cer.assertion())
                    .is_err(),
                "{name} accepted"
            );
        }
        // Right credential ID, wrong key; and a tampered signature.
        let c = ap
            .begin("id", del("/www/x", false), Bound::default())
            .unwrap();
        let a = Ceremony::new(&other, CRED, &c.challenge).assertion();
        assert!(matches!(
            ap.verify(&del("/www/x", false), &c.nonce, &a),
            Err(ApproveError::Invalid(_))
        ));
        let c = ap
            .begin("id", del("/www/x", false), Bound::default())
            .unwrap();
        let mut a = Ceremony::new(&key, CRED, &c.challenge).assertion();
        let last = a.signature.len() - 1;
        a.signature[last] ^= 1;
        assert!(ap.verify(&del("/www/x", false), &c.nonce, &a).is_err());
        // The approval names the operation: another path or recursion fails,
        // and the nonce is spent by the attempt.
        let c = ap
            .begin("id", del("/www/x", false), Bound::default())
            .unwrap();
        let a = Ceremony::new(&key, CRED, &c.challenge).assertion();
        assert_eq!(
            ap.verify(&del("/www/y", false), &c.nonce, &a),
            Err(ApproveError::Mismatch)
        );
        assert_eq!(
            ap.verify(&del("/www/x", false), &c.nonce, &a),
            Err(ApproveError::NoChallenge)
        );
        let c = ap
            .begin("id", del("/www/x", false), Bound::default())
            .unwrap();
        let a = Ceremony::new(&key, CRED, &c.challenge).assertion();
        assert_eq!(
            ap.verify(&del("/www/x", true), &c.nonce, &a),
            Err(ApproveError::Mismatch)
        );
        // Expired.
        let c = ap
            .begin("id", del("/www/x", false), Bound::default())
            .unwrap();
        ap.pending
            .lock()
            .unwrap()
            .values_mut()
            .for_each(|p| p.expires_ms = 0);
        let a = Ceremony::new(&key, CRED, &c.challenge).assertion();
        assert_eq!(
            ap.verify(&del("/www/x", false), &c.nonce, &a),
            Err(ApproveError::NoChallenge)
        );
        assert!(
            ap.verify(&del("/www/x", false), &[1, 2], &a).is_err(),
            "short nonce"
        );
        assert_eq!(
            Approvals::default().begin("id", del("/www/x", false), Bound::default()),
            Err(ApproveError::NoApprovers)
        );
    }

    /// The intent text of each operation, and that an approval binds every
    /// argument: another operation, target or replace flag is a mismatch.
    #[test]
    fn approvals_bind_the_operation_and_its_arguments() {
        let n = [0u8; 32];
        let nonce = BASE64URL_NOPAD.encode(&n);
        assert_eq!(
            intent("ag", &del("/r/a", true), &Bound::default(), &n, 5),
            format!(
                "fbagent-approve/2\nop=delete\nagent=ag\npath=/r/a\nrecursive=true\nnonce={nonce}\nexpires=5\n"
            ),
            "delete intent"
        );
        let ow = Op::Overwrite {
            path: "/r/a".into(),
        };
        assert_eq!(
            intent("ag", &ow, &Bound::default(), &n, 5),
            format!(
                "fbagent-approve/2\nop=overwrite\nagent=ag\npath=/r/a\nnonce={nonce}\nexpires=5\n"
            )
        );
        let mv = |to: &str, replace| Op::Rename {
            from: "/r/a".into(),
            to: to.into(),
            replace,
        };
        assert_eq!(
            intent("ag", &mv("/r/b", true), &Bound::default(), &n, 5),
            format!(
                "fbagent-approve/2\nop=rename\nagent=ag\nfrom=/r/a\nto=/r/b\nreplace=true\nnonce={nonce}\nexpires=5\n"
            )
        );

        let key = TestKey::ed();
        let ap = Approvals::new(vec![approver("alice", CRED, &key)]);
        let approved = |op: Op, presented: Op| {
            let c = ap.begin("ag", op, Bound::default()).unwrap();
            let a = Ceremony::new(&key, CRED, &c.challenge).assertion();
            ap.verify(&presented, &c.nonce, &a).map(|x| x.by)
        };
        assert_eq!(approved(ow.clone(), ow.clone()), Ok("alice".into()));
        assert_eq!(
            approved(mv("/r/b", false), mv("/r/b", false)),
            Ok("alice".into())
        );
        for (op, presented, why) in [
            (ow.clone(), del("/r/a", false), "overwrite used as delete"),
            (
                ow.clone(),
                Op::Overwrite {
                    path: "/r/b".into(),
                },
                "other file",
            ),
            (mv("/r/b", false), mv("/r/c", false), "other destination"),
            (mv("/r/b", false), mv("/r/b", true), "replace added"),
            (mv("/r/b", true), ow.clone(), "rename used as overwrite"),
        ] {
            assert_eq!(
                approved(op, presented),
                Err(ApproveError::Mismatch),
                "{why}"
            );
        }
    }

    #[test]
    fn pending_challenges_are_bounded() {
        let key = TestKey::p256();
        let ap = Approvals::new(vec![approver("a", CRED, &key)]);
        let first = ap
            .begin("id", del("/www/x", false), Bound::default())
            .unwrap();
        for _ in 0..MAX_PENDING {
            ap.begin("id", del("/www/x", false), Bound::default())
                .unwrap();
        }
        assert_eq!(ap.pending.lock().unwrap().len(), MAX_PENDING);
        let a = Ceremony::new(&key, CRED, &first.challenge).assertion();
        assert_eq!(
            ap.verify(&del("/www/x", false), &first.nonce, &a),
            Err(ApproveError::NoChallenge),
            "oldest evicted"
        );
    }

    #[test]
    fn approver_config_is_validated() {
        let k = TestKey::p256();
        let good = RawApprover {
            name: "alice".into(),
            credential_id: BASE64URL_NOPAD.encode(CRED),
            public_key: BASE64.encode(&k.spki()),
            rp_id: "files.example.com".into(),
            origins: vec!["https://files.example.com".into()],
        };
        assert!(good.parse().is_ok());
        let tweaks: Vec<fn(&mut RawApprover)> = vec![
            |r| r.name = String::new(),
            |r| r.credential_id = "short".into(),
            |r| r.public_key = "bm90IGEga2V5".into(),
            |r| r.rp_id = "bad host!".into(),
            |r| r.origins = vec![],
            |r| r.origins = vec!["http://files.example.com".into()],
            |r| r.origins = vec!["https://evil.com".into()],
        ];
        for t in tweaks {
            let mut r = good.clone();
            t(&mut r);
            assert!(r.parse().is_err(), "{r:?}");
        }
    }

    #[test]
    fn origins() {
        assert!(origin_ok("https://files.example.com", "example.com"));
        assert!(origin_ok("https://example.com:8443", "example.com"));
        assert!(origin_ok("http://localhost:18099", "localhost"));
        for bad in [
            "http://files.example.com",
            "https://evil.com",
            "https://example.com.evil.com",
            "https://example.com/x",
            "example.com",
        ] {
            assert!(!origin_ok(bad, "example.com"), "{bad}");
        }
    }

    #[test]
    fn spki_parsing() {
        assert!(ApproverKey::from_spki(&[0u8; 10]).is_err());
        let mut p = P256_SPKI_PREFIX.to_vec();
        p.push(4);
        p.extend([1u8; 64]);
        assert!(matches!(
            ApproverKey::from_spki(&p),
            Ok(ApproverKey::Es256(_))
        ));
        let mut e = ED25519_SPKI_PREFIX.to_vec();
        e.extend([2u8; 32]);
        assert!(matches!(
            ApproverKey::from_spki(&e),
            Ok(ApproverKey::Ed25519(_))
        ));
    }
}
