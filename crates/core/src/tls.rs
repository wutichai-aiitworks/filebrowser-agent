//! TLS 1.3 policy for both ends of the agent ↔ hub connection.
//!
//! - TLS 1.3 only: rustls is built without TLS 1.2, and the provider keeps
//!   only TLS 1.3 suites.
//! - Mutual, pinned, no CA. Each side presents one self-signed ed25519
//!   certificate. The agent accepts exactly the pinned hub key, and the hub
//!   accepts only enrolled agent keys.
//! - No resumption, no 0-RTT, no SNI. ALPN is required, and both ends check
//!   it after the handshake: `fbagent/1` for a session, `fbagent-enroll/1`
//!   for a one-shot enrollment. The agent offers exactly one of them.
//!
//! The verifiers below *replace* rustls's WebPKI verifiers, so they must do
//! both jobs themselves:
//!   1. identity: the presented certificate's SPKI must hash to an accepted
//!      pin;
//!   2. possession: the TLS 1.3 CertificateVerify signature must verify
//!      under that key (`verify_tls13_signature`). Skipping (2) would let
//!      anyone who has merely *seen* a certificate impersonate its owner.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error as TlsError, ServerConfig,
    SignatureScheme,
};

use crate::identity::Pin;

/// ALPN of a normal session: an active agent serving `fbagent.v1.Agent`.
pub const ALPN: &[u8] = b"fbagent/1";
/// ALPN of a one-shot enrollment connection. The hub answers it only by
/// asking the agent for its token (`Agent.Enroll`); it never yields a
/// session.
pub const ENROLL_ALPN: &[u8] = b"fbagent-enroll/1";

/// Decides whether an agent key is enrolled and active. Called during the
/// handshake, before any application data flows, and again after it.
pub type Authorizer = Arc<dyn Fn(&Pin) -> bool + Send + Sync>;

/// Only Ed25519 is accepted for handshake signatures.
static ED25519_ONLY: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::aws_lc_rs::ED25519],
    mapping: &[(SignatureScheme::ED25519, &[webpki::aws_lc_rs::ED25519])],
};

/// The crypto provider: aws-lc-rs with TLS 1.3 suites only.
pub fn provider() -> Arc<CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.cipher_suites.retain(|s| s.tls13().is_some());
    Arc::new(p)
}

/// Extracts the pin from a peer certificate, refusing anything that isn't
/// a parseable certificate with an ed25519 key.
pub fn peer_pin(cert: &CertificateDer<'_>) -> Result<Pin, TlsError> {
    let ee = webpki::EndEntityCert::try_from(cert)
        .map_err(|_| TlsError::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    Pin::of_spki(&ee.subject_public_key_info())
        .map_err(|_| TlsError::General("peer certificate key is not ed25519".into()))
}

/// The possession check shared by both verifiers.
fn verify_ed25519(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    if dss.scheme != SignatureScheme::ED25519 {
        return Err(TlsError::PeerIncompatible(
            rustls::PeerIncompatible::NoSignatureSchemesInCommon,
        ));
    }
    rustls::crypto::verify_tls13_signature(message, cert, dss, &ED25519_ONLY)
}

fn single(intermediates: &[CertificateDer<'_>], who: &str) -> Result<(), TlsError> {
    if intermediates.is_empty() {
        Ok(())
    } else {
        Err(TlsError::General(format!(
            "{who} must present exactly one certificate"
        )))
    }
}

/// Agent side: accepts exactly one server key, the pinned hub.
#[derive(Debug)]
pub struct PinnedServerVerifier {
    /// Accepted hub keys: normally one; two while fbhub rotates its key.
    pins: Vec<Pin>,
}

impl PinnedServerVerifier {
    pub fn new(pin: Pin) -> Self {
        Self { pins: vec![pin] }
    }

    /// Accepts any of `pins` (P5: fbhub key rotation). Empty accepts none.
    pub fn any_of(pins: Vec<Pin>) -> Self {
        Self { pins }
    }
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        single(intermediates, "control plane")?;
        let got = peer_pin(end_entity)?;
        // Check every pin (no early exit) so timing doesn't say which matched.
        let ok = self.pins.iter().fold(false, |acc, p| got.ct_eq(p) | acc);
        if !ok {
            let want: Vec<String> = self.pins.iter().map(ToString::to_string).collect();
            return Err(TlsError::General(format!(
                "control plane key {got} does not match pinned {}",
                want.join(" or ")
            )));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Hub side: a client certificate is mandatory, and only enrolled keys
/// pass.
pub struct EnrolledClientVerifier {
    authorize: Authorizer,
}

impl EnrolledClientVerifier {
    pub fn new(authorize: Authorizer) -> Self {
        Self { authorize }
    }
}

impl std::fmt::Debug for EnrolledClientVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EnrolledClientVerifier")
    }
}

impl ClientCertVerifier for EnrolledClientVerifier {
    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        single(intermediates, "agent")?;
        let got = peer_pin(end_entity)?;
        if !(self.authorize)(&got) {
            return Err(TlsError::General(format!("agent {got} is not enrolled")));
        }
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_ed25519(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// The agent's client config: its key as client certificate, the hub
/// accepted only if it matches `hub_pin`, offering only `alpn`
/// ([`ALPN`] or [`ENROLL_ALPN`]).
pub fn client_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    hub_pin: Pin,
    alpn: &[u8],
) -> Result<ClientConfig, TlsError> {
    client_config_any(cert, key, vec![hub_pin], alpn)
}

/// Like [`client_config`], trusting any of `hub_pins` (P5 hub rotation).
pub fn client_config_any(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    hub_pins: Vec<Pin>,
    alpn: &[u8],
) -> Result<ClientConfig, TlsError> {
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous() // the custom verifier IS the trust decision; see module docs
        .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier::any_of(hub_pins)))
        .with_client_auth_cert(vec![cert], key)?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled(); // full handshake every time, no 0-RTT
    cfg.enable_early_data = false;
    cfg.enable_sni = false; // no meaningful name; don't leak one
    Ok(cfg)
}

/// The hub's server config: a client certificate is mandatory, and only
/// keys `authorize` approves are accepted. Both ALPNs are offered; the hub
/// decides per connection what each may do.
pub fn server_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    authorize: Authorizer,
) -> Result<ServerConfig, TlsError> {
    let mut cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(EnrolledClientVerifier::new(authorize)))
        .with_single_cert(vec![cert], key)?;
    cfg.alpn_protocols = vec![ALPN.to_vec(), ENROLL_ALPN.to_vec()];
    // Full handshake every time: no tickets, no stateful resumption, no 0-RTT.
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    cfg.send_tls13_tickets = 0;
    cfg.max_early_data_size = 0;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::NodeKey;

    #[test]
    fn server_verifier_accepts_any_listed_pin() {
        let (a, b, c) = (
            NodeKey::generate().unwrap(),
            NodeKey::generate().unwrap(),
            NodeKey::generate().unwrap(),
        );
        let name = ServerName::try_from("x").unwrap();
        let v = PinnedServerVerifier::any_of(vec![a.pin(), b.pin()]);
        for k in [&a, &b] {
            let (cert, _) = k.tls_identity().unwrap();
            assert!(
                v.verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                    .is_ok()
            );
        }
        let (cert, _) = c.tls_identity().unwrap();
        assert!(
            v.verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_err()
        );
        let none = PinnedServerVerifier::any_of(vec![]);
        assert!(
            none.verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_err()
        );
    }

    #[test]
    fn server_verifier_checks_pin_and_chain() {
        let cp = NodeKey::generate().unwrap();
        let (cert, _) = cp.tls_identity().unwrap();
        let v = PinnedServerVerifier::new(cp.pin());
        let name = ServerName::try_from("x").unwrap();
        let now = UnixTime::now();
        assert!(v.verify_server_cert(&cert, &[], &name, &[], now).is_ok());
        let chain = std::slice::from_ref(&cert);
        assert!(v.verify_server_cert(&cert, chain, &name, &[], now).is_err());

        let other = PinnedServerVerifier::new(NodeKey::generate().unwrap().pin());
        assert!(
            other
                .verify_server_cert(&cert, &[], &name, &[], now)
                .is_err()
        );

        assert!(peer_pin(&CertificateDer::from(vec![1, 2, 3])).is_err());
        assert_eq!(v.supported_verify_schemes(), vec![SignatureScheme::ED25519]);
    }

    #[test]
    fn client_verifier_checks_enrollment_and_chain() {
        let enrolled = NodeKey::generate().unwrap();
        let stranger = NodeKey::generate().unwrap();
        let want = enrolled.pin();
        let v = EnrolledClientVerifier::new(Arc::new(move |p: &Pin| p.ct_eq(&want)));
        let now = UnixTime::now();
        let (ok, _) = enrolled.tls_identity().unwrap();
        let (bad, _) = stranger.tls_identity().unwrap();
        assert!(v.verify_client_cert(&ok, &[], now).is_ok());
        assert!(v.verify_client_cert(&bad, &[], now).is_err());
        assert!(
            v.verify_client_cert(&ok, std::slice::from_ref(&ok), now)
                .is_err()
        );
        assert!(v.client_auth_mandatory());
        assert!(v.root_hint_subjects().is_empty());
        assert_eq!(v.supported_verify_schemes(), vec![SignatureScheme::ED25519]);
        assert_eq!(format!("{v:?}"), "EnrolledClientVerifier");
    }

    // The possession check (verify_tls13_signature) is tested end to end in
    // crates/agent/tests/tls.rs::rejects_cp_cert_without_its_key and
    // crates/hub/tests/hub.rs::rejects_agent_cert_without_its_key, because
    // rustls does not let callers forge a DigitallySignedStruct.

    #[test]
    fn configs_are_tls13_only_without_resumption() {
        assert!(provider().cipher_suites.iter().all(|s| s.tls13().is_some()));
        let k = NodeKey::generate().unwrap();
        let (cert, der) = k.tls_identity().unwrap();
        let s = server_config(cert.clone(), der.clone_key(), Arc::new(|_: &Pin| true)).unwrap();
        assert_eq!(s.alpn_protocols, vec![ALPN.to_vec(), ENROLL_ALPN.to_vec()]);
        assert_eq!(s.send_tls13_tickets, 0);
        assert_eq!(s.max_early_data_size, 0);
        let c = client_config(cert.clone(), der.clone_key(), k.pin(), ALPN).unwrap();
        assert!(!c.enable_sni);
        assert!(!c.enable_early_data);
        assert_eq!(c.alpn_protocols, vec![ALPN.to_vec()]);
        let e = client_config(cert, der, k.pin(), ENROLL_ALPN).unwrap();
        assert_eq!(e.alpn_protocols, vec![ENROLL_ALPN.to_vec()]);
    }
}
