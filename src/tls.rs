//! TLS for the agent → CP connection: TLS 1.3 only (rustls is built without
//! TLS 1.2), the agent's key as client certificate, and the CP accepted only
//! if its key matches the configured pin.
//!
//! There is no CA. The verifier below *replaces* rustls's WebPKI verifier,
//! so it must do both jobs itself:
//!   1. identity: the presented certificate's SPKI must hash to the pin;
//!   2. possession: the TLS 1.3 CertificateVerify signature must verify
//!      under that key (`verify_tls13_signature`). Skipping (2) would let
//!      anyone who has merely *seen* the CP's certificate impersonate it.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};

use crate::identity::Pin;

/// The only ALPN protocol either side accepts.
pub const ALPN: &[u8] = b"fbagent/1";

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

/// Accepts exactly one server key: the pinned CP.
#[derive(Debug)]
pub struct PinnedServerVerifier {
    pin: Pin,
}

impl PinnedServerVerifier {
    pub fn new(pin: Pin) -> Self {
        Self { pin }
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
        if !intermediates.is_empty() {
            return Err(TlsError::General(
                "control plane must present exactly one certificate".into(),
            ));
        }
        let got = peer_pin(end_entity)?;
        if !got.ct_eq(&self.pin) {
            return Err(TlsError::General(format!(
                "control plane key {got} does not match pinned {}",
                self.pin
            )));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is not supported".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(TlsError::PeerIncompatible(
                rustls::PeerIncompatible::NoSignatureSchemesInCommon,
            ));
        }
        verify_tls13_signature(message, cert, dss, &ED25519_ONLY)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

/// Builds the agent's client config.
pub fn client_config(
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    cp_pin: Pin,
) -> Result<ClientConfig, TlsError> {
    let mut cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous() // the custom verifier IS the trust decision; see module docs
        .with_custom_certificate_verifier(Arc::new(PinnedServerVerifier::new(cp_pin)))
        .with_client_auth_cert(vec![cert], key)?;
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled(); // full handshake every time, no 0-RTT
    cfg.enable_early_data = false;
    cfg.enable_sni = false; // no meaningful name; don't leak one
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::AgentKey;

    #[test]
    fn verifier_checks_pin_and_chain() {
        let cp = AgentKey::generate().unwrap();
        let (cert, _) = cp.tls_identity().unwrap();
        let v = PinnedServerVerifier::new(cp.pin());
        let name = ServerName::try_from("x").unwrap();
        assert!(
            v.verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_ok()
        );
        assert!(
            v.verify_server_cert(
                &cert,
                std::slice::from_ref(&cert),
                &name,
                &[],
                UnixTime::now()
            )
            .is_err()
        );

        let other = PinnedServerVerifier::new(AgentKey::generate().unwrap().pin());
        assert!(
            other
                .verify_server_cert(&cert, &[], &name, &[], UnixTime::now())
                .is_err()
        );

        assert!(peer_pin(&CertificateDer::from(vec![1, 2, 3])).is_err());
        assert_eq!(v.supported_verify_schemes(), vec![SignatureScheme::ED25519]);
    }

    // The possession check (verify_tls13_signature) is tested end to end in
    // tests/tls.rs::rejects_cp_cert_without_its_key, because rustls does not
    // let callers forge a DigitallySignedStruct.

    #[test]
    fn provider_is_tls13_only() {
        assert!(provider().cipher_suites.iter().all(|s| s.tls13().is_some()));
    }
}
