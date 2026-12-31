use std::sync::{Arc, OnceLock};

use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::error::{Error, Result};

#[allow(deprecated)]
pub fn ensure_crypto_provider() {
    static INIT: OnceLock<()> = OnceLock::new();
    INIT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut provider = rustls::crypto::ring::default_provider();
            // The ring provider lists secp384r1 first; TLS 1.3 edges such as Cloudflare answer
            // that key share with a HelloRetryRequest, adding a full round trip to every
            // handshake. Offer X25519 first so the handshake completes in one round trip.
            provider.kx_groups.sort_by_key(|group| match group.name() {
                rustls::NamedGroup::X25519 => 0,
                _ => 1,
            });
            Arc::new(provider)
        })
        .clone()
}

#[derive(Debug)]
struct NoCertificateVerification {
    supported: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.supported.supported_schemes()
    }
}

pub fn build_client_tls_config(alpn: &[String], ca_pem: Option<&str>) -> Result<Arc<ClientConfig>> {
    build_client_tls_config_with_ech(alpn, ca_pem, None)
}

/// Builds a TLS client config, optionally enabling Encrypted Client Hello with a raw
/// ECHConfigList (as returned by the DoH HTTPS record).
pub fn build_client_tls_config_with_ech(
    alpn: &[String],
    ca_pem: Option<&str>,
    ech_config_list: Option<&[u8]>,
) -> Result<Arc<ClientConfig>> {
    build_client_tls_config_options(alpn, ca_pem, ech_config_list, false)
}

/// Builds a TLS client config with ECH and optional certificate verification bypass
/// (the v2rayN allowInsecure / skip-cert-verify setting).
pub fn build_client_tls_config_options(
    alpn: &[String],
    ca_pem: Option<&str>,
    ech_config_list: Option<&[u8]>,
    allow_insecure: bool,
) -> Result<Arc<ClientConfig>> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_pem {
        let mut reader = std::io::Cursor::new(pem.as_bytes());
        let certs = rustls_pemfile::certs(&mut reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Tls(format!("invalid ca pem: {e}")))?;
        if certs.is_empty() {
            return Err(Error::Tls("ca pem contains no certificates".into()));
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| Error::Tls(format!("invalid ca certificate: {e}")))?;
        }
    }
    let builder = ClientConfig::builder_with_provider(crypto_provider());
    let builder = match ech_config_list.filter(|list| !list.is_empty()) {
        Some(list) => {
            let ech_config = rustls::client::EchConfig::new(
                rustls::pki_types::EchConfigListBytes::from(list),
                super::hpke::HPKE_SUITES,
            )
            .map_err(|e| Error::Tls(format!("invalid ECH config list: {e}")))?;
            builder
                .with_ech(rustls::client::EchMode::Enable(ech_config))
                .map_err(|e| Error::Tls(format!("enable ECH: {e}")))?
        }
        None => builder
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Tls(e.to_string()))?,
    };
    let mut config = if allow_insecure {
        let verifier = Arc::new(NoCertificateVerification {
            supported: crypto_provider().signature_verification_algorithms,
        });
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    Ok(Arc::new(config))
}

pub async fn connect_tls(
    tcp: TcpStream,
    sni: &str,
    config: Arc<ClientConfig>,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let server_name = rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|e| Error::Tls(format!("invalid sni {sni}: {e}")))?;
    let connector = TlsConnector::from(config);
    let stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| Error::Tls(format!("handshake failed: {e}")))?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offers_x25519_key_share_first() {
        let provider = crypto_provider();
        assert_eq!(provider.kx_groups[0].name(), rustls::NamedGroup::X25519);
        assert!(provider
            .kx_groups
            .iter()
            .any(|group| group.name() == rustls::NamedGroup::secp256r1));
        assert!(provider
            .kx_groups
            .iter()
            .any(|group| group.name() == rustls::NamedGroup::secp384r1));
    }
}
