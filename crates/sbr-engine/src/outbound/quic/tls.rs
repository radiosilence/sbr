//! The rustls client config QUIC needs (TLS 1.3 only, ALPN, optional custom
//! roots and client certificate), built from the shared `tls` object.

use std::sync::Arc;

use rustls::ClientConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use sbr_config::TlsOutbound;

pub(crate) struct QuicTls {
    pub config: Arc<ClientConfig>,
    /// SNI / verification name. An IP literal verifies against IP SANs.
    pub server_name: String,
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn read(inline: &Option<String>, path: &Option<String>, what: &str) -> Result<Option<Vec<u8>>, String> {
    match (inline, path) {
        (Some(s), _) => Ok(Some(s.as_bytes().to_vec())),
        (None, Some(p)) => std::fs::read(p).map(Some).map_err(|e| format!("read {what} {p}: {e}")),
        (None, None) => Ok(None),
    }
}

/// `server` is the outbound's server address, the default server name.
pub(crate) fn client_config(
    t: &TlsOutbound,
    server: &str,
    default_alpn: &[&str],
    early_data: bool,
) -> Result<QuicTls, String> {
    let unsupported = |what: &str| Err(format!("tls.{what}: not supported by sbr for QUIC yet"));
    if t.utls.as_ref().is_some_and(|u| u.enabled) {
        return unsupported("utls");
    }
    if t.reality.as_ref().is_some_and(|r| r.enabled) {
        return Err("tls.reality: not supported by QUIC".into());
    }
    if t.ech.as_ref().is_some_and(|e| e.enabled) {
        return unsupported("ech");
    }
    if t.fragment || t.record_fragment || t.fragment_split.is_some() {
        return Err("tls.fragment: not supported by QUIC".into());
    }
    // QUIC is TLS 1.3 only (RFC 9001); a max below it can never work.
    if t.max_version.as_deref().is_some_and(|v| v != "1.3") {
        return Err("tls.max_version: QUIC requires TLS 1.3".into());
    }

    let provider = provider();
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?;
    let ca = read(&t.certificate, &t.certificate_path, "certificate")?;
    let verifier = sbr_reality::verify::server_verifier(
        &provider,
        t.insecure,
        &t.certificate_sha256,
        &t.certificate_public_key_sha256,
        ca.as_deref(),
    )?;
    let builder = builder.dangerous().with_custom_certificate_verifier(verifier);
    let cert = read(&t.client_certificate, &t.client_certificate_path, "client_certificate")?;
    let key = read(&t.client_key, &t.client_key_path, "client_key")?;
    let mut config = match (cert, key) {
        (Some(cert), Some(key)) => {
            let chain = CertificateDer::pem_slice_iter(&cert)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("tls.client_certificate: {e}"))?;
            let key = PrivateKeyDer::from_pem_slice(&key).map_err(|e| format!("tls.client_key: {e}"))?;
            builder.with_client_auth_cert(chain, key).map_err(|e| e.to_string())?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => return Err("tls: client_certificate and client_key must be set together".into()),
    };
    config.alpn_protocols = if t.alpn.is_empty() {
        default_alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
    } else {
        t.alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
    };
    config.enable_sni = !t.disable_sni;
    config.enable_early_data = early_data;
    let server_name = t.server_name.clone().unwrap_or_else(|| server.to_owned());
    ServerName::try_from(server_name.as_str()).map_err(|e| format!("tls.server_name {server_name:?}: {e}"))?;
    Ok(QuicTls {
        config: Arc::new(config),
        server_name,
    })
}
