//! TLS for DoT and DoH: a browser ClientHello (`sbr-reality`) or rustls.
//!
//! DoH runs on port 443 among web traffic, so it imitates Chrome unless
//! `tls.utls` says otherwise. DoT is identifiable by its port alone and a
//! browser never speaks it, so it keeps rustls unless `utls` is enabled.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use sbr_config::TlsOutbound;
use sbr_core::Stream;
use tokio_rustls::TlsConnector;

#[derive(Clone)]
pub(crate) enum Tls {
    Rustls {
        connector: TlsConnector,
        server_name: ServerName<'static>,
    },
    Browser(Arc<sbr_reality::TlsConfig>),
}

impl Tls {
    /// `host` is the server address, the SNI unless `server_name` overrides it.
    /// `default_alpn` applies when the config sets none. `browser_by_default`
    /// imitates Chrome when `utls` is absent. `read` loads `certificate_path`.
    pub fn new(
        t: &TlsOutbound,
        host: &str,
        default_alpn: &[&str],
        browser_by_default: bool,
        read: &dyn Fn(&str) -> io::Result<Vec<u8>>,
    ) -> Result<Self, String> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let fingerprint = t
            .browser_fingerprint(browser_by_default)?
            .map(|fp| {
                fp.parse::<sbr_reality::Fingerprint>()
                    .map_err(|e| format!("utls.fingerprint: {e}"))
            })
            .transpose()?;
        let versions: Vec<&'static rustls::SupportedProtocolVersion> =
            match (t.min_version.as_deref(), t.max_version.as_deref()) {
                (Some("1.3"), _) => vec![&rustls::version::TLS13],
                (_, Some("1.0" | "1.1")) => return Err("TLS max_version below 1.2 is not supported".into()),
                (_, Some("1.2")) => vec![&rustls::version::TLS12],
                _ => vec![&rustls::version::TLS13, &rustls::version::TLS12],
            };
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&versions)
            .map_err(|e| e.to_string())?;
        let ca = match (&t.certificate, &t.certificate_path) {
            (Some(p), _) => Some(p.as_bytes().to_vec()),
            (None, Some(path)) => Some(read(path).map_err(|e| format!("{path}: {e}"))?),
            (None, None) => None,
        };
        let verifier = sbr_reality::verify::server_verifier(
            &provider,
            t.insecure,
            &t.certificate_sha256,
            &t.certificate_public_key_sha256,
            ca.as_deref(),
        )?;
        let alpn: Vec<String> = if t.alpn.is_empty() {
            default_alpn.iter().map(|a| a.to_string()).collect()
        } else {
            t.alpn.clone()
        };
        let name = t.server_name.as_deref().unwrap_or(host);
        let server_name = match name.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => ServerName::try_from(name.to_owned()).map_err(|e| format!("server_name {name:?}: {e}"))?,
        };
        if let Some(fingerprint) = fingerprint {
            return Ok(Self::Browser(Arc::new(sbr_reality::TlsConfig {
                server_name,
                sni: !t.disable_sni,
                fingerprint,
                // Chrome's DoH offers `h2, http/1.1`.
                alpn: if alpn == ["h2"] {
                    vec!["h2".into(), "http/1.1".into()]
                } else {
                    alpn
                },
                post_quantum: true,
                verifier,
            })));
        }
        let mut config = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.alpn_protocols = alpn.into_iter().map(String::into_bytes).collect();
        config.enable_sni = !t.disable_sni;
        Ok(Self::Rustls {
            connector: TlsConnector::from(Arc::new(config)),
            server_name,
        })
    }

    /// Handshake over `s`; returns the stream and the negotiated ALPN.
    pub async fn connect(&self, s: Stream) -> io::Result<(Stream, Option<Vec<u8>>)> {
        match self {
            Self::Rustls { connector, server_name } => {
                let tls = connector.connect(server_name.clone(), s).await?;
                let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                Ok((Box::new(tls), alpn))
            }
            Self::Browser(cfg) => {
                let tls = sbr_reality::connect_tls(s, cfg).await?;
                let alpn = tls.alpn_protocol().map(<[u8]>::to_vec);
                Ok((Box::new(tls), alpn))
            }
        }
    }
}
