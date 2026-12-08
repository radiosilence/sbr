//! Server certificate checks for every TLS client in sbr: `insecure`,
//! sing-box's `certificate_sha256` / `certificate_public_key_sha256` pins, a
//! configured CA, or the bundled Mozilla roots. Under `insecure` and pins,
//! handshake signatures are still verified, so the session is bound to the
//! presented key.

use std::sync::Arc;

use aws_lc_rs::digest;
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

/// The verifier for a TLS client's settings. `ca_pem` is the configured
/// `certificate`, which replaces the default roots, as in sing-box. Errors
/// name the sing-box field at fault.
pub fn server_verifier(
    provider: &Arc<CryptoProvider>,
    insecure: bool,
    certificate_sha256: &[String],
    public_key_sha256: &[String],
    ca_pem: Option<&[u8]>,
) -> Result<Arc<dyn ServerCertVerifier>, String> {
    let pinned = !certificate_sha256.is_empty() || !public_key_sha256.is_empty();
    if pinned && ca_pem.is_some() {
        return Err("tls.certificate_sha256: conflicts with certificate or certificate_path".into());
    }
    if insecure || pinned {
        let v = Pinned::new(certificate_sha256, public_key_sha256, insecure && !pinned, provider)?;
        return Ok(Arc::new(v));
    }
    let mut roots = RootCertStore::empty();
    match ca_pem {
        Some(pem) => {
            for c in CertificateDer::pem_slice_iter(pem) {
                let c = c.map_err(|e| format!("tls.certificate: {e}"))?;
                roots.add(c).map_err(|e| format!("tls.certificate: {e}"))?;
            }
            if roots.is_empty() {
                return Err("tls.certificate: no certificate found".into());
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .map(|v| v as Arc<dyn ServerCertVerifier>)
        .map_err(|e| format!("tls.certificate: {e}"))
}

#[derive(Debug)]
pub struct Pinned {
    cert: Vec<[u8; 32]>,
    public_key: Vec<[u8; 32]>,
    accept_any: bool,
    algs: WebPkiSupportedAlgorithms,
}

fn hashes(list: &[String], field: &str) -> Result<Vec<[u8; 32]>, String> {
    list.iter()
        .map(|s| {
            base64::engine::general_purpose::STANDARD
                .decode(s.trim())
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| format!("tls.{field}: expected base64 SHA-256, got {s:?}"))
        })
        .collect()
}

impl Pinned {
    pub fn new(
        cert: &[String],
        public_key: &[String],
        accept_any: bool,
        p: &Arc<CryptoProvider>,
    ) -> Result<Self, String> {
        Ok(Self {
            cert: hashes(cert, "certificate_sha256")?,
            public_key: hashes(public_key, "certificate_public_key_sha256")?,
            accept_any,
            algs: p.signature_verification_algorithms,
        })
    }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, b)
        .as_ref()
        .try_into()
        .expect("32 bytes")
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if self.accept_any {
            return Ok(ServerCertVerified::assertion());
        }
        let h = sha256(end_entity);
        if self.cert.contains(&h) {
            return Ok(ServerCertVerified::assertion());
        }
        let spki =
            subject_public_key_info(end_entity).ok_or_else(|| Error::General("parse leaf certificate".into()))?;
        let pk = sha256(spki);
        if self.public_key.contains(&pk) {
            return Ok(ServerCertVerified::assertion());
        }
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        Err(Error::General(format!(
            "unrecognized peer certificate: sha256 {}, public key sha256 {}",
            b64(&h),
            b64(&pk)
        )))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// One DER TLV: (tag, whole element, contents).
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let first = *b.get(1)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = len << 8 | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    Some((tag, b.get(..end)?, b.get(hdr..end)?))
}

/// The DER `SubjectPublicKeyInfo` of an X.509 certificate: what Go's
/// `x509.MarshalPKIXPublicKey` produces for the leaf's key.
fn subject_public_key_info(cert: &[u8]) -> Option<&[u8]> {
    let (_, _, cert) = tlv(cert)?; // Certificate SEQUENCE
    let (_, _, mut tbs) = tlv(cert)?; // TBSCertificate SEQUENCE
    // [0] version (optional), serial, signature alg, issuer, validity, subject, SPKI.
    if tbs.first() == Some(&0xa0) {
        let (_, whole, _) = tlv(tbs)?;
        tbs = &tbs[whole.len()..];
    }
    for _ in 0..5 {
        let (_, whole, _) = tlv(tbs)?;
        tbs = &tbs[whole.len()..];
    }
    let (tag, whole, _) = tlv(tbs)?;
    (tag == 0x30).then_some(whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(v: &Arc<dyn ServerCertVerifier>, der: &CertificateDer<'_>) -> bool {
        let name = ServerName::try_from("localhost").unwrap();
        v.verify_server_cert(der, &[], &name, &[], UnixTime::now()).is_ok()
    }

    #[test]
    fn insecure_pins_and_roots() {
        let p = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = cert.der().clone();
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(sha256(b));
        let leaf = vec![b64(&der)];
        let spki = vec![b64(subject_public_key_info(&der).unwrap())];
        let other = vec![b64(b"another certificate")];

        assert!(check(&server_verifier(&p, true, &[], &[], None).unwrap(), &der));
        assert!(check(&server_verifier(&p, false, &leaf, &[], None).unwrap(), &der));
        assert!(check(&server_verifier(&p, false, &[], &spki, None).unwrap(), &der));
        assert!(!check(&server_verifier(&p, false, &other, &[], None).unwrap(), &der));
        // A pin overrides `insecure`: an unpinned certificate is refused.
        assert!(!check(&server_verifier(&p, true, &other, &[], None).unwrap(), &der));
        // The bundled roots do not know a self-signed certificate; the
        // certificate itself as the CA does.
        assert!(!check(&server_verifier(&p, false, &[], &[], None).unwrap(), &der));
        let pem = cert.pem();
        assert!(check(
            &server_verifier(&p, false, &[], &[], Some(pem.as_bytes())).unwrap(),
            &der
        ));
        assert!(server_verifier(&p, false, &leaf, &[], Some(pem.as_bytes())).is_err());
        assert!(server_verifier(&p, false, &[], &[], Some(b"no pem here")).is_err());
    }
}
