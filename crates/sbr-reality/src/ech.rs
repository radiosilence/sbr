//! Encrypted Client Hello (RFC 9849) for the browser handshake.
//!
//! [`EchConfigList`] parses a server's ECHConfigList and picks the config to
//! use (§6.1). [`EchOffer`] holds one connection's HPKE context and builds
//! each ClientHelloOuter: the browser's own ClientHello with the config's
//! `public_name` as SNI and a real ECH extension where the profile sends
//! GREASE ECH, carrying the ClientHelloInner with the real name. HPKE is
//! rustls' aws-lc-rs implementation.

use std::io;

use aws_lc_rs::{constant_time, digest};
use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use rustls::crypto::hpke::{Hpke, HpkePublicKey, HpkeSealer};
use rustls::pki_types::{DnsName, ServerName};

use crate::Fingerprint;
use crate::hello::{EXT_ECH, Hello, put_u16, with_u16_len};
use crate::keys::{CipherSuite, TAG_LEN, hkdf_expand_label, hkdf_extract};

const ECH_VERSION: u16 = 0xfe0d;
const KEM_X25519_HKDF_SHA256: u16 = 0x0020;
const KDF_HKDF_SHA256: u16 = 1;

/// The alert a client sends when the server did not accept its ECH offer.
pub(crate) const ALERT_ECH_REQUIRED: u8 = 121;

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("ECH config list: {msg}"))
}

/// An ECHConfigList and the config chosen from it for one browser profile.
#[derive(Clone, Debug)]
pub struct EchConfigList {
    /// The profile the config and suite were chosen as.
    fingerprint: Fingerprint,
    /// The chosen ECHConfig as serialised, version and length included (the HPKE info).
    config: Vec<u8>,
    config_id: u8,
    kem: u16,
    kdf: u16,
    aead: u16,
    public_key: Vec<u8>,
    max_name_len: u8,
    public_name: String,
}

impl EchConfigList {
    /// Parses an ECHConfigList (as in the HTTPS record's `ech` parameter)
    /// and chooses what `fingerprint`'s browser would: the first config, in
    /// the server's order, with version 0xfe0d, the X25519 KEM, a cipher
    /// suite the browser takes (see [`browser_suite`]), a usable public_name
    /// and no unknown mandatory extension. A config whose suite the browser
    /// would pick but rustls' HPKE lacks is skipped.
    pub fn parse(list: &[u8], fingerprint: Fingerprint) -> io::Result<Self> {
        Self::choose(list, fingerprint)?.ok_or_else(|| bad("no config sbr supports"))
    }

    /// As [`EchConfigList::parse`]; `None` for a well-formed list with no usable config.
    pub(crate) fn choose(list: &[u8], fingerprint: Fingerprint) -> io::Result<Option<Self>> {
        let mut r = Reader(list);
        let mut configs = Reader(r.vec16()?);
        if !r.0.is_empty() || configs.0.is_empty() {
            return Err(bad("malformed"));
        }
        while !configs.0.is_empty() {
            let start = configs.0;
            let version = configs.u16()?;
            let contents = configs.vec16()?;
            let raw = &start[..4 + contents.len()];
            if version != ECH_VERSION {
                continue;
            }
            if let Some(c) = Self::from_contents(raw, contents, fingerprint)? {
                return Ok(Some(c));
            }
        }
        Ok(None)
    }

    /// One ECHConfigContents; `None` if the client must ignore it.
    fn from_contents(raw: &[u8], contents: &[u8], fingerprint: Fingerprint) -> io::Result<Option<Self>> {
        let mut r = Reader(contents);
        let config_id = r.u8()?;
        let kem = r.u16()?;
        let public_key = r.vec16()?.to_vec();
        let mut suites = Reader(r.vec16()?);
        let max_name_len = r.u8()?;
        let public_name = r.vec8()?;
        let mut exts = Reader(r.vec16()?);
        if !r.0.is_empty() || public_key.is_empty() || suites.0.is_empty() || !suites.0.len().is_multiple_of(4) {
            return Err(bad("malformed config"));
        }
        let mut mandatory_unknown = false;
        while !exts.0.is_empty() {
            let ty = exts.u16()?;
            exts.vec16()?;
            // RFC 9849 §4.2: the high bit marks a mandatory extension; sbr knows none.
            mandatory_unknown |= ty & 0x8000 != 0;
        }
        let mut offered = Vec::new();
        while !suites.0.is_empty() {
            offered.push((suites.u16()?, suites.u16()?));
        }
        let chosen = Some(kem)
            .filter(|&k| k == KEM_X25519_HKDF_SHA256)
            .and_then(|_| browser_suite(fingerprint, &offered))
            .filter(|&(kdf, aead)| hpke(kem, kdf, aead).is_some());
        let public_name = std::str::from_utf8(public_name).ok().filter(|n| valid_public_name(n));
        let (Some((kdf, aead)), Some(public_name), false) = (chosen, public_name, mandatory_unknown) else {
            return Ok(None);
        };
        Ok(Some(Self {
            fingerprint,
            config: raw.to_vec(),
            config_id,
            kem,
            kdf,
            aead,
            public_key,
            max_name_len,
            public_name: public_name.to_owned(),
        }))
    }

    /// The name the ClientHelloOuter carries, and the one a rejecting
    /// server's certificate is checked against.
    pub fn public_name(&self) -> &str {
        &self.public_name
    }

    /// The profile the config was chosen for.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }
}

/// The (KDF, AEAD) suite the browser takes from a config's list: the first
/// in the server's order that it implements. BoringSSL (Chrome,
/// `select_ech_cipher_suite`) takes HKDF-SHA256 with AES-128-GCM,
/// AES-256-GCM or ChaCha20-Poly1305, preferring ChaCha20-Poly1305 only on
/// machines without AES hardware, which sbr does not imitate. NSS (Firefox,
/// `tls13_DecodeEchConfigContents` and `PK11_HPKE_ValidateParameters`)
/// takes HKDF-SHA256, -SHA384 or -SHA512 with the same three AEADs. Both
/// accept only the X25519 KEM.
fn browser_suite(fingerprint: Fingerprint, offered: &[(u16, u16)]) -> Option<(u16, u16)> {
    let kdf_ok = |kdf| match fingerprint {
        Fingerprint::Firefox => matches!(kdf, 1..=3),
        _ => kdf == KDF_HKDF_SHA256,
    };
    offered
        .iter()
        .copied()
        .find(|&(kdf, aead)| kdf_ok(kdf) && matches!(aead, 1..=3))
}

/// RFC 9849 §6.1.7: LDH labels of at most 63 octets, not starting or
/// ending with a dot, and not something an IPv4 parser would accept.
fn valid_public_name(name: &str) -> bool {
    if !name.is_ascii() {
        return false;
    }
    let labels: Vec<&str> = name.split('.').collect();
    let ldh = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    };
    let last = labels.last().copied().unwrap_or_default();
    let numeric = !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit());
    let hex =
        last.len() >= 2 && last[..2].eq_ignore_ascii_case("0x") && last[2..].bytes().all(|b| b.is_ascii_hexdigit());
    labels.iter().all(ldh) && !numeric && !hex && DnsName::try_from(name).is_ok()
}

fn hpke(kem: u16, kdf: u16, aead: u16) -> Option<&'static dyn Hpke> {
    ALL_SUPPORTED_SUITES.iter().copied().find(|h| {
        let s = h.suite();
        u16::from(s.kem) == kem && u16::from(s.sym.kdf_id) == kdf && u16::from(s.sym.aead_id) == aead
    })
}

/// One connection's ECH offer: the HPKE context, reused for the second
/// ClientHello after a HelloRetryRequest (RFC 9849 §6.1.5).
pub(crate) struct EchOffer {
    config: EchConfigList,
    sealer: Box<dyn HpkeSealer>,
    /// The encapsulated key, sent in the first ClientHelloOuter only.
    enc: Option<Vec<u8>>,
    /// The real server name, sent only inside the encrypted ClientHelloInner.
    inner_name: String,
    pub(crate) inner_random: [u8; 32],
    pub(crate) public_name: ServerName<'static>,
}

impl EchOffer {
    pub(crate) fn new(config: &EchConfigList, inner_name: String) -> io::Result<Self> {
        let suite = hpke(config.kem, config.kdf, config.aead).ok_or_else(|| bad("unsupported HPKE suite"))?;
        let mut info = b"tls ech\0".to_vec();
        info.extend_from_slice(&config.config);
        let (enc, sealer) = suite
            .setup_sealer(&info, &HpkePublicKey(config.public_key.clone()))
            .map_err(|e| bad(&format!("HPKE setup: {e}")))?;
        let public_name = ServerName::try_from(config.public_name.clone()).map_err(|_| bad("invalid public_name"))?;
        let mut inner_random = [0u8; 32];
        aws_lc_rs::rand::fill(&mut inner_random).map_err(|_| io::Error::other("crypto backend failure"))?;
        Ok(Self {
            config: config.clone(),
            sealer,
            enc: Some(enc.0),
            inner_name,
            inner_random,
            public_name,
        })
    }

    /// ClientHelloInner for the transcript, and the ClientHelloOuter to send
    /// with it encrypted inside (RFC 9849 §5.1, §6.1.1).
    pub(crate) fn seal(
        &mut self,
        hello: &mut Hello,
        shares: &[(u16, Vec<u8>)],
        cookie: Option<&[u8]>,
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let (inner, mut encoded) = hello.encode_inner(Some(&self.inner_name), &self.inner_random, shares, cookie);
        let pad = padding(
            self.config.fingerprint,
            encoded.len(),
            self.inner_name.len(),
            self.config.max_name_len.into(),
        );
        encoded.resize(encoded.len() + pad, 0);
        let payload_len = encoded.len() + TAG_LEN;

        let mut body = Vec::with_capacity(10 + 32 + payload_len);
        body.push(0); // outer
        put_u16(&mut body, self.config.kdf);
        put_u16(&mut body, self.config.aead);
        body.push(self.config.config_id);
        let enc = self.enc.take().unwrap_or_default();
        with_u16_len(&mut body, |b| b.extend_from_slice(&enc));
        with_u16_len(&mut body, |b| b.resize(b.len() + payload_len, 0));
        hello.set_ech(body);

        // ClientHelloOuterAAD is the outer ClientHello with the payload zeroed.
        let mut outer = hello.encode(shares, cookie);
        let ext = extension_range(&outer, EXT_ECH).ok_or_else(|| io::Error::other("ClientHelloOuter without ECH"))?;
        let payload = ext.end - payload_len..ext.end;
        let sealed = self
            .sealer
            .seal(&outer[4..], &encoded)
            .map_err(|e| io::Error::other(format!("ECH seal: {e}")))?;
        if sealed.len() != payload_len {
            return Err(io::Error::other("ECH seal: unexpected ciphertext length"));
        }
        outer[payload].copy_from_slice(&sealed);
        Ok((inner, outer))
    }

    /// RFC 9849 §7.2: the ServerHello confirms acceptance in the last 8
    /// bytes of its random. `transcript` holds everything before
    /// ClientHelloInner (the HelloRetryRequest prefix) and `inner`, `sh`
    /// are the handshake messages.
    pub(crate) fn accepted_by_server_hello(&self, suite: CipherSuite, prefix: &[u8], inner: &[u8], sh: &[u8]) -> bool {
        // Handshake header (4), legacy_version (2), then random (32).
        let Some(conf) = sh.get(30..38) else { return false };
        let mut zeroed = sh.to_vec();
        zeroed[30..38].fill(0);
        let mut t = digest::Context::new(suite.hash());
        t.update(prefix);
        t.update(inner);
        t.update(&zeroed);
        self.confirms(suite, b"ech accept confirmation", t.finish().as_ref(), conf)
    }

    /// RFC 9849 §7.2.1: a HelloRetryRequest confirms acceptance in its ECH
    /// extension; `conf_at` is the offset of that 8-byte value in `hrr`.
    pub(crate) fn accepted_by_hrr(&self, suite: CipherSuite, inner: &[u8], hrr: &[u8], conf_at: usize) -> bool {
        let conf = &hrr[conf_at..conf_at + 8];
        let mut zeroed = hrr.to_vec();
        zeroed[conf_at..conf_at + 8].fill(0);
        let mut t = digest::Context::new(suite.hash());
        t.update(&message_hash(suite, inner));
        t.update(&zeroed);
        self.confirms(suite, b"hrr ech accept confirmation", t.finish().as_ref(), conf)
    }

    fn confirms(&self, suite: CipherSuite, label: &[u8], transcript: &[u8], got: &[u8]) -> bool {
        let zeros = [0u8; crate::keys::MAX_HASH_LEN];
        let prk = hkdf_extract(suite.hmac(), &zeros[..suite.hash_len()], &self.inner_random);
        let mut want = [0u8; 8];
        hkdf_expand_label(suite.hmac(), prk.as_ref(), label, transcript, &mut want);
        constant_time::verify_slices_are_equal(&want, got).is_ok()
    }
}

/// RFC 8446 §4.4.1: a first ClientHello as it enters the transcript after a
/// HelloRetryRequest.
pub(crate) fn message_hash(suite: CipherSuite, ch: &[u8]) -> Vec<u8> {
    let h = digest::digest(suite.hash(), ch);
    let mut m = vec![254, 0, 0, h.as_ref().len() as u8]; // message_hash, u24 length
    m.extend_from_slice(h.as_ref());
    m
}

/// Bytes of zeros after EncodedClientHelloInner, as the imitated browser
/// pads it. Chrome (BoringSSL) follows RFC 9849 §6.1.3: pad the name to
/// maximum_name_length, then round the whole up to a multiple of 32. Firefox
/// (NSS, `tls13_PadChInner`) pads the name the same way but rounds to one
/// less than a multiple of 32, which is why its GREASE payload is 223 bytes.
fn padding(fp: Fingerprint, len: usize, name_len: usize, max_name_len: usize) -> usize {
    let name_pad = max_name_len.saturating_sub(name_len);
    let l = len + name_pad;
    name_pad
        + match fp {
            Fingerprint::Firefox => 31 - l % 32,
            _ => 31 - (l - 1) % 32,
        }
}

/// The range of extension `ty`'s body in a ClientHello handshake message.
pub(crate) fn extension_range(ch: &[u8], ty: u16) -> Option<std::ops::Range<usize>> {
    let mut r = Reader(ch.get(4..)?);
    r.take(34).ok()?; // legacy_version, random
    r.vec8().ok()?;
    r.vec16().ok()?;
    r.vec8().ok()?;
    let exts = r.vec16().ok()?;
    let base = ch.len() - exts.len() - r.0.len();
    let mut e = Reader(exts);
    while !e.0.is_empty() {
        let t = e.u16().ok()?;
        let body = e.vec16().ok()?;
        if t == ty {
            let start = base + (exts.len() - e.0.len() - body.len());
            return Some(start..start + body.len());
        }
    }
    None
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(bad("truncated"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> io::Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn vec8(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use rustls::crypto::hpke::{EncapsulatedSecret, HpkePrivateKey};

    use super::*;

    fn h(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// An ECHConfig (version 0xfe0d) with the given contents.
    pub(crate) fn config(
        config_id: u8,
        kem: u16,
        public_key: &[u8],
        suites: &[(u16, u16)],
        max_name_len: u8,
        public_name: &str,
        exts: &[u16],
    ) -> Vec<u8> {
        let mut c = vec![config_id];
        put_u16(&mut c, kem);
        with_u16_len(&mut c, |b| b.extend_from_slice(public_key));
        with_u16_len(&mut c, |b| {
            for &(kdf, aead) in suites {
                put_u16(b, kdf);
                put_u16(b, aead);
            }
        });
        c.push(max_name_len);
        c.push(public_name.len() as u8);
        c.extend_from_slice(public_name.as_bytes());
        with_u16_len(&mut c, |b| {
            for &e in exts {
                put_u16(b, e);
                put_u16(b, 0);
            }
        });
        let mut out = Vec::new();
        put_u16(&mut out, ECH_VERSION);
        with_u16_len(&mut out, |b| b.extend_from_slice(&c));
        out
    }

    pub(crate) fn list(configs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        with_u16_len(&mut out, |b| configs.iter().for_each(|c| b.extend_from_slice(c)));
        out
    }

    /// RFC 9180 A.1.1 and A.2.1 (base mode, X25519 with HKDF-SHA256):
    /// the suites ECH configs use in practice, through the same rustls
    /// implementations the client seals with, sequence numbers included.
    #[test]
    fn hpke_rfc9180_vectors() {
        struct V {
            aead: u16,
            sk_r: &'static str,
            enc: &'static str,
            cts: [&'static str; 2],
        }
        let vectors = [
            V {
                aead: 1,
                sk_r: "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
                enc: "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
                cts: [
                    "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a",
                    "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84",
                ],
            },
            V {
                aead: 3,
                sk_r: "8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb",
                enc: "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a",
                cts: [
                    "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28",
                    "6b53c051e4199c518de79594e1c4ab18b96f081549d45ce015be002090bb119e85285337cc95ba5f59992dc98c",
                ],
            },
        ];
        let info = h("4f6465206f6e2061204772656369616e2055726e");
        let pt = h("4265617574792069732074727574682c20747275746820626561757479");
        for v in vectors {
            let suite = hpke(0x0020, 1, v.aead).expect("suite");
            let mut opener = suite
                .setup_opener(&EncapsulatedSecret(h(v.enc)), &info, &HpkePrivateKey::from(h(v.sk_r)))
                .unwrap();
            for (seq, ct) in v.cts.iter().enumerate() {
                let aad = format!("Count-{seq}");
                assert_eq!(
                    opener.open(aad.as_bytes(), &h(ct)).unwrap(),
                    pt,
                    "aead {} seq {seq}",
                    v.aead
                );
            }
        }
    }

    #[test]
    fn config_selection() {
        let pk = [7u8; 32];
        let x25519 =
            |id, suites: &[(u16, u16)], name: &str, exts: &[u16]| config(id, 0x0020, &pk, suites, 0, name, exts);
        let chosen = |configs: &[Vec<u8>], fp| {
            EchConfigList::choose(&list(configs), fp)
                .unwrap()
                .map(|l| (l.config_id, l.kdf, l.aead))
        };
        let both = [Fingerprint::Chrome, Fingerprint::Firefox];

        // The server's first usable config, and its first suite the browser
        // implements, in the server's order.
        for fp in both {
            let l = EchConfigList::parse(
                &list(&[
                    x25519(1, &[(1, 3), (1, 1)], "a.test", &[]),
                    x25519(2, &[(1, 1)], "b.test", &[]),
                ]),
                fp,
            )
            .unwrap();
            assert_eq!((l.config_id, l.kdf, l.aead, l.public_name()), (1, 1, 3, "a.test"));
            assert_eq!(l.fingerprint(), fp);
            assert_eq!(
                chosen(&[x25519(1, &[(1, 1), (1, 3)], "a.test", &[])], fp),
                Some((1, 1, 1))
            );
            assert_eq!(
                chosen(&[x25519(1, &[(1, 2), (1, 1)], "a.test", &[])], fp),
                Some((1, 1, 2))
            );
            assert_eq!(
                chosen(&[x25519(1, &[(1, 0x99), (1, 3)], "a.test", &[])], fp),
                Some((1, 1, 3))
            );
            // Neither browser takes a P-256 config, however early in the list.
            let p256 = config(3, 0x0010, &[4; 65], &[(1, 1)], 0, "p256.test", &[]);
            assert_eq!(chosen(std::slice::from_ref(&p256), fp), None);
            assert_eq!(
                chosen(&[p256, x25519(4, &[(1, 1)], "a.test", &[])], fp),
                Some((4, 1, 1))
            );
        }
        // Chrome takes HKDF-SHA256 only. Firefox takes HKDF-SHA384 too, which
        // rustls lacks with X25519, so the config is skipped rather than
        // sending another suite than Firefox would.
        let sha384_first = [
            x25519(1, &[(2, 1), (1, 1)], "a.test", &[]),
            x25519(2, &[(1, 3)], "b.test", &[]),
        ];
        assert_eq!(chosen(&sha384_first, Fingerprint::Chrome), Some((1, 1, 1)));
        assert_eq!(chosen(&sha384_first, Fingerprint::Firefox), Some((2, 1, 3)));

        // Configs a client must ignore: another version, an unknown KEM or
        // suite, a mandatory extension, a public name that is not a host name.
        let mut other_version = x25519(9, &[(1, 1)], "v.test", &[]);
        other_version[1] = 0x0c;
        let skipped = [
            other_version,
            config(3, 0x0021, &pk, &[(1, 1)], 0, "x448.test", &[]),
            x25519(4, &[(1, 0x0099)], "aead.test", &[]),
            x25519(5, &[(1, 1)], "mandatory.test", &[0xfe00]),
            x25519(6, &[(1, 1)], "192.0.2.1", &[]),
            x25519(7, &[(1, 1)], "a.0x1f", &[]),
            x25519(8, &[(1, 1)], "-bad-.test", &[]),
            x25519(11, &[(1, 1)], "x.a\u{e9}", &[]),
        ];
        for fp in both {
            for c in &skipped {
                assert_eq!(chosen(std::slice::from_ref(c), fp), None);
            }
            let mut all = skipped.to_vec();
            all.push(x25519(10, &[(1, 1)], "ok.test", &[0x0001]));
            assert_eq!(chosen(&all, fp).map(|c| c.0), Some(10));

            // Malformed lists are errors, not "nothing usable".
            let good = list(&[x25519(1, &[(1, 1)], "a.test", &[])]);
            assert!(EchConfigList::choose(&good[..good.len() - 1], fp).is_err());
            assert!(EchConfigList::choose(&[0, 0], fp).is_err());
            let mut trailing = good.clone();
            trailing.push(0);
            assert!(EchConfigList::choose(&trailing, fp).is_err());
        }
    }

    #[test]
    fn padding_follows_each_browser() {
        // Chrome: names padded to maximum_name_length, then a multiple of 32.
        for (len, name, max) in [(100, 10, 0), (127, 5, 0), (128, 5, 0), (100, 10, 64), (100, 80, 64)] {
            let p = padding(Fingerprint::Chrome, len, name, max);
            assert_eq!((len + p) % 32, 0);
            assert!(p >= max.saturating_sub(name) && p < max.saturating_sub(name) + 32);
        }
        assert_eq!(padding(Fingerprint::Chrome, 128, 5, 0), 0);
        // Firefox: one less than a multiple of 32.
        for (len, name, max) in [(100, 10, 0), (127, 5, 0), (95, 5, 0), (100, 10, 64)] {
            let p = padding(Fingerprint::Firefox, len, name, max);
            assert_eq!((len + p) % 32, 31);
            assert!(p >= max.saturating_sub(name));
        }
        assert_eq!(padding(Fingerprint::Firefox, 95, 5, 0), 0);
    }
}
