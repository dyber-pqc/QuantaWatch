//! Ephemeral signing for emulation runs: self-signed X.509 certificates and
//! Authenticode signatures on EFI images, with RSA, ECDSA, ML-DSA, LMS and XMSS keys
//! generated for one run and never stored. A twin enrolls the certificates
//! it needs in its own `db`, then asks the firmware's verifier which of the
//! signed probes it admits.

use anyhow::{anyhow, bail, Result};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{self as sig, KeyPair as _};
use sha2::{Digest, Sha256};

// ------------------------------------------------------------------- DER

pub(crate) fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = body.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|&b| b == 0)
            .collect();
        v.push(0x80 | bytes.len() as u8);
        v.extend(bytes);
    }
    v.extend_from_slice(body);
    v
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn set(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x31, &parts.concat())
}

pub(crate) fn oid(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().unwrap_or(0)).collect();
    let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for &a in &arcs[2..] {
        let mut chunk = vec![(a & 0x7f) as u8];
        let mut v = a >> 7;
        while v > 0 {
            chunk.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        chunk.reverse();
        body.extend(chunk);
    }
    tlv(0x06, &body)
}

fn int(bytes: &[u8]) -> Vec<u8> {
    let mut b: Vec<u8> = bytes.iter().copied().skip_while(|&x| x == 0).collect();
    if b.is_empty() || b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    tlv(0x02, &b)
}

fn null() -> Vec<u8> {
    vec![0x05, 0x00]
}

fn bits(b: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8];
    v.extend_from_slice(b);
    tlv(0x03, &v)
}

fn octets(b: &[u8]) -> Vec<u8> {
    tlv(0x04, b)
}

fn alg(o: &str, params: bool) -> Vec<u8> {
    if params {
        seq(&[oid(o), null()])
    } else {
        seq(&[oid(o)])
    }
}

const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const RSA: &str = "1.2.840.113549.1.1.1";
/// id-alg-hss-lms-hashsig (RFC 9708).
const HSS_LMS: &str = "1.2.840.113549.1.9.16.3.17";
/// id-alg-xmss-hashsig (RFC 9802).
const XMSS: &str = "1.3.6.1.5.5.7.6.34";

// ------------------------------------------------------------------- keys

/// Probe key algorithms: what the twin asks the firmware's verifier to
/// verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Algorithm {
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcdsaP256,
    EcdsaP384,
    MlDsa65,
    /// HSS / LMS (LMS_SHA256_M32_H5, LMOTS_SHA256_N32_W8), RFC 9708.
    Lms,
    /// XMSS-SHA2_10_256, RFC 9802.
    Xmss,
}

impl Algorithm {
    pub const ALL: [Algorithm; 8] = [
        Algorithm::Rsa2048,
        Algorithm::Rsa3072,
        Algorithm::Rsa4096,
        Algorithm::EcdsaP256,
        Algorithm::EcdsaP384,
        Algorithm::MlDsa65,
        Algorithm::Lms,
        Algorithm::Xmss,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Algorithm::Rsa2048 => "RSA-2048",
            Algorithm::Rsa3072 => "RSA-3072",
            Algorithm::Rsa4096 => "RSA-4096",
            Algorithm::EcdsaP256 => "ECDSA-P256",
            Algorithm::EcdsaP384 => "ECDSA-P384",
            Algorithm::MlDsa65 => "ML-DSA-65",
            Algorithm::Lms => "LMS",
            Algorithm::Xmss => "XMSS",
        }
    }

    pub fn post_quantum(self) -> bool {
        matches!(self, Algorithm::MlDsa65 | Algorithm::Lms | Algorithm::Xmss)
    }

    /// Stateful hash-based: what CNSA 2.0 requires for firmware signing.
    pub fn hash_based(self) -> bool {
        matches!(self, Algorithm::Lms | Algorithm::Xmss)
    }

    /// Certificate signature algorithm.
    fn cert_alg(self) -> Vec<u8> {
        match self {
            Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => {
                alg("1.2.840.113549.1.1.11", true)
            }
            Algorithm::EcdsaP256 => alg("1.2.840.10045.4.3.2", false),
            Algorithm::EcdsaP384 => alg("1.2.840.10045.4.3.3", false),
            Algorithm::MlDsa65 => alg("2.16.840.1.101.3.4.3.18", false),
            Algorithm::Lms => alg(HSS_LMS, false),
            Algorithm::Xmss => alg(XMSS, false),
        }
    }

    /// SignerInfo signature algorithm (Authenticode names the key type for
    /// RSA).
    fn signer_alg(self) -> Vec<u8> {
        match self {
            Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => alg(RSA, true),
            _ => self.cert_alg(),
        }
    }
}

enum Secret {
    Rsa(aws_lc_rs::rsa::KeyPair),
    Ec(sig::EcdsaKeyPair),
    MlDsa(Box<qw_crypto::signing::SigningKeyPair>),
    Lms(Box<crate::hbs::Lms>),
    Xmss(Box<crate::hbs::Xmss>),
}

/// A key and its self-signed certificate.
pub struct Signer {
    pub algorithm: Algorithm,
    pub cert_der: Vec<u8>,
    pub subject: String,
    secret: Secret,
    serial: Vec<u8>,
    name: Vec<u8>,
}

impl Signer {
    pub fn generate(algorithm: Algorithm, common_name: &str) -> Result<Signer> {
        let rng = SystemRandom::new();
        let (secret, spki) = match algorithm {
            Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096 => {
                let size = match algorithm {
                    Algorithm::Rsa2048 => aws_lc_rs::rsa::KeySize::Rsa2048,
                    Algorithm::Rsa3072 => aws_lc_rs::rsa::KeySize::Rsa3072,
                    _ => aws_lc_rs::rsa::KeySize::Rsa4096,
                };
                let k = aws_lc_rs::rsa::KeyPair::generate(size)
                    .map_err(|e| anyhow!("RSA keygen: {e}"))?;
                let spki = seq(&[alg(RSA, true), bits(k.public_key().as_ref())]);
                (Secret::Rsa(k), spki)
            }
            Algorithm::EcdsaP256 | Algorithm::EcdsaP384 => {
                let (a, curve): (&'static sig::EcdsaSigningAlgorithm, &str) =
                    if algorithm == Algorithm::EcdsaP256 {
                        (&sig::ECDSA_P256_SHA256_ASN1_SIGNING, "1.2.840.10045.3.1.7")
                    } else {
                        (&sig::ECDSA_P384_SHA384_ASN1_SIGNING, "1.3.132.0.34")
                    };
                let k = sig::EcdsaKeyPair::generate(a).map_err(|e| anyhow!("ECDSA keygen: {e}"))?;
                let spki = seq(&[
                    seq(&[oid("1.2.840.10045.2.1"), oid(curve)]),
                    bits(k.public_key().as_ref()),
                ]);
                (Secret::Ec(k), spki)
            }
            Algorithm::MlDsa65 => {
                let k = qw_crypto::signing::SigningKeyPair::generate()
                    .map_err(|e| anyhow!("ML-DSA keygen: {e}"))?;
                let spki = seq(&[
                    alg("2.16.840.1.101.3.4.3.18", false),
                    bits(&k.verifying_key_bytes()),
                ]);
                (Secret::MlDsa(Box::new(k)), spki)
            }
            Algorithm::Lms => {
                let k = crate::hbs::Lms::generate()?;
                let spki = seq(&[alg(HSS_LMS, false), bits(&k.public_key())]);
                (Secret::Lms(Box::new(k)), spki)
            }
            Algorithm::Xmss => {
                let k = crate::hbs::Xmss::generate()?;
                let spki = seq(&[alg(XMSS, false), bits(&k.public_key())]);
                (Secret::Xmss(Box::new(k)), spki)
            }
        };
        let mut serial = [0u8; 16];
        aws_lc_rs::rand::SecureRandom::fill(&rng, &mut serial).map_err(|_| anyhow!("rng"))?;
        serial[0] &= 0x7f;
        serial[0] |= 0x01;
        let name = seq(&[
            set(&[seq(&[oid("2.5.4.10"), tlv(0x0c, b"QuantaWatch emulation")])]),
            set(&[seq(&[oid("2.5.4.3"), tlv(0x0c, common_name.as_bytes())])]),
        ]);
        let ext = tlv(
            0xa3,
            &seq(&[
                seq(&[
                    oid("2.5.29.19"),
                    tlv(0x01, &[0xff]),
                    octets(&seq(&[tlv(0x01, &[0xff])])),
                ]),
                seq(&[
                    oid("2.5.29.15"),
                    tlv(0x01, &[0xff]),
                    octets(&tlv(0x03, &[0x02, 0x84])),
                ]),
            ]),
        );
        let tbs = seq(&[
            tlv(0xa0, &int(&[2])),
            int(&serial),
            algorithm.cert_alg(),
            name.clone(),
            seq(&[tlv(0x17, b"250101000000Z"), tlv(0x18, b"20491231235959Z")]),
            name.clone(),
            spki,
            ext,
        ]);
        let mut s = Signer {
            algorithm,
            cert_der: Vec::new(),
            subject: format!("O=QuantaWatch emulation, CN={common_name}"),
            secret,
            serial: int(&serial),
            name,
        };
        let signature = s.sign_bytes(&tbs)?;
        s.cert_der = seq(&[tbs, algorithm.cert_alg(), bits(&signature)]);
        Ok(s)
    }

    fn sign_bytes(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let rng = SystemRandom::new();
        match &self.secret {
            Secret::Rsa(k) => {
                let mut out = vec![0u8; k.public_modulus_len()];
                k.sign(&sig::RSA_PKCS1_SHA256, &rng, msg, &mut out)
                    .map_err(|e| anyhow!("RSA sign: {e}"))?;
                Ok(out)
            }
            Secret::Ec(k) => Ok(k
                .sign(&rng, msg)
                .map_err(|e| anyhow!("ECDSA sign: {e}"))?
                .as_ref()
                .to_vec()),
            Secret::MlDsa(k) => k.sign(msg).map_err(|e| anyhow!("ML-DSA sign: {e}")),
            Secret::Lms(k) => k.sign(msg),
            Secret::Xmss(k) => k.sign(msg),
        }
    }

    /// Authenticode-sign a PE/COFF image: returns the image with a
    /// WIN_CERTIFICATE (PKCS#7 SignedData) in its certificate table.
    pub fn sign_pe(&self, image: &[u8]) -> Result<Vec<u8>> {
        let mut img = image.to_vec();
        let layout = PeLayout::parse(&img)?;
        if layout.cert_size != 0 {
            bail!("image is already signed");
        }
        while !img.len().is_multiple_of(8) {
            img.push(0);
        }
        let digest = authenticode_digest(&img, &layout)?;
        // SpcIndirectDataContent: SpcPeImageData (flags, <<<Obsolete>>> link)
        // and the image digest.
        let obsolete: Vec<u8> = "<<<Obsolete>>>"
            .encode_utf16()
            .flat_map(|c| c.to_be_bytes())
            .collect();
        let pe_data = seq(&[
            tlv(0x03, &[0x00]),
            tlv(0xa0, &tlv(0xa2, &tlv(0x80, &obsolete))),
        ]);
        let indirect = seq(&[
            seq(&[oid("1.3.6.1.4.1.311.2.1.15"), pe_data]),
            seq(&[alg(SHA256, true), octets(&digest)]),
        ]);
        // The signed digest covers the content octets, not the SEQUENCE header.
        let content_octets = &indirect[header_len(&indirect)..];
        let attrs = [
            seq(&[
                oid("1.2.840.113549.1.9.3"),
                set(&[oid("1.3.6.1.4.1.311.2.1.4")]),
            ]),
            seq(&[
                oid("1.2.840.113549.1.9.4"),
                set(&[octets(&Sha256::digest(content_octets))]),
            ]),
        ];
        let signed_attrs = set(&attrs);
        let signature = self.sign_bytes(&signed_attrs)?;
        let signer_info = seq(&[
            int(&[1]),
            seq(&[self.name.clone(), self.serial.clone()]),
            alg(SHA256, true),
            tlv(0xa0, &attrs.concat()),
            self.algorithm.signer_alg(),
            octets(&signature),
        ]);
        let signed_data = seq(&[
            int(&[1]),
            set(&[alg(SHA256, true)]),
            seq(&[oid("1.3.6.1.4.1.311.2.1.4"), tlv(0xa0, &indirect)]),
            tlv(0xa0, &self.cert_der),
            set(&[signer_info]),
        ]);
        let content_info = seq(&[oid("1.2.840.113549.1.7.2"), tlv(0xa0, &signed_data)]);
        let mut win_cert = ((8 + content_info.len()) as u32).to_le_bytes().to_vec();
        win_cert.extend(0x0200u16.to_le_bytes());
        win_cert.extend(0x0002u16.to_le_bytes());
        win_cert.extend(&content_info);
        while !win_cert.len().is_multiple_of(8) {
            win_cert.push(0);
        }
        let at = img.len() as u32;
        img[layout.cert_dir..layout.cert_dir + 4].copy_from_slice(&at.to_le_bytes());
        img[layout.cert_dir + 4..layout.cert_dir + 8]
            .copy_from_slice(&(win_cert.len() as u32).to_le_bytes());
        img.extend(win_cert);
        Ok(img)
    }
}

fn header_len(der: &[u8]) -> usize {
    match der.get(1) {
        Some(&l) if l < 0x80 => 2,
        Some(&l) => 2 + usize::from(l & 0x7f),
        None => 0,
    }
}

/// Offsets Authenticode hashing skips.
struct PeLayout {
    checksum: usize,
    cert_dir: usize,
    size_of_headers: usize,
    sections: Vec<(usize, usize)>,
    cert_size: usize,
}

impl PeLayout {
    fn parse(b: &[u8]) -> Result<PeLayout> {
        let rd16 = |o: usize| {
            b.get(o..o + 2)
                .map(|s| u16::from_le_bytes([s[0], s[1]]) as usize)
        };
        let rd32 = |o: usize| {
            b.get(o..o + 4)
                .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
        };
        let pe = rd32(0x3c).ok_or_else(|| anyhow!("not a PE image"))?;
        if b.get(pe..pe + 4) != Some(b"PE\0\0") {
            bail!("not a PE image");
        }
        let nsec = rd16(pe + 6).unwrap_or(0);
        let opt_size = rd16(pe + 20).unwrap_or(0);
        let opt = pe + 24;
        let dirs = match rd16(opt) {
            Some(0x20b) => opt + 112,
            Some(0x10b) => opt + 96,
            _ => bail!("unsupported optional header"),
        };
        let cert_dir = dirs + 4 * 8;
        let size_of_headers = rd32(opt + 60).unwrap_or(0);
        let mut sections = Vec::new();
        for i in 0..nsec {
            let s = opt + opt_size + i * 40;
            let (Some(size), Some(ptr)) = (rd32(s + 16), rd32(s + 20)) else {
                bail!("truncated section table");
            };
            if size > 0 {
                sections.push((ptr, size));
            }
        }
        sections.sort();
        Ok(PeLayout {
            checksum: opt + 64,
            cert_dir,
            size_of_headers,
            sections,
            cert_size: rd32(cert_dir + 4).unwrap_or(0),
        })
    }
}

/// The Authenticode SHA-256 image digest.
fn authenticode_digest(b: &[u8], l: &PeLayout) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    let get = |s: usize, e: usize| {
        b.get(s..e)
            .ok_or_else(|| anyhow!("image layout out of range"))
    };
    h.update(get(0, l.checksum)?);
    h.update(get(l.checksum + 4, l.cert_dir)?);
    h.update(get(l.cert_dir + 8, l.size_of_headers)?);
    let mut end = l.size_of_headers;
    for &(ptr, size) in &l.sections {
        h.update(get(ptr, ptr + size)?);
        end = end.max(ptr + size);
    }
    if end < b.len() {
        h.update(&b[end..]);
    }
    Ok(h.finalize().into())
}

/// EFI_SIGNATURE_LIST holding one X.509 certificate.
pub fn x509_signature_list(cert: &[u8], owner: &[u8; 16]) -> Vec<u8> {
    let mut v = qw_scanner::scanners::firmware::efi::CERT_X509.to_vec();
    v.extend(((28 + 16 + cert.len()) as u32).to_le_bytes());
    v.extend(0u32.to_le_bytes());
    v.extend(((16 + cert.len()) as u32).to_le_bytes());
    v.extend(owner);
    v.extend(cert);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_scanner::scanners::firmware::{analyze, pkcs7, Limits};

    fn harness() -> Vec<u8> {
        include_bytes!("../prebuilt/qw-harness-x86_64.efi").to_vec()
    }

    #[test]
    fn certificates_parse_and_signed_images_are_recognised() {
        for a in [
            Algorithm::Rsa2048,
            Algorithm::EcdsaP256,
            Algorithm::MlDsa65,
            Algorithm::Lms,
            Algorithm::Xmss,
        ] {
            let s = Signer::generate(a, &format!("probe {}", a.label())).unwrap();
            let (_, cert) =
                x509_parser::parse_x509_certificate(&s.cert_der).expect("certificate parses");
            assert!(cert.subject().to_string().contains("probe"));
            let signed = s.sign_pe(&harness()).unwrap();
            // The scanner sees an Authenticode signature by this signer.
            let r = analyze(
                "probe.efi",
                &signed,
                Limits {
                    max_unpacked_bytes: 1 << 20,
                    max_depth: 2,
                },
            );
            assert_eq!(r.signed_images, 1, "{a:?}");
            let sd = pkcs7::find_all(&signed);
            assert_eq!(sd.len(), 1);
            // Re-hashing the signed image gives the digest that was signed.
            let l = PeLayout::parse(&signed).unwrap();
            let unsigned_len = signed.len() - l.cert_size;
            let d = authenticode_digest(&signed[..unsigned_len], &l).unwrap();
            assert!(signed.windows(32).any(|w| w == d));
        }
    }

    #[test]
    fn rsa_signature_verifies() {
        let s = Signer::generate(Algorithm::Rsa2048, "verify").unwrap();
        let msg = b"quantawatch";
        let sigb = s.sign_bytes(msg).unwrap();
        let (_, cert) = x509_parser::parse_x509_certificate(&s.cert_der).unwrap();
        let pk = cert.public_key().subject_public_key.data.to_vec();
        let v = sig::UnparsedPublicKey::new(&sig::RSA_PKCS1_2048_8192_SHA256, pk);
        v.verify(msg, &sigb).unwrap();
        assert!(s.sign_pe(&s.sign_pe(&harness()).unwrap()).is_err());
    }
}
