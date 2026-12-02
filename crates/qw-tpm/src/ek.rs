//! Endorsement key (EK) certification of the attestation key (AK).
//!
//! A TPM quote proves "some TPM-resident restricted key signed this". To prove
//! *which* TPM - a genuine one from a known vendor - a verifier needs two more
//! facts:
//!
//! 1. **The EK certificate chains to a TPM vendor root.** The TPM manufacturer
//!    provisions an EK certificate (TCG EK Credential Profile) into TPM NV at
//!    `0x01C00002` (RSA 2048) / `0x01C0000A` (ECC P-256). [`verify_ek_certificate`]
//!    checks the chain against a trust store of vendor CA certificates and that
//!    the certified key is the EK this TPM actually derives.
//! 2. **The AK lives in the same TPM as that EK.** The EK is a decrypt-only key,
//!    so it cannot sign for the AK. Instead the verifier runs *credential
//!    activation* (TPM 2.0 Part 1, section 24): [`make_credential`] encrypts a
//!    random secret to the EK, bound to the AK's name; only a TPM that holds
//!    both that EK and a loaded object with exactly that name can recover it
//!    with `TPM2_ActivateCredential`.
//!
//! [`begin_enrollment`] / [`finish_enrollment`] run the verifier side of both
//! checks and produce a [`TpmEnrollment`] record; afterwards every quote by that
//! AK (same fingerprint) is known to come from that certified TPM.

use std::path::Path;

use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use crate::{
    object_name, parse_ak_public, sha256, Buf, Reader, TpmError, AK_REQUIRED_ATTRS,
    ATTR_FIXED_PARENT, ATTR_FIXED_TPM, ATTR_RESTRICTED, ATTR_SENSITIVE_DATA_ORIGIN, TPM_ALG_ECC,
    TPM_ALG_NULL, TPM_ALG_SHA256, TPM_ECC_NIST_P256,
};

pub const TPM_ALG_RSA: u16 = 0x0001;
pub const TPM_ALG_AES: u16 = 0x0006;
pub const TPM_ALG_CFB: u16 = 0x0043;

/// NV indices of the low-range EK certificates (TCG EK Credential Profile 2.0).
pub const NV_EK_CERT_RSA: u32 = 0x01C0_0002;
pub const NV_EK_CERT_ECC: u32 = 0x01C0_000A;
/// Conventional persistent handles for the EKs (TCG Provisioning Guidance).
pub const PERSISTENT_EK_RSA: u32 = 0x8101_0001;
pub const PERSISTENT_EK_ECC: u32 = 0x8101_0002;

pub const ATTR_ADMIN_WITH_POLICY: u32 = 1 << 7;
pub const ATTR_DECRYPT: u32 = 1 << 17;

/// Attributes of the default EK templates L-1 / L-2.
pub const EK_ATTRS: u32 = ATTR_FIXED_TPM
    | ATTR_FIXED_PARENT
    | ATTR_SENSITIVE_DATA_ORIGIN
    | ATTR_ADMIN_WITH_POLICY
    | ATTR_RESTRICTED
    | ATTR_DECRYPT;

/// The default EK authPolicy: `PolicySecret(TPM_RH_ENDORSEMENT)`.
pub const EK_AUTH_POLICY: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
    0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
];

/// Which endorsement key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EkKind {
    /// RSA 2048, template L-1.
    Rsa,
    /// ECC NIST P-256, template L-2.
    Ecc,
}

impl EkKind {
    pub fn nv_cert_index(self) -> u32 {
        match self {
            EkKind::Rsa => NV_EK_CERT_RSA,
            EkKind::Ecc => NV_EK_CERT_ECC,
        }
    }
    pub fn persistent_handle(self) -> u32 {
        match self {
            EkKind::Rsa => PERSISTENT_EK_RSA,
            EkKind::Ecc => PERSISTENT_EK_ECC,
        }
    }
    /// The default EK template (TCG EK Credential Profile 2.0, B.3.3 / B.3.4).
    pub fn template(self) -> Vec<u8> {
        let mut t = Buf::default();
        match self {
            EkKind::Rsa => {
                t.u16(TPM_ALG_RSA)
                    .u16(TPM_ALG_SHA256)
                    .u32(EK_ATTRS)
                    .tpm2b(&EK_AUTH_POLICY)
                    .u16(TPM_ALG_AES)
                    .u16(128)
                    .u16(TPM_ALG_CFB)
                    .u16(TPM_ALG_NULL) // scheme
                    .u16(2048) // keyBits
                    .u32(0) // exponent: default 65537
                    .tpm2b(&[0u8; 256]);
            }
            EkKind::Ecc => {
                t.u16(TPM_ALG_ECC)
                    .u16(TPM_ALG_SHA256)
                    .u32(EK_ATTRS)
                    .tpm2b(&EK_AUTH_POLICY)
                    .u16(TPM_ALG_AES)
                    .u16(128)
                    .u16(TPM_ALG_CFB)
                    .u16(TPM_ALG_NULL) // scheme
                    .u16(TPM_ECC_NIST_P256)
                    .u16(TPM_ALG_NULL) // kdf
                    .tpm2b(&[0u8; 32])
                    .tpm2b(&[0u8; 32]);
            }
        }
        t.0
    }
}

impl std::fmt::Display for EkKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            EkKind::Rsa => "RSA 2048",
            EkKind::Ecc => "ECC P-256",
        })
    }
}

/// The public key material of an EK.
#[derive(Debug, Clone, PartialEq)]
pub enum EkKey {
    Rsa { modulus: Vec<u8>, exponent: u32 },
    Ecc { x: Vec<u8>, y: Vec<u8> },
}

/// A parsed EK TPMT_PUBLIC.
#[derive(Debug, Clone)]
pub struct EkPublic {
    pub kind: EkKind,
    pub name_alg: u16,
    pub attributes: u32,
    pub auth_policy: Vec<u8>,
    /// (algorithm, key bits, mode) of the symmetric parameters.
    pub symmetric: (u16, u16, u16),
    pub key: EkKey,
}

impl EkPublic {
    pub fn parse(tpmt: &[u8]) -> Result<Self, TpmError> {
        let mut r = Reader::new(tpmt);
        let ty = r.u16()?;
        let name_alg = r.u16()?;
        let attributes = r.u32()?;
        let auth_policy = r.tpm2b()?.to_vec();
        let sym_alg = r.u16()?;
        let symmetric = if sym_alg == TPM_ALG_NULL {
            (sym_alg, 0, 0)
        } else {
            (sym_alg, r.u16()?, r.u16()?)
        };
        let scheme = r.u16()?;
        if scheme != TPM_ALG_NULL {
            let _hash = r.u16()?;
        }
        let (kind, key) = match ty {
            TPM_ALG_RSA => {
                let bits = r.u16()?;
                let exponent = r.u32()?;
                let modulus = r.tpm2b()?.to_vec();
                if bits != 2048 || modulus.len() != 256 {
                    return Err(TpmError::Malformed("EK is not RSA 2048".into()));
                }
                (EkKind::Rsa, EkKey::Rsa { modulus, exponent })
            }
            TPM_ALG_ECC => {
                let curve = r.u16()?;
                let kdf = r.u16()?;
                if kdf != TPM_ALG_NULL {
                    let _ = r.u16()?;
                }
                if curve != TPM_ECC_NIST_P256 {
                    return Err(TpmError::Malformed(format!(
                        "EK curve 0x{curve:04x} is not P-256"
                    )));
                }
                let x = r.tpm2b()?.to_vec();
                let y = r.tpm2b()?.to_vec();
                if x.is_empty() || y.is_empty() || x.len() > 32 || y.len() > 32 {
                    return Err(TpmError::Malformed("EK point has the wrong size".into()));
                }
                (EkKind::Ecc, EkKey::Ecc { x, y })
            }
            other => {
                return Err(TpmError::Malformed(format!(
                    "EK type 0x{other:04x} is neither RSA nor ECC"
                )))
            }
        };
        Ok(Self {
            kind,
            name_alg,
            attributes,
            auth_policy,
            symmetric,
            key,
        })
    }

    /// Does this key carry the default EK template's attributes, policy and
    /// symmetric parameters (so the standard policy session can use it)?
    pub fn is_default_template(&self) -> bool {
        self.name_alg == TPM_ALG_SHA256
            && self.attributes & EK_ATTRS == EK_ATTRS
            && self.auth_policy == EK_AUTH_POLICY
            && self.symmetric == (TPM_ALG_AES, 128, TPM_ALG_CFB)
    }
}

// ---------------------------------------------------------------------------
// Key derivation and credential protection (TPM 2.0 Part 1, 11.4.10 and 24)
// ---------------------------------------------------------------------------

type HmacSha256 = Hmac<Sha256>;

/// Labels are NUL-terminated on the wire.
fn label_bytes(label: &str) -> Vec<u8> {
    let mut v = label.as_bytes().to_vec();
    v.push(0);
    v
}

/// KDFa (SP 800-108 counter mode, HMAC-SHA256).
pub(crate) fn kdfa(
    key: &[u8],
    label: &str,
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Vec<u8> {
    let bytes = bits.div_ceil(8) as usize;
    let mut out = Vec::with_capacity(bytes + 32);
    let mut counter: u32 = 1;
    while out.len() < bytes {
        let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC takes any key size");
        m.update(&counter.to_be_bytes());
        m.update(&label_bytes(label));
        m.update(context_u);
        m.update(context_v);
        m.update(&bits.to_be_bytes());
        out.extend_from_slice(&m.finalize().into_bytes());
        counter += 1;
    }
    out.truncate(bytes);
    out
}

/// KDFe (SP 800-56A concatenation KDF, SHA-256).
pub(crate) fn kdfe(z: &[u8], label: &str, party_u: &[u8], party_v: &[u8], bits: u32) -> Vec<u8> {
    let bytes = bits.div_ceil(8) as usize;
    let mut out = Vec::with_capacity(bytes + 32);
    let mut counter: u32 = 1;
    while out.len() < bytes {
        let mut h = Sha256::new();
        h.update(counter.to_be_bytes());
        h.update(z);
        h.update(label_bytes(label));
        h.update(party_u);
        h.update(party_v);
        out.extend_from_slice(&h.finalize());
        counter += 1;
    }
    out.truncate(bytes);
    out
}

/// AES-128 in CFB mode with a zero IV (encrypt when `encrypt`, else decrypt).
pub(crate) fn aes128_cfb(key: &[u8], data: &[u8], encrypt: bool) -> Vec<u8> {
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    let cipher = aes::Aes128::new(GenericArray::from_slice(key));
    let mut feedback = [0u8; 16];
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks(16) {
        let mut block = GenericArray::clone_from_slice(&feedback);
        cipher.encrypt_block(&mut block);
        let start = out.len();
        for (i, b) in chunk.iter().enumerate() {
            out.push(b ^ block[i]);
        }
        let ciphertext = if encrypt { &out[start..] } else { chunk };
        feedback[..ciphertext.len()].copy_from_slice(ciphertext);
    }
    out
}

fn pad_left(v: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len.saturating_sub(v.len())];
    out.extend_from_slice(v);
    out
}

/// TPM2_MakeCredential in software: protect `credential` so only the TPM that
/// holds `ek` *and* a loaded object named `object_name` can recover it.
/// Returns (TPMS_ID_OBJECT credentialBlob, encryptedSecret), both without
/// their outer TPM2B size, ready for `TPM2_ActivateCredential`.
pub fn make_credential(
    ek: &EkPublic,
    object_name: &[u8],
    credential: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    use rand_core::{OsRng, RngCore};
    if !ek.is_default_template() {
        return Err(
            "EK does not use the default template (SHA-256, AES-128-CFB, PolicySecret)".into(),
        );
    }
    if credential.is_empty() || credential.len() > 32 {
        return Err("credential must be 1-32 bytes".into());
    }
    let (seed, encrypted_secret) = match &ek.key {
        EkKey::Rsa { modulus, exponent } => {
            let mut seed = vec![0u8; 32];
            OsRng.fill_bytes(&mut seed);
            let e = if *exponent == 0 { 65537 } else { *exponent };
            let pk =
                rsa::RsaPublicKey::new(rsa::BigUint::from_bytes_be(modulus), rsa::BigUint::from(e))
                    .map_err(|e| format!("EK RSA key: {e}"))?;
            let padding = rsa::Oaep::new_with_label::<Sha256, _>("IDENTITY\0");
            let enc = pk
                .encrypt(&mut OsRng, padding, &seed)
                .map_err(|e| format!("RSA-OAEP: {e}"))?;
            (seed, enc)
        }
        EkKey::Ecc { x, y } => {
            let point = p256::EncodedPoint::from_affine_coordinates(
                p256::FieldBytes::from_slice(&pad_left(x, 32)),
                p256::FieldBytes::from_slice(&pad_left(y, 32)),
                false,
            );
            let ek_pub = p256::PublicKey::from_sec1_bytes(point.as_bytes())
                .map_err(|_| "EK point is not on P-256")?;
            let eph = p256::ecdh::EphemeralSecret::random(&mut OsRng);
            let eph_point = eph.public_key().to_encoded_point(false);
            let eph_x = eph_point.x().ok_or("ephemeral point")?.to_vec();
            let eph_y = eph_point.y().ok_or("ephemeral point")?.to_vec();
            let shared = eph.diffie_hellman(&ek_pub);
            let seed = kdfe(
                shared.raw_secret_bytes(),
                "IDENTITY",
                &eph_x,
                &pad_left(x, 32),
                256,
            );
            let mut enc = Buf::default();
            enc.tpm2b(&eph_x).tpm2b(&eph_y);
            (seed, enc.0)
        }
    };
    let blob = protect_credential(&seed, object_name, credential);
    Ok((blob, encrypted_secret))
}

/// Given the shared seed, build the TPMS_ID_OBJECT (integrity HMAC + CFB-
/// encrypted TPM2B_DIGEST credential).
pub(crate) fn protect_credential(seed: &[u8], object_name: &[u8], credential: &[u8]) -> Vec<u8> {
    let sym_key = kdfa(seed, "STORAGE", object_name, &[], 128);
    let mut plain = Buf::default();
    plain.tpm2b(credential);
    let enc_identity = aes128_cfb(&sym_key, &plain.0, true);
    let hmac_key = kdfa(seed, "INTEGRITY", &[], &[], 256);
    let mut m = <HmacSha256 as Mac>::new_from_slice(&hmac_key).expect("HMAC key");
    m.update(&enc_identity);
    m.update(object_name);
    let integrity = m.finalize().into_bytes();
    let mut blob = Buf::default();
    blob.tpm2b(&integrity).bytes(&enc_identity);
    blob.0
}

// ---------------------------------------------------------------------------
// EK certificate chain
// ---------------------------------------------------------------------------

/// Vendor CA certificates a verifier trusts for EK certificates. Self-signed
/// certificates are trust anchors; the rest are intermediates that may be used
/// to build a path to one.
#[derive(Debug, Clone, Default)]
pub struct EkTrustStore {
    pub roots: Vec<Vec<u8>>,
    pub intermediates: Vec<Vec<u8>>,
}

impl EkTrustStore {
    /// Classify DER certificates into roots and intermediates; certificates
    /// that do not parse are ignored.
    pub fn from_der_certs(ders: Vec<Vec<u8>>) -> Self {
        let mut s = Self::default();
        for der in ders {
            let Ok((_, c)) = X509Certificate::from_der(&der) else {
                continue;
            };
            let self_signed =
                names_match(c.subject(), c.issuer()) && c.verify_signature(None).is_ok();
            if self_signed {
                s.roots.push(der);
            } else {
                s.intermediates.push(der);
            }
        }
        s
    }

    /// Load every certificate (DER `.cer/.crt/.der` or PEM, possibly several
    /// per file) from a file or, recursively, a directory - e.g. the extracted
    /// contents of Microsoft's `TrustedTpm.cab`, or a vendor's CA bundle.
    pub fn load(path: &Path) -> Result<Self, String> {
        let mut ders = Vec::new();
        collect_certs(path, &mut ders, 0)?;
        let s = Self::from_der_certs(ders);
        if s.roots.is_empty() {
            return Err(format!(
                "no self-signed root CA certificates found in {}",
                path.display()
            ));
        }
        Ok(s)
    }
}

fn collect_certs(path: &Path, out: &mut Vec<Vec<u8>>, depth: usize) -> Result<(), String> {
    if depth > 8 {
        return Ok(());
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(path)
            .map_err(|e| format!("{}: {e}", path.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .collect();
        entries.sort();
        for p in entries {
            collect_certs(&p, out, depth + 1)?;
        }
        return Ok(());
    }
    if meta.len() > 1 << 20 {
        return Ok(());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    out.extend(certs_from_bytes(&bytes));
    Ok(())
}

/// Every certificate in a DER or PEM buffer.
pub fn certs_from_bytes(bytes: &[u8]) -> Vec<Vec<u8>> {
    if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
        x509_parser::pem::Pem::iter_from_buffer(bytes)
            .filter_map(|p| p.ok())
            .filter(|p| p.label == "CERTIFICATE")
            .map(|p| p.contents)
            .collect()
    } else if X509Certificate::from_der(bytes).is_ok() {
        vec![der_prefix(bytes).to_vec()]
    } else {
        Vec::new()
    }
}

/// Trim trailing padding after a DER SEQUENCE (EK certificates in NV are
/// often padded with zeros or 0xFF).
pub fn der_prefix(b: &[u8]) -> &[u8] {
    if b.len() < 2 || b[0] != 0x30 {
        return b;
    }
    let (len, hdr) = match b[1] {
        n if n < 0x80 => (n as usize, 2),
        0x81 if b.len() >= 3 => (b[2] as usize, 3),
        0x82 if b.len() >= 4 => (((b[2] as usize) << 8) | b[3] as usize, 4),
        0x83 if b.len() >= 5 => (
            ((b[2] as usize) << 16) | ((b[3] as usize) << 8) | b[4] as usize,
            5,
        ),
        _ => return b,
    };
    &b[..(hdr + len).min(b.len())]
}

fn parse_all(ders: &[Vec<u8>]) -> Vec<(usize, X509Certificate<'_>)> {
    ders.iter()
        .enumerate()
        .filter_map(|(i, d)| X509Certificate::from_der(d).ok().map(|(_, c)| (i, c)))
        .collect()
}

fn names_match(a: &X509Name, b: &X509Name) -> bool {
    a.as_raw() == b.as_raw() || a.to_string() == b.to_string()
}

fn display_name(n: &X509Name) -> String {
    let s = n.to_string();
    if s.is_empty() {
        "(empty subject)".into()
    } else {
        s
    }
}

/// What a valid EK certificate established.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EkCertVerdict {
    pub certificate_sha256: String,
    pub issuer: String,
    /// Subjects from the EK certificate's issuer up to the trusted root.
    pub chain: Vec<String>,
    pub root_sha256: String,
    /// TCG subjectAltName attributes (tpmManufacturer, tpmModel, tpmVersion).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm_manufacturer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tpm_version: Option<String>,
    pub not_after: String,
}

const OID_RSAES_OAEP: &str = "1.2.840.113549.1.1.7";
const OID_TPM_MANUFACTURER: &str = "2.23.133.2.1";
const OID_TPM_MODEL: &str = "2.23.133.2.2";
const OID_TPM_VERSION: &str = "2.23.133.2.3";

/// One-line summary of a certificate (for diagnostics).
pub fn describe_certificate(der: &[u8]) -> String {
    match X509Certificate::from_der(der_prefix(der)) {
        Ok((_, c)) => {
            let (mfr, model, ver) = tcg_san_attributes(&c);
            let mut s = format!(
                "subject '{}', issuer '{}', valid until {}",
                display_name(c.subject()),
                display_name(c.issuer()),
                c.validity().not_after
            );
            if let Some(m) = mfr {
                s.push_str(&format!(", TPM manufacturer {m}"));
            }
            if let Some(m) = model {
                s.push_str(&format!(", model {m}"));
            }
            if let Some(v) = ver {
                s.push_str(&format!(", version {v}"));
            }
            s
        }
        Err(e) => format!("unparseable certificate: {e}"),
    }
}

/// Does the certificate's subject public key equal the EK the TPM derives?
fn cert_key_matches(cert: &X509Certificate, ek: &EkPublic) -> Result<(), String> {
    let spki = cert.public_key();
    let strip = |v: &[u8]| -> Vec<u8> {
        let i = v.iter().position(|&b| b != 0).unwrap_or(v.len());
        v[i..].to_vec()
    };
    match &ek.key {
        EkKey::Rsa { modulus, exponent } => {
            let (n, e) = match spki.parsed() {
                Ok(x509_parser::public_key::PublicKey::RSA(k)) => {
                    (k.modulus.to_vec(), k.exponent.to_vec())
                }
                _ if spki.algorithm.algorithm.to_id_string() == OID_RSAES_OAEP => {
                    parse_rsa_public_key(&spki.subject_public_key.data)
                        .ok_or("EK certificate RSA key does not parse")?
                }
                _ => return Err("EK certificate key is not RSA but the EK is".into()),
            };
            let want_e = if *exponent == 0 { 65537 } else { *exponent };
            let e_val = strip(&e).iter().fold(0u64, |acc, &b| (acc << 8) | b as u64);
            if strip(&n) != strip(modulus) || e_val != want_e as u64 {
                return Err(
                    "EK certificate's public key is not this TPM's EK (different modulus)".into(),
                );
            }
            Ok(())
        }
        EkKey::Ecc { x, y } => {
            let point = &spki.subject_public_key.data;
            let mut want = vec![0x04];
            want.extend_from_slice(&pad_left(x, 32));
            want.extend_from_slice(&pad_left(y, 32));
            if point.as_ref() != want.as_slice() {
                return Err(
                    "EK certificate's public key is not this TPM's EK (different point)".into(),
                );
            }
            Ok(())
        }
    }
}

/// RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
fn parse_rsa_public_key(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use x509_parser::der_parser::der::parse_der_sequence;
    let (_, seq) = parse_der_sequence(der).ok()?;
    let items = seq.as_sequence().ok()?;
    if items.len() != 2 {
        return None;
    }
    Some((
        items[0].as_slice().ok()?.to_vec(),
        items[1].as_slice().ok()?.to_vec(),
    ))
}

fn tcg_san_attributes(cert: &X509Certificate) -> (Option<String>, Option<String>, Option<String>) {
    let (mut mfr, mut model, mut ver) = (None, None, None);
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return (mfr, model, ver);
    };
    for gn in &san.value.general_names {
        if let GeneralName::DirectoryName(name) = gn {
            for attr in name.iter_attributes() {
                let v = attr.as_str().ok().map(str::to_string);
                match attr.attr_type().to_id_string().as_str() {
                    OID_TPM_MANUFACTURER => mfr = v,
                    OID_TPM_MODEL => model = v,
                    OID_TPM_VERSION => ver = v,
                    _ => {}
                }
            }
        }
    }
    (mfr, model, ver)
}

fn require_ca(cert: &X509Certificate) -> Result<(), String> {
    match cert.basic_constraints() {
        Ok(Some(bc)) if bc.value.ca => Ok(()),
        _ => Err(format!(
            "issuer '{}' is not a CA certificate (basicConstraints cA is not set)",
            display_name(cert.subject())
        )),
    }
}

/// Verify an EK certificate: it chains (through intermediates in the store,
/// if needed) to a trusted root, every certificate is within its validity
/// period, every issuer is a CA, and its public key is `ek`.
pub fn verify_ek_certificate(
    cert_der: &[u8],
    ek: &EkPublic,
    store: &EkTrustStore,
) -> Result<EkCertVerdict, String> {
    let cert_der = der_prefix(cert_der);
    let (_, leaf) =
        X509Certificate::from_der(cert_der).map_err(|e| format!("EK certificate: {e}"))?;
    cert_key_matches(&leaf, ek)?;
    if !leaf.validity().is_valid() {
        return Err(format!(
            "EK certificate is outside its validity period ({} to {})",
            leaf.validity().not_before,
            leaf.validity().not_after
        ));
    }

    let roots = parse_all(&store.roots);
    let inters = parse_all(&store.intermediates);

    let issued_by = |child: &X509Certificate, parent: &X509Certificate| {
        names_match(child.issuer(), parent.subject())
            && child.verify_signature(Some(parent.public_key())).is_ok()
    };

    let mut chain = Vec::new();
    let mut current: &X509Certificate = &leaf;
    let mut used: Vec<usize> = Vec::new();
    for _ in 0..8 {
        if let Some((i, root)) = roots.iter().find(|(_, r)| issued_by(current, r)) {
            require_ca(root)?;
            if !root.validity().is_valid() {
                return Err(format!(
                    "root '{}' is outside its validity period",
                    display_name(root.subject())
                ));
            }
            chain.push(display_name(root.subject()));
            let (mfr, model, ver) = tcg_san_attributes(&leaf);
            return Ok(EkCertVerdict {
                certificate_sha256: hex::encode(sha256(cert_der)),
                issuer: display_name(leaf.issuer()),
                chain,
                root_sha256: hex::encode(sha256(&store.roots[*i])),
                tpm_manufacturer: mfr,
                tpm_model: model,
                tpm_version: ver,
                not_after: leaf.validity().not_after.to_string(),
            });
        }
        let Some((i, inter)) = inters
            .iter()
            .find(|(i, c)| !used.contains(i) && issued_by(current, c))
        else {
            return Err(format!(
                "no trusted issuer for '{}' (add the vendor's root and intermediate CA \
                 certificates to the EK trust store)",
                display_name(current.issuer())
            ));
        };
        require_ca(inter)?;
        if !inter.validity().is_valid() {
            return Err(format!(
                "intermediate '{}' is outside its validity period",
                display_name(inter.subject())
            ));
        }
        chain.push(display_name(inter.subject()));
        used.push(*i);
        current = inter;
    }
    Err("EK certificate chain is too long".into())
}

// ---------------------------------------------------------------------------
// Enrollment: the verifier side of EK certification + credential activation
// ---------------------------------------------------------------------------

/// One endorsement key as reported by the attested machine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EkEntry {
    pub kind: EkKind,
    /// Hex TPMT_PUBLIC of the EK.
    pub public: String,
    /// Hex DER EK certificate read from TPM NV, if the TPM holds one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
}

/// What a machine reports so a verifier can certify its AK.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct EkInfo {
    /// Hex TPMT_PUBLIC of the attestation key that signs quotes.
    pub ak_public: String,
    pub hierarchy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    pub device: String,
    pub endorsement_keys: Vec<EkEntry>,
}

/// A credential-activation challenge for the attested machine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ActivationChallenge {
    pub ek_kind: EkKind,
    /// Hex TPMS_ID_OBJECT.
    pub credential_blob: String,
    /// Hex encrypted seed.
    pub encrypted_secret: String,
}

/// The machine's answer: the credential its TPM recovered.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ActivationResponse {
    pub secret: String,
}

/// A verifier's record that an AK is resident in a TPM whose EK certificate
/// chains to a trusted vendor root. Pass it to `qw verify-attestation
/// --enrollment` to require that quotes come from that AK.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TpmEnrollment {
    pub format: String,
    pub ak_fingerprint: String,
    pub ak_public: String,
    pub hierarchy: String,
    pub ek_kind: EkKind,
    pub ek_certificate: EkCertVerdict,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    /// Where the challenge went (gateway URL or local TPM device).
    pub source: String,
    /// RFC 3339 time of enrollment (set by the caller).
    #[serde(default)]
    pub enrolled_at: String,
}

pub const ENROLLMENT_FORMAT: &str = "quantawatch-tpm-enrollment/1";

/// State the verifier keeps between issuing a challenge and checking the answer.
#[derive(Debug)]
pub struct PendingEnrollment {
    secret: Vec<u8>,
    record: TpmEnrollment,
}

impl PendingEnrollment {
    /// The EK certificate that was verified for this challenge.
    pub fn ek_certificate(&self) -> &EkCertVerdict {
        &self.record.ek_certificate
    }
}

/// Check the AK and EK certificate, then build an activation challenge.
/// `ek_cert_override` supplies the EK certificate when the TPM's NV has none
/// (common for firmware TPMs, whose certificates the OS fetches online).
pub fn begin_enrollment(
    info: &EkInfo,
    store: &EkTrustStore,
    ek_cert_override: Option<&[u8]>,
    source: &str,
) -> Result<(ActivationChallenge, PendingEnrollment), String> {
    use rand_core::{OsRng, RngCore};

    let ak_bytes = hex::decode(&info.ak_public).map_err(|_| "akPublic is not hex")?;
    let ak = parse_ak_public(&ak_bytes).map_err(|e| format!("AK public area: {e}"))?;
    if ak.attributes & AK_REQUIRED_ATTRS != AK_REQUIRED_ATTRS {
        return Err("AK is not a fixedTPM / restricted signing key".into());
    }
    if info.hierarchy != "endorsement" {
        return Err(format!(
            "the AK is in the {} hierarchy, which is re-created on every boot; enrollment needs \
             the stable endorsement-hierarchy AK (is an endorsement password set?)",
            info.hierarchy
        ));
    }

    let mut errors = Vec::new();
    let mut chosen = None;
    for entry in &info.endorsement_keys {
        let Ok(public) = hex::decode(&entry.public) else {
            errors.push(format!("{} EK: public area is not hex", entry.kind));
            continue;
        };
        let ek = match EkPublic::parse(&public) {
            Ok(ek) => ek,
            Err(e) => {
                errors.push(format!("{} EK: {e}", entry.kind));
                continue;
            }
        };
        let cert = match (ek_cert_override, &entry.certificate) {
            (Some(c), _) => c.to_vec(),
            (None, Some(c)) => match hex::decode(c) {
                Ok(c) => c,
                Err(_) => {
                    errors.push(format!("{} EK: certificate is not hex", entry.kind));
                    continue;
                }
            },
            (None, None) => {
                errors.push(format!(
                    "{} EK: the TPM holds no certificate for it",
                    entry.kind
                ));
                continue;
            }
        };
        match verify_ek_certificate(&cert, &ek, store) {
            Ok(v) => {
                chosen = Some((ek, v));
                break;
            }
            Err(e) => errors.push(format!("{} EK: {e}", entry.kind)),
        }
    }
    let Some((ek, verdict)) = chosen else {
        let mut msg = String::from("no endorsement key with a trusted certificate");
        if errors.is_empty() {
            msg.push_str(": the machine reported no endorsement keys");
        }
        for e in errors {
            msg.push_str("\n  - ");
            msg.push_str(&e);
        }
        return Err(msg);
    };

    let mut secret = vec![0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let (blob, enc) = make_credential(&ek, &object_name(&ak_bytes), &secret)?;
    let challenge = ActivationChallenge {
        ek_kind: ek.kind,
        credential_blob: hex::encode(blob),
        encrypted_secret: hex::encode(enc),
    };
    let record = TpmEnrollment {
        format: ENROLLMENT_FORMAT.into(),
        ak_fingerprint: hex::encode(sha256(&ak_bytes)),
        ak_public: info.ak_public.clone(),
        hierarchy: info.hierarchy.clone(),
        ek_kind: ek.kind,
        ek_certificate: verdict,
        manufacturer: info.manufacturer.clone(),
        source: source.to_string(),
        enrolled_at: String::new(),
    };
    Ok((challenge, PendingEnrollment { secret, record }))
}

/// Check the machine's answer to the challenge.
pub fn finish_enrollment(
    pending: PendingEnrollment,
    response: &ActivationResponse,
) -> Result<TpmEnrollment, String> {
    let got = hex::decode(response.secret.trim()).map_err(|_| "secret is not hex")?;
    let diff = got.len() != pending.secret.len()
        || got
            .iter()
            .zip(&pending.secret)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            != 0;
    if diff {
        return Err(
            "credential activation failed: the machine did not recover the secret, so its AK \
             is not resident in the TPM that owns this EK"
                .into(),
        );
    }
    Ok(pending.record)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Software TPM2_ActivateCredential for an ECC EK (test oracle).
    pub fn soft_activate_ecc(
        ek_secret: &p256::SecretKey,
        object_name: &[u8],
        blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut r = Reader::new(encrypted_secret);
        let ex = r.tpm2b().map_err(|e| e.to_string())?.to_vec();
        let ey = r.tpm2b().map_err(|e| e.to_string())?.to_vec();
        let pt = p256::EncodedPoint::from_affine_coordinates(
            p256::FieldBytes::from_slice(&ex),
            p256::FieldBytes::from_slice(&ey),
            false,
        );
        let eph = p256::PublicKey::from_sec1_bytes(pt.as_bytes()).map_err(|e| e.to_string())?;
        let shared = p256::ecdh::diffie_hellman(ek_secret.to_nonzero_scalar(), eph.as_affine());
        let ek_point = ek_secret.public_key().to_encoded_point(false);
        let seed = kdfe(
            shared.raw_secret_bytes(),
            "IDENTITY",
            &ex,
            ek_point.x().unwrap(),
            256,
        );
        let mut r = Reader::new(blob);
        let integrity = r.tpm2b().map_err(|e| e.to_string())?.to_vec();
        let enc_identity = &blob[r.pos..];
        let hmac_key = kdfa(&seed, "INTEGRITY", &[], &[], 256);
        let mut m = <HmacSha256 as Mac>::new_from_slice(&hmac_key).unwrap();
        m.update(enc_identity);
        m.update(object_name);
        m.verify_slice(&integrity).map_err(|_| "integrity HMAC")?;
        let sym_key = kdfa(&seed, "STORAGE", object_name, &[], 128);
        let plain = aes128_cfb(&sym_key, enc_identity, false);
        let mut r = Reader::new(&plain);
        Ok(r.tpm2b().map_err(|e| e.to_string())?.to_vec())
    }

    pub fn ecc_ek_public(sk: &p256::SecretKey) -> Vec<u8> {
        let p = sk.public_key().to_encoded_point(false);
        let mut t = Buf::default();
        t.u16(TPM_ALG_ECC)
            .u16(TPM_ALG_SHA256)
            .u32(EK_ATTRS)
            .tpm2b(&EK_AUTH_POLICY)
            .u16(TPM_ALG_AES)
            .u16(128)
            .u16(TPM_ALG_CFB)
            .u16(TPM_ALG_NULL)
            .u16(TPM_ECC_NIST_P256)
            .u16(TPM_ALG_NULL)
            .tpm2b(p.x().unwrap())
            .tpm2b(p.y().unwrap());
        t.0
    }

    #[test]
    fn kdfa_matches_known_answer() {
        // Independent derivation: one HMAC block, truncated to 128 bits.
        let key = [0x11u8; 32];
        let mut m = <HmacSha256 as Mac>::new_from_slice(&key).unwrap();
        m.update(&1u32.to_be_bytes());
        m.update(b"STORAGE\0");
        m.update(b"ctx");
        m.update(&128u32.to_be_bytes());
        let want = m.finalize().into_bytes();
        assert_eq!(kdfa(&key, "STORAGE", b"ctx", &[], 128), want[..16].to_vec());
        assert_eq!(kdfa(&key, "X", &[], &[], 512).len(), 64);
    }

    #[test]
    fn cfb_round_trips_partial_blocks() {
        let key = [3u8; 16];
        let data: Vec<u8> = (0..37).collect();
        let enc = aes128_cfb(&key, &data, true);
        assert_ne!(enc, data);
        assert_eq!(aes128_cfb(&key, &enc, false), data);
    }

    #[test]
    fn ecc_credential_round_trips_and_binds_the_name() {
        let ek_sk = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let ek = EkPublic::parse(&ecc_ek_public(&ek_sk)).unwrap();
        assert!(ek.is_default_template());
        let name = object_name(b"some AK public area");
        let (blob, enc) = make_credential(&ek, &name, b"0123456789abcdef").unwrap();
        let got = soft_activate_ecc(&ek_sk, &name, &blob, &enc).unwrap();
        assert_eq!(got, b"0123456789abcdef");
        // A different object (another AK) cannot open it.
        let other = object_name(b"another AK");
        assert!(soft_activate_ecc(&ek_sk, &other, &blob, &enc).is_err());
        // Nor can a different EK.
        let wrong = p256::SecretKey::from_slice(&[8u8; 32]).unwrap();
        assert!(soft_activate_ecc(&wrong, &name, &blob, &enc).is_err());
    }

    #[test]
    fn templates_parse_as_default_eks() {
        for kind in [EkKind::Rsa, EkKind::Ecc] {
            let t = kind.template();
            let p = EkPublic::parse(&t).unwrap();
            assert_eq!(p.kind, kind);
            assert!(p.is_default_template());
        }
    }

    #[test]
    fn der_prefix_strips_nv_padding() {
        let mut b = vec![0x30, 0x03, 1, 2, 3];
        b.extend_from_slice(&[0xff; 20]);
        assert_eq!(der_prefix(&b), &[0x30, 0x03, 1, 2, 3]);
    }

    // ---- EK certificate chain + enrollment, against a generated vendor PKI ----

    struct Pki {
        root: Vec<u8>,
        inter: Vec<u8>,
        ek_cert: Vec<u8>,
    }

    fn ca_params(cn: &str) -> rcgen::CertificateParams {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p
    }

    fn vendor_pki(ek_sk: &p256::SecretKey, root_cn: &str) -> Pki {
        use p256::pkcs8::EncodePrivateKey;
        let root_kp = rcgen::KeyPair::generate().unwrap();
        let root = ca_params(root_cn).self_signed(&root_kp).unwrap();
        let inter_kp = rcgen::KeyPair::generate().unwrap();
        let inter = ca_params("Test TPM EK Intermediate CA")
            .signed_by(&inter_kp, &root, &root_kp)
            .unwrap();
        let ek_der = ek_sk.to_pkcs8_der().unwrap();
        let ek_kp = rcgen::KeyPair::try_from(ek_der.as_bytes()).unwrap();
        // EK certificates usually have an empty subject.
        let leaf = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .signed_by(&ek_kp, &inter, &inter_kp)
            .unwrap();
        Pki {
            root: root.der().to_vec(),
            inter: inter.der().to_vec(),
            ek_cert: leaf.der().to_vec(),
        }
    }

    fn ak_public(sk: &p256::SecretKey) -> Vec<u8> {
        let pt = sk.public_key().to_encoded_point(false);
        let mut a = Buf::default();
        a.u16(TPM_ALG_ECC)
            .u16(TPM_ALG_SHA256)
            .u32(AK_REQUIRED_ATTRS | crate::ATTR_USER_WITH_AUTH | crate::ATTR_NO_DA)
            .tpm2b(&[])
            .u16(TPM_ALG_NULL)
            .u16(crate::TPM_ALG_ECDSA)
            .u16(TPM_ALG_SHA256)
            .u16(TPM_ECC_NIST_P256)
            .u16(TPM_ALG_NULL)
            .tpm2b(pt.x().unwrap())
            .tpm2b(pt.y().unwrap());
        a.0
    }

    fn info(ek_sk: &p256::SecretKey, cert: Option<&[u8]>) -> EkInfo {
        EkInfo {
            ak_public: hex::encode(ak_public(&p256::SecretKey::from_slice(&[5u8; 32]).unwrap())),
            hierarchy: "endorsement".into(),
            manufacturer: Some("TEST".into()),
            device: "test".into(),
            endorsement_keys: vec![EkEntry {
                kind: EkKind::Ecc,
                public: hex::encode(ecc_ek_public(ek_sk)),
                certificate: cert.map(hex::encode),
            }],
        }
    }

    #[test]
    fn ek_certificate_chains_through_intermediate_to_root() {
        let ek_sk = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let pki = vendor_pki(&ek_sk, "Test TPM Vendor Root CA");
        let ek = EkPublic::parse(&ecc_ek_public(&ek_sk)).unwrap();
        // NV padding after the certificate is tolerated.
        let mut padded = pki.ek_cert.clone();
        padded.extend_from_slice(&[0xff; 64]);

        let store = EkTrustStore::from_der_certs(vec![pki.root.clone(), pki.inter.clone()]);
        assert_eq!((store.roots.len(), store.intermediates.len()), (1, 1));
        let v = verify_ek_certificate(&padded, &ek, &store).expect("chain verifies");
        assert_eq!(
            v.chain,
            vec![
                "CN=Test TPM EK Intermediate CA",
                "CN=Test TPM Vendor Root CA"
            ]
        );
        assert_eq!(v.root_sha256, hex::encode(sha256(&pki.root)));

        // Missing intermediate: no path.
        let no_inter = EkTrustStore::from_der_certs(vec![pki.root.clone()]);
        let e = verify_ek_certificate(&pki.ek_cert, &ek, &no_inter).unwrap_err();
        assert!(e.contains("no trusted issuer"), "{e}");

        // An intermediate alone is not a trust anchor.
        let only_inter = EkTrustStore::from_der_certs(vec![pki.inter.clone()]);
        assert!(verify_ek_certificate(&pki.ek_cert, &ek, &only_inter).is_err());

        // A different vendor root with the same name does not verify the chain.
        let other = vendor_pki(&ek_sk, "Test TPM Vendor Root CA");
        let wrong_root = EkTrustStore::from_der_certs(vec![other.root, pki.inter.clone()]);
        assert!(verify_ek_certificate(&pki.ek_cert, &ek, &wrong_root).is_err());

        // A genuine certificate for a *different* EK is rejected.
        let other_ek = EkPublic::parse(&ecc_ek_public(
            &p256::SecretKey::from_slice(&[4u8; 32]).unwrap(),
        ))
        .unwrap();
        let e = verify_ek_certificate(&pki.ek_cert, &other_ek, &store).unwrap_err();
        assert!(e.contains("not this TPM's EK"), "{e}");
    }

    #[test]
    fn trust_store_loads_pem_and_der_from_a_directory() {
        let ek_sk = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let pki = vendor_pki(&ek_sk, "Dir Root");
        let dir = std::env::temp_dir().join(format!("qw-ek-store-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("RootCA")).unwrap();
        std::fs::create_dir_all(dir.join("IntermediateCA")).unwrap();
        std::fs::write(dir.join("RootCA/root.cer"), &pki.root).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64_encode(&pki.inter)
        );
        std::fs::write(dir.join("IntermediateCA/inter.pem"), pem).unwrap();
        std::fs::write(dir.join("readme.txt"), "not a certificate").unwrap();
        let store = EkTrustStore::load(&dir).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!((store.roots.len(), store.intermediates.len()), (1, 1));
    }

    fn base64_encode(b: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = (c[0] as u32) << 16
                | (*c.get(1).unwrap_or(&0) as u32) << 8
                | *c.get(2).unwrap_or(&0) as u32;
            for i in 0..4 {
                if i <= c.len() {
                    out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[test]
    fn enrollment_round_trip_certifies_the_ak() {
        let ek_sk = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let pki = vendor_pki(&ek_sk, "Test TPM Vendor Root CA");
        let store = EkTrustStore::from_der_certs(vec![pki.root.clone(), pki.inter.clone()]);
        let info = info(&ek_sk, Some(&pki.ek_cert));

        let (challenge, pending) = begin_enrollment(&info, &store, None, "test").unwrap();
        assert_eq!(challenge.ek_kind, EkKind::Ecc);
        // The "TPM" (software oracle) answers.
        let ak_name = object_name(&hex::decode(&info.ak_public).unwrap());
        let secret = soft_activate_ecc(
            &ek_sk,
            &ak_name,
            &hex::decode(&challenge.credential_blob).unwrap(),
            &hex::decode(&challenge.encrypted_secret).unwrap(),
        )
        .unwrap();
        let record = finish_enrollment(
            pending,
            &ActivationResponse {
                secret: hex::encode(&secret),
            },
        )
        .unwrap();
        assert_eq!(record.format, ENROLLMENT_FORMAT);
        assert_eq!(
            record.ak_fingerprint,
            hex::encode(sha256(&hex::decode(&info.ak_public).unwrap()))
        );
        assert_eq!(record.ek_certificate.chain.len(), 2);

        // A wrong answer (e.g. an AK in a different TPM) fails.
        let (_, pending) = begin_enrollment(&info, &store, None, "test").unwrap();
        let wrong = ActivationResponse {
            secret: hex::encode(&secret),
        };
        assert!(finish_enrollment(pending, &wrong).is_err());
    }

    #[test]
    fn enrollment_requires_a_trusted_certificate_and_stable_ak() {
        let ek_sk = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let pki = vendor_pki(&ek_sk, "Root");
        let store = EkTrustStore::from_der_certs(vec![pki.root.clone(), pki.inter.clone()]);

        // No certificate in NV and none supplied.
        let e = begin_enrollment(&info(&ek_sk, None), &store, None, "t").unwrap_err();
        assert!(e.contains("no certificate"), "{e}");
        // ...but an out-of-band certificate works.
        assert!(begin_enrollment(&info(&ek_sk, None), &store, Some(&pki.ek_cert), "t").is_ok());

        // Untrusted vendor.
        let other = vendor_pki(&ek_sk, "Other Root");
        let untrusted = EkTrustStore::from_der_certs(vec![other.root, other.inter]);
        assert!(
            begin_enrollment(&info(&ek_sk, Some(&pki.ek_cert)), &untrusted, None, "t").is_err()
        );

        // Ephemeral AK.
        let mut i = info(&ek_sk, Some(&pki.ek_cert));
        i.hierarchy = "null".into();
        let e = begin_enrollment(&i, &store, None, "t").unwrap_err();
        assert!(e.contains("endorsement"), "{e}");
    }
}
