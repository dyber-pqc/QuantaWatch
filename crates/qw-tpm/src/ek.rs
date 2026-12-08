//! Endorsement key (EK) certification of the attestation key (AK).
//!
//! A TPM quote proves "some TPM-resident restricted key signed this". To prove
//! *which* TPM - a genuine one from a known vendor - a verifier needs two more
//! facts:
//!
//! 1. **The EK certificate chains to a TPM vendor root.** The TPM manufacturer
//!    provisions EK certificates (TCG EK Credential Profile) into TPM NV: the
//!    low range holds RSA 2048 (`0x01C00002`, template L-1) and ECC P-256
//!    (`0x01C0000A`, L-2); the high range (profile v2.3+) holds e.g. ECC P-384
//!    at `0x01C00016` (H-3), SM2 P-256 at `0x01C0001A` (H-5) or RSA 3072 at
//!    `0x01C0001C` (H-6) - see [`EkKind`].
//!    [`verify_ek_certificate`] checks the chain against a trust store of vendor
//!    CA certificates and that the certified key is the EK this TPM derives.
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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_parser::prelude::*;

use crate::{
    object_name, parse_ak_public, sha256, Buf, Reader, TpmError, AK_REQUIRED_ATTRS,
    ATTR_FIXED_PARENT, ATTR_FIXED_TPM, ATTR_RESTRICTED, ATTR_SENSITIVE_DATA_ORIGIN,
    ATTR_USER_WITH_AUTH, TPM_ALG_ECC, TPM_ALG_NULL, TPM_ALG_SHA256, TPM_ECC_NIST_P256,
};

pub const TPM_ALG_RSA: u16 = 0x0001;
pub const TPM_ALG_AES: u16 = 0x0006;
pub const TPM_ALG_SHA384: u16 = 0x000C;
pub const TPM_ALG_SHA512: u16 = 0x000D;
/// SM3-256 hash (TCG Algorithm Registry; GM/T 0004-2012).
pub const TPM_ALG_SM3_256: u16 = 0x0012;
/// SM4 block cipher (TCG Algorithm Registry; GM/T 0002-2012).
pub const TPM_ALG_SM4: u16 = 0x0013;
pub const TPM_ALG_CFB: u16 = 0x0043;
pub const TPM_ECC_NIST_P384: u16 = 0x0004;
pub const TPM_ECC_NIST_P521: u16 = 0x0005;
/// The SM2 curve (TPM_ECC_SM2_P256, GM/T 0003-2012).
pub const TPM_ECC_SM2_P256: u16 = 0x0020;

/// NV indices of the low-range EK certificates (TCG EK Credential Profile 2.0).
pub const NV_EK_CERT_RSA: u32 = 0x01C0_0002;
pub const NV_EK_CERT_ECC: u32 = 0x01C0_000A;
/// Conventional persistent handles for the low-range EKs (TCG Provisioning
/// Guidance).
pub const PERSISTENT_EK_RSA: u32 = 0x8101_0001;
pub const PERSISTENT_EK_ECC: u32 = 0x8101_0002;

pub const ATTR_ADMIN_WITH_POLICY: u32 = 1 << 7;
pub const ATTR_DECRYPT: u32 = 1 << 17;

/// Attributes of the low-range EK templates L-1 / L-2 (the high-range
/// templates additionally set userWithAuth).
pub const EK_ATTRS: u32 = ATTR_FIXED_TPM
    | ATTR_FIXED_PARENT
    | ATTR_SENSITIVE_DATA_ORIGIN
    | ATTR_ADMIN_WITH_POLICY
    | ATTR_RESTRICTED
    | ATTR_DECRYPT;

/// The low-range EK authPolicy, PolicyA (SHA-256):
/// `TPM2_PolicySecret(TPM_RH_ENDORSEMENT)`.
pub const EK_AUTH_POLICY: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8, 0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
    0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64, 0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA,
];

// ---------------------------------------------------------------------------
// Hash algorithms and the EK policies (EK Credential Profile 2.6, annex B.6)
// ---------------------------------------------------------------------------

/// A hash algorithm an EK may use as its nameAlg.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
    /// SM3-256, the nameAlg of the SM2 template H-5.
    Sm3,
}

impl HashAlg {
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            TPM_ALG_SHA256 => Some(Self::Sha256),
            TPM_ALG_SHA384 => Some(Self::Sha384),
            TPM_ALG_SHA512 => Some(Self::Sha512),
            TPM_ALG_SM3_256 => Some(Self::Sm3),
            _ => None,
        }
    }
    pub fn id(self) -> u16 {
        match self {
            Self::Sha256 => TPM_ALG_SHA256,
            Self::Sha384 => TPM_ALG_SHA384,
            Self::Sha512 => TPM_ALG_SHA512,
            Self::Sm3 => TPM_ALG_SM3_256,
        }
    }
    /// Digest size in bytes.
    pub fn size(self) -> usize {
        match self {
            Self::Sha256 | Self::Sm3 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
    /// H(parts[0] || parts[1] || ...).
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut h = D::new();
            for p in parts {
                h.update(p);
            }
            h.finalize().to_vec()
        }
        match self {
            Self::Sha256 => run::<Sha256>(parts),
            Self::Sha384 => run::<Sha384>(parts),
            Self::Sha512 => run::<Sha512>(parts),
            Self::Sm3 => run::<sm3::Sm3>(parts),
        }
    }
    /// HMAC(key, parts[0] || parts[1] || ...).
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<M: Mac + hmac::digest::KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = <M as Mac>::new_from_slice(key).expect("HMAC takes any key size");
            for p in parts {
                m.update(p);
            }
            m.finalize().into_bytes().to_vec()
        }
        match self {
            Self::Sha256 => run::<Hmac<Sha256>>(key, parts),
            Self::Sha384 => run::<Hmac<Sha384>>(key, parts),
            Self::Sha512 => run::<Hmac<Sha512>>(key, parts),
            Self::Sm3 => run::<Hmac<sm3::Sm3>>(key, parts),
        }
    }
}

impl std::fmt::Display for HashAlg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sm3 => "SM3-256",
        })
    }
}

const TPM_CC_POLICY_SECRET: u32 = 0x0000_0151;
const TPM_CC_POLICY_OR: u32 = 0x0000_0171;
const TPM_CC_POLICY_AUTHORIZE_NV: u32 = 0x0000_0192;
const TPM_RH_ENDORSEMENT: u32 = 0x4000_000B;
/// TPMA_NV of the reserved Policy NV Indices I-1..I-3 (B.6.3).
const POLICY_INDEX_ATTRS: u32 = 0x220F_1008;

/// PolicyA = `TPM2_PolicySecret(TPM_RH_ENDORSEMENT)` with an empty policyRef
/// (B.6.2): H(H(0...0 || TPM_CC_PolicySecret || TPM_RH_ENDORSEMENT)).
pub fn policy_a(alg: HashAlg) -> Vec<u8> {
    let zero = vec![0u8; alg.size()];
    let d = alg.digest(&[
        &zero,
        &TPM_CC_POLICY_SECRET.to_be_bytes(),
        &TPM_RH_ENDORSEMENT.to_be_bytes(),
    ]);
    alg.digest(&[&d])
}

/// The reserved Policy NV Index for `alg` (B.5.2: I-1 SHA-256 0x01C07F01, I-2
/// SHA-384 0x01C07F02, I-3 SHA-512 0x01C07F03, I-4 SM3-256 0x01C07F04).
pub fn policy_index(alg: HashAlg) -> u32 {
    match alg {
        HashAlg::Sha256 => 0x01C0_7F01,
        HashAlg::Sha384 => 0x01C0_7F02,
        HashAlg::Sha512 => 0x01C0_7F03,
        HashAlg::Sm3 => 0x01C0_7F04,
    }
}

/// Name of the Policy NV Index (B.6.3): nameAlg || H(nvIndex || nameAlg ||
/// attributes || TPM2B(PolicyA) || dataSize).
pub fn policy_index_name(alg: HashAlg) -> Vec<u8> {
    let mut nv = Buf::default();
    nv.u32(policy_index(alg))
        .u16(alg.id())
        .u32(POLICY_INDEX_ATTRS)
        .tpm2b(&policy_a(alg))
        .u16(alg.size() as u16 + 2);
    let mut name = alg.id().to_be_bytes().to_vec();
    name.extend_from_slice(&alg.digest(&[&nv.0]));
    name
}

/// PolicyC = `TPM2_PolicyAuthorizeNV(Policy Index)` (B.6.4).
pub fn policy_c(alg: HashAlg) -> Vec<u8> {
    let zero = vec![0u8; alg.size()];
    alg.digest(&[
        &zero,
        &TPM_CC_POLICY_AUTHORIZE_NV.to_be_bytes(),
        &policy_index_name(alg),
    ])
}

/// PolicyB = `TPM2_PolicyOR(PolicyA, PolicyC)` (B.6.5), the authPolicy of the
/// high-range EK templates. Satisfied by PolicySecret(endorsement) followed by
/// PolicyOR over [`policy_or_branches`].
pub fn policy_b(alg: HashAlg) -> Vec<u8> {
    let zero = vec![0u8; alg.size()];
    alg.digest(&[
        &zero,
        &TPM_CC_POLICY_OR.to_be_bytes(),
        &policy_a(alg),
        &policy_c(alg),
    ])
}

/// The PolicyOR branch list of PolicyB, in order: [PolicyA, PolicyC].
pub fn policy_or_branches(alg: HashAlg) -> [Vec<u8>; 2] {
    [policy_a(alg), policy_c(alg)]
}

// ---------------------------------------------------------------------------
// EK templates
// ---------------------------------------------------------------------------

/// Which endorsement key: one of the default storage EK templates of the TCG
/// EK Credential Profile (v2.6 annex B.3 / B.4.4): L-1, L-2 and H-1 to H-7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EkKind {
    /// RSA 2048, template L-1 (SHA-256, AES-128, PolicyA). NV 0x01C00002.
    #[serde(rename = "rsa")]
    Rsa,
    /// ECC NIST P-256, template L-2 (SHA-256, AES-128, PolicyA). NV 0x01C0000A.
    #[serde(rename = "ecc")]
    Ecc,
    /// RSA 2048, template H-1 (SHA-256, AES-128, PolicyB). NV 0x01C00012.
    #[serde(rename = "rsa2048-h1")]
    Rsa2048High,
    /// ECC NIST P-256, template H-2 (SHA-256, AES-128, PolicyB). NV 0x01C00014.
    #[serde(rename = "ecc-p256-h2")]
    EccP256High,
    /// ECC NIST P-384, template H-3 (SHA-384, AES-256, PolicyB). NV 0x01C00016.
    #[serde(rename = "ecc-p384-h3")]
    EccP384,
    /// ECC NIST P-521, template H-4 (SHA-512, AES-256, PolicyB). NV 0x01C00018.
    #[serde(rename = "ecc-p521-h4")]
    EccP521,
    /// ECC SM2 P-256, template H-5 (SM3-256, SM4-128, PolicyB). NV 0x01C0001A.
    ///
    /// TCG EK Credential Profile for TPM Family 2.0, Version 2.6 (Revision 25,
    /// 10 July 2024), B.4.4.5 Table 8 "Default EK Template (TPMT_PUBLIC) H-5:
    /// SM2 P256 (Storage)": type TPM_ALG_ECC, nameAlg TPM_ALG_SM3_256,
    /// objectAttributes as H-1..H-4 (0x000300B2), authPolicy PolicyB for
    /// SM3-256 (Table 36), symmetric TPM_ALG_SM4 / 128 / TPM_ALG_CFB, scheme
    /// TPM_ALG_NULL, curveID TPM_ECC_SM2_P256, kdf TPM_ALG_NULL, unique empty.
    /// Certificate NV index 0x01C0001A (section 2.2.2.5.1); Policy NV Index
    /// I-4 0x01C07F04 (B.5.6, Table 32).
    #[serde(rename = "sm2-p256-h5")]
    Sm2P256,
    /// RSA 3072, template H-6 (SHA-384, AES-256, PolicyB). NV 0x01C0001C.
    #[serde(rename = "rsa3072-h6")]
    Rsa3072,
    /// RSA 4096, template H-7 (SHA-384, AES-256, PolicyB). NV 0x01C0001E.
    #[serde(rename = "rsa4096-h7")]
    Rsa4096,
}

/// The key type an EK template asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EkAlgorithm {
    /// RSA with this many modulus bits.
    Rsa(u16),
    /// ECC on this TPM_ECC_CURVE.
    Ecc(u16),
}

impl EkAlgorithm {
    /// RSA modulus or ECC coordinate size in bytes.
    pub fn key_bytes(self) -> usize {
        match self {
            EkAlgorithm::Rsa(bits) => bits as usize / 8,
            EkAlgorithm::Ecc(TPM_ECC_NIST_P384) => 48,
            EkAlgorithm::Ecc(TPM_ECC_NIST_P521) => 66,
            EkAlgorithm::Ecc(_) => 32,
        }
    }
}

impl EkKind {
    /// Every supported template, low range first.
    pub const ALL: [EkKind; 9] = [
        EkKind::Rsa,
        EkKind::Ecc,
        EkKind::Rsa2048High,
        EkKind::EccP256High,
        EkKind::EccP384,
        EkKind::EccP521,
        EkKind::Sm2P256,
        EkKind::Rsa3072,
        EkKind::Rsa4096,
    ];

    /// The template's name in the profile ("L-1", "H-3", ...).
    pub fn template_id(self) -> &'static str {
        match self {
            EkKind::Rsa => "L-1",
            EkKind::Ecc => "L-2",
            EkKind::Rsa2048High => "H-1",
            EkKind::EccP256High => "H-2",
            EkKind::EccP384 => "H-3",
            EkKind::EccP521 => "H-4",
            EkKind::Sm2P256 => "H-5",
            EkKind::Rsa3072 => "H-6",
            EkKind::Rsa4096 => "H-7",
        }
    }

    /// The serialized identifier ("rsa", "ecc-p384-h3", ...).
    pub fn id(self) -> &'static str {
        match self {
            EkKind::Rsa => "rsa",
            EkKind::Ecc => "ecc",
            EkKind::Rsa2048High => "rsa2048-h1",
            EkKind::EccP256High => "ecc-p256-h2",
            EkKind::EccP384 => "ecc-p384-h3",
            EkKind::EccP521 => "ecc-p521-h4",
            EkKind::Sm2P256 => "sm2-p256-h5",
            EkKind::Rsa3072 => "rsa3072-h6",
            EkKind::Rsa4096 => "rsa4096-h7",
        }
    }

    /// Parse an identifier ("ecc-p384-h3"), template ID ("H-3") or the
    /// serialized name, case-insensitively.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        Self::ALL
            .into_iter()
            .find(|k| k.id() == s || k.template_id().to_ascii_lowercase() == s)
    }

    pub fn is_high_range(self) -> bool {
        !matches!(self, EkKind::Rsa | EkKind::Ecc)
    }

    /// NV index of the EK certificate (profile section 2.2.1.5).
    pub fn nv_cert_index(self) -> u32 {
        match self {
            EkKind::Rsa => NV_EK_CERT_RSA,
            EkKind::Ecc => NV_EK_CERT_ECC,
            EkKind::Rsa2048High => 0x01C0_0012,
            EkKind::EccP256High => 0x01C0_0014,
            EkKind::EccP384 => 0x01C0_0016,
            EkKind::EccP521 => 0x01C0_0018,
            EkKind::Sm2P256 => 0x01C0_001A,
            EkKind::Rsa3072 => 0x01C0_001C,
            EkKind::Rsa4096 => 0x01C0_001E,
        }
    }

    /// NV index of a manufacturer-provided EK template, if populated: the
    /// low-range template indices, or the odd index after a high-range
    /// certificate (profile 2.2.2.8).
    pub fn nv_template_index(self) -> u32 {
        match self {
            EkKind::Rsa => 0x01C0_0004,
            EkKind::Ecc => 0x01C0_000C,
            other => other.nv_cert_index() + 1,
        }
    }

    /// Persistent handle to look for a provisioned EK at: the TCG
    /// Provisioning Guidance handles for the low range; for the high range the
    /// convention swtpm uses (0x810100xx after NV index 0x01C000xx).
    pub fn persistent_handle(self) -> u32 {
        match self {
            EkKind::Rsa => PERSISTENT_EK_RSA,
            EkKind::Ecc => PERSISTENT_EK_ECC,
            other => 0x8101_0000 | (other.nv_cert_index() & 0xFFFF),
        }
    }

    pub fn name_alg(self) -> HashAlg {
        match self {
            EkKind::Rsa | EkKind::Ecc | EkKind::Rsa2048High | EkKind::EccP256High => {
                HashAlg::Sha256
            }
            EkKind::EccP384 | EkKind::Rsa3072 | EkKind::Rsa4096 => HashAlg::Sha384,
            EkKind::EccP521 => HashAlg::Sha512,
            EkKind::Sm2P256 => HashAlg::Sm3,
        }
    }

    pub fn algorithm(self) -> EkAlgorithm {
        match self {
            EkKind::Rsa | EkKind::Rsa2048High => EkAlgorithm::Rsa(2048),
            EkKind::Rsa3072 => EkAlgorithm::Rsa(3072),
            EkKind::Rsa4096 => EkAlgorithm::Rsa(4096),
            EkKind::Ecc | EkKind::EccP256High => EkAlgorithm::Ecc(TPM_ECC_NIST_P256),
            EkKind::EccP384 => EkAlgorithm::Ecc(TPM_ECC_NIST_P384),
            EkKind::EccP521 => EkAlgorithm::Ecc(TPM_ECC_NIST_P521),
            EkKind::Sm2P256 => EkAlgorithm::Ecc(TPM_ECC_SM2_P256),
        }
    }

    /// Block cipher of the template's symmetric (storage) parameters: AES,
    /// or SM4 for H-5.
    pub fn sym_alg(self) -> u16 {
        match self {
            EkKind::Sm2P256 => TPM_ALG_SM4,
            _ => TPM_ALG_AES,
        }
    }

    /// Key size of the template's symmetric (storage) parameters.
    pub fn sym_key_bits(self) -> u16 {
        match self {
            EkKind::Rsa
            | EkKind::Ecc
            | EkKind::Rsa2048High
            | EkKind::EccP256High
            | EkKind::Sm2P256 => 128,
            _ => 256,
        }
    }

    /// "AES-128-CFB", "SM4-128-CFB", ...
    pub fn sym_description(self) -> String {
        let alg = if self.sym_alg() == TPM_ALG_SM4 {
            "SM4"
        } else {
            "AES"
        };
        format!("{alg}-{}-CFB", self.sym_key_bits())
    }

    /// objectAttributes of the template.
    pub fn attributes(self) -> u32 {
        if self.is_high_range() {
            EK_ATTRS | ATTR_USER_WITH_AUTH
        } else {
            EK_ATTRS
        }
    }

    /// authPolicy of the template: PolicyA (low range) or PolicyB (high
    /// range), computed with the template's nameAlg.
    pub fn auth_policy(self) -> Vec<u8> {
        if self.is_high_range() {
            policy_b(self.name_alg())
        } else {
            policy_a(self.name_alg())
        }
    }

    /// The default EK template (TPMT_PUBLIC): the low range fills `unique`
    /// with zeros of the key size, the high range leaves it empty.
    pub fn template(self) -> Vec<u8> {
        if self.is_high_range() {
            self.public_area(&[], &[])
        } else {
            self.template_zero_unique()
        }
    }

    /// The template with `unique` zero-filled to the key size (the low-range
    /// convention; some provisioning tools also use it for the high range).
    pub fn template_zero_unique(self) -> Vec<u8> {
        let zeros = vec![0u8; self.algorithm().key_bytes()];
        self.public_area(&zeros, &zeros)
    }

    /// TPMT_PUBLIC of this template with the given `unique` (RSA modulus in
    /// `a`, or ECC point `a`, `b`).
    pub(crate) fn public_area(self, a: &[u8], b: &[u8]) -> Vec<u8> {
        let mut t = Buf::default();
        let ty = match self.algorithm() {
            EkAlgorithm::Rsa(_) => TPM_ALG_RSA,
            EkAlgorithm::Ecc(_) => TPM_ALG_ECC,
        };
        t.u16(ty)
            .u16(self.name_alg().id())
            .u32(self.attributes())
            .tpm2b(&self.auth_policy())
            .u16(self.sym_alg())
            .u16(self.sym_key_bits())
            .u16(TPM_ALG_CFB)
            .u16(TPM_ALG_NULL); // scheme
        match self.algorithm() {
            EkAlgorithm::Rsa(bits) => {
                t.u16(bits).u32(0).tpm2b(a); // exponent 0 = 65537
            }
            EkAlgorithm::Ecc(curve) => {
                t.u16(curve).u16(TPM_ALG_NULL).tpm2b(a).tpm2b(b); // kdf: none
            }
        }
        t.0
    }
}

impl std::fmt::Display for EkKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let alg = match self.algorithm() {
            EkAlgorithm::Rsa(bits) => format!("RSA {bits}"),
            EkAlgorithm::Ecc(TPM_ECC_NIST_P384) => "ECC P-384".into(),
            EkAlgorithm::Ecc(TPM_ECC_NIST_P521) => "ECC P-521".into(),
            EkAlgorithm::Ecc(TPM_ECC_SM2_P256) => "ECC SM2 P-256".into(),
            EkAlgorithm::Ecc(_) => "ECC P-256".into(),
        };
        write!(f, "{alg} ({})", self.template_id())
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
    /// The template this key was identified as (by key type and size, then
    /// nameAlg and authPolicy).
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
        let (algorithm, key) = match ty {
            TPM_ALG_RSA => {
                let bits = r.u16()?;
                let exponent = r.u32()?;
                let modulus = r.tpm2b()?.to_vec();
                if !modulus.is_empty() && modulus.len() * 8 != bits as usize {
                    return Err(TpmError::Malformed(format!(
                        "EK modulus is {} bytes but keyBits says {bits}",
                        modulus.len()
                    )));
                }
                (EkAlgorithm::Rsa(bits), EkKey::Rsa { modulus, exponent })
            }
            TPM_ALG_ECC => {
                let curve = r.u16()?;
                let kdf = r.u16()?;
                if kdf != TPM_ALG_NULL {
                    let _ = r.u16()?;
                }
                let x = r.tpm2b()?.to_vec();
                let y = r.tpm2b()?.to_vec();
                (EkAlgorithm::Ecc(curve), EkKey::Ecc { x, y })
            }
            other => {
                return Err(TpmError::Malformed(format!(
                    "EK type 0x{other:04x} is neither RSA nor ECC"
                )))
            }
        };
        let candidates: Vec<EkKind> = EkKind::ALL
            .into_iter()
            .filter(|k| k.algorithm() == algorithm)
            .collect();
        let Some(&first) = candidates.first() else {
            return Err(TpmError::Malformed(match algorithm {
                EkAlgorithm::Rsa(bits) => format!("RSA {bits} is not a supported EK key size"),
                EkAlgorithm::Ecc(curve) => {
                    format!("EK curve 0x{curve:04x} is not P-256, P-384, P-521 or SM2 P-256")
                }
            }));
        };
        if let EkKey::Ecc { x, y } = &key {
            let n = algorithm.key_bytes();
            // Empty is a template (the TPM fills the point in); otherwise
            // both coordinates must fit the curve.
            if x.is_empty() != y.is_empty() || x.len() > n || y.len() > n {
                return Err(TpmError::Malformed("EK point has the wrong size".into()));
            }
        }
        // Low vs high range (same key type): tell them apart by policy.
        let kind = candidates
            .iter()
            .copied()
            .find(|k| k.name_alg().id() == name_alg && k.auth_policy() == auth_policy)
            .or_else(|| {
                candidates
                    .iter()
                    .copied()
                    .find(|k| k.name_alg().id() == name_alg)
            })
            .unwrap_or(first);
        Ok(Self {
            kind,
            name_alg,
            attributes,
            auth_policy,
            symmetric,
            key,
        })
    }

    /// Does this key carry its template's nameAlg, attributes, authPolicy and
    /// symmetric parameters (so the standard policy session can use it and
    /// MakeCredential knows its KDF and cipher)? `unique` is not compared.
    pub fn is_default_template(&self) -> bool {
        let k = self.kind;
        self.name_alg == k.name_alg().id()
            && self.attributes & k.attributes() == k.attributes()
            && self.auth_policy == k.auth_policy()
            && self.symmetric == (k.sym_alg(), k.sym_key_bits(), TPM_ALG_CFB)
    }
}

/// TPM2B_NAME of an object whose public area may use any supported nameAlg:
/// nameAlg || H_nameAlg(TPMT_PUBLIC).
pub fn public_name(tpmt_public: &[u8]) -> Result<Vec<u8>, TpmError> {
    if tpmt_public.len() < 4 {
        return Err(TpmError::Malformed("public area is too short".into()));
    }
    let id = u16::from_be_bytes([tpmt_public[2], tpmt_public[3]]);
    let alg = HashAlg::from_id(id)
        .ok_or_else(|| TpmError::Malformed(format!("nameAlg 0x{id:04x} is not supported")))?;
    let mut n = id.to_be_bytes().to_vec();
    n.extend_from_slice(&alg.digest(&[tpmt_public]));
    Ok(n)
}

// ---------------------------------------------------------------------------
// Key derivation and credential protection (TPM 2.0 Part 1, 11.4.10 and 24)
// ---------------------------------------------------------------------------

/// Labels are NUL-terminated on the wire.
fn label_bytes(label: &str) -> Vec<u8> {
    let mut v = label.as_bytes().to_vec();
    v.push(0);
    v
}

/// KDFa (SP 800-108 counter mode, HMAC with `alg`).
pub(crate) fn kdfa(
    alg: HashAlg,
    key: &[u8],
    label: &str,
    context_u: &[u8],
    context_v: &[u8],
    bits: u32,
) -> Vec<u8> {
    let bytes = bits.div_ceil(8) as usize;
    let label = label_bytes(label);
    let mut out = Vec::with_capacity(bytes + alg.size());
    let mut counter: u32 = 1;
    while out.len() < bytes {
        out.extend_from_slice(&alg.hmac(
            key,
            &[
                &counter.to_be_bytes(),
                &label,
                context_u,
                context_v,
                &bits.to_be_bytes(),
            ],
        ));
        counter += 1;
    }
    out.truncate(bytes);
    out
}

/// KDFe (SP 800-56A concatenation KDF with `alg`).
pub(crate) fn kdfe(
    alg: HashAlg,
    z: &[u8],
    label: &str,
    party_u: &[u8],
    party_v: &[u8],
    bits: u32,
) -> Vec<u8> {
    let bytes = bits.div_ceil(8) as usize;
    let label = label_bytes(label);
    let mut out = Vec::with_capacity(bytes + alg.size());
    let mut counter: u32 = 1;
    while out.len() < bytes {
        out.extend_from_slice(&alg.digest(&[&counter.to_be_bytes(), z, &label, party_u, party_v]));
        counter += 1;
    }
    out.truncate(bytes);
    out
}

/// AES (128 or 256 by key length) in CFB mode with a zero IV (encrypt when
/// `encrypt`, else decrypt).
#[cfg(test)]
pub(crate) fn aes_cfb(key: &[u8], data: &[u8], encrypt: bool) -> Result<Vec<u8>, String> {
    sym_cfb(TPM_ALG_AES, key, data, encrypt)
}

/// `alg` (TPM_ALG_AES with a 128/256-bit key, or TPM_ALG_SM4 with a 128-bit
/// key) in CFB mode with a zero IV, as TPM 2.0 Part 1 section 24 uses for the
/// credential's inner wrapper.
pub(crate) fn sym_cfb(alg: u16, key: &[u8], data: &[u8], encrypt: bool) -> Result<Vec<u8>, String> {
    use aes::cipher::{consts::U16, generic_array::GenericArray, BlockEncrypt, KeyInit};
    fn run<C: BlockEncrypt<BlockSize = U16>>(cipher: &C, data: &[u8], encrypt: bool) -> Vec<u8> {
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
    match (alg, key.len()) {
        (TPM_ALG_AES, 16) => Ok(run(
            &aes::Aes128::new(GenericArray::from_slice(key)),
            data,
            encrypt,
        )),
        (TPM_ALG_AES, 32) => Ok(run(
            &aes::Aes256::new(GenericArray::from_slice(key)),
            data,
            encrypt,
        )),
        (TPM_ALG_SM4, 16) => Ok(run(
            &sm4::Sm4::new(GenericArray::from_slice(key)),
            data,
            encrypt,
        )),
        (TPM_ALG_AES, n) => Err(format!("unsupported AES key size {} bits", n * 8)),
        (TPM_ALG_SM4, n) => Err(format!("unsupported SM4 key size {} bits", n * 8)),
        (other, _) => Err(format!("unsupported symmetric algorithm 0x{other:04x}")),
    }
}

fn pad_left(v: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len.saturating_sub(v.len())];
    out.extend_from_slice(v);
    out
}

/// One-pass ECDH against the EK point on `$curve`: (Z = shared x, ephemeral
/// x, ephemeral y), all at the curve's coordinate size.
macro_rules! ecdh_ephemeral {
    ($curve:ident, $x:expr, $y:expr, $n:expr) => {{
        use $curve::elliptic_curve::sec1::ToEncodedPoint;
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&pad_left($x, $n));
        sec1.extend_from_slice(&pad_left($y, $n));
        let ek_pub = $curve::PublicKey::from_sec1_bytes(&sec1)
            .map_err(|_| format!("EK point is not on {}", stringify!($curve)))?;
        let eph = $curve::ecdh::EphemeralSecret::random(&mut rand_core::OsRng);
        let p = eph.public_key().to_encoded_point(false);
        let shared = eph.diffie_hellman(&ek_pub);
        (
            shared.raw_secret_bytes().to_vec(),
            p.x().ok_or("ephemeral point")?.to_vec(),
            p.y().ok_or("ephemeral point")?.to_vec(),
        )
    }};
}

macro_rules! oaep_encrypt {
    ($hash:ty, $pk:expr, $seed:expr) => {
        $pk.encrypt(
            &mut rand_core::OsRng,
            rsa::Oaep::new_with_label::<$hash, _>("IDENTITY\0"),
            $seed,
        )
    };
}

/// TPM2_MakeCredential in software: protect `credential` so only the TPM that
/// holds `ek` *and* a loaded object named `object_name` can recover it.
/// The seed, KDFs and integrity HMAC use the EK's nameAlg and the inner
/// wrapper its symmetric key size (AES-128 or AES-256 CFB).
/// Returns (TPMS_ID_OBJECT credentialBlob, encryptedSecret), both without
/// their outer TPM2B size, ready for `TPM2_ActivateCredential`.
pub fn make_credential(
    ek: &EkPublic,
    object_name: &[u8],
    credential: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    use rand_core::{OsRng, RngCore};
    let kind = ek.kind;
    if !ek.is_default_template() {
        return Err(format!(
            "{kind} EK does not use the default template ({} nameAlg, {}, {} authPolicy)",
            kind.name_alg(),
            kind.sym_description(),
            if kind.is_high_range() {
                "PolicyB"
            } else {
                "PolicyA"
            }
        ));
    }
    let empty = match &ek.key {
        EkKey::Rsa { modulus, .. } => modulus.is_empty(),
        EkKey::Ecc { x, .. } => x.is_empty(),
    };
    if empty {
        return Err("EK public area carries no key (it is a template)".into());
    }
    let alg = kind.name_alg();
    if credential.is_empty() || credential.len() > alg.size() {
        return Err(format!("credential must be 1-{} bytes", alg.size()));
    }
    let (seed, encrypted_secret) = match &ek.key {
        EkKey::Rsa { modulus, exponent } => {
            let mut seed = vec![0u8; alg.size()];
            OsRng.fill_bytes(&mut seed);
            let e = if *exponent == 0 { 65537 } else { *exponent };
            let pk =
                rsa::RsaPublicKey::new(rsa::BigUint::from_bytes_be(modulus), rsa::BigUint::from(e))
                    .map_err(|e| format!("EK RSA key: {e}"))?;
            let enc = match alg {
                HashAlg::Sha256 => oaep_encrypt!(Sha256, pk, &seed),
                HashAlg::Sha384 => oaep_encrypt!(Sha384, pk, &seed),
                HashAlg::Sha512 => oaep_encrypt!(Sha512, pk, &seed),
                HashAlg::Sm3 => return Err("no default RSA EK template uses SM3".into()),
            }
            .map_err(|e| format!("RSA-OAEP: {e}"))?;
            (seed, enc)
        }
        EkKey::Ecc { x, y } => {
            let n = kind.algorithm().key_bytes();
            let (z, eph_x, eph_y) = match kind.algorithm() {
                EkAlgorithm::Ecc(TPM_ECC_NIST_P256) => ecdh_ephemeral!(p256, x, y, n),
                EkAlgorithm::Ecc(TPM_ECC_NIST_P384) => ecdh_ephemeral!(p384, x, y, n),
                EkAlgorithm::Ecc(TPM_ECC_NIST_P521) => ecdh_ephemeral!(p521, x, y, n),
                // The TPM's ECC secret sharing (Part 1, annex C.6.1 / the
                // reference CryptSecretDecrypt) is the same one-pass
                // Diffie-Hellman on every curve: plain ECDH on the SM2 curve,
                // not the SM2 key-exchange protocol.
                EkAlgorithm::Ecc(TPM_ECC_SM2_P256) => sm2_ecdh_ephemeral(x, y, n)?,
                other => return Err(format!("unsupported EK algorithm {other:?}")),
            };
            let seed = kdfe(
                alg,
                &z,
                "IDENTITY",
                &eph_x,
                &pad_left(x, n),
                alg.size() as u32 * 8,
            );
            let mut enc = Buf::default();
            enc.tpm2b(&eph_x).tpm2b(&eph_y);
            (seed, enc.0)
        }
    };
    let blob = protect_credential(
        alg,
        kind.sym_alg(),
        kind.sym_key_bits(),
        &seed,
        object_name,
        credential,
    )?;
    Ok((blob, encrypted_secret))
}

/// One-pass ECDH against an EK point on the SM2 curve: (Z, ephemeral x,
/// ephemeral y). The `sm2` crate has no `ecdh` module, so this goes through
/// `elliptic_curve::ecdh` directly.
type EcdhParts = (Vec<u8>, Vec<u8>, Vec<u8>);
fn sm2_ecdh_ephemeral(x: &[u8], y: &[u8], n: usize) -> Result<EcdhParts, String> {
    use elliptic_curve::sec1::ToEncodedPoint;
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(&pad_left(x, n));
    sec1.extend_from_slice(&pad_left(y, n));
    let ek_pub = sm2::PublicKey::from_sec1_bytes(&sec1)
        .map_err(|_| "EK point is not on the SM2 curve".to_string())?;
    let eph = elliptic_curve::ecdh::EphemeralSecret::<sm2::Sm2>::random(&mut rand_core::OsRng);
    let p = eph.public_key().to_encoded_point(false);
    let shared = eph.diffie_hellman(&ek_pub);
    Ok((
        shared.raw_secret_bytes().to_vec(),
        p.x().ok_or("ephemeral point")?.to_vec(),
        p.y().ok_or("ephemeral point")?.to_vec(),
    ))
}

/// Given the shared seed, build the TPMS_ID_OBJECT (integrity HMAC + CFB-
/// encrypted TPM2B_DIGEST credential).
pub(crate) fn protect_credential(
    alg: HashAlg,
    sym_alg: u16,
    sym_bits: u16,
    seed: &[u8],
    object_name: &[u8],
    credential: &[u8],
) -> Result<Vec<u8>, String> {
    let sym_key = kdfa(alg, seed, "STORAGE", object_name, &[], sym_bits as u32);
    let mut plain = Buf::default();
    plain.tpm2b(credential);
    let enc_identity = sym_cfb(sym_alg, &sym_key, &plain.0, true)?;
    let hmac_key = kdfa(alg, seed, "INTEGRITY", &[], &[], alg.size() as u32 * 8);
    let integrity = alg.hmac(&hmac_key, &[&enc_identity, object_name]);
    let mut blob = Buf::default();
    blob.tpm2b(&integrity).bytes(&enc_identity);
    Ok(blob.0)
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
            let self_signed = names_match(c.subject(), c.issuer())
                && crate::x509sig::verify_cert_signature(&c, None);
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
            let n = ek.kind.algorithm().key_bytes();
            let mut want = vec![0x04];
            want.extend_from_slice(&pad_left(x, n));
            want.extend_from_slice(&pad_left(y, n));
            if point.as_ref() != want.as_slice() {
                return Err(
                    "EK certificate's public key is not this TPM's EK (different point)".into(),
                );
            }
            Ok(())
        }
    }
}

/// Is `cert_der` (NV padding tolerated) a certificate for exactly this EK?
/// Used to pick, among the ways a TPM may derive an EK of a given template,
/// the one its manufacturer certified (profile 2.2.2.8 step 5b).
pub fn certificate_matches(cert_der: &[u8], ek: &EkPublic) -> bool {
    X509Certificate::from_der(der_prefix(cert_der))
        .map(|(_, c)| cert_key_matches(&c, ek).is_ok())
        .unwrap_or(false)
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
            && crate::x509sig::verify_cert_signature(child, Some(parent.public_key()))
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
    /// Hex TPM2B_NAME of the EK the challenge was made for, so the machine
    /// activates with exactly that key (a TPM can derive several EKs of one
    /// template, e.g. a persistent one and one from the default template).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ek_name: Option<String>,
}

impl ActivationChallenge {
    /// MakeCredential `credential` for the AK named `object_name`, to the EK
    /// with public area `ek_public` (TPMT_PUBLIC).
    pub fn new(ek_public: &[u8], object_name: &[u8], credential: &[u8]) -> Result<Self, String> {
        let ek = EkPublic::parse(ek_public).map_err(|e| format!("EK public area: {e}"))?;
        let (blob, enc) = make_credential(&ek, object_name, credential)?;
        Ok(Self {
            ek_kind: ek.kind,
            credential_blob: hex::encode(blob),
            encrypted_secret: hex::encode(enc),
            ek_name: Some(hex::encode(
                public_name(ek_public).map_err(|e| e.to_string())?,
            )),
        })
    }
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
    /// PCR values quoted by this AK at enrollment, the reference for
    /// `qw verify-attestation --enrollment` drift checks. Absent in records
    /// written before PCR baselines existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pcr_baseline: Option<crate::pcr::PcrBaseline>,
}

impl TpmEnrollment {
    /// Record the PCR baseline from a fresh quote: it must verify against
    /// `nonce` (chosen by the verifier, so the quote is fresh) and come from
    /// the enrolled AK.
    pub fn set_pcr_baseline(
        &mut self,
        quote: &crate::TpmQuote,
        nonce: &[u8],
        captured_at: &str,
    ) -> Result<(), String> {
        let v = crate::verify_quote(quote, nonce)?;
        if v.ak_fingerprint != self.ak_fingerprint {
            return Err(format!(
                "baseline quote was made by AK {} but the enrolled AK is {}",
                v.ak_fingerprint, self.ak_fingerprint
            ));
        }
        self.pcr_baseline = Some(crate::pcr::PcrBaseline {
            pcr_bank: quote.pcr_bank.clone(),
            pcrs: quote.pcrs.clone(),
            captured_at: captured_at.to_string(),
            reset_count: v.reset_count,
            restart_count: v.restart_count,
        });
        Ok(())
    }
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
    begin_enrollment_with(info, store, ek_cert_override, source, None)
}

/// [`begin_enrollment`], optionally restricted to one EK template (`only`);
/// otherwise the first reported EK with a trusted certificate is used.
pub fn begin_enrollment_with(
    info: &EkInfo,
    store: &EkTrustStore,
    ek_cert_override: Option<&[u8]>,
    source: &str,
    only: Option<EkKind>,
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
        if only.is_some_and(|k| k != entry.kind) {
            continue;
        }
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
        if ek.kind != entry.kind {
            errors.push(format!(
                "{} EK: its public area is a {} key",
                entry.kind, ek.kind
            ));
            continue;
        }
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
                chosen = Some((public, v));
                break;
            }
            Err(e) => errors.push(format!("{} EK: {e}", entry.kind)),
        }
    }
    let Some((ek_public, verdict)) = chosen else {
        let mut msg = String::from("no endorsement key with a trusted certificate");
        if errors.is_empty() {
            match only {
                Some(k) => msg.push_str(&format!(": the machine reported no {k} EK")),
                None => msg.push_str(": the machine reported no endorsement keys"),
            }
        }
        for e in errors {
            msg.push_str("\n  - ");
            msg.push_str(&e);
        }
        return Err(msg);
    };

    let mut secret = vec![0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let challenge = ActivationChallenge::new(&ek_public, &object_name(&ak_bytes), &secret)?;
    let record = TpmEnrollment {
        format: ENROLLMENT_FORMAT.into(),
        ak_fingerprint: hex::encode(sha256(&ak_bytes)),
        ak_public: info.ak_public.clone(),
        hierarchy: info.hierarchy.clone(),
        ek_kind: challenge.ek_kind,
        ek_certificate: verdict,
        manufacturer: info.manufacturer.clone(),
        source: source.to_string(),
        enrolled_at: String::new(),
        pcr_baseline: None,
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
    use p256::elliptic_curve::sec1::ToEncodedPoint as _;

    /// Software TPM2_ActivateCredential for an ECC EK of `kind` (test
    /// oracle). `$curve` is the RustCrypto curve crate, `sk` the EK's secret.
    macro_rules! soft_activate {
        ($curve:ident, $kind:expr, $sk:expr, $name:expr, $blob:expr, $enc:expr) => {{
            use $curve::elliptic_curve::sec1::ToEncodedPoint;
            let kind: EkKind = $kind;
            let alg = kind.name_alg();
            let n = kind.algorithm().key_bytes();
            let mut r = Reader::new($enc);
            let ex = r.tpm2b().map_err(|e| e.to_string())?.to_vec();
            let ey = r.tpm2b().map_err(|e| e.to_string())?.to_vec();
            let mut sec1 = vec![0x04];
            sec1.extend_from_slice(&pad_left(&ex, n));
            sec1.extend_from_slice(&pad_left(&ey, n));
            let eph = $curve::PublicKey::from_sec1_bytes(&sec1).map_err(|e| e.to_string())?;
            let shared = $curve::ecdh::diffie_hellman($sk.to_nonzero_scalar(), eph.as_affine());
            let ek_point = $sk.public_key().to_encoded_point(false);
            let seed = kdfe(
                alg,
                shared.raw_secret_bytes(),
                "IDENTITY",
                &ex,
                ek_point.x().unwrap(),
                alg.size() as u32 * 8,
            );
            open_credential(
                alg,
                kind.sym_alg(),
                kind.sym_key_bits(),
                &seed,
                $name,
                $blob,
            )
        }};
    }

    /// The inverse of [`protect_credential`].
    fn open_credential(
        alg: HashAlg,
        sym_alg: u16,
        sym_bits: u16,
        seed: &[u8],
        object_name: &[u8],
        blob: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut r = Reader::new(blob);
        let integrity = r.tpm2b().map_err(|e| e.to_string())?.to_vec();
        let enc_identity = &blob[r.pos..];
        let hmac_key = kdfa(alg, seed, "INTEGRITY", &[], &[], alg.size() as u32 * 8);
        if alg.hmac(&hmac_key, &[enc_identity, object_name]) != integrity {
            return Err("integrity HMAC".into());
        }
        let sym_key = kdfa(alg, seed, "STORAGE", object_name, &[], sym_bits as u32);
        let plain = sym_cfb(sym_alg, &sym_key, enc_identity, false)?;
        let mut r = Reader::new(&plain);
        Ok(r.tpm2b().map_err(|e| e.to_string())?.to_vec())
    }

    pub fn soft_activate_ecc(
        ek_secret: &p256::SecretKey,
        object_name: &[u8],
        blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        soft_activate!(
            p256,
            EkKind::Ecc,
            ek_secret,
            object_name,
            blob,
            encrypted_secret
        )
    }

    fn soft_activate_p384(
        ek_secret: &p384::SecretKey,
        object_name: &[u8],
        blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        soft_activate!(
            p384,
            EkKind::EccP384,
            ek_secret,
            object_name,
            blob,
            encrypted_secret
        )
    }

    fn soft_activate_p521(
        ek_secret: &p521::SecretKey,
        object_name: &[u8],
        blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        soft_activate!(
            p521,
            EkKind::EccP521,
            ek_secret,
            object_name,
            blob,
            encrypted_secret
        )
    }

    /// Software TPM2_ActivateCredential for an SM2 P-256 (H-5) EK: ECDH on
    /// the SM2 curve, KDFe / KDFa / HMAC with SM3-256, SM4-128-CFB.
    fn soft_activate_sm2(
        ek_secret: &sm2::SecretKey,
        object_name: &[u8],
        blob: &[u8],
        encrypted_secret: &[u8],
    ) -> Result<Vec<u8>, String> {
        use elliptic_curve::sec1::ToEncodedPoint;
        let kind = EkKind::Sm2P256;
        let alg = kind.name_alg();
        let mut r = Reader::new(encrypted_secret);
        let ex = r.tpm2b().map_err(|e| e.to_string())?.to_vec();
        let ey = r.tpm2b().map_err(|e| e.to_string())?.to_vec();
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&pad_left(&ex, 32));
        sec1.extend_from_slice(&pad_left(&ey, 32));
        let eph = sm2::PublicKey::from_sec1_bytes(&sec1).map_err(|e| e.to_string())?;
        let shared =
            elliptic_curve::ecdh::diffie_hellman(ek_secret.to_nonzero_scalar(), eph.as_affine());
        let ek_point = ek_secret.public_key().to_encoded_point(false);
        let seed = kdfe(
            alg,
            shared.raw_secret_bytes(),
            "IDENTITY",
            &ex,
            ek_point.x().unwrap(),
            alg.size() as u32 * 8,
        );
        open_credential(
            alg,
            kind.sym_alg(),
            kind.sym_key_bits(),
            &seed,
            object_name,
            blob,
        )
    }

    fn sm2_ek_public(sk: &sm2::SecretKey) -> Vec<u8> {
        use elliptic_curve::sec1::ToEncodedPoint;
        let p = sk.public_key().to_encoded_point(false);
        EkKind::Sm2P256.public_area(p.x().unwrap(), p.y().unwrap())
    }

    pub fn ecc_ek_public(sk: &p256::SecretKey) -> Vec<u8> {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let p = sk.public_key().to_encoded_point(false);
        EkKind::Ecc.public_area(p.x().unwrap(), p.y().unwrap())
    }

    fn p384_ek_public(sk: &p384::SecretKey) -> Vec<u8> {
        use p384::elliptic_curve::sec1::ToEncodedPoint;
        let p = sk.public_key().to_encoded_point(false);
        EkKind::EccP384.public_area(p.x().unwrap(), p.y().unwrap())
    }

    #[test]
    fn kdfa_matches_known_answer() {
        // Independent derivation: one HMAC block, truncated to 128 bits.
        let key = [0x11u8; 32];
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
        m.update(&1u32.to_be_bytes());
        m.update(b"STORAGE\0");
        m.update(b"ctx");
        m.update(&128u32.to_be_bytes());
        let want = m.finalize().into_bytes();
        assert_eq!(
            kdfa(HashAlg::Sha256, &key, "STORAGE", b"ctx", &[], 128),
            want[..16].to_vec()
        );
        assert_eq!(kdfa(HashAlg::Sha256, &key, "X", &[], &[], 512).len(), 64);
        // SHA-384: one 48-byte block covers a 256-bit AES key.
        let mut m = <Hmac<Sha384> as Mac>::new_from_slice(&key).unwrap();
        m.update(&1u32.to_be_bytes());
        m.update(b"STORAGE\0");
        m.update(b"ctx");
        m.update(&256u32.to_be_bytes());
        let want = m.finalize().into_bytes();
        assert_eq!(
            kdfa(HashAlg::Sha384, &key, "STORAGE", b"ctx", &[], 256),
            want[..32].to_vec()
        );
    }

    #[test]
    fn cfb_round_trips_partial_blocks() {
        let data: Vec<u8> = (0..37).collect();
        for key in [vec![3u8; 16], vec![4u8; 32]] {
            let enc = aes_cfb(&key, &data, true).unwrap();
            assert_ne!(enc, data);
            assert_eq!(aes_cfb(&key, &enc, false).unwrap(), data);
        }
        assert!(aes_cfb(&[0u8; 24], &data, true).is_err());
        // SM4-128-CFB (template H-5).
        let enc = sym_cfb(TPM_ALG_SM4, &[5u8; 16], &data, true).unwrap();
        assert_ne!(enc, data);
        assert_ne!(enc, aes_cfb(&[5u8; 16], &data, true).unwrap());
        assert_eq!(sym_cfb(TPM_ALG_SM4, &[5u8; 16], &enc, false).unwrap(), data);
        assert!(sym_cfb(TPM_ALG_SM4, &[5u8; 32], &data, true).is_err());
    }

    /// SM4 known answer (GB/T 32907-2016 appendix A, example 1) for the block
    /// cipher, then the CFB mode on top of it: with the TPM's zero IV the
    /// first CFB block is E_K(0) XOR P, and decryption inverts it.
    #[test]
    fn sm4_matches_the_standard_test_vector() {
        let key = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let pt = hex::decode("0123456789abcdeffedcba9876543210").unwrap();
        let ct = hex::decode("681edf34d206965e86b3e94f536e4246").unwrap();
        use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
        let c = sm4::Sm4::new(GenericArray::from_slice(&key));
        let mut b = GenericArray::clone_from_slice(&pt);
        c.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), ct);

        let mut ek0 = GenericArray::clone_from_slice(&[0u8; 16]);
        c.encrypt_block(&mut ek0);
        let cfb = sym_cfb(TPM_ALG_SM4, &key, &pt, true).unwrap();
        let expect: Vec<u8> = ek0.iter().zip(&pt).map(|(k, p)| k ^ p).collect();
        assert_eq!(cfb, expect);
        assert_eq!(sym_cfb(TPM_ALG_SM4, &key, &cfb, false).unwrap(), pt);
    }

    /// SM3 known answer (GB/T 32905-2016 appendix A.1: "abc").
    #[test]
    fn sm3_matches_the_standard_test_vector() {
        assert_eq!(
            hex::encode(HashAlg::Sm3.digest(&[b"abc"])),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
        assert_eq!(HashAlg::from_id(TPM_ALG_SM3_256), Some(HashAlg::Sm3));
        assert_eq!(HashAlg::Sm3.size(), 32);
    }

    /// The policy digests, recomputed from their definitions (annex B.6),
    /// equal the values the EK Credential Profile v2.6 publishes.
    #[test]
    fn policy_digests_match_the_ek_credential_profile() {
        assert_eq!(policy_a(HashAlg::Sha256), EK_AUTH_POLICY.to_vec());
        assert_eq!(
            hex::encode(policy_a(HashAlg::Sha384)),
            "8bbf2266537c171cb56e403c4dc1d4b64f432611dc386e6f532050c3278c930e\
             143e8bb1133824ccb431053871c6db53"
        );
        assert_eq!(
            hex::encode(policy_a(HashAlg::Sha512)),
            "1e3b76502c8a1425aa0b7b3fc646a1b0fae063b03b5368f9c4cddecaff0891dd\
             682bac1a85d4d832b781ea451915de5fc5bf0dc4a1917cd42fa041e3f998e0ee"
        );
        // Table 34: Policy Index names I-1..I-3.
        assert_eq!(
            hex::encode(policy_index_name(HashAlg::Sha256)),
            "000b0c9d717e9c3fe69fda41769450bb145957f8b3610e084dbf65591a5d11ecd83f"
        );
        assert_eq!(
            hex::encode(policy_index_name(HashAlg::Sha384)),
            "000cdb62fca346612c976732ff4e8621fb4e858be82586486504f7d02e621f8d\
             7d61ae32cfc60c4d120609ed6768afcf090c"
        );
        assert_eq!(
            hex::encode(policy_index_name(HashAlg::Sha512)),
            "000d1c47c0bbcbd3cf7d7cae6987d31937c171015dde3b7f0d3c869bca1f7e8a\
             223b9acfadb49b7c9cf14d450f41e9327de34d9291eece2c58ab1dc10e9059cce560"
        );
        // Table 35: PolicyC.
        assert_eq!(
            hex::encode(policy_c(HashAlg::Sha256)),
            "3767e2edd43ff45a3a7e1eaefcef78643dca964632e7aad82c673a30d8633fde"
        );
        assert_eq!(
            hex::encode(policy_c(HashAlg::Sha384)),
            "d6032ce61f2fb3c240eb3cf6a33237ef2b6a16f4293c22b455e261cffd217ad5\
             b4947c2d73e63005eed2dc2b3593d165"
        );
        assert_eq!(
            hex::encode(policy_c(HashAlg::Sha512)),
            "589ee1e146544716e8deafe6db247b01b81e9f9c7dd16b814aa159138749105f\
             ba5388dd1dea702f35240c184933121e2c61b8f50d3ef91393a49a38c3f73fc8"
        );
        // Table 36 / templates H-1..H-7: PolicyB.
        assert_eq!(
            hex::encode(policy_b(HashAlg::Sha256)),
            "ca3d0a99a2b93906f7a3342414efcfb3a385d44cd1fd459089d19b5071c0b7a0"
        );
        assert_eq!(
            hex::encode(policy_b(HashAlg::Sha384)),
            "b26e7d28d11a50bc53d882bcf5fd3a1a074148bb35d3b4e4cb1c0ad9bde419ca\
             cb47ba09699646150f9fc000f3f80e12"
        );
        assert_eq!(
            hex::encode(policy_b(HashAlg::Sha512)),
            "b8221ca69e8550a4914de3faa6a18c072cc01208073a928d5d66d59ef79e49a4\
             29c41a6b269571d57edb25fbdb1838425608b413cd616a5f6db5b6071af99bea"
        );
    }

    /// SM3-256 policies for template H-5, against the published values of
    /// the EK Credential Profile v2.6 (Revision 25): PolicyA Table 33, Policy
    /// Index I-4 name Table 34 (index 0x01C07F04, B.5.6 Table 32), PolicyC
    /// Table 35, PolicyB Table 36 (= the H-5 authPolicy, B.4.4.5 Table 8).
    #[test]
    fn sm3_policy_digests_match_the_ek_credential_profile() {
        assert_eq!(policy_index(HashAlg::Sm3), 0x01C0_7F04);
        assert_eq!(
            hex::encode(policy_a(HashAlg::Sm3)),
            "c67f7d35f66f3bec13c89fe898921c651b0cb5a38a92690a62a43c0012e4fb8b"
        );
        assert_eq!(
            hex::encode(policy_index_name(HashAlg::Sm3)),
            "001298c4652e788dd7ddcccc353a5ea1a0e0b5efd2e7af1afb09cae8d9453c5f1152"
        );
        assert_eq!(
            hex::encode(policy_c(HashAlg::Sm3)),
            "2d4e81578c3531d9bd1cdd7d02ba298d5699a3e39fc3551bfeffcf132b49e11d"
        );
        assert_eq!(
            hex::encode(policy_b(HashAlg::Sm3)),
            "167860a35f2c5c3567f9c927ac56c032f3b3a6462f8d037998e7a10f77fa454a"
        );
        assert_eq!(EkKind::Sm2P256.auth_policy(), policy_b(HashAlg::Sm3));
    }

    /// Every template's parameters as tabulated in annex B.3 / B.4.4.
    #[test]
    fn templates_follow_the_profile() {
        use EkKind::*;
        let user = ATTR_USER_WITH_AUTH;
        let table: [(EkKind, u32, u16, u16, u32, &str); 9] = [
            (Rsa, 0x01C0_0002, TPM_ALG_SHA256, 128, EK_ATTRS, "L-1"),
            (Ecc, 0x01C0_000A, TPM_ALG_SHA256, 128, EK_ATTRS, "L-2"),
            (
                Rsa2048High,
                0x01C0_0012,
                TPM_ALG_SHA256,
                128,
                EK_ATTRS | user,
                "H-1",
            ),
            (
                EccP256High,
                0x01C0_0014,
                TPM_ALG_SHA256,
                128,
                EK_ATTRS | user,
                "H-2",
            ),
            (
                EccP384,
                0x01C0_0016,
                TPM_ALG_SHA384,
                256,
                EK_ATTRS | user,
                "H-3",
            ),
            (
                EccP521,
                0x01C0_0018,
                TPM_ALG_SHA512,
                256,
                EK_ATTRS | user,
                "H-4",
            ),
            (
                Sm2P256,
                0x01C0_001A,
                TPM_ALG_SM3_256,
                128,
                EK_ATTRS | user,
                "H-5",
            ),
            (
                Rsa3072,
                0x01C0_001C,
                TPM_ALG_SHA384,
                256,
                EK_ATTRS | user,
                "H-6",
            ),
            (
                Rsa4096,
                0x01C0_001E,
                TPM_ALG_SHA384,
                256,
                EK_ATTRS | user,
                "H-7",
            ),
        ];
        for (kind, nv, name_alg, sym, attrs, id) in table {
            assert_eq!(kind.nv_cert_index(), nv, "{kind}");
            assert_eq!(kind.name_alg().id(), name_alg, "{kind}");
            assert_eq!(kind.sym_key_bits(), sym, "{kind}");
            assert_eq!(kind.attributes(), attrs, "{kind}");
            assert_eq!(kind.template_id(), id);
            assert_eq!(EkKind::parse(kind.id()), Some(kind));
            assert_eq!(EkKind::parse(id), Some(kind));
            // userWithAuth (bit 6) and adminWithPolicy (bit 7) as tabulated.
            assert_eq!(attrs & (1 << 7), 1 << 7);
            assert_eq!(attrs & (1 << 6) != 0, kind.is_high_range());
            // The template round-trips through the parser as itself.
            let t = kind.template();
            let p = EkPublic::parse(&t).unwrap();
            assert_eq!(p.kind, kind);
            assert!(p.is_default_template(), "{kind}");
            // High-range templates carry an empty unique; low range all zeros.
            let unique_len = if kind.is_high_range() {
                0
            } else {
                kind.algorithm().key_bytes()
            };
            match p.key {
                EkKey::Rsa { modulus, .. } => assert_eq!(modulus.len(), unique_len),
                EkKey::Ecc { x, y } => {
                    assert_eq!((x.len(), y.len()), (unique_len, unique_len))
                }
            }
        }
        // The exact bytes of H-3 (annex B.4.4.3).
        assert_eq!(
            hex::encode(EkKind::EccP384.template()),
            concat!(
                "0023",     // TPM_ALG_ECC
                "000c",     // nameAlg SHA-384
                "000300f2", // fixedTPM fixedParent sensitiveDataOrigin userWithAuth adminWithPolicy restricted decrypt
                "0030",     // authPolicy: PolicyB (SHA-384)
                "b26e7d28d11a50bc53d882bcf5fd3a1a074148bb35d3b4e4cb1c0ad9bde419ca",
                "cb47ba09699646150f9fc000f3f80e12",
                "000601000043", // AES 256 CFB
                "0010",         // scheme NULL
                "0004",         // TPM_ECC_NIST_P384
                "0010",         // kdf NULL
                "00000000"      // unique: empty point
            )
        );
        // The exact bytes of H-5 (annex B.4.4.5, Table 8).
        assert_eq!(
            hex::encode(EkKind::Sm2P256.template()),
            concat!(
                "0023",     // TPM_ALG_ECC
                "0012",     // nameAlg TPM_ALG_SM3_256
                "000300f2", // fixedTPM fixedParent sensitiveDataOrigin userWithAuth adminWithPolicy restricted decrypt
                "0020",     // authPolicy: PolicyB (SM3-256)
                "167860a35f2c5c3567f9c927ac56c032f3b3a6462f8d037998e7a10f77fa454a",
                "0013",     // TPM_ALG_SM4
                "0080",     // 128
                "0043",     // TPM_ALG_CFB
                "0010",     // scheme NULL
                "0020",     // TPM_ECC_SM2_P256
                "0010",     // kdf NULL
                "00000000"  // unique: empty point
            )
        );
        assert_eq!(EkKind::Sm2P256.nv_template_index(), 0x01C0_001B);
        assert_eq!(EkKind::Sm2P256.persistent_handle(), 0x8101_001A);
        assert_eq!(EkKind::Sm2P256.to_string(), "ECC SM2 P-256 (H-5)");
        assert_eq!(
            serde_json::to_string(&EkKind::Sm2P256).unwrap(),
            "\"sm2-p256-h5\""
        );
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

    /// H-3: SHA-384 KDFe/KDFa/HMAC, AES-256-CFB, P-384 ECDH.
    #[test]
    fn p384_credential_round_trips_with_sha384_and_aes256() {
        let ek_sk = p384::SecretKey::from_slice(&[9u8; 48]).unwrap();
        let ek = EkPublic::parse(&p384_ek_public(&ek_sk)).unwrap();
        assert_eq!(ek.kind, EkKind::EccP384);
        assert!(ek.is_default_template());
        let name = object_name(b"some AK public area");
        let secret = [0x5au8; 32];
        let (blob, enc) = make_credential(&ek, &name, &secret).unwrap();
        // 48-byte integrity HMAC, then the 34-byte encrypted TPM2B.
        assert_eq!(blob.len(), 2 + 48 + 34);
        assert_eq!(
            soft_activate_p384(&ek_sk, &name, &blob, &enc).unwrap(),
            secret
        );
        assert!(soft_activate_p384(&ek_sk, &object_name(b"other"), &blob, &enc).is_err());
        let wrong = p384::SecretKey::from_slice(&[8u8; 48]).unwrap();
        assert!(soft_activate_p384(&wrong, &name, &blob, &enc).is_err());
    }

    /// H-4: SHA-512, AES-256-CFB, P-521 (66-byte coordinates).
    #[test]
    fn p521_credential_round_trips_with_sha512() {
        use p521::elliptic_curve::sec1::ToEncodedPoint;
        let ek_sk = p521::SecretKey::from_slice(&[1u8; 66]).unwrap();
        let p = ek_sk.public_key().to_encoded_point(false);
        let public = EkKind::EccP521.public_area(p.x().unwrap(), p.y().unwrap());
        let ek = EkPublic::parse(&public).unwrap();
        assert_eq!(ek.kind, EkKind::EccP521);
        assert!(ek.is_default_template());
        let name = object_name(b"AK");
        let (blob, enc) = make_credential(&ek, &name, &[7u8; 32]).unwrap();
        assert_eq!(
            soft_activate_p521(&ek_sk, &name, &blob, &enc).unwrap(),
            vec![7u8; 32]
        );
    }

    /// H-5: SM2-curve ECDH, SM3-256 KDFe/KDFa/HMAC, SM4-128-CFB. Checked
    /// against a software ActivateCredential only: libtpms (swtpm) has no
    /// SM3-256 or SM4, so no CI TPM can create this EK.
    #[test]
    fn sm2_credential_round_trips_with_sm3_and_sm4() {
        let ek_sk = sm2::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let public = sm2_ek_public(&ek_sk);
        let ek = EkPublic::parse(&public).unwrap();
        assert_eq!(ek.kind, EkKind::Sm2P256);
        assert!(ek.is_default_template());
        assert_eq!(ek.symmetric, (TPM_ALG_SM4, 128, TPM_ALG_CFB));
        // EK name: SM3-256 nameAlg.
        let name = public_name(&public).unwrap();
        assert_eq!(&name[..2], &TPM_ALG_SM3_256.to_be_bytes());
        assert_eq!(name.len(), 34);
        let ak = object_name(b"some AK public area");
        let secret = [0x3cu8; 32];
        let (blob, enc) = make_credential(&ek, &ak, &secret).unwrap();
        // 32-byte SM3 integrity HMAC, then the 34-byte encrypted TPM2B.
        assert_eq!(blob.len(), 2 + 32 + 34);
        assert_eq!(soft_activate_sm2(&ek_sk, &ak, &blob, &enc).unwrap(), secret);
        assert!(soft_activate_sm2(&ek_sk, &object_name(b"other"), &blob, &enc).is_err());
        let wrong = sm2::SecretKey::from_slice(&[8u8; 32]).unwrap();
        assert!(soft_activate_sm2(&wrong, &ak, &blob, &enc).is_err());
        // A P-256 point is not on the SM2 curve.
        let p256_sk = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let pt = p256_sk.public_key().to_encoded_point(false);
        let bogus = EkKind::Sm2P256.public_area(pt.x().unwrap(), pt.y().unwrap());
        let bogus = EkPublic::parse(&bogus).unwrap();
        assert!(make_credential(&bogus, &ak, &secret).is_err());
        // The challenge records the kind and the SM3 EK name.
        let ch = ActivationChallenge::new(&public, &ak, &secret).unwrap();
        assert_eq!(ch.ek_kind, EkKind::Sm2P256);
        assert_eq!(ch.ek_name.as_deref(), Some(hex::encode(&name).as_str()));
    }

    /// Low- and high-range keys of the same type are told apart by policy,
    /// and a key whose policy matches neither is not used.
    #[test]
    fn parse_tells_low_and_high_range_apart() {
        let ek_sk = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let pt = ek_sk.public_key().to_encoded_point(false);
        let high = EkKind::EccP256High.public_area(pt.x().unwrap(), pt.y().unwrap());
        let p = EkPublic::parse(&high).unwrap();
        assert_eq!(p.kind, EkKind::EccP256High);
        assert!(p.is_default_template());
        assert_eq!(
            EkPublic::parse(&ecc_ek_public(&ek_sk)).unwrap().kind,
            EkKind::Ecc
        );
        // Tamper with the policy: still identified as ECC P-256, but not a
        // default template, so no credential is made for it.
        let mut odd = high.clone();
        odd[10] ^= 1;
        let p = EkPublic::parse(&odd).unwrap();
        assert!(!p.is_default_template());
        assert!(make_credential(&p, &object_name(b"AK"), &[1u8; 32]).is_err());
        // EK names use the EK's nameAlg.
        let t = EkKind::EccP384.template();
        assert_eq!(
            &public_name(&t).unwrap()[..2],
            &TPM_ALG_SHA384.to_be_bytes()
        );
        assert_eq!(public_name(&t).unwrap().len(), 50);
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
        vendor_pki_for(ek_sk.to_pkcs8_der().unwrap().as_bytes(), root_cn)
    }

    /// A root + intermediate CA and an EK certificate for the EK whose
    /// PKCS#8 private key is `ek_pkcs8`.
    fn vendor_pki_for(ek_pkcs8: &[u8], root_cn: &str) -> Pki {
        let root_kp = rcgen::KeyPair::generate().unwrap();
        let root = ca_params(root_cn).self_signed(&root_kp).unwrap();
        let inter_kp = rcgen::KeyPair::generate().unwrap();
        let inter = ca_params("Test TPM EK Intermediate CA")
            .signed_by(&inter_kp, &root, &root_kp)
            .unwrap();
        let ek_kp = rcgen::KeyPair::try_from(ek_pkcs8).unwrap();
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

    pub fn base64_encode(b: &[u8]) -> String {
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

    /// The full verifier flow with a high-range EK: a P-384 (H-3) EK whose
    /// certificate is in NV next to an RSA EK without one; restricting the
    /// enrollment to another template fails, and the challenge names the EK.
    #[test]
    fn enrollment_with_a_p384_high_range_ek() {
        use p384::pkcs8::EncodePrivateKey;
        let ek_sk = p384::SecretKey::from_slice(&[9u8; 48]).unwrap();
        let pki = vendor_pki_for(ek_sk.to_pkcs8_der().unwrap().as_bytes(), "P-384 Root");
        let store = EkTrustStore::from_der_certs(vec![pki.root.clone(), pki.inter.clone()]);
        let ek_public = p384_ek_public(&ek_sk);
        let mut info = info(&p256::SecretKey::from_slice(&[9u8; 32]).unwrap(), None);
        info.endorsement_keys.push(EkEntry {
            kind: EkKind::EccP384,
            public: hex::encode(&ek_public),
            certificate: Some(hex::encode(&pki.ek_cert)),
        });

        let (challenge, pending) = begin_enrollment(&info, &store, None, "t").unwrap();
        assert_eq!(challenge.ek_kind, EkKind::EccP384);
        assert_eq!(
            challenge.ek_name.as_deref(),
            Some(hex::encode(public_name(&ek_public).unwrap()).as_str())
        );
        let ak_name = object_name(&hex::decode(&info.ak_public).unwrap());
        let secret = soft_activate_p384(
            &ek_sk,
            &ak_name,
            &hex::decode(&challenge.credential_blob).unwrap(),
            &hex::decode(&challenge.encrypted_secret).unwrap(),
        )
        .unwrap();
        let record = finish_enrollment(
            pending,
            &ActivationResponse {
                secret: hex::encode(secret),
            },
        )
        .unwrap();
        assert_eq!(record.ek_kind, EkKind::EccP384);
        assert!(record.pcr_baseline.is_none());
        let json = serde_json::to_string(&record).unwrap();
        assert!(json.contains("\"ekKind\":\"ecc-p384-h3\""), "{json}");

        // Only the RSA 2048 EK: it has no certificate.
        let e = begin_enrollment_with(&info, &store, None, "t", Some(EkKind::Ecc)).unwrap_err();
        assert!(e.contains("no certificate"), "{e}");
        let e = begin_enrollment_with(&info, &store, None, "t", Some(EkKind::Rsa3072)).unwrap_err();
        assert!(e.contains("reported no RSA 3072 (H-6) EK"), "{e}");
        assert!(begin_enrollment_with(&info, &store, None, "t", Some(EkKind::EccP384)).is_ok());

        // A P-384 key mislabelled as another template is refused.
        let mut wrong = info.clone();
        wrong.endorsement_keys[1].kind = EkKind::EccP521;
        assert!(begin_enrollment(&wrong, &store, None, "t").is_err());
    }

    /// Records written before PCR baselines existed still load.
    #[test]
    fn old_enrollment_records_still_parse() {
        let ek_sk = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let pki = vendor_pki(&ek_sk, "Root");
        let store = EkTrustStore::from_der_certs(vec![pki.root.clone(), pki.inter.clone()]);
        let (_, pending) =
            begin_enrollment(&info(&ek_sk, Some(&pki.ek_cert)), &store, None, "t").unwrap();
        let mut v = serde_json::to_value(&pending.record).unwrap();
        v.as_object_mut().unwrap().remove("pcrBaseline");
        let old: TpmEnrollment = serde_json::from_value(v).unwrap();
        assert_eq!(old.ek_kind, EkKind::Ecc);
        assert!(old.pcr_baseline.is_none());
        // Old challenges (no ekName) still deserialize.
        let c: ActivationChallenge = serde_json::from_str(
            r#"{"ekKind":"rsa","credentialBlob":"00","encryptedSecret":"00"}"#,
        )
        .unwrap();
        assert_eq!((c.ek_kind, c.ek_name), (EkKind::Rsa, None));
    }
}
