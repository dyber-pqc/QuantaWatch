//! Minimal TPM 2.0 attestation for QuantaWatch.
//!
//! Two halves:
//!
//! * [`client`] talks to a real TPM — Windows TPM Base Services (`tbs.dll`),
//!   Linux `/dev/tpmrm0`, or a `swtpm` simulator over TCP — and produces a
//!   [`TpmQuote`]: a restricted ECDSA P-256 Attestation Key (AK) in the
//!   endorsement hierarchy signs a `TPM2_Quote` over PCRs 0–7 whose
//!   `qualifyingData` is a caller-chosen nonce.
//! * [`verify_quote`] checks a [`TpmQuote`] **offline**, with no TPM and no
//!   trust in the machine that produced it: the AK public area really is a
//!   TPM-resident restricted signing key, the attestation structure is a TPM
//!   quote naming that AK, the nonce matches, the PCR digest matches the
//!   reported PCR values, and the ECDSA signature verifies.
//!
//! QuantaWatch uses the nonce to bind the TPM quote to its ML-DSA-65 signed
//! CBOM quote (`qualifyingData = SHA-256(quote payload)`), so a CBOM
//! attestation is both post-quantum signed and anchored in hardware.
//!
//! [`ek`] certifies the AK: the TPM's endorsement-key (EK) certificate is
//! checked against TPM vendor CAs, and credential activation
//! (`TPM2_MakeCredential` / `TPM2_ActivateCredential`) proves the AK is
//! resident in that same TPM. The result is a [`TpmEnrollment`] a verifier
//! keeps and checks quotes against.
//!
//! [`pcr`] compares quoted PCR values with reference values: the baseline
//! recorded at enrollment and/or an operator's [`PcrPolicy`].
//!
//! The marshalling follows the TCG TPM 2.0 Library spec, Part 2 (structures)
//! and Part 3 (commands); only the handful of structures needed are
//! implemented.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod ca_bundle;
pub mod cab;
pub mod client;
pub mod ek;
pub mod pcr;
mod x509sig;

pub use client::{activate_credential, produce_quote, read_endorsement, Tpm};
pub use ek::{
    begin_enrollment, begin_enrollment_with, finish_enrollment, verify_ek_certificate,
    ActivationChallenge, ActivationResponse, EkCertVerdict, EkEntry, EkInfo, EkKind, EkTrustStore,
    TpmEnrollment,
};
pub use pcr::{PcrBaseline, PcrPolicy, PcrReport};

#[derive(Debug, thiserror::Error)]
pub enum TpmError {
    #[error("TPM device unavailable: {0}")]
    Unavailable(String),
    #[error("TPM command {command} failed: response code 0x{code:08x}{}", blocked_hint(*code))]
    Command { command: &'static str, code: u32 },
    #[error("malformed TPM structure: {0}")]
    Malformed(String),
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
}

/// TBS_E_COMMAND_BLOCKED: Windows TPM Base Services refused the command.
pub const TBS_COMMAND_BLOCKED: u32 = 0x8028_0400;

fn blocked_hint(code: u32) -> &'static str {
    if code == TBS_COMMAND_BLOCKED {
        " (blocked by Windows TPM Base Services for this account: run as an administrator or as a service under LocalSystem)"
    } else {
        ""
    }
}

impl TpmError {
    /// The OS refused to pass the command to the TPM (Windows TBS policy).
    pub fn is_blocked(&self) -> bool {
        matches!(self, TpmError::Command { code, .. } if *code == TBS_COMMAND_BLOCKED)
    }
}

// ---- TPM 2.0 constants (Part 2) ----
pub const TPM_ALG_SHA256: u16 = 0x000B;
pub const TPM_ALG_NULL: u16 = 0x0010;
pub const TPM_ALG_ECDSA: u16 = 0x0018;
pub const TPM_ALG_ECC: u16 = 0x0023;
pub const TPM_ECC_NIST_P256: u16 = 0x0003;
pub const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
pub const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;

// TPMA_OBJECT bits.
pub const ATTR_FIXED_TPM: u32 = 1 << 1;
pub const ATTR_FIXED_PARENT: u32 = 1 << 4;
pub const ATTR_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
pub const ATTR_USER_WITH_AUTH: u32 = 1 << 6;
pub const ATTR_NO_DA: u32 = 1 << 10;
pub const ATTR_RESTRICTED: u32 = 1 << 16;
pub const ATTR_SIGN: u32 = 1 << 18;

/// The attributes an AK must carry for its quotes to mean anything: the
/// private key was generated inside and can never leave this TPM, and the key
/// is *restricted*, so it only signs structures the TPM itself produced.
pub const AK_REQUIRED_ATTRS: u32 =
    ATTR_FIXED_TPM | ATTR_FIXED_PARENT | ATTR_SENSITIVE_DATA_ORIGIN | ATTR_RESTRICTED | ATTR_SIGN;

/// The PCRs QuantaWatch quotes: firmware, option ROMs, boot loader and the
/// Secure Boot policy (PCR 7).
pub const DEFAULT_PCRS: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];

/// A TPM 2.0 quote plus everything needed to verify it offline.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TpmQuote {
    /// Hex TPMT_PUBLIC of the attestation key.
    pub ak_public: String,
    /// Hex TPMS_ATTEST the TPM produced and signed.
    pub attest: String,
    /// Hex ECDSA signature scalars.
    pub signature_r: String,
    pub signature_s: String,
    /// PCR bank the quote covers (always "sha256" today).
    pub pcr_bank: String,
    /// The quoted PCR values, ascending by index.
    pub pcrs: Vec<PcrValue>,
    /// Hierarchy the AK lives under: "endorsement" (stable across reboots) or
    /// "null" (ephemeral, re-created each boot).
    pub hierarchy: String,
    /// Which transport produced it: "tbs", "/dev/tpmrm0", "swtpm:...".
    pub device: String,
    /// TPM manufacturer ID (e.g. "INTC", "IFX", "MSFT"), if readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PcrValue {
    pub index: u8,
    pub value: String,
}

/// What a successful verification established.
#[derive(Debug, Clone, PartialEq)]
pub struct QuoteVerdict {
    /// SHA-256 over the AK public area — pin this to recognise the machine.
    pub ak_fingerprint: String,
    pub pcr_indices: Vec<u8>,
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub firmware_version: u64,
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// ---------------------------------------------------------------------------
// Marshalling
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(crate) struct Buf(pub Vec<u8>);

impl Buf {
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }
    /// TPM2B: u16 size + bytes.
    pub fn tpm2b(&mut self, b: &[u8]) -> &mut Self {
        self.u16(b.len() as u16).bytes(b)
    }
}

pub(crate) struct Reader<'a> {
    b: &'a [u8],
    pub pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], TpmError> {
        if self.pos + n > self.b.len() {
            return Err(TpmError::Malformed(format!(
                "truncated at offset {} (need {n} bytes, have {})",
                self.pos,
                self.b.len() - self.pos
            )));
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8, TpmError> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, TpmError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    pub fn u32(&mut self) -> Result<u32, TpmError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    pub fn u64(&mut self) -> Result<u64, TpmError> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_be_bytes(a))
    }
    pub fn tpm2b(&mut self) -> Result<&'a [u8], TpmError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// The TPMT_PUBLIC template for the AK: ECC P-256, restricted, signing,
/// ECDSA-SHA256, generated in and bound to this TPM, no auth policy.
pub(crate) fn ak_template() -> Vec<u8> {
    let mut t = Buf::default();
    t.u16(TPM_ALG_ECC)
        .u16(TPM_ALG_SHA256)
        .u32(AK_REQUIRED_ATTRS | ATTR_USER_WITH_AUTH | ATTR_NO_DA)
        .tpm2b(&[]) // authPolicy
        // TPMS_ECC_PARMS
        .u16(TPM_ALG_NULL) // symmetric (none for a signing key)
        .u16(TPM_ALG_ECDSA) // scheme
        .u16(TPM_ALG_SHA256) // scheme hash
        .u16(TPM_ECC_NIST_P256)
        .u16(TPM_ALG_NULL) // kdf
        // unique: empty point (the TPM fills it in)
        .tpm2b(&[])
        .tpm2b(&[]);
    t.0
}

/// Parsed fields of an AK's TPMT_PUBLIC.
pub(crate) struct AkPublic {
    pub attributes: u32,
    pub x: Vec<u8>,
    pub y: Vec<u8>,
}

pub(crate) fn parse_ak_public(tpmt: &[u8]) -> Result<AkPublic, TpmError> {
    let mut r = Reader::new(tpmt);
    let ty = r.u16()?;
    let name_alg = r.u16()?;
    let attributes = r.u32()?;
    let _policy = r.tpm2b()?;
    if ty != TPM_ALG_ECC {
        return Err(TpmError::Malformed(format!(
            "AK type 0x{ty:04x} is not ECC"
        )));
    }
    if name_alg != TPM_ALG_SHA256 {
        return Err(TpmError::Malformed(format!(
            "AK nameAlg 0x{name_alg:04x} is not SHA-256"
        )));
    }
    let sym = r.u16()?;
    if sym != TPM_ALG_NULL {
        return Err(TpmError::Malformed(
            "AK has a symmetric algorithm (not a signing key)".into(),
        ));
    }
    let scheme = r.u16()?;
    if scheme != TPM_ALG_ECDSA {
        return Err(TpmError::Malformed(format!(
            "AK scheme 0x{scheme:04x} is not ECDSA"
        )));
    }
    let scheme_hash = r.u16()?;
    if scheme_hash != TPM_ALG_SHA256 {
        return Err(TpmError::Malformed("AK scheme hash is not SHA-256".into()));
    }
    let curve = r.u16()?;
    if curve != TPM_ECC_NIST_P256 {
        return Err(TpmError::Malformed(format!(
            "AK curve 0x{curve:04x} is not P-256"
        )));
    }
    let kdf = r.u16()?;
    if kdf != TPM_ALG_NULL {
        return Err(TpmError::Malformed("AK has a KDF scheme".into()));
    }
    let x = r.tpm2b()?.to_vec();
    let y = r.tpm2b()?.to_vec();
    if x.is_empty() || y.is_empty() || x.len() > 32 || y.len() > 32 {
        return Err(TpmError::Malformed(
            "AK public point has the wrong size".into(),
        ));
    }
    Ok(AkPublic { attributes, x, y })
}

/// TPML_PCR_SELECTION for one SHA-256 bank.
pub(crate) fn pcr_selection(pcrs: &[u8]) -> Vec<u8> {
    let mut bitmap = [0u8; 3];
    for &p in pcrs {
        if p < 24 {
            bitmap[(p / 8) as usize] |= 1 << (p % 8);
        }
    }
    let mut b = Buf::default();
    b.u32(1).u16(TPM_ALG_SHA256).u8(3).bytes(&bitmap);
    b.0
}

/// Decode a TPML_PCR_SELECTION into (hash alg, ascending PCR indices) pairs.
pub(crate) fn read_pcr_selection(r: &mut Reader) -> Result<Vec<(u16, Vec<u8>)>, TpmError> {
    let count = r.u32()?;
    if count > 16 {
        return Err(TpmError::Malformed(
            "implausible PCR selection count".into(),
        ));
    }
    let mut out = Vec::new();
    for _ in 0..count {
        let alg = r.u16()?;
        let n = r.u8()? as usize;
        let bm = r.take(n)?;
        let mut idx = Vec::new();
        for (byte, bits) in bm.iter().enumerate() {
            for bit in 0..8 {
                if bits & (1 << bit) != 0 {
                    idx.push((byte * 8 + bit) as u8);
                }
            }
        }
        out.push((alg, idx));
    }
    Ok(out)
}

/// TPM2B_NAME of a key: nameAlg || SHA-256(TPMT_PUBLIC).
pub fn object_name(tpmt_public: &[u8]) -> Vec<u8> {
    let mut n = TPM_ALG_SHA256.to_be_bytes().to_vec();
    n.extend_from_slice(&sha256(tpmt_public));
    n
}

/// Qualified name of a primary key under `hierarchy` (Part 1, 16.6).
pub fn qualified_name(hierarchy: u32, tpmt_public: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(hierarchy.to_be_bytes());
    h.update(object_name(tpmt_public));
    let mut qn = TPM_ALG_SHA256.to_be_bytes().to_vec();
    qn.extend_from_slice(&h.finalize());
    qn
}

fn pad32(v: &[u8]) -> Result<[u8; 32], TpmError> {
    if v.len() > 32 {
        return Err(TpmError::Malformed(
            "ECDSA scalar longer than 32 bytes".into(),
        ));
    }
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Offline verification
// ---------------------------------------------------------------------------

/// Verify a TPM quote against the nonce the verifier expects. Returns what was
/// proven, or a description of the first check that failed.
pub fn verify_quote(q: &TpmQuote, expected_nonce: &[u8]) -> Result<QuoteVerdict, String> {
    let fail = |m: &str| Err::<QuoteVerdict, String>(m.to_string());
    let ak_bytes = hex::decode(&q.ak_public).map_err(|_| "akPublic is not hex".to_string())?;
    let attest = hex::decode(&q.attest).map_err(|_| "attest is not hex".to_string())?;

    // 1. The AK is a TPM-resident, restricted ECDSA P-256 signing key.
    let ak = parse_ak_public(&ak_bytes).map_err(|e| format!("AK public area: {e}"))?;
    if ak.attributes & AK_REQUIRED_ATTRS != AK_REQUIRED_ATTRS {
        return fail(
            "AK is not a fixedTPM / fixedParent / sensitiveDataOrigin restricted signing key",
        );
    }

    // 2. The attestation structure is a TPM-generated quote by that AK.
    let mut r = Reader::new(&attest);
    let parsed = (|| -> Result<_, TpmError> {
        let magic = r.u32()?;
        let ty = r.u16()?;
        let signer = r.tpm2b()?.to_vec();
        let extra = r.tpm2b()?.to_vec();
        let clock = r.u64()?;
        let reset = r.u32()?;
        let restart = r.u32()?;
        let _safe = r.u8()?;
        let fw = r.u64()?;
        let sel = read_pcr_selection(&mut r)?;
        let pcr_digest = r.tpm2b()?.to_vec();
        Ok((
            magic, ty, signer, extra, clock, reset, restart, fw, sel, pcr_digest,
        ))
    })()
    .map_err(|e| format!("attest structure: {e}"))?;
    let (magic, ty, signer, extra, clock, reset, restart, fw, sel, pcr_digest) = parsed;
    if magic != TPM_GENERATED_VALUE {
        return fail("attest magic is not TPM_GENERATED_VALUE (not produced by a TPM)");
    }
    if ty != TPM_ST_ATTEST_QUOTE {
        return fail("attest is not a quote");
    }
    // qualifiedSigner is the AK's *qualified* name: nameAlg || H(parentQN ||
    // name), where a primary key's parent QN is its hierarchy handle. Matching
    // it proves the AK is a primary key of the stated hierarchy.
    let hierarchy_handle: u32 = match q.hierarchy.as_str() {
        "endorsement" => 0x4000_000B,
        "null" => 0x4000_0007,
        "owner" => 0x4000_0001,
        other => return Err(format!("unknown AK hierarchy '{other}'")),
    };
    if signer != qualified_name(hierarchy_handle, &ak_bytes) {
        return fail("quote's qualifiedSigner is not this AK under the stated hierarchy");
    }
    if extra != expected_nonce {
        return fail("quote nonce (qualifyingData) does not match the attested payload");
    }

    // 3. The reported PCR values are the ones the TPM digested.
    if sel.len() != 1 || sel[0].0 != TPM_ALG_SHA256 {
        return fail("quote does not cover exactly one SHA-256 PCR bank");
    }
    let quoted: Vec<u8> = sel[0].1.clone();
    let reported: Vec<u8> = q.pcrs.iter().map(|p| p.index).collect();
    if quoted != reported {
        return fail("reported PCR indices differ from the quoted selection");
    }
    let mut h = Sha256::new();
    for p in &q.pcrs {
        let v = hex::decode(&p.value).map_err(|_| format!("PCR {} value is not hex", p.index))?;
        if v.len() != 32 {
            return Err(format!("PCR {} is not a SHA-256 value", p.index));
        }
        h.update(&v);
    }
    if h.finalize().as_slice() != pcr_digest.as_slice() {
        return fail("PCR values do not match the quoted PCR digest");
    }

    // 4. The AK signed it.
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    let mut point = vec![0x04];
    point.extend_from_slice(&pad32(&ak.x).map_err(|e| e.to_string())?);
    point.extend_from_slice(&pad32(&ak.y).map_err(|e| e.to_string())?);
    let vk = VerifyingKey::from_sec1_bytes(&point).map_err(|_| "AK point is not on P-256")?;
    let r_bytes = pad32(&hex::decode(&q.signature_r).map_err(|_| "signatureR is not hex")?)
        .map_err(|e| e.to_string())?;
    let s_bytes = pad32(&hex::decode(&q.signature_s).map_err(|_| "signatureS is not hex")?)
        .map_err(|e| e.to_string())?;
    let sig = Signature::from_scalars(r_bytes, s_bytes).map_err(|_| "invalid ECDSA scalars")?;
    let sig = sig.normalize_s().unwrap_or(sig);
    vk.verify(&attest, &sig)
        .map_err(|_| "ECDSA signature does not verify under the AK".to_string())?;

    Ok(QuoteVerdict {
        ak_fingerprint: hex::encode(sha256(&ak_bytes)),
        pcr_indices: quoted,
        clock,
        reset_count: reset,
        restart_count: restart,
        firmware_version: fw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    /// Build a quote exactly as a TPM would, but signed by a software key, so
    /// the verifier can be exercised without hardware.
    fn fake_quote(nonce: &[u8], tamper: impl Fn(&mut TpmQuote)) -> TpmQuote {
        let sk = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
        let pt = sk.verifying_key().to_encoded_point(false);
        let mut pubarea = Buf::default();
        pubarea
            .u16(TPM_ALG_ECC)
            .u16(TPM_ALG_SHA256)
            .u32(AK_REQUIRED_ATTRS | ATTR_USER_WITH_AUTH | ATTR_NO_DA)
            .tpm2b(&[])
            .u16(TPM_ALG_NULL)
            .u16(TPM_ALG_ECDSA)
            .u16(TPM_ALG_SHA256)
            .u16(TPM_ECC_NIST_P256)
            .u16(TPM_ALG_NULL)
            .tpm2b(pt.x().unwrap())
            .tpm2b(pt.y().unwrap());
        let pcrs: Vec<PcrValue> = (0u8..8)
            .map(|i| PcrValue {
                index: i,
                value: hex::encode(sha256(&[i])),
            })
            .collect();
        let mut dig = Sha256::new();
        for p in &pcrs {
            dig.update(hex::decode(&p.value).unwrap());
        }
        let name = qualified_name(0x4000_000B, &pubarea.0);
        let mut att = Buf::default();
        att.u32(TPM_GENERATED_VALUE)
            .u16(TPM_ST_ATTEST_QUOTE)
            .tpm2b(&name)
            .tpm2b(nonce)
            .bytes(&[0u8; 17])
            .bytes(&[0u8; 8])
            .bytes(&pcr_selection(&DEFAULT_PCRS))
            .tpm2b(&dig.finalize());
        let sig: Signature = sk.sign(&att.0);
        let (r, s) = sig.split_bytes();
        let mut q = TpmQuote {
            ak_public: hex::encode(&pubarea.0),
            attest: hex::encode(&att.0),
            signature_r: hex::encode(r),
            signature_s: hex::encode(s),
            pcr_bank: "sha256".into(),
            pcrs,
            hierarchy: "endorsement".into(),
            device: "test".into(),
            manufacturer: None,
        };
        tamper(&mut q);
        q
    }

    #[test]
    fn genuine_quote_verifies() {
        let nonce = sha256(b"payload");
        let q = fake_quote(&nonce, |_| {});
        let v = verify_quote(&q, &nonce).expect("verifies");
        assert_eq!(v.pcr_indices, DEFAULT_PCRS.to_vec());
        assert_eq!(v.ak_fingerprint.len(), 64);
    }

    #[test]
    fn wrong_nonce_is_rejected() {
        let q = fake_quote(&sha256(b"payload"), |_| {});
        let err = verify_quote(&q, &sha256(b"other")).unwrap_err();
        assert!(err.contains("nonce"), "{err}");
    }

    #[test]
    fn tampered_pcr_value_is_rejected() {
        let nonce = sha256(b"payload");
        let q = fake_quote(&nonce, |q| q.pcrs[7].value = hex::encode(sha256(b"evil")));
        assert!(verify_quote(&q, &nonce).unwrap_err().contains("PCR"));
    }

    #[test]
    fn tampered_signature_is_rejected() {
        let nonce = sha256(b"payload");
        let q = fake_quote(&nonce, |q| {
            let mut s = hex::decode(&q.signature_s).unwrap();
            s[31] ^= 1;
            q.signature_s = hex::encode(s);
        });
        assert!(verify_quote(&q, &nonce).unwrap_err().contains("signature"));
    }

    #[test]
    fn unrestricted_key_is_rejected() {
        let nonce = sha256(b"payload");
        let q = fake_quote(&nonce, |q| {
            // Clear the `restricted` attribute bit in the AK public area.
            let mut b = hex::decode(&q.ak_public).unwrap();
            b[5] &= !((ATTR_RESTRICTED >> 16) as u8);
            q.ak_public = hex::encode(b);
        });
        assert!(verify_quote(&q, &nonce).is_err());
    }

    #[test]
    fn template_parses_as_ak() {
        let t = ak_template();
        // The empty unique point makes it a template, not a usable public area.
        assert!(parse_ak_public(&t).is_err());
        assert_eq!(&t[..2], &TPM_ALG_ECC.to_be_bytes());
    }
}
