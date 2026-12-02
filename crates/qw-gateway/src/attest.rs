//! Pluggable attestation providers.
//!
//! The CBOM attestation quote binds the inventory digest + platform
//! measurements to a signing key. *Where that key lives, and how a verifier can
//! trust it*, is the whole game:
//!
//! * [`SoftwareAttestor`] — the gateway identity self-signs the quote. Simple,
//!   but anyone who compromises the gateway can forge a quote: there is no root
//!   of trust beyond the gateway process itself.
//! * [`HardwareAttestor`] — the quote is signed by an **Attestation Key (AK)**
//!   whose legitimacy is proven by a certificate chain up to a trusted root
//!   (the post-quantum analogue of a TPM AK / EK / vendor-CA chain). A verifier
//!   checks the chain, so a forged quote requires forging the root — not just
//!   popping the gateway.
//!
//! * [`Tpm2Attestor`] — a **real** TPM 2.0: the ML-DSA-65 quote is bound, as
//!   the TPM nonce, to a `TPM2_Quote` of PCRs 0-7 signed by a restricted,
//!   TPM-resident attestation key (see `qw_tpm`). `qw tpm-enroll` certifies
//!   that AK: the TPM's endorsement-key certificate is checked against the TPM
//!   vendor's CA, and credential activation proves the AK is in that TPM.
//!
//! The synthetic provider builds an AK chain with an in-process platform CA
//! (a faithful *model* of the flow, honestly labelled `synthetic-tpm-*`).
//! AWS Nitro Enclaves and AMD SEV-SNP providers live in `crate::attest_tee`;
//! Intel TDX is not implemented (falls back to software).

use std::sync::Arc;

use qw_cbom::{AttestationCert, Measurement};
use qw_crypto::{sha3_256_hex, GatewayIdentity, SigningKeyPair};

/// A source of attestation quotes plus the trust material a verifier needs.
pub trait Attestor: Send + Sync {
    /// Root-of-trust discriminator, e.g. `software-ml-dsa-65`.
    fn kind(&self) -> &str;
    /// Signature algorithm of the quote.
    fn algorithm(&self) -> &str {
        "ML-DSA-65"
    }
    /// Public key that verifies the quote signature.
    fn signer_public_key(&self) -> Vec<u8>;
    /// Fingerprint of the signing key.
    fn signer_fingerprint(&self) -> String;
    /// Sign the quote payload with the attestation key.
    fn sign(&self, quote: &[u8]) -> Vec<u8>;
    /// Extra platform measurements (PCRs, enclave measurements, AK fingerprint).
    fn platform_measurements(&self) -> Vec<Measurement>;
    /// Certificate chain proving the signing key's legitimacy (empty = self-attested).
    fn cert_chain(&self) -> Vec<AttestationCert>;
    /// Human-readable provenance note.
    fn note(&self) -> String;
    /// A hardware quote bound to `nonce` (= SHA-256 of the signed quote
    /// payload). Only the `tpm2` provider produces one.
    fn hardware_quote(&self, _nonce: &[u8]) -> Option<qw_tpm::TpmQuote> {
        None
    }
    /// Confidential-computing evidence bound to `nonce` (= SHA-256 of the
    /// signed quote payload). Only the `nitro` and `sev-snp` providers
    /// produce it; see `crate::attest_tee`.
    fn tee_evidence(&self, _nonce: &[u8; 32]) -> Option<qw_tee::TeeEvidence> {
        None
    }
    /// The TPM's AK, endorsement keys and EK certificates, so a verifier can
    /// certify the AK (`qw tpm-enroll`). Only the `tpm2` provider has them.
    fn tpm_endorsement(&self) -> Option<Result<qw_tpm::EkInfo, String>> {
        None
    }
    /// Answer a verifier's credential-activation challenge with the TPM.
    fn tpm_activate(
        &self,
        _challenge: &qw_tpm::ActivationChallenge,
    ) -> Option<Result<Vec<u8>, String>> {
        None
    }
    /// A TPM quote of PCRs 0-7 over a verifier-chosen nonce (the PCR baseline
    /// `qw tpm-enroll` records). Only the `tpm2` provider has one.
    fn tpm_quote(&self, _nonce: &[u8]) -> Option<Result<qw_tpm::TpmQuote, String>> {
        None
    }
}

/// Real TPM 2.0 provider. The CBOM quote is still signed post-quantum with the
/// gateway's ML-DSA-65 identity; in addition, the machine's TPM signs a
/// `TPM2_Quote` over PCRs 0-7 with `qualifyingData = SHA-256(quote payload)`,
/// using a restricted ECDSA P-256 attestation key derived in the endorsement
/// hierarchy (stable across reboots). A verifier checks both signatures, the
/// binding between them, and the PCR digest - offline.
pub struct Tpm2Attestor {
    identity: Arc<GatewayIdentity>,
    device: String,
    /// Serialise TPM access: one quote at a time.
    lock: std::sync::Mutex<()>,
    ak_fingerprint: String,
    manufacturer: Option<String>,
    hierarchy: String,
}

impl Tpm2Attestor {
    /// Open the TPM and prove it can produce a verifiable quote before
    /// committing to it as the root of trust.
    pub fn probe(device: &str, identity: Arc<GatewayIdentity>) -> Result<Self, String> {
        let nonce = qw_tpm::sha256(b"quantawatch tpm2 provider self-test");
        let q = qw_tpm::produce_quote(device, &nonce).map_err(|e| e.to_string())?;
        let v = qw_tpm::verify_quote(&q, &nonce)?;
        Ok(Self {
            identity,
            device: device.to_string(),
            lock: std::sync::Mutex::new(()),
            ak_fingerprint: v.ak_fingerprint,
            manufacturer: q.manufacturer,
            hierarchy: q.hierarchy,
        })
    }
}

impl Attestor for Tpm2Attestor {
    fn kind(&self) -> &str {
        "tpm2-ml-dsa-65"
    }
    fn algorithm(&self) -> &str {
        "ML-DSA-65 + TPM2 quote (ECDSA P-256)"
    }
    fn signer_public_key(&self) -> Vec<u8> {
        self.identity.public_key_bytes()
    }
    fn signer_fingerprint(&self) -> String {
        self.identity.fingerprint.clone()
    }
    fn sign(&self, quote: &[u8]) -> Vec<u8> {
        self.identity.sign(quote).unwrap_or_default()
    }
    fn platform_measurements(&self) -> Vec<Measurement> {
        let mut m = vec![Measurement {
            name: "tpm-ak-fingerprint".into(),
            value: self.ak_fingerprint.clone(),
        }];
        if let Some(v) = &self.manufacturer {
            m.push(Measurement {
                name: "tpm-manufacturer".into(),
                value: v.clone(),
            });
        }
        m
    }
    fn cert_chain(&self) -> Vec<AttestationCert> {
        Vec::new()
    }
    fn note(&self) -> String {
        format!(
            "Hardware-rooted: the ML-DSA-65 quote is bound (as the TPM nonce) to a genuine TPM 2.0 \
             quote of PCRs 0-7 signed by a restricted, TPM-resident ECDSA P-256 attestation key \
             ({} hierarchy). The AK is not yet certified against the TPM endorsement-key \
             certificate, so pin its fingerprint on first use.",
            self.hierarchy
        )
    }
    fn tpm_endorsement(&self) -> Option<Result<qw_tpm::EkInfo, String>> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Some(qw_tpm::read_endorsement(&self.device).map_err(|e| e.to_string()))
    }
    fn tpm_activate(
        &self,
        challenge: &qw_tpm::ActivationChallenge,
    ) -> Option<Result<Vec<u8>, String>> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Some(qw_tpm::activate_credential(&self.device, challenge).map_err(|e| e.to_string()))
    }
    fn tpm_quote(&self, nonce: &[u8]) -> Option<Result<qw_tpm::TpmQuote, String>> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        Some(qw_tpm::produce_quote(&self.device, nonce).map_err(|e| e.to_string()))
    }
    fn hardware_quote(&self, nonce: &[u8]) -> Option<qw_tpm::TpmQuote> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        match qw_tpm::produce_quote(&self.device, nonce) {
            Ok(q) => Some(q),
            Err(e) => {
                tracing::error!(error = %e, "TPM quote failed; attestation will carry no hardware quote");
                None
            }
        }
    }
}

/// Software provider: the gateway identity self-signs the quote.
pub struct SoftwareAttestor {
    identity: Arc<GatewayIdentity>,
}

impl SoftwareAttestor {
    pub fn new(identity: Arc<GatewayIdentity>) -> Self {
        Self { identity }
    }
}

impl Attestor for SoftwareAttestor {
    fn kind(&self) -> &str {
        "software-ml-dsa-65"
    }
    fn signer_public_key(&self) -> Vec<u8> {
        self.identity.public_key_bytes()
    }
    fn signer_fingerprint(&self) -> String {
        self.identity.fingerprint.clone()
    }
    fn sign(&self, quote: &[u8]) -> Vec<u8> {
        self.identity.sign(quote).unwrap_or_default()
    }
    fn platform_measurements(&self) -> Vec<Measurement> {
        Vec::new()
    }
    fn cert_chain(&self) -> Vec<AttestationCert> {
        Vec::new()
    }
    fn note(&self) -> String {
        "Software-emulated attestation over the live CBOM; no hardware root of trust.".into()
    }
}

/// Issue a certificate: `issuer` certifies `subject` in the given role.
fn issue_cert(role: &str, subject: &SigningKeyPair, issuer: &SigningKeyPair) -> AttestationCert {
    let subject_pk = subject.verifying_key_bytes();
    let issuer_pk = issuer.verifying_key_bytes();
    let mut cert = AttestationCert {
        role: role.into(),
        subject_fingerprint: sha3_256_hex(&subject_pk),
        subject_public_key: hex::encode(&subject_pk),
        issuer_fingerprint: sha3_256_hex(&issuer_pk),
        signature: String::new(),
    };
    cert.signature = hex::encode(issuer.sign(&cert.signed_content()).unwrap_or_default());
    cert
}

/// Hardware-rooted provider. The quote is signed by an AK certified up to a
/// self-signed platform root. This builds the chain with an in-process CA — a
/// PQC model of a real TPM/Nitro quote flow (honestly labelled).
pub struct HardwareAttestor {
    ak: SigningKeyPair,
    chain: Vec<AttestationCert>,
    pcrs: Vec<Measurement>,
}

impl HardwareAttestor {
    /// Build a synthetic hardware-rooted attestor: a fresh AK certified by an
    /// in-process platform root CA.
    pub fn synthetic() -> Self {
        let root = SigningKeyPair::generate().expect("root keygen");
        let ak = SigningKeyPair::generate().expect("ak keygen");
        let ak_cert = issue_cert("ak", &ak, &root);
        let root_cert = issue_cert("root", &root, &root); // self-signed anchor
        let pcrs = vec![
            Measurement {
                name: "pcr0-firmware".into(),
                value: sha3_256_hex(b"synthetic-firmware-measurement"),
            },
            Measurement {
                name: "pcr7-secureboot".into(),
                value: sha3_256_hex(b"synthetic-secureboot-policy"),
            },
            Measurement {
                name: "ak-fingerprint".into(),
                value: sha3_256_hex(&ak.verifying_key_bytes()),
            },
        ];
        Self {
            ak,
            chain: vec![ak_cert, root_cert],
            pcrs,
        }
    }
}

impl Attestor for HardwareAttestor {
    fn kind(&self) -> &str {
        "synthetic-tpm-ml-dsa-65"
    }
    fn signer_public_key(&self) -> Vec<u8> {
        self.ak.verifying_key_bytes()
    }
    fn signer_fingerprint(&self) -> String {
        sha3_256_hex(&self.ak.verifying_key_bytes())
    }
    fn sign(&self, quote: &[u8]) -> Vec<u8> {
        self.ak.sign(quote).unwrap_or_default()
    }
    fn platform_measurements(&self) -> Vec<Measurement> {
        self.pcrs.clone()
    }
    fn cert_chain(&self) -> Vec<AttestationCert> {
        self.chain.clone()
    }
    fn note(&self) -> String {
        "Synthetic hardware-rooted attestation: AK certified by an in-process platform CA (PQC \
         model of a TPM 2.0 / AWS Nitro quote). Replace the synthetic root with a real hardware \
         quote to close the trust chain to silicon."
            .into()
    }
}

/// Select an attestor from the configured provider name. Unknown or
/// not-yet-wired hardware backends fall back to software with a warning.
pub fn build_attestor(
    provider: &str,
    identity: Arc<GatewayIdentity>,
    tpm_device: &str,
) -> Arc<dyn Attestor> {
    match provider {
        "synthetic-tpm" => Arc::new(HardwareAttestor::synthetic()),
        "tpm2" => match Tpm2Attestor::probe(tpm_device, identity.clone()) {
            Ok(a) => {
                tracing::info!(
                    device = %a.device,
                    ak = %&a.ak_fingerprint[..16],
                    "TPM 2.0 attestation enabled"
                );
                Arc::new(a)
            }
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "TPM 2.0 attestation unavailable; falling back to software attestation"
                );
                Arc::new(SoftwareAttestor::new(identity))
            }
        },
        // AWS Nitro Enclaves / AMD SEV-SNP (Linux; software fallback).
        // `crate::attest_tee::build_attestor_for` also passes the VCEK path.
        "nitro" | "sev-snp" => crate::attest_tee::build(provider, identity, ""),
        "tdx" => {
            tracing::warn!(
                provider,
                "Intel TDX attestation (DCAP quote verification) is not implemented; falling \
                 back to software attestation"
            );
            Arc::new(SoftwareAttestor::new(identity))
        }
        _ => Arc::new(SoftwareAttestor::new(identity)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn software_attestor_has_no_chain_and_signs_verifiably() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let a = SoftwareAttestor::new(id);
        assert_eq!(a.kind(), "software-ml-dsa-65");
        assert!(a.cert_chain().is_empty());
        let sig = a.sign(b"quote");
        assert!(qw_crypto::verify(&a.signer_public_key(), b"quote", &sig).unwrap());
    }

    #[test]
    fn hardware_attestor_chain_verifies_and_anchors_the_ak() {
        let a = HardwareAttestor::synthetic();
        let ak_hex = hex::encode(a.signer_public_key());
        let chain = a.cert_chain();
        assert_eq!(chain.len(), 2);
        // The published chain must verify and certify the quote-signing key.
        let root_fp = qw_cbom::verify_cert_chain(&chain, &ak_hex).expect("chain verifies");
        assert_eq!(root_fp, chain[1].subject_fingerprint);
        // And the AK actually signs quotes.
        let sig = a.sign(b"quote");
        assert!(qw_crypto::verify(&a.signer_public_key(), b"quote", &sig).unwrap());
    }

    #[test]
    fn build_attestor_falls_back_to_software_for_unwired_hardware() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        assert_eq!(
            build_attestor("nitro", id.clone(), "").kind(),
            "software-ml-dsa-65"
        );
        // No TPM at this (bogus) device: falls back rather than failing startup.
        assert_eq!(
            build_attestor("tpm2", id.clone(), "swtpm:127.0.0.1:1").kind(),
            "software-ml-dsa-65"
        );
        assert_eq!(
            build_attestor("synthetic-tpm", id, "").kind(),
            "synthetic-tpm-ml-dsa-65"
        );
    }
}
