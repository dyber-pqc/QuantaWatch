//! Confidential-computing attestation providers: AWS Nitro Enclaves
//! (`nitro`), AMD SEV-SNP (`sev-snp`) and Intel TDX (`tdx`).
//!
//! The CBOM quote is still signed post-quantum with the gateway's ML-DSA-65
//! identity. In addition, every quote is bound to fresh hardware evidence whose
//! caller-controlled field carries `SHA-256(quote payload)`:
//!
//! * **Nitro**: an NSM attestation document (`/dev/nsm`) with `nonce` and
//!   `user_data` = the digest, signed ES384 by a certificate chaining to the
//!   AWS Nitro Enclaves Root G1;
//! * **SEV-SNP**: an `ATTESTATION_REPORT` (`/dev/sev-guest`, `SNP_GET_REPORT`)
//!   with `REPORT_DATA` = digest || 0^32, signed by the chip's VCEK. If
//!   `attestation.sev_vcek` names the VCEK certificate it ships with every
//!   report, so verification needs no network.
//! * **TDX**: a DCAP quote (configfs-tsm, `/sys/kernel/config/tsm/report`)
//!   with `REPORT_DATA` = digest || 0^32, signed by the Quoting Enclave's
//!   attestation key, which a PCK certificate chaining to the Intel SGX Root
//!   CA certifies. The quote embeds that chain, so verification needs no
//!   network; Intel's TCB collateral is not evaluated.
//!
//! The signed measurements declare the platform (`tee-platform`) and its
//! identity (`nitro-pcr0/1/2/8`, `sev-snp-measurement`, `tdx-mrtd` and
//! `tdx-rtmr0/1/2`), so the evidence
//! cannot be stripped or swapped for another enclave's without breaking the
//! ML-DSA-65 signature. `qw verify-attestation` checks all of it offline with
//! `qw_tee`.
//!
//! **Untested on real hardware**: no Nitro Enclave, SEV-SNP guest or TDX
//! guest was available. The device access is behind the [`NitroDevice`] /
//! [`SnpDevice`] / [`TdxDevice`] seams; the tests drive the providers with
//! self-signed stand-in PKIs.

use std::sync::{Arc, Mutex};

use qw_cbom::{AttestationCert, Measurement};
use qw_crypto::GatewayIdentity;
use qw_tee::{nitro, sev, tdx, TeeEvidence};

use crate::attest::{Attestor, SoftwareAttestor};

/// Source of Nitro attestation documents.
pub trait NitroDevice: Send + Sync {
    /// COSE_Sign1 document with `nonce` = `user_data` = `nonce`.
    fn attest(&self, nonce: &[u8; 32]) -> Result<Vec<u8>, String>;
}

/// Source of SEV-SNP attestation reports.
pub trait SnpDevice: Send + Sync {
    fn report(&self, report_data: &[u8; 64], vmpl: u32) -> Result<Vec<u8>, String>;
}

/// Source of TDX quotes.
pub trait TdxDevice: Send + Sync {
    fn quote(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, String>;
}

/// The enclave's `/dev/nsm`.
pub struct Nsm;
impl NitroDevice for Nsm {
    fn attest(&self, nonce: &[u8; 32]) -> Result<Vec<u8>, String> {
        qw_tee::collect::nitro_attestation_document(nonce, nonce)
    }
}

/// The guest's `/dev/sev-guest`.
pub struct SevGuest;
impl SnpDevice for SevGuest {
    fn report(&self, report_data: &[u8; 64], vmpl: u32) -> Result<Vec<u8>, String> {
        qw_tee::collect::sev_snp_report(report_data, vmpl)
    }
}

/// The guest's configfs-tsm report interface (provider `tdx_guest`).
pub struct TdxGuest;
impl TdxDevice for TdxGuest {
    fn quote(&self, report_data: &[u8; 64]) -> Result<Vec<u8>, String> {
        qw_tee::collect::tdx_quote(report_data)
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn measurement(name: &str, value: impl Into<String>) -> Measurement {
    Measurement {
        name: name.into(),
        value: value.into(),
    }
}

/// The Nitro PCRs folded into the signed measurements: enclave image, kernel +
/// bootstrap, application, and the image signing certificate.
const NITRO_SIGNED_PCRS: [u32; 4] = [0, 1, 2, 8];

/// AWS Nitro Enclaves provider.
pub struct NitroAttestor {
    identity: Arc<GatewayIdentity>,
    device: Box<dyn NitroDevice>,
    lock: Mutex<()>,
    module_id: String,
    pcrs: Vec<(u32, String)>,
    debug: bool,
}

impl NitroAttestor {
    /// Request a self-test document and verify it (against `trust`) before
    /// committing to the enclave as the root of trust.
    pub fn probe(
        device: Box<dyn NitroDevice>,
        identity: Arc<GatewayIdentity>,
        trust: &nitro::NitroTrust,
    ) -> Result<Self, String> {
        let nonce = qw_tpm::sha256(b"quantawatch nitro provider self-test");
        let doc = device.attest(&nonce)?;
        let v = nitro::verify_document(&doc, &nonce, trust, None)?;
        let pcrs = NITRO_SIGNED_PCRS
            .iter()
            .filter_map(|i| v.pcr(*i).map(|p| (*i, p.to_string())))
            .collect::<Vec<_>>();
        if !pcrs.iter().any(|(i, _)| *i == 0) {
            return Err("attestation document has no PCR0".into());
        }
        Ok(Self {
            identity,
            device,
            lock: Mutex::new(()),
            module_id: v.module_id,
            pcrs,
            debug: !v.warnings.is_empty(),
        })
    }
}

impl Attestor for NitroAttestor {
    fn kind(&self) -> &str {
        "aws-nitro-ml-dsa-65"
    }
    fn algorithm(&self) -> &str {
        "ML-DSA-65 + AWS Nitro Enclaves attestation document (ES384)"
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
        let mut m = vec![measurement(
            qw_tee::MEASUREMENT_PLATFORM,
            qw_tee::PLATFORM_NITRO,
        )];
        for (i, v) in &self.pcrs {
            m.push(measurement(
                &format!("{}{i}", qw_tee::MEASUREMENT_NITRO_PCR_PREFIX),
                v.clone(),
            ));
        }
        m
    }
    fn cert_chain(&self) -> Vec<AttestationCert> {
        Vec::new()
    }
    fn note(&self) -> String {
        format!(
            "Hardware-rooted: the ML-DSA-65 quote is bound (as the nonce) to an AWS Nitro \
             Enclaves attestation document from enclave module {}, signed ES384 by a \
             certificate chaining to the AWS Nitro Enclaves Root G1. Pin the enclave PCRs.{}",
            self.module_id,
            if self.debug {
                " WARNING: debug-mode enclave (PCRs are zero); the attestation proves nothing."
            } else {
                ""
            }
        )
    }
    fn tee_evidence(&self, nonce: &[u8; 32]) -> Option<TeeEvidence> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        match self.device.attest(nonce) {
            Ok(doc) => Some(TeeEvidence {
                platform: qw_tee::PLATFORM_NITRO.into(),
                evidence: hex::encode(doc),
                certs: Vec::new(),
            }),
            Err(e) => {
                tracing::error!(error = %e, "Nitro attestation failed; the CBOM will carry no evidence");
                None
            }
        }
    }
}

/// AMD SEV-SNP provider.
pub struct SevSnpAttestor {
    identity: Arc<GatewayIdentity>,
    device: Box<dyn SnpDevice>,
    lock: Mutex<()>,
    vmpl: u32,
    vcek: Option<Vec<u8>>,
    measurement: String,
    product: Option<String>,
}

impl SevSnpAttestor {
    /// Get a self-test report (trying VMPL 0..3, since a guest under an SVSM
    /// cannot request a more privileged level) and, when a VCEK is
    /// configured, verify the report against it and the pinned AMD roots.
    pub fn probe(
        device: Box<dyn SnpDevice>,
        identity: Arc<GatewayIdentity>,
        vcek: Option<Vec<u8>>,
        trust: &sev::SevTrust,
    ) -> Result<Self, String> {
        let digest = qw_tpm::sha256(b"quantawatch sev-snp provider self-test");
        let mut rd = [0u8; 64];
        rd[..32].copy_from_slice(&digest);
        let mut last_err = String::new();
        let (vmpl, report) = (0..=3)
            .find_map(|vmpl| match device.report(&rd, vmpl) {
                Ok(r) => Some((vmpl, r)),
                Err(e) => {
                    last_err = e;
                    None
                }
            })
            .ok_or(last_err)?;
        let parsed = sev::parse_report(&report)?;
        let product = match &vcek {
            Some(v) => {
                let verdict =
                    sev::verify_report(&report, v, &digest, trust, now()).map_err(|e| {
                        format!("configured VCEK does not verify this guest's report: {e}")
                    })?;
                Some(verdict.product_root)
            }
            None => {
                tracing::warn!(
                    milan = %sev::kds_vcek_url("Milan", &parsed),
                    genoa = %sev::kds_vcek_url("Genoa", &parsed),
                    "attestation.sev_vcek is not set: verifiers will need this chip's VCEK \
                     (qw verify-attestation --sev-vcek). Fetch it from AMD KDS and configure it."
                );
                None
            }
        };
        Ok(Self {
            identity,
            device,
            lock: Mutex::new(()),
            vmpl,
            vcek,
            measurement: hex::encode(parsed.measurement),
            product,
        })
    }
}

impl Attestor for SevSnpAttestor {
    fn kind(&self) -> &str {
        "amd-sev-snp-ml-dsa-65"
    }
    fn algorithm(&self) -> &str {
        "ML-DSA-65 + AMD SEV-SNP attestation report (ECDSA P-384)"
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
        vec![
            measurement(qw_tee::MEASUREMENT_PLATFORM, qw_tee::PLATFORM_SEV_SNP),
            measurement(qw_tee::MEASUREMENT_SEV_SNP, self.measurement.clone()),
        ]
    }
    fn cert_chain(&self) -> Vec<AttestationCert> {
        Vec::new()
    }
    fn note(&self) -> String {
        format!(
            "Hardware-rooted: the ML-DSA-65 quote is bound (as REPORT_DATA) to an AMD SEV-SNP \
             attestation report (VMPL{}) signed by the chip's VCEK{}. Pin the launch \
             measurement.",
            self.vmpl,
            match (&self.vcek, &self.product) {
                (Some(_), Some(p)) => format!(", certified by AMD ({p}); the VCEK is included"),
                _ => "; the VCEK is not included, so verifiers must fetch it from AMD KDS".into(),
            }
        )
    }
    fn tee_evidence(&self, nonce: &[u8; 32]) -> Option<TeeEvidence> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut rd = [0u8; 64];
        rd[..32].copy_from_slice(nonce);
        match self.device.report(&rd, self.vmpl) {
            Ok(r) => Some(TeeEvidence {
                platform: qw_tee::PLATFORM_SEV_SNP.into(),
                evidence: hex::encode(r),
                certs: self.vcek.iter().map(hex::encode).collect(),
            }),
            Err(e) => {
                tracing::error!(error = %e, "SEV-SNP report failed; the CBOM will carry no evidence");
                None
            }
        }
    }
}

/// The TDX RTMRs folded into the signed measurements: firmware configuration,
/// boot loader / kernel, and kernel command line / initrd. RTMR3 is left out:
/// it is meant to be extended at runtime.
const TDX_SIGNED_RTMRS: [u32; 3] = [0, 1, 2];

/// Intel TDX provider.
pub struct TdxAttestor {
    identity: Arc<GatewayIdentity>,
    device: Box<dyn TdxDevice>,
    lock: Mutex<()>,
    mr_td: String,
    rtmrs: Vec<(u32, String)>,
    chain: Vec<String>,
    fmspc: Option<String>,
    debug: bool,
}

impl TdxAttestor {
    /// Get a self-test quote and verify it (against `trust`, at the current
    /// time) before committing to the TD as the root of trust.
    pub fn probe(
        device: Box<dyn TdxDevice>,
        identity: Arc<GatewayIdentity>,
        trust: &tdx::TdxTrust,
        at: i64,
    ) -> Result<Self, String> {
        let digest = qw_tpm::sha256(b"quantawatch tdx provider self-test");
        let mut rd = [0u8; 64];
        rd[..32].copy_from_slice(&digest);
        let quote = device.quote(&rd)?;
        let v = tdx::verify_quote(&quote, &digest, trust, at)
            .map_err(|e| format!("this TD's quote does not verify: {e}"))?;
        let rtmrs = TDX_SIGNED_RTMRS
            .iter()
            .filter_map(|i| v.rtmr(*i).map(|r| (*i, r.to_string())))
            .collect();
        Ok(Self {
            identity,
            device,
            lock: Mutex::new(()),
            mr_td: v.mr_td.clone(),
            rtmrs,
            chain: v.chain.clone(),
            fmspc: v.fmspc.clone(),
            debug: v.attributes.debug,
        })
    }
}

impl Attestor for TdxAttestor {
    fn kind(&self) -> &str {
        "intel-tdx-ml-dsa-65"
    }
    fn algorithm(&self) -> &str {
        "ML-DSA-65 + Intel TDX DCAP quote (ECDSA P-256)"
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
        let mut m = vec![
            measurement(qw_tee::MEASUREMENT_PLATFORM, qw_tee::PLATFORM_TDX),
            measurement(qw_tee::MEASUREMENT_TDX_MRTD, self.mr_td.clone()),
        ];
        for (i, v) in &self.rtmrs {
            m.push(measurement(
                &format!("{}{i}", qw_tee::MEASUREMENT_TDX_RTMR_PREFIX),
                v.clone(),
            ));
        }
        m
    }
    fn cert_chain(&self) -> Vec<AttestationCert> {
        Vec::new()
    }
    fn note(&self) -> String {
        format!(
            "Hardware-rooted: the ML-DSA-65 quote is bound (as REPORT_DATA) to an Intel TDX \
             quote signed by the Quoting Enclave's attestation key, certified by a PCK \
             certificate chaining to the Intel SGX Root CA ({}). Pin MRTD and the RTMRs. \
             The platform's TCB status (Intel PCS TCB Info{}, QE Identity TCB levels, CRLs) \
             is not evaluated.{}",
            self.chain.join(" -> "),
            self.fmspc
                .as_deref()
                .map(|f| format!(" for FMSPC {f}"))
                .unwrap_or_default(),
            if self.debug {
                " WARNING: debug TD; the host can read and modify its memory, so the \
                 attestation proves nothing."
            } else {
                ""
            }
        )
    }
    fn tee_evidence(&self, nonce: &[u8; 32]) -> Option<TeeEvidence> {
        let _g = self.lock.lock().unwrap_or_else(|p| p.into_inner());
        let mut rd = [0u8; 64];
        rd[..32].copy_from_slice(nonce);
        match self.device.quote(&rd) {
            Ok(q) => Some(TeeEvidence {
                platform: qw_tee::PLATFORM_TDX.into(),
                evidence: hex::encode(q),
                certs: Vec::new(),
            }),
            Err(e) => {
                tracing::error!(error = %e, "TDX quote failed; the CBOM will carry no evidence");
                None
            }
        }
    }
}

/// Build the `nitro` / `sev-snp` / `tdx` provider (pinned vendor roots, real
/// devices), falling back to software attestation when the hardware is
/// unavailable. `sev_vcek` is a path to the VCEK certificate ("" = none).
pub fn build(provider: &str, identity: Arc<GatewayIdentity>, sev_vcek: &str) -> Arc<dyn Attestor> {
    let result: Result<Arc<dyn Attestor>, String> = match provider {
        "nitro" => NitroAttestor::probe(Box::new(Nsm), identity.clone(), &nitro::NitroTrust::aws())
            .map(|a| {
                tracing::info!(module = %a.module_id, "AWS Nitro Enclaves attestation enabled");
                Arc::new(a) as Arc<dyn Attestor>
            }),
        "sev-snp" => {
            let vcek = match sev_vcek {
                "" => Ok(None),
                path => std::fs::read(path)
                    .map_err(|e| format!("attestation.sev_vcek {path}: {e}"))
                    .and_then(|b| sev::certs_from_pem_or_der(&b))
                    .map(|mut c| Some(c.remove(0))),
            };
            vcek.and_then(|vcek| {
                SevSnpAttestor::probe(
                    Box::new(SevGuest),
                    identity.clone(),
                    vcek,
                    &sev::SevTrust::amd(),
                )
            })
            .map(|a| {
                tracing::info!(vmpl = a.vmpl, "AMD SEV-SNP attestation enabled");
                Arc::new(a) as Arc<dyn Attestor>
            })
        }
        "tdx" => TdxAttestor::probe(
            Box::new(TdxGuest),
            identity.clone(),
            &tdx::TdxTrust::intel(),
            now(),
        )
        .map(|a| {
            tracing::info!(
                fmspc = a.fmspc.as_deref().unwrap_or("?"),
                "Intel TDX attestation enabled (TCB status not evaluated)"
            );
            Arc::new(a) as Arc<dyn Attestor>
        }),
        other => Err(format!("not a TEE provider: {other}")),
    };
    result.unwrap_or_else(|e| {
        tracing::warn!(
            provider,
            error = %e,
            "TEE attestation unavailable; falling back to software attestation"
        );
        Arc::new(SoftwareAttestor::new(identity))
    })
}

/// Select the attestor from the full attestation config (adds the SEV-SNP
/// VCEK path to `crate::attest::build_attestor`).
pub fn build_attestor_for(
    cfg: &crate::config::AttestationConfig,
    identity: Arc<GatewayIdentity>,
) -> Arc<dyn Attestor> {
    match cfg.provider.as_str() {
        p @ ("nitro" | "sev-snp" | "tdx") => build(p, identity, &cfg.sev_vcek),
        p => crate::attest::build_attestor(p, identity, &cfg.tpm_device),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_tee::testpki::{self, AmdPki, DocSpec, IntelPki, NitroPki, QuoteSpec};

    struct FakeNsm(NitroPki);
    impl NitroDevice for FakeNsm {
        fn attest(&self, nonce: &[u8; 32]) -> Result<Vec<u8>, String> {
            Ok(testpki::nitro_document(
                &self.0,
                &DocSpec::new(&self.0, nonce),
            ))
        }
    }

    struct FakeSnp {
        pki: AmdPki,
        min_vmpl: u32,
    }
    impl SnpDevice for FakeSnp {
        fn report(&self, rd: &[u8; 64], vmpl: u32) -> Result<Vec<u8>, String> {
            if vmpl < self.min_vmpl {
                return Err("SNP_GET_REPORT: EINVAL".into());
            }
            let mut r = testpki::snp_report_body(rd);
            r[0x30..0x34].copy_from_slice(&vmpl.to_le_bytes());
            testpki::sign_report(&mut r, self.pki.vcek_key.ec_key());
            Ok(r)
        }
    }

    struct FakeTdx {
        pki: IntelPki,
        debug: bool,
    }
    impl TdxDevice for FakeTdx {
        fn quote(&self, rd: &[u8; 64]) -> Result<Vec<u8>, String> {
            let mut spec = QuoteSpec::new(*rd);
            if self.debug {
                spec.td_attributes |= qw_tee::tdx::TD_ATTR_DEBUG;
            }
            Ok(testpki::tdx_quote(&self.pki, &spec))
        }
    }

    fn tdx_test_trust(pki: &IntelPki) -> tdx::TdxTrust {
        tdx::TdxTrust {
            root_sha256: vec![testpki::sha256(&pki.root)],
            certs: vec![],
            qe_mrsigner: testpki::TEST_QE_MRSIGNER,
            qe_isv_prod_id: tdx::INTEL_TD_QE_ISV_PROD_ID,
        }
    }

    const TDX_NOW: i64 = 1_800_000_000;

    fn signed_pairs(a: &dyn Attestor) -> Vec<(String, String)> {
        a.platform_measurements()
            .into_iter()
            .map(|m| (m.name, m.value))
            .collect()
    }

    #[test]
    fn nitro_provider_binds_evidence_to_the_quote() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let pki = testpki::nitro_pki();
        let trust = nitro::NitroTrust {
            root_sha256: vec![testpki::sha256(&pki.root)],
        };
        let a = NitroAttestor::probe(Box::new(FakeNsm(pki)), id, &trust).unwrap();
        assert_eq!(a.kind(), "aws-nitro-ml-dsa-65");
        let digest = qw_tpm::sha256(b"some quote payload");
        let ev = a.tee_evidence(&digest).unwrap();
        let opts = qw_tee::VerifyOptions {
            nitro: trust,
            ..Default::default()
        };
        let v = qw_tee::verify_evidence(&ev, &digest, &opts);
        assert!(v.is_ok(), "{v:?}");
        let signed = signed_pairs(&a);
        assert_eq!(signed[0], ("tee-platform".into(), "aws-nitro".into()));
        assert_eq!(signed.len(), 5); // platform + PCR0/1/2/8
        qw_tee::check_signed_measurements(&signed, Some(&v)).unwrap();
        // Bound to the payload: another payload's digest does not verify.
        assert!(qw_tee::verify_evidence(&ev, &[0; 32], &opts).is_err());
    }

    #[test]
    fn nitro_probe_refuses_an_untrusted_root() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let pki = testpki::nitro_pki();
        let r = NitroAttestor::probe(Box::new(FakeNsm(pki)), id, &nitro::NitroTrust::aws());
        assert!(r.is_err());
    }

    #[test]
    fn sev_snp_provider_ships_the_vcek_and_binds_report_data() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let pki = testpki::amd_pki();
        let trust = sev::SevTrust {
            ark_sha256: vec![testpki::sha256(&pki.ark)],
            certs: vec![pki.ask.clone(), pki.ark.clone()],
        };
        let vcek = pki.vcek.clone();
        let dev = FakeSnp { pki, min_vmpl: 1 };
        let a = SevSnpAttestor::probe(Box::new(dev), id, Some(vcek), &trust).unwrap();
        assert_eq!(a.kind(), "amd-sev-snp-ml-dsa-65");
        assert_eq!(a.vmpl, 1); // VMPL0 refused, fell through to 1
        assert!(a.note().contains("ARK-Test"));
        let digest = qw_tpm::sha256(b"some quote payload");
        let ev = a.tee_evidence(&digest).unwrap();
        assert_eq!(ev.certs.len(), 1);
        let opts = qw_tee::VerifyOptions {
            sev: trust,
            ..Default::default()
        };
        let v = qw_tee::verify_evidence(&ev, &digest, &opts);
        assert!(v.is_ok(), "{v:?}");
        qw_tee::check_signed_measurements(&signed_pairs(&a), Some(&v)).unwrap();
    }

    #[test]
    fn sev_snp_probe_rejects_a_vcek_that_does_not_verify() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let pki = testpki::amd_pki();
        let other = testpki::amd_pki();
        let dev = FakeSnp { pki, min_vmpl: 0 };
        // Configured VCEK is for a different key; and the AMD pins reject the
        // test chain in any case.
        let r = SevSnpAttestor::probe(Box::new(dev), id, Some(other.vcek), &sev::SevTrust::amd());
        assert!(r.is_err());
    }

    #[test]
    fn tdx_provider_binds_report_data_and_signs_mrtd_and_rtmrs() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let pki = testpki::intel_pki();
        let trust = tdx_test_trust(&pki);
        let dev = FakeTdx { pki, debug: false };
        let a = TdxAttestor::probe(Box::new(dev), id, &trust, TDX_NOW).unwrap();
        assert_eq!(a.kind(), "intel-tdx-ml-dsa-65");
        assert!(a.note().contains("Test SGX Root CA") && a.note().contains("not evaluated"));
        assert!(!a.note().contains("WARNING"));
        let signed = signed_pairs(&a);
        assert_eq!(signed[0], ("tee-platform".into(), "intel-tdx".into()));
        assert_eq!(signed[1].0, "tdx-mrtd");
        assert_eq!(signed.len(), 5); // platform + MRTD + RTMR0/1/2
        let digest = qw_tpm::sha256(b"some quote payload");
        let ev = a.tee_evidence(&digest).unwrap();
        assert!(ev.certs.is_empty());
        let opts = qw_tee::VerifyOptions {
            tdx: trust,
            tdx_at: Some(TDX_NOW),
            ..Default::default()
        };
        let v = qw_tee::verify_evidence(&ev, &digest, &opts);
        assert!(v.is_ok(), "{v:?}");
        qw_tee::check_signed_measurements(&signed, Some(&v)).unwrap();
        assert!(qw_tee::verify_evidence(&ev, &[0; 32], &opts).is_err());
    }

    #[test]
    fn tdx_probe_refuses_an_untrusted_root_and_flags_debug_tds() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let pki = testpki::intel_pki();
        let trust = tdx_test_trust(&pki);
        let dev = FakeTdx { pki, debug: true };
        let a = TdxAttestor::probe(Box::new(dev), id.clone(), &trust, TDX_NOW).unwrap();
        assert!(a.note().contains("WARNING: debug TD"));
        let dev = FakeTdx {
            pki: testpki::intel_pki(),
            debug: false,
        };
        let r = TdxAttestor::probe(Box::new(dev), id, &tdx::TdxTrust::intel(), TDX_NOW);
        assert!(r.is_err());
    }

    #[test]
    fn tee_providers_fall_back_to_software_without_hardware() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        // No /dev/nsm or /dev/sev-guest on a test machine.
        assert_eq!(build("nitro", id.clone(), "").kind(), "software-ml-dsa-65");
        assert_eq!(
            build("sev-snp", id.clone(), "").kind(),
            "software-ml-dsa-65"
        );
        assert_eq!(
            build("sev-snp", id.clone(), "/nonexistent/vcek.pem").kind(),
            "software-ml-dsa-65"
        );
        // No configfs-tsm TDX provider either.
        assert_eq!(build("tdx", id.clone(), "").kind(), "software-ml-dsa-65");
        let cfg = crate::config::AttestationConfig {
            provider: "tdx".into(),
            ..Default::default()
        };
        assert_eq!(build_attestor_for(&cfg, id).kind(), "software-ml-dsa-65");
    }
}
