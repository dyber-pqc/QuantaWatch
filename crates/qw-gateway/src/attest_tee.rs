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
//!   network.
//!
//! Collateral: `attestation.tdx_collateral` (files) or
//! `attestation.tdx_fetch_collateral` (Intel PCS v4) supplies the TCB Info,
//! TD QE Identity and CRLs; the gateway evaluates its own TCB status at
//! startup (a revoked platform, or a status outside
//! `tdx_accepted_tcb_statuses`, falls back to software attestation) and ships
//! the collateral with every quote. Likewise `sev_crl` / `sev_fetch_vcek`
//! supply the AMD KDS VCEK and CRL. Fetching is opt-in, cached in
//! `tee_cache_dir`, refreshed while the gateway runs, and disabled by
//! `air_gapped`. Without collateral the TDX TCB status and SEV-SNP revocation
//! are reported as not evaluated.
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

use std::sync::{Arc, Mutex, RwLock};

use qw_cbom::{AttestationCert, Measurement};
use qw_crypto::GatewayIdentity;
use qw_tee::collateral::Collateral;
use qw_tee::fetch::{self, HttpResponse};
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
                collateral: Vec::new(),
            }),
            Err(e) => {
                tracing::error!(error = %e, "Nitro attestation failed; the CBOM will carry no evidence");
                None
            }
        }
    }
}

/// Hex collateral blobs shipped with every piece of evidence; shared with the
/// background refresher so a long-running gateway keeps shipping fresh CRLs
/// and Intel collateral.
pub type SharedCollateral = Arc<RwLock<Vec<String>>>;

fn shared_collateral(blobs: &[Vec<u8>]) -> SharedCollateral {
    Arc::new(RwLock::new(blobs.iter().map(hex::encode).collect()))
}

fn read_shared(c: &SharedCollateral) -> Vec<String> {
    c.read().unwrap_or_else(|p| p.into_inner()).clone()
}

/// What a SEV-SNP provider checks and ships besides the report.
#[derive(Debug, Clone, Default)]
pub struct SevSetup {
    /// This chip's VCEK (DER).
    pub vcek: Option<Vec<u8>>,
    /// AMD KDS CRLs (DER).
    pub crls: Vec<Vec<u8>>,
    pub policy: sev::RevocationPolicy,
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
    revocation: Option<qw_tee::crl::CrlInfo>,
    collateral: SharedCollateral,
}

/// A self-test report, trying VMPL 0..3 (a guest under an SVSM cannot request
/// a more privileged level).
fn snp_self_test(device: &dyn SnpDevice, rd: &[u8; 64]) -> Result<(u32, Vec<u8>), String> {
    let mut last_err = String::new();
    (0..=3)
        .find_map(|vmpl| match device.report(rd, vmpl) {
            Ok(r) => Some((vmpl, r)),
            Err(e) => {
                last_err = e;
                None
            }
        })
        .ok_or(last_err)
}

impl SevSnpAttestor {
    /// Get a self-test report and, when a VCEK is configured, verify the
    /// report against it, the pinned AMD roots and any KDS CRL (revocation)
    /// before committing to the guest as the root of trust.
    pub fn probe(
        device: Box<dyn SnpDevice>,
        identity: Arc<GatewayIdentity>,
        setup: SevSetup,
        trust: &sev::SevTrust,
        at: i64,
    ) -> Result<Self, String> {
        let digest = qw_tpm::sha256(b"quantawatch sev-snp provider self-test");
        let mut rd = [0u8; 64];
        rd[..32].copy_from_slice(&digest);
        let (vmpl, report) = snp_self_test(device.as_ref(), &rd)?;
        let parsed = sev::parse_report(&report)?;
        let (product, revocation) = match &setup.vcek {
            Some(v) => {
                let verdict = sev::verify_report_with(
                    &report,
                    v,
                    &digest,
                    trust,
                    &setup.crls,
                    &setup.policy,
                    at,
                )
                .map_err(|e| format!("this guest's report does not verify: {e}"))?;
                for w in &verdict.warnings {
                    tracing::warn!(warning = %w, "SEV-SNP self-test");
                }
                (Some(verdict.product_root), verdict.revocation)
            }
            None if setup.policy.require_crl => {
                return Err(
                    "attestation.sev_require_crl is set but no VCEK is configured, so \
                     the KDS CRL cannot be checked"
                        .into(),
                )
            }
            None => {
                tracing::warn!(
                    url = %sev::product_from_report(&parsed)
                        .map(|p| sev::kds_vcek_url(p.as_str(), &parsed))
                        .unwrap_or_else(|| sev::kds_vcek_url("Milan", &parsed)),
                    "neither attestation.sev_vcek nor attestation.sev_fetch_vcek is set: \
                     verifiers will need this chip's VCEK (qw verify-attestation --sev-vcek \
                     or --fetch-vcek)"
                );
                (None, None)
            }
        };
        Ok(Self {
            identity,
            device,
            lock: Mutex::new(()),
            vmpl,
            vcek: setup.vcek,
            measurement: hex::encode(parsed.measurement),
            product,
            revocation,
            collateral: shared_collateral(&setup.crls),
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
             attestation report (VMPL{}) signed by the chip's VCEK{}{} Pin the launch \
             measurement; the reported TCB is not judged.",
            self.vmpl,
            match (&self.vcek, &self.product) {
                (Some(_), Some(p)) => format!(", certified by AMD ({p}); the VCEK is included"),
                _ => "; the VCEK is not included, so verifiers must fetch it from AMD KDS".into(),
            },
            match &self.revocation {
                Some(c) => format!(
                    ". At startup the ASK was not revoked per the AMD KDS CRL of '{}' \
                     (nextUpdate {}); the CRL is included.",
                    c.issuer,
                    qw_tee::time::format_rfc3339(c.next_update)
                ),
                None => ". Revocation (AMD KDS CRL) was not checked by the gateway.".into(),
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
                collateral: read_shared(&self.collateral),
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

/// What a TDX provider checks and ships besides the quote.
#[derive(Debug, Clone, Default)]
pub struct TdxSetup {
    /// Intel PCS collateral (TCB Info, QE Identity, TCB signing chain, CRLs).
    pub collateral: Option<Collateral>,
    pub policy: tdx::TcbPolicy,
}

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
    tcb: Option<tdx::TcbEvaluation>,
    collateral: SharedCollateral,
}

impl TdxAttestor {
    /// Get a self-test quote and verify it (against `trust`, the collateral
    /// and TCB policy in `setup`, at `at`) before committing to the TD as the
    /// root of trust. A revoked platform, or a TCB status the policy does not
    /// accept, fails the probe.
    pub fn probe(
        device: Box<dyn TdxDevice>,
        identity: Arc<GatewayIdentity>,
        setup: TdxSetup,
        trust: &tdx::TdxTrust,
        at: i64,
    ) -> Result<Self, String> {
        let digest = qw_tpm::sha256(b"quantawatch tdx provider self-test");
        let mut rd = [0u8; 64];
        rd[..32].copy_from_slice(&digest);
        let quote = device.quote(&rd)?;
        let v = tdx::verify_quote_with(
            &quote,
            &digest,
            trust,
            setup.collateral.as_ref(),
            &setup.policy,
            at,
        )
        .map_err(|e| format!("this TD's quote does not verify: {e}"))?;
        for w in v.warnings.iter().chain(&v.not_evaluated) {
            tracing::warn!(note = %w, "TDX self-test");
        }
        let rtmrs = TDX_SIGNED_RTMRS
            .iter()
            .filter_map(|i| v.rtmr(*i).map(|r| (*i, r.to_string())))
            .collect();
        let blobs = setup
            .collateral
            .as_ref()
            .map(Collateral::to_blobs)
            .unwrap_or_default();
        Ok(Self {
            identity,
            device,
            lock: Mutex::new(()),
            mr_td: v.mr_td.clone(),
            rtmrs,
            chain: v.chain.clone(),
            fmspc: v.fmspc.clone(),
            debug: v.attributes.debug,
            tcb: v.tcb.clone(),
            collateral: shared_collateral(&blobs),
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
        let tcb = match &self.tcb {
            Some(t) => format!(
                "At startup the platform's TCB status was {} per Intel PCS collateral (TCB \
                 Info for FMSPC {}, evaluation data number {}, issued {}; platform {}, TDX \
                 module {}, QE {}; advisories: {}) and its PCK chain was not revoked (PCK and \
                 Root CA CRLs); the collateral is included.",
                t.status,
                t.fmspc,
                t.tcb_evaluation_data_number,
                t.tcb_info_issue_date,
                t.platform_status,
                t.tdx_module_status.map(|s| s.as_str()).unwrap_or("n/a"),
                t.qe_status,
                if t.advisory_ids.is_empty() {
                    "none".to_string()
                } else {
                    t.advisory_ids.join(", ")
                }
            ),
            None => format!(
                "The platform's TCB status (Intel PCS TCB Info{}, QE Identity TCB levels, \
                 CRLs) is not evaluated: no collateral is configured.",
                self.fmspc
                    .as_deref()
                    .map(|f| format!(" for FMSPC {f}"))
                    .unwrap_or_default()
            ),
        };
        format!(
            "Hardware-rooted: the ML-DSA-65 quote is bound (as REPORT_DATA) to an Intel TDX \
             quote signed by the Quoting Enclave's attestation key, certified by a PCK \
             certificate chaining to the Intel SGX Root CA ({}). Pin MRTD and the RTMRs. \
             {tcb}{}",
            self.chain.join(" -> "),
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
                collateral: read_shared(&self.collateral),
            }),
            Err(e) => {
                tracing::error!(error = %e, "TDX quote failed; the CBOM will carry no evidence");
                None
            }
        }
    }
}

/// Inputs for the SEV-SNP and TDX providers besides the device.
#[derive(Debug, Clone, Default)]
pub struct TeeSetup {
    pub sev: SevSetup,
    pub tdx: TdxSetup,
}

/// Build the `nitro` / `sev-snp` / `tdx` provider (pinned vendor roots, real
/// devices), falling back to software attestation when the hardware is
/// unavailable. `sev_vcek` is a path to the VCEK certificate ("" = none).
pub fn build(provider: &str, identity: Arc<GatewayIdentity>, sev_vcek: &str) -> Arc<dyn Attestor> {
    let setup = match sev_vcek {
        "" => Ok(TeeSetup::default()),
        path => read_vcek(path).map(|vcek| TeeSetup {
            sev: SevSetup {
                vcek: Some(vcek),
                ..Default::default()
            },
            ..Default::default()
        }),
    };
    build_with(provider, identity, setup).0
}

fn read_vcek(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path)
        .map_err(|e| format!("attestation.sev_vcek {path}: {e}"))
        .and_then(|b| sev::certs_from_pem_or_der(&b))
        .map(|mut c| c.remove(0))
}

/// [`build`] with explicit inputs. Also returns the provider's shared
/// collateral (for the background refresher), if a TEE provider was enabled.
pub fn build_with(
    provider: &str,
    identity: Arc<GatewayIdentity>,
    setup: Result<TeeSetup, String>,
) -> (Arc<dyn Attestor>, Option<SharedCollateral>) {
    let result: Result<(Arc<dyn Attestor>, Option<SharedCollateral>), String> =
        setup.and_then(|setup| match provider {
            "nitro" => NitroAttestor::probe(
                Box::new(Nsm),
                identity.clone(),
                &nitro::NitroTrust::aws(),
            )
            .map(|a| {
                tracing::info!(module = %a.module_id, "AWS Nitro Enclaves attestation enabled");
                (Arc::new(a) as Arc<dyn Attestor>, None)
            }),
            "sev-snp" => SevSnpAttestor::probe(
                Box::new(SevGuest),
                identity.clone(),
                setup.sev,
                &sev::SevTrust::amd(),
                now(),
            )
            .map(|a| {
                tracing::info!(
                    vmpl = a.vmpl,
                    revocation_checked = a.revocation.is_some(),
                    "AMD SEV-SNP attestation enabled"
                );
                let c = a.collateral.clone();
                (Arc::new(a) as Arc<dyn Attestor>, Some(c))
            }),
            "tdx" => TdxAttestor::probe(
                Box::new(TdxGuest),
                identity.clone(),
                setup.tdx,
                &tdx::TdxTrust::intel(),
                now(),
            )
            .map(|a| {
                tracing::info!(
                    fmspc = a.fmspc.as_deref().unwrap_or("?"),
                    tcb_status = a
                        .tcb
                        .as_ref()
                        .map_or(tdx::TcbStatus::NotEvaluated, |t| t.status)
                        .as_str(),
                    "Intel TDX attestation enabled"
                );
                let c = a.collateral.clone();
                (Arc::new(a) as Arc<dyn Attestor>, Some(c))
            }),
            other => Err(format!("not a TEE provider: {other}")),
        });
    result.unwrap_or_else(|e| {
        tracing::warn!(
            provider,
            error = %e,
            "TEE attestation unavailable; falling back to software attestation"
        );
        (Arc::new(SoftwareAttestor::new(identity)), None)
    })
}

/// A plain HTTPS GET for the Intel PCS / AMD KDS fetchers.
pub async fn http_get(client: &reqwest::Client, url: String) -> Result<HttpResponse, String> {
    let r = client.get(&url).send().await.map_err(|e| e.to_string())?;
    let status = r.status().as_u16();
    let headers = r
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
        .collect();
    let body = r.bytes().await.map_err(|e| e.to_string())?.to_vec();
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

/// The inputs `cfg` names as files, policies included.
pub fn setup_from_files(cfg: &crate::config::AttestationConfig) -> Result<TeeSetup, String> {
    let mut s = TeeSetup::default();
    if !cfg.sev_vcek.is_empty() {
        s.sev.vcek = Some(read_vcek(&cfg.sev_vcek)?);
    }
    if !cfg.sev_crl.is_empty() {
        let c = Collateral::load(std::path::Path::new(&cfg.sev_crl))
            .map_err(|e| format!("attestation.sev_crl: {e}"))?;
        if c.crls.is_empty() {
            return Err(format!("attestation.sev_crl {}: no CRL found", cfg.sev_crl));
        }
        s.sev.crls = c.crls;
    }
    s.sev.policy = sev::RevocationPolicy {
        require_crl: cfg.sev_require_crl,
        allow_stale_crl: cfg.allow_stale_collateral,
    };
    if !cfg.tdx_collateral.is_empty() {
        s.tdx.collateral = Some(
            Collateral::load(std::path::Path::new(&cfg.tdx_collateral))
                .map_err(|e| format!("attestation.tdx_collateral: {e}"))?,
        );
    }
    let accepted = cfg
        .tdx_accepted_tcb_statuses
        .iter()
        .map(|s| tdx::TcbStatus::parse(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("attestation.tdx_accepted_tcb_statuses: {e}"))?;
    if accepted.is_empty() {
        return Err("attestation.tdx_accepted_tcb_statuses is empty".into());
    }
    s.tdx.policy = tdx::TcbPolicy {
        accepted,
        allow_stale_collateral: cfg.allow_stale_collateral,
        require_collateral: cfg.tdx_require_collateral,
    };
    Ok(s)
}

/// What the gateway fetches (opt-in) and keeps fresh.
#[derive(Debug, Clone)]
enum FetchPlan {
    /// The KDS CRL of this product.
    SevCrl(sev::Product),
    /// Intel PCS collateral for this PCK.
    Tdx(tdx::PckInfo),
}

/// Fetch what `cfg` opts into (VCEK + KDS CRL, Intel collateral) into `s`.
/// Returns what to keep refreshing. Needs the device: the VCEK URL comes from
/// a report, the collateral from the quote's PCK certificate.
async fn fetch_into<G, F>(
    cfg: &crate::config::AttestationConfig,
    s: &mut TeeSetup,
    get: &G,
    cache: &std::path::Path,
) -> Result<Option<FetchPlan>, String>
where
    G: Fn(String) -> F,
    F: std::future::Future<Output = Result<HttpResponse, String>>,
{
    match cfg.provider.as_str() {
        "sev-snp" if cfg.sev_fetch_vcek => {
            let (_, report) = snp_self_test(&SevGuest, &[0u8; 64])?;
            let parsed = sev::parse_report(&report)?;
            let product = match &s.sev.vcek {
                Some(v) => {
                    sev::product_from_ek_cert(v).or_else(|| sev::product_from_report(&parsed))
                }
                None => {
                    let (p, der) = fetch::fetch_vcek(get, &parsed, None, Some(cache)).await?;
                    tracing::info!(product = %p, "fetched this chip's VCEK from AMD KDS");
                    s.sev.vcek = Some(der);
                    Some(p)
                }
            };
            match (product, s.sev.crls.is_empty()) {
                (Some(p), true) => {
                    s.sev.crls = vec![fetch::fetch_kds_crl(get, p, Some(cache), now()).await?];
                    tracing::info!(product = %p, "fetched the AMD KDS CRL");
                    Ok(Some(FetchPlan::SevCrl(p)))
                }
                (None, true) => Err("cannot tell this chip's AMD product, so cannot fetch its \
                     KDS CRL; set attestation.sev_crl"
                    .into()),
                (_, false) => Ok(None),
            }
        }
        "tdx" if cfg.tdx_fetch_collateral => {
            let quote = TdxGuest.quote(&[0u8; 64])?;
            let pck = tdx::pck_info(&quote)?;
            let c = fetch::fetch_tdx_collateral(get, &pck, Some(cache), now()).await?;
            tracing::info!(fmspc = %pck.fmspc, ca = pck.ca, "fetched Intel PCS collateral");
            s.tdx
                .collateral
                .get_or_insert_with(Collateral::default)
                .merge(c);
            Ok(Some(FetchPlan::Tdx(pck)))
        }
        _ => Ok(None),
    }
}

/// How often the background task re-checks fetched collateral (the cache
/// only goes to the network within a day of a document's nextUpdate).
const REFRESH_EVERY: std::time::Duration = std::time::Duration::from_secs(6 * 3600);

/// Select the attestor from the full attestation config: files named in it,
/// opt-in fetching from AMD KDS / Intel PCS (not when `air_gapped`), and a
/// background task that keeps fetched CRLs and collateral fresh.
pub async fn build_attestor_for(
    cfg: &crate::config::AttestationConfig,
    air_gapped: bool,
    identity: Arc<GatewayIdentity>,
) -> Arc<dyn Attestor> {
    let provider = cfg.provider.as_str();
    if !matches!(provider, "nitro" | "sev-snp" | "tdx") {
        return crate::attest::build_attestor(provider, identity, &cfg.tpm_device);
    }
    let mut setup = setup_from_files(cfg);
    let wants_fetch = (provider == "sev-snp" && cfg.sev_fetch_vcek)
        || (provider == "tdx" && cfg.tdx_fetch_collateral);
    let mut plan = None;
    let cache = std::path::PathBuf::from(&cfg.tee_cache_dir);
    let client = crate::upstream_tls::client_builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .ok();
    if wants_fetch && air_gapped {
        tracing::warn!(
            "air_gapped is set: attestation.sev_fetch_vcek / tdx_fetch_collateral are ignored; \
             supply the VCEK, CRLs and Intel collateral as files"
        );
    } else if let (true, Ok(s), Some(client)) = (wants_fetch, setup.as_mut(), client.clone()) {
        let get = move |url: String| {
            let c = client.clone();
            async move { http_get(&c, url).await }
        };
        match fetch_into(cfg, s, &get, &cache).await {
            Ok(p) => plan = p,
            Err(e) => {
                tracing::warn!(error = %e, "fetching TEE collateral failed; continuing with what is configured")
            }
        }
    }
    let (attestor, shared) = build_with(provider, identity, setup);
    if let (Some(plan), Some(shared), Some(client)) = (plan, shared, client) {
        tokio::spawn(refresh(plan, shared, client, cache));
    }
    attestor
}

/// Keep fetched collateral fresh for a long-running gateway. The new
/// documents are shipped as they are: verifiers check them independently.
async fn refresh(
    plan: FetchPlan,
    shared: SharedCollateral,
    client: reqwest::Client,
    cache: std::path::PathBuf,
) {
    let get = move |url: String| {
        let c = client.clone();
        async move { http_get(&c, url).await }
    };
    loop {
        tokio::time::sleep(REFRESH_EVERY).await;
        let blobs = match &plan {
            FetchPlan::SevCrl(p) => fetch::fetch_kds_crl(&get, *p, Some(&cache), now())
                .await
                .map(|c| vec![c]),
            FetchPlan::Tdx(pck) => fetch::fetch_tdx_collateral(&get, pck, Some(&cache), now())
                .await
                .map(|c| c.to_blobs()),
        };
        match blobs {
            Ok(b) => {
                let hex: Vec<String> = b.iter().map(hex::encode).collect();
                let mut cur = shared.write().unwrap_or_else(|p| p.into_inner());
                if *cur != hex {
                    tracing::info!("refreshed TEE collateral shipped with attestation evidence");
                    *cur = hex;
                }
            }
            Err(e) => tracing::warn!(error = %e, "refreshing TEE collateral failed"),
        }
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
        pki: Arc<AmdPki>,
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
        pki: Arc<IntelPki>,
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
            tcb_signer_cn: testpki::TEST_TCB_SIGNER_CN.into(),
        }
    }

    fn with_vcek(vcek: Vec<u8>) -> SevSetup {
        SevSetup {
            vcek: Some(vcek),
            ..Default::default()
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
        let dev = FakeSnp {
            pki: Arc::new(pki),
            min_vmpl: 1,
        };
        let a = SevSnpAttestor::probe(Box::new(dev), id, with_vcek(vcek), &trust, TDX_NOW).unwrap();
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
        let dev = FakeSnp {
            pki: Arc::new(pki),
            min_vmpl: 0,
        };
        // Configured VCEK is for a different key; and the AMD pins reject the
        // test chain in any case.
        let r = SevSnpAttestor::probe(
            Box::new(dev),
            id,
            with_vcek(other.vcek),
            &sev::SevTrust::amd(),
            TDX_NOW,
        );
        assert!(r.is_err());
    }

    #[test]
    fn tdx_provider_binds_report_data_and_signs_mrtd_and_rtmrs() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let pki = testpki::intel_pki();
        let trust = tdx_test_trust(&pki);
        let dev = FakeTdx {
            pki: Arc::new(pki),
            debug: false,
        };
        let a =
            TdxAttestor::probe(Box::new(dev), id, TdxSetup::default(), &trust, TDX_NOW).unwrap();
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
        let dev = FakeTdx {
            pki: Arc::new(pki),
            debug: true,
        };
        let a = TdxAttestor::probe(
            Box::new(dev),
            id.clone(),
            TdxSetup::default(),
            &trust,
            TDX_NOW,
        )
        .unwrap();
        assert!(a.note().contains("WARNING: debug TD"));
        let dev = FakeTdx {
            pki: Arc::new(testpki::intel_pki()),
            debug: false,
        };
        let r = TdxAttestor::probe(
            Box::new(dev),
            id,
            TdxSetup::default(),
            &tdx::TdxTrust::intel(),
            TDX_NOW,
        );
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn tee_providers_fall_back_to_software_without_hardware() {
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
        assert_eq!(
            build_attestor_for(&cfg, false, id.clone()).await.kind(),
            "software-ml-dsa-65"
        );
        // Air-gapped: fetching is skipped (no network), and without hardware
        // the provider still falls back.
        let cfg = crate::config::AttestationConfig {
            provider: "tdx".into(),
            tdx_fetch_collateral: true,
            ..Default::default()
        };
        assert_eq!(
            build_attestor_for(&cfg, true, id.clone()).await.kind(),
            "software-ml-dsa-65"
        );
        // A bad TCB policy is a configuration error: software fallback.
        let cfg = crate::config::AttestationConfig {
            provider: "tdx".into(),
            tdx_accepted_tcb_statuses: vec!["Fine".into()],
            ..Default::default()
        };
        assert!(setup_from_files(&cfg).is_err());
        assert_eq!(
            build_attestor_for(&cfg, false, id).await.kind(),
            "software-ml-dsa-65"
        );
    }

    #[test]
    fn attestation_config_defaults_accept_only_up_to_date() {
        let cfg: crate::config::AttestationConfig = serde_yaml::from_str("provider: tdx").unwrap();
        assert_eq!(cfg.tdx_accepted_tcb_statuses, vec!["UpToDate".to_string()]);
        assert!(!cfg.tdx_fetch_collateral && !cfg.sev_fetch_vcek);
        let s = setup_from_files(&cfg).unwrap();
        assert_eq!(s.tdx.policy, tdx::TcbPolicy::default());
        assert!(s.tdx.collateral.is_none() && s.sev.crls.is_empty());
    }

    #[test]
    fn tdx_provider_evaluates_and_ships_intel_collateral() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let pki = Arc::new(testpki::intel_pki());
        let trust = tdx_test_trust(&pki);
        let collateral = testpki::intel_collateral(&pki, TDX_NOW);
        let setup = TdxSetup {
            collateral: Some(collateral.clone()),
            policy: tdx::TcbPolicy::default(),
        };
        let dev = FakeTdx {
            pki: pki.clone(),
            debug: false,
        };
        let a = TdxAttestor::probe(Box::new(dev), id.clone(), setup, &trust, TDX_NOW).unwrap();
        assert!(a.note().contains("TCB status was UpToDate"), "{}", a.note());
        let digest = qw_tpm::sha256(b"some quote payload");
        let ev = a.tee_evidence(&digest).unwrap();
        assert_eq!(ev.collateral.len(), collateral.to_blobs().len());
        // A verifier with no collateral of its own evaluates the shipped one.
        let opts = qw_tee::VerifyOptions {
            tdx: trust.clone(),
            tdx_at: Some(TDX_NOW),
            ..Default::default()
        };
        match qw_tee::verify_evidence(&ev, &digest, &opts) {
            Ok(qw_tee::TeeVerdict::Tdx(v)) => {
                assert_eq!(v.tcb_status, tdx::TcbStatus::UpToDate)
            }
            other => panic!("{other:?}"),
        }
        // A policy that does not accept the platform's status fails the probe.
        let strict = TdxSetup {
            collateral: Some(collateral),
            policy: tdx::TcbPolicy {
                accepted: vec![tdx::TcbStatus::OutOfDate],
                ..Default::default()
            },
        };
        let dev = FakeTdx { pki, debug: false };
        let e = TdxAttestor::probe(Box::new(dev), id, strict, &trust, TDX_NOW)
            .err()
            .unwrap();
        assert!(e.contains("not accepted by policy"), "{e}");
    }

    #[test]
    fn sev_snp_provider_checks_and_ships_the_kds_crl() {
        let id = Arc::new(GatewayIdentity::generate().unwrap());
        let pki = Arc::new(testpki::amd_pki());
        let trust = sev::SevTrust {
            ark_sha256: vec![testpki::sha256(&pki.ark)],
            certs: vec![pki.ask.clone(), pki.ark.clone()],
        };
        let (i, n) = (TDX_NOW - 86_400, TDX_NOW + 86_400);
        let good = testpki::amd_crl("ARK-Test", i, n, &[]);
        let setup = SevSetup {
            vcek: Some(pki.vcek.clone()),
            crls: vec![good],
            policy: sev::RevocationPolicy {
                require_crl: true,
                ..Default::default()
            },
        };
        let revoked = SevSetup {
            crls: vec![testpki::amd_crl("ARK-Test", i, n, &[&pki.ask])],
            ..setup.clone()
        };
        let dev = FakeSnp {
            pki: pki.clone(),
            min_vmpl: 0,
        };
        let a = SevSnpAttestor::probe(Box::new(dev), id.clone(), setup, &trust, TDX_NOW).unwrap();
        assert!(a.note().contains("not revoked"), "{}", a.note());
        let digest = qw_tpm::sha256(b"some quote payload");
        let ev = a.tee_evidence(&digest).unwrap();
        assert_eq!(ev.collateral.len(), 1);
        let opts = qw_tee::VerifyOptions {
            sev: trust.clone(),
            sev_at: Some(TDX_NOW),
            ..Default::default()
        };
        match qw_tee::verify_evidence(&ev, &digest, &opts) {
            Ok(qw_tee::TeeVerdict::SevSnp(v)) => assert!(v.revocation.is_some()),
            other => panic!("{other:?}"),
        }
        let dev = FakeSnp { pki, min_vmpl: 0 };
        let e = SevSnpAttestor::probe(Box::new(dev), id, revoked, &trust, TDX_NOW)
            .err()
            .unwrap();
        assert!(e.contains("Revoked"), "{e}");
    }
}
