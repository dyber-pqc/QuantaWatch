//! Confidential-computing (TEE) attestation evidence for QuantaWatch.
//!
//! QuantaWatch signs its CBOM attestation quote post-quantum (ML-DSA-65). On a
//! TEE it additionally binds that quote to hardware evidence by placing
//! `SHA-256(quote payload)` in the evidence's caller-controlled field:
//!
//! * [`nitro`] — AWS Nitro Enclaves: the NSM attestation document's `nonce`
//!   (and `user_data`); ES384 COSE_Sign1 chained to the pinned AWS Nitro
//!   Enclaves Root G1.
//! * [`sev`] — AMD SEV-SNP: the first 32 bytes of `REPORT_DATA` (zero padded
//!   to 64); ECDSA P-384 report signature by the VCEK/VLEK, chained through the
//!   ASK/ASVK (RSASSA-PSS) to a pinned AMD ARK (Milan, Genoa, Turin); with an
//!   AMD KDS CRL, the ASK and VCEK are checked for revocation.
//! * [`tdx`] — Intel TDX: the first 32 bytes of the TD quote's `REPORT_DATA`
//!   (zero padded to 64); DCAP quote v4/v5, ECDSA P-256 quote signature by the
//!   Quoting Enclave's attestation key, which the QE report binds and the PCK
//!   signs, chained through the PCK Platform/Processor CA to the pinned Intel
//!   SGX Root CA. With Intel PCS collateral ([`pcs`]) the platform's TCB
//!   status, advisories and the PCK / root CA CRLs are evaluated under a
//!   [`tdx::TcbPolicy`]; without it the verdict says the TCB was not
//!   evaluated ([`tdx::TcbStatus::NotEvaluated`]).
//!
//! The verifiers are pure functions over bytes: no network, no device, no
//! trust in the machine that produced the evidence. Trust anchors are explicit
//! parameters ([`nitro::NitroTrust`], [`sev::SevTrust`], [`tdx::TdxTrust`])
//! whose defaults are the pinned vendor roots; tests inject their own roots
//! through the same parameters to exercise every code path without vendor
//! hardware. Collateral ([`collateral::Collateral`], CRLs) is
//! self-authenticating and can come from files, from the evidence itself, or
//! from an opt-in fetch ([`fetch`], which takes the caller's HTTP client and
//! does no network I/O of its own).
//!
//! [`collect`] gathers evidence on Linux through `/dev/nsm`, `/dev/sev-guest`
//! and the kernel's configfs-tsm report interface
//! (`/sys/kernel/config/tsm/report`, the only path for TDX quotes and a
//! fallback for SEV-SNP). **That collection code is untested on real
//! hardware.**

use serde::{Deserialize, Serialize};

pub mod collateral;
pub mod collect;
pub mod crl;
pub mod fetch;
pub mod nitro;
pub mod pcs;
pub mod sev;
pub mod tdx;
pub mod time;
mod x509;

/// Self-signed stand-ins for the AWS / AMD / Intel PKIs and evidence generators, for
/// tests only (`cfg(test)` or the `testing` feature).
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testpki;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_collateral;

/// `TeeEvidence::platform` for AWS Nitro Enclaves.
pub const PLATFORM_NITRO: &str = "aws-nitro";
/// `TeeEvidence::platform` for AMD SEV-SNP.
pub const PLATFORM_SEV_SNP: &str = "amd-sev-snp";
/// `TeeEvidence::platform` for Intel TDX.
pub const PLATFORM_TDX: &str = "intel-tdx";

/// Name of the signed CBOM measurement that declares the TEE platform. Its
/// presence obliges a verifier to find (and verify) matching evidence, so the
/// evidence cannot be stripped to downgrade the attestation.
pub const MEASUREMENT_PLATFORM: &str = "tee-platform";
/// Signed measurement carrying the enclave image measurement (Nitro PCR0).
pub const MEASUREMENT_NITRO_PCR0: &str = "nitro-pcr0";
/// Prefix of signed Nitro PCR measurements (`nitro-pcr0`, `nitro-pcr1`, ...).
pub const MEASUREMENT_NITRO_PCR_PREFIX: &str = "nitro-pcr";
/// Signed measurement carrying the SEV-SNP launch measurement.
pub const MEASUREMENT_SEV_SNP: &str = "sev-snp-measurement";
/// Signed measurement carrying the TD build-time measurement (`MRTD`).
pub const MEASUREMENT_TDX_MRTD: &str = "tdx-mrtd";
/// Prefix of signed TDX runtime measurement registers (`tdx-rtmr0`, ...).
pub const MEASUREMENT_TDX_RTMR_PREFIX: &str = "tdx-rtmr";

/// Hardware evidence bound to a CBOM attestation quote.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TeeEvidence {
    /// [`PLATFORM_NITRO`], [`PLATFORM_SEV_SNP`] or [`PLATFORM_TDX`].
    pub platform: String,
    /// Hex of the raw evidence: the COSE_Sign1 attestation document (Nitro),
    /// the 1184-byte `ATTESTATION_REPORT` (SEV-SNP) or the DCAP quote (TDX).
    pub evidence: String,
    /// Hex DER certificates shipped with the evidence. SEV-SNP: the VCEK (or
    /// VLEK) first, optionally followed by ASK/ASVK/ARK. TDX: optional extra
    /// PCK CA candidates (the quote carries its own PCK chain). Nitro: none
    /// (the document carries its own chain).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certs: Vec<String>,
    /// Hex of verification collateral shipped with the evidence, one document
    /// each ([`collateral::Collateral::to_blobs`]): Intel TCB Info, QE
    /// Identity, TCB signing certificate and CRLs (TDX), or the AMD KDS CRL
    /// (SEV-SNP). It is self-authenticating: verifiers check its signatures
    /// and freshness like any other collateral.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub collateral: Vec<String>,
}

/// The outcome of verifying [`TeeEvidence`].
#[derive(Debug, Clone, PartialEq)]
pub enum TeeVerdict {
    Nitro(nitro::NitroVerdict),
    SevSnp(Box<sev::SevVerdict>),
    Tdx(Box<tdx::TdxVerdict>),
}

impl TeeVerdict {
    pub fn platform(&self) -> &'static str {
        match self {
            TeeVerdict::Nitro(_) => PLATFORM_NITRO,
            TeeVerdict::SevSnp(_) => PLATFORM_SEV_SNP,
            TeeVerdict::Tdx(_) => PLATFORM_TDX,
        }
    }

    /// The (measurement name, value) the gateway puts in the ML-DSA-65 signed
    /// measurements for this platform.
    pub fn identity(&self) -> (&'static str, String) {
        match self {
            TeeVerdict::Nitro(v) => (
                MEASUREMENT_NITRO_PCR0,
                v.pcr(0).unwrap_or_default().to_string(),
            ),
            TeeVerdict::SevSnp(v) => (MEASUREMENT_SEV_SNP, v.measurement.clone()),
            TeeVerdict::Tdx(v) => (MEASUREMENT_TDX_MRTD, v.mr_td.clone()),
        }
    }

    pub fn warnings(&self) -> &[String] {
        match self {
            TeeVerdict::Nitro(v) => &v.warnings,
            TeeVerdict::SevSnp(v) => &v.warnings,
            TeeVerdict::Tdx(v) => &v.warnings,
        }
    }

    /// What the verification did not evaluate (empty for Nitro).
    pub fn not_evaluated(&self) -> &[String] {
        match self {
            TeeVerdict::Nitro(_) => &[],
            TeeVerdict::SevSnp(v) => &v.not_evaluated,
            TeeVerdict::Tdx(v) => &v.not_evaluated,
        }
    }
}

/// Trust anchors and inputs for [`verify_evidence`].
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub nitro: nitro::NitroTrust,
    pub sev: sev::SevTrust,
    pub tdx: tdx::TdxTrust,
    /// A VCEK/VLEK certificate (DER) to use instead of the one in the evidence.
    pub sev_ek_cert: Option<Vec<u8>>,
    /// AMD KDS CRLs (DER or PEM) supplied by the verifier, used together with
    /// any the evidence carries (the newest valid one for the chain's ARK
    /// wins).
    pub sev_crls: Vec<Vec<u8>>,
    pub sev_policy: sev::RevocationPolicy,
    /// Intel collateral supplied by the verifier (files, a directory, or an
    /// opt-in fetch). Used together with any the evidence carries; the
    /// verifier's items are preferred.
    pub tdx_collateral: Option<collateral::Collateral>,
    pub tdx_policy: tdx::TcbPolicy,
    /// When Nitro certificate validity is evaluated (UNIX seconds); `None` =
    /// the document's signed timestamp.
    pub nitro_at: Option<i64>,
    /// When SEV-SNP certificate and CRL validity is evaluated; `None` = now.
    pub sev_at: Option<i64>,
    /// When TDX (PCK chain) certificate and collateral validity is evaluated;
    /// `None` = now.
    pub tdx_at: Option<i64>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn decode_hex_list(items: &[String], what: &str) -> Result<Vec<Vec<u8>>, String> {
    items
        .iter()
        .map(|c| hex::decode(c).map_err(|_| format!("TEE {what} is not valid hex")))
        .collect()
}

/// The collateral the evidence carries.
pub fn evidence_collateral(ev: &TeeEvidence) -> Result<collateral::Collateral, String> {
    collateral::Collateral::from_blobs(decode_hex_list(&ev.collateral, "collateral")?)
        .map_err(|e| format!("TEE evidence collateral: {e}"))
}

/// Verify `ev` offline and check it is bound to `expected` (SHA-256 of the
/// ML-DSA-65 signed quote payload).
pub fn verify_evidence(
    ev: &TeeEvidence,
    expected: &[u8; 32],
    opts: &VerifyOptions,
) -> Result<TeeVerdict, String> {
    let raw = hex::decode(&ev.evidence).map_err(|_| "TEE evidence is not valid hex".to_string())?;
    match ev.platform.as_str() {
        PLATFORM_NITRO => nitro::verify_document(&raw, expected, &opts.nitro, opts.nitro_at)
            .map(TeeVerdict::Nitro),
        PLATFORM_SEV_SNP => {
            let mut certs = decode_hex_list(&ev.certs, "certificate")?;
            let ek = match &opts.sev_ek_cert {
                Some(c) => c.clone(),
                None if !certs.is_empty() => certs.remove(0),
                None => {
                    let hint = sev::parse_report(&raw)
                        .map(|r| match sev::product_from_report(&r) {
                            Some(p) => format!(
                                "; fetch it from AMD KDS ({}) or pass --fetch-vcek",
                                sev::kds_vcek_url(p.as_str(), &r)
                            ),
                            None => format!(
                                "; fetch it from AMD KDS (e.g. {}, or the Genoa / Turin \
                                 equivalent) or pass --fetch-vcek",
                                sev::kds_vcek_url("Milan", &r)
                            ),
                        })
                        .unwrap_or_default();
                    return Err(format!(
                        "the SEV-SNP evidence carries no VCEK certificate and none was supplied{hint}"
                    ));
                }
            };
            let mut trust = opts.sev.clone();
            trust.add_certs(certs);
            let mut crls = opts.sev_crls.clone();
            crls.extend(evidence_collateral(ev)?.crls);
            sev::verify_report_with(
                &raw,
                &ek,
                expected,
                &trust,
                &crls,
                &opts.sev_policy,
                opts.sev_at.unwrap_or_else(now),
            )
            .map(|v| TeeVerdict::SevSnp(Box::new(v)))
        }
        PLATFORM_TDX => {
            let certs = decode_hex_list(&ev.certs, "certificate")?;
            let mut trust = opts.tdx.clone();
            trust.add_certs(certs);
            let mut collateral = opts.tdx_collateral.clone().unwrap_or_default();
            collateral.merge(evidence_collateral(ev)?);
            tdx::verify_quote_with(
                &raw,
                expected,
                &trust,
                Some(&collateral),
                &opts.tdx_policy,
                opts.tdx_at.unwrap_or_else(now),
            )
            .map(|v| TeeVerdict::Tdx(Box::new(v)))
        }
        other => Err(format!("unknown TEE platform '{other}'")),
    }
}

/// Check the ML-DSA-65 signed measurements against the TEE evidence, the way
/// `qw verify-attestation` does for a TPM AK: a declared platform demands
/// verified evidence of that platform whose identity measurement matches, and
/// evidence demands a declaration. `measurements` are (name, value) pairs.
pub fn check_signed_measurements(
    measurements: &[(String, String)],
    verdict: Option<&Result<TeeVerdict, String>>,
) -> Result<(), String> {
    let get = |n: &str| {
        measurements
            .iter()
            .find(|(k, _)| k == n)
            .map(|(_, v)| v.as_str())
    };
    match (get(MEASUREMENT_PLATFORM), verdict) {
        (None, None) => Ok(()),
        (Some(p), None) => Err(format!(
            "signed measurements declare a {p} TEE but the evidence is missing (stripped / \
             downgraded)"
        )),
        (None, Some(_)) => Err(
            "TEE evidence present but no TEE platform is declared in the signed measurements"
                .into(),
        ),
        (Some(_), Some(Err(e))) => Err(e.clone()),
        (Some(p), Some(Ok(v))) => {
            if p != v.platform() {
                return Err(format!(
                    "signed measurements declare {p} but the evidence is {}",
                    v.platform()
                ));
            }
            let (name, value) = v.identity();
            match get(name) {
                Some(signed) if signed == value => {}
                Some(signed) => {
                    return Err(format!(
                        "evidence {name} {value} differs from the signed measurement {signed}"
                    ))
                }
                None => return Err(format!("signed measurements do not name the {name}")),
            }
            // Every signed TDX RTMR must match the quote too.
            if let TeeVerdict::Tdx(t) = v {
                for (k, signed) in measurements {
                    let Some(i) = k
                        .strip_prefix(MEASUREMENT_TDX_RTMR_PREFIX)
                        .and_then(|i| i.parse::<u32>().ok())
                    else {
                        continue;
                    };
                    if t.rtmr(i) != Some(signed.as_str()) {
                        return Err(format!(
                            "evidence RTMR{i} differs from the signed measurement {k}"
                        ));
                    }
                }
            }
            // Every other signed Nitro PCR must match the document too.
            if let TeeVerdict::Nitro(n) = v {
                for (k, signed) in measurements {
                    let Some(i) = k
                        .strip_prefix(MEASUREMENT_NITRO_PCR_PREFIX)
                        .and_then(|i| i.parse::<u32>().ok())
                    else {
                        continue;
                    };
                    if n.pcr(i) != Some(signed.as_str()) {
                        return Err(format!(
                            "evidence PCR{i} differs from the signed measurement {k}"
                        ));
                    }
                }
            }
            Ok(())
        }
    }
}
