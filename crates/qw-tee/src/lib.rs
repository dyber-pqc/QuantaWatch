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
//!   ASK/ASVK (RSASSA-PSS) to a pinned AMD ARK (Milan, Genoa).
//!
//! The verifiers are pure functions over bytes: no network, no device, no
//! trust in the machine that produced the evidence. Trust anchors are explicit
//! parameters ([`nitro::NitroTrust`], [`sev::SevTrust`]) whose defaults are the
//! pinned vendor roots; tests inject their own roots through the same
//! parameters to exercise every code path without vendor hardware.
//!
//! [`collect`] gathers evidence on Linux through `/dev/nsm` and
//! `/dev/sev-guest`. **That collection code is untested on real hardware.**
//!
//! Intel TDX is not implemented: DCAP quote verification (PCK chain, QE
//! identity, TCB info) is not wired in.

use serde::{Deserialize, Serialize};

pub mod collect;
pub mod nitro;
pub mod sev;
mod x509;

/// Self-signed stand-ins for the AWS / AMD PKIs and evidence generators, for
/// tests only (`cfg(test)` or the `testing` feature).
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testpki;
#[cfg(test)]
mod tests;

/// `TeeEvidence::platform` for AWS Nitro Enclaves.
pub const PLATFORM_NITRO: &str = "aws-nitro";
/// `TeeEvidence::platform` for AMD SEV-SNP.
pub const PLATFORM_SEV_SNP: &str = "amd-sev-snp";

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

/// Hardware evidence bound to a CBOM attestation quote.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TeeEvidence {
    /// [`PLATFORM_NITRO`] or [`PLATFORM_SEV_SNP`].
    pub platform: String,
    /// Hex of the raw evidence: the COSE_Sign1 attestation document (Nitro) or
    /// the 1184-byte `ATTESTATION_REPORT` (SEV-SNP).
    pub evidence: String,
    /// Hex DER certificates shipped with the evidence. SEV-SNP: the VCEK (or
    /// VLEK) first, optionally followed by ASK/ASVK/ARK. Nitro: none (the
    /// document carries its own chain).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certs: Vec<String>,
}

/// The outcome of verifying [`TeeEvidence`].
#[derive(Debug, Clone, PartialEq)]
pub enum TeeVerdict {
    Nitro(nitro::NitroVerdict),
    SevSnp(Box<sev::SevVerdict>),
}

impl TeeVerdict {
    pub fn platform(&self) -> &'static str {
        match self {
            TeeVerdict::Nitro(_) => PLATFORM_NITRO,
            TeeVerdict::SevSnp(_) => PLATFORM_SEV_SNP,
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
        }
    }

    pub fn warnings(&self) -> &[String] {
        match self {
            TeeVerdict::Nitro(v) => &v.warnings,
            TeeVerdict::SevSnp(v) => &v.warnings,
        }
    }
}

/// Trust anchors and inputs for [`verify_evidence`].
#[derive(Debug, Clone, Default)]
pub struct VerifyOptions {
    pub nitro: nitro::NitroTrust,
    pub sev: sev::SevTrust,
    /// A VCEK/VLEK certificate (DER) to use instead of the one in the evidence.
    pub sev_ek_cert: Option<Vec<u8>>,
    /// When Nitro certificate validity is evaluated (UNIX seconds); `None` =
    /// the document's signed timestamp.
    pub nitro_at: Option<i64>,
    /// When SEV-SNP certificate validity is evaluated; `None` = now.
    pub sev_at: Option<i64>,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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
            let mut certs = ev
                .certs
                .iter()
                .map(|c| hex::decode(c).map_err(|_| "TEE certificate is not valid hex".to_string()))
                .collect::<Result<Vec<_>, _>>()?;
            let ek = match &opts.sev_ek_cert {
                Some(c) => c.clone(),
                None if !certs.is_empty() => certs.remove(0),
                None => {
                    let hint = sev::parse_report(&raw)
                        .map(|r| {
                            format!(
                                "; fetch it from AMD KDS, e.g. {} (or the Genoa equivalent)",
                                sev::kds_vcek_url("Milan", &r)
                            )
                        })
                        .unwrap_or_default();
                    return Err(format!(
                        "the SEV-SNP evidence carries no VCEK certificate and none was supplied{hint}"
                    ));
                }
            };
            let mut trust = opts.sev.clone();
            trust.add_certs(certs);
            sev::verify_report(&raw, &ek, expected, &trust, opts.sev_at.unwrap_or_else(now))
                .map(|v| TeeVerdict::SevSnp(Box::new(v)))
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
