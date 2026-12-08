//! Intel PCS collateral for TDX quotes: TCB Info, QE Identity, the PCK and
//! root CA CRLs, and Intel's TCB-level evaluation.
//!
//! Given a quote whose PCK chain already verified ([`crate::tdx`]), and
//! [`Collateral`] from Intel PCS (fetched, cached, or supplied offline),
//! [`evaluate`] checks:
//!
//! 1. **Signatures.** The TCB Info (`tcbInfo`, v3, `id` `TDX`) and the QE
//!    Identity (`enclaveIdentity`, v2, `id` `TD_QE`) are each signed (ECDSA
//!    P-256 / SHA-256, `r || s` in hex) over the exact bytes of their body by
//!    the *Intel SGX TCB Signing* certificate, which must be issued by the
//!    pinned Intel SGX Root CA, be valid, not be a CA, and not be revoked.
//! 2. **Revocation.** The Intel SGX Root CA CRL (signed by the root) must not
//!    list the PCK Platform/Processor CA or the TCB Signing certificate; the
//!    PCK CRL of the PCK's issuing CA (signed by that CA) must not list the
//!    PCK certificate. A revoked certificate always fails verification.
//! 3. **Freshness.** Every document is checked against its `issueDate` /
//!    `thisUpdate` and `nextUpdate`. Stale collateral fails unless the policy
//!    allows it, in which case it is a warning.
//! 4. **Applicability.** The TCB Info's `fmspc` and `pceId` must equal the
//!    PCK certificate's; `tcbType` must be 0.
//! 5. **TDX module.** `MRSIGNERSEAM` and `SEAMATTRIBUTES` must match the TCB
//!    Info's `tdxModule`. When the TCB Info lists `tdxModuleIdentities` and
//!    the quote's TDX module major version (`TEE_TCB_SVN[1]`) is non-zero,
//!    the identity `TDX_<major>` must exist and match, and its TCB levels
//!    give the module's status from its SVN (`TEE_TCB_SVN[0]`).
//! 6. **Platform TCB level.** The first TCB level whose 16 SGX components and
//!    PCESVN are all at most the PCK certificate's, and whose TDX components
//!    are all at most `TEE_TCB_SVN` (from index 2 when a module identity was
//!    used, since bytes 0 and 1 are the module SVN and version), gives the
//!    platform status and advisory IDs. No matching level fails ("TCB not
//!    supported").
//! 7. **QE Identity.** The QE report's `MRSIGNER`, `ISVPRODID`, masked
//!    `MISCSELECT` and masked `ATTRIBUTES` must match; the first level whose
//!    `isvsvn` is at most the QE's `ISVSVN` gives its status (none: Revoked).
//! 8. **Convergence.** An out-of-date or revoked QE or TDX module lowers the
//!    platform status as Intel's Quote Verification Library does
//!    (`UpToDate` / `SWHardeningNeeded` -> `OutOfDate`, `ConfigurationNeeded`
//!    / `ConfigurationAndSWHardeningNeeded` -> `OutOfDateConfigurationNeeded`;
//!    revoked -> `Revoked`).
//! 9. **Policy** ([`TcbPolicy`]): `Revoked` always fails; any other status
//!    passes only when the policy accepts it (default: `UpToDate` only), and
//!    an accepted status other than `UpToDate` is a warning naming the
//!    advisories.
//!
//! The algorithm follows Intel's DCAP Quote Verification Library
//! (`QuoteVerifier`, `TcbLevelCheck`, `EnclaveReportVerifier`) and the PCS v4
//! API reference for the TCB Info v3 / QE Identity v2 schemas.

use p256::ecdsa::signature::Verifier;
use serde::Deserialize;
use serde_json::value::RawValue;
use x509_parser::prelude::*;

use crate::collateral::Collateral;
use crate::crl::{self, CrlInfo, VerifiedCrl};
use crate::time::{format_rfc3339, parse_rfc3339};
use crate::x509;

/// The TCB status of a TDX platform, as Intel names it, or that it was not
/// evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TcbStatus {
    /// No Intel collateral was evaluated (none was supplied).
    NotEvaluated,
    UpToDate,
    SWHardeningNeeded,
    ConfigurationNeeded,
    ConfigurationAndSWHardeningNeeded,
    OutOfDate,
    OutOfDateConfigurationNeeded,
    Revoked,
}

impl TcbStatus {
    /// Every status a TCB level can have.
    pub const EVALUATED: [TcbStatus; 7] = [
        TcbStatus::UpToDate,
        TcbStatus::SWHardeningNeeded,
        TcbStatus::ConfigurationNeeded,
        TcbStatus::ConfigurationAndSWHardeningNeeded,
        TcbStatus::OutOfDate,
        TcbStatus::OutOfDateConfigurationNeeded,
        TcbStatus::Revoked,
    ];

    /// Intel's name (`UpToDate`, ...), or `not_evaluated`.
    pub fn as_str(&self) -> &'static str {
        match self {
            TcbStatus::NotEvaluated => "not_evaluated",
            TcbStatus::UpToDate => "UpToDate",
            TcbStatus::SWHardeningNeeded => "SWHardeningNeeded",
            TcbStatus::ConfigurationNeeded => "ConfigurationNeeded",
            TcbStatus::ConfigurationAndSWHardeningNeeded => "ConfigurationAndSWHardeningNeeded",
            TcbStatus::OutOfDate => "OutOfDate",
            TcbStatus::OutOfDateConfigurationNeeded => "OutOfDateConfigurationNeeded",
            TcbStatus::Revoked => "Revoked",
        }
    }

    /// Parse one of Intel's status names (case-insensitive).
    pub fn parse(s: &str) -> Result<Self, String> {
        Self::EVALUATED
            .into_iter()
            .find(|t| t.as_str().eq_ignore_ascii_case(s.trim()))
            .ok_or_else(|| {
                format!(
                    "unknown TCB status '{s}' (expected one of {})",
                    Self::EVALUATED.map(|t| t.as_str()).join(", ")
                )
            })
    }

    /// Parse a comma-separated list of status names.
    pub fn parse_list(s: &str) -> Result<Vec<Self>, String> {
        s.split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(Self::parse)
            .collect()
    }
}

impl std::fmt::Display for TcbStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a verifier accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcbPolicy {
    /// TCB statuses that pass. `Revoked` never passes, even if listed.
    pub accepted: Vec<TcbStatus>,
    /// Treat collateral past its `nextUpdate` (or not yet valid) as a warning
    /// instead of a failure.
    pub allow_stale_collateral: bool,
    /// Fail when no collateral is available, instead of reporting
    /// [`TcbStatus::NotEvaluated`].
    pub require_collateral: bool,
}

impl Default for TcbPolicy {
    fn default() -> Self {
        Self {
            accepted: vec![TcbStatus::UpToDate],
            allow_stale_collateral: false,
            require_collateral: false,
        }
    }
}

/// The outcome of evaluating a TDX platform against Intel collateral.
#[derive(Debug, Clone, PartialEq)]
pub struct TcbEvaluation {
    /// The converged status the policy was applied to.
    pub status: TcbStatus,
    /// Status of the matching platform (SGX + TDX components) TCB level.
    pub platform_status: TcbStatus,
    /// `tcbDate` of that level.
    pub tcb_date: String,
    /// The TDX module identity used (`TDX_03`, ...), if any.
    pub tdx_module_identity: Option<String>,
    pub tdx_module_status: Option<TcbStatus>,
    /// Status of the Quoting Enclave from the QE Identity.
    pub qe_status: TcbStatus,
    /// Intel security advisories of the matched levels (platform, module, QE).
    pub advisory_ids: Vec<String>,
    pub fmspc: String,
    pub tcb_evaluation_data_number: u32,
    pub tcb_info_issue_date: String,
    pub tcb_info_next_update: String,
    pub qe_identity_issue_date: String,
    pub qe_identity_next_update: String,
    pub qe_identity_tcb_evaluation_data_number: u32,
    /// Subject CN of the certificate that signed the TCB Info / QE Identity.
    pub tcb_signer: String,
    pub pck_crl: CrlInfo,
    pub root_ca_crl: CrlInfo,
    /// Policy and freshness notes (accepted non-UpToDate status, stale
    /// collateral allowed by policy).
    pub warnings: Vec<String>,
    /// What this evaluation did not cover.
    pub not_evaluated: Vec<String>,
}

// --- JSON schemas (PCS v4: TCB Info v3 for TDX, QE Identity v2) ---

#[derive(Deserialize)]
struct SignedTcbInfo<'a> {
    #[serde(rename = "tcbInfo", borrow)]
    body: &'a RawValue,
    signature: String,
}

#[derive(Deserialize)]
struct SignedQeIdentity<'a> {
    #[serde(rename = "enclaveIdentity", borrow)]
    body: &'a RawValue,
    signature: String,
}

/// A TCB Info document (the fields TDX evaluation uses).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcbInfo {
    pub id: String,
    pub version: u32,
    pub issue_date: String,
    pub next_update: String,
    pub fmspc: String,
    pub pce_id: String,
    pub tcb_type: u32,
    pub tcb_evaluation_data_number: u32,
    pub tdx_module: Option<TdxModule>,
    #[serde(default)]
    pub tdx_module_identities: Vec<TdxModuleIdentity>,
    pub tcb_levels: Vec<TcbLevel>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TdxModule {
    pub mrsigner: String,
    pub attributes: String,
    pub attributes_mask: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TdxModuleIdentity {
    pub id: String,
    pub mrsigner: String,
    pub attributes: String,
    pub attributes_mask: String,
    pub tcb_levels: Vec<IsvTcbLevel>,
}

/// A TCB level keyed by an ISVSVN (QE Identity, TDX module identity).
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IsvTcbLevel {
    pub tcb: IsvSvn,
    pub tcb_date: String,
    pub tcb_status: String,
    #[serde(rename = "advisoryIDs", default)]
    pub advisory_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IsvSvn {
    pub isvsvn: u16,
}

/// A platform TCB level.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TcbLevel {
    pub tcb: TcbComponents,
    pub tcb_date: String,
    pub tcb_status: String,
    #[serde(rename = "advisoryIDs", default)]
    pub advisory_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TcbComponents {
    pub sgxtcbcomponents: Vec<Component>,
    pub pcesvn: u16,
    #[serde(default)]
    pub tdxtcbcomponents: Vec<Component>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Component {
    pub svn: u16,
}

/// A QE Identity document.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QeIdentity {
    pub id: String,
    pub version: u32,
    pub issue_date: String,
    pub next_update: String,
    pub tcb_evaluation_data_number: u32,
    pub miscselect: String,
    pub miscselect_mask: String,
    pub attributes: String,
    pub attributes_mask: String,
    pub mrsigner: String,
    pub isvprodid: u16,
    pub tcb_levels: Vec<IsvTcbLevel>,
}

fn signature(hex_sig: &str, what: &str) -> Result<p256::ecdsa::Signature, String> {
    let raw = hex::decode(hex_sig.trim()).map_err(|_| format!("{what} signature is not hex"))?;
    if raw.len() != 64 {
        return Err(format!(
            "{what} signature must be 64 bytes (r || s), got {}",
            raw.len()
        ));
    }
    p256::ecdsa::Signature::from_slice(&raw).map_err(|_| format!("{what} signature is invalid"))
}

/// Parse a TCB Info document and verify its signature under `signer`.
pub(crate) fn verify_tcb_info(
    doc: &[u8],
    signer: &p256::ecdsa::VerifyingKey,
) -> Result<TcbInfo, String> {
    let s: SignedTcbInfo =
        serde_json::from_slice(doc).map_err(|e| format!("TCB Info does not parse: {e}"))?;
    let sig = signature(&s.signature, "TCB Info")?;
    signer
        .verify(s.body.get().as_bytes(), &sig)
        .map_err(|_| "TCB Info signature does not verify under the TCB signing key".to_string())?;
    serde_json::from_str(s.body.get()).map_err(|e| format!("TCB Info body does not parse: {e}"))
}

/// Parse a QE Identity document and verify its signature under `signer`.
pub(crate) fn verify_qe_identity(
    doc: &[u8],
    signer: &p256::ecdsa::VerifyingKey,
) -> Result<QeIdentity, String> {
    let s: SignedQeIdentity =
        serde_json::from_slice(doc).map_err(|e| format!("QE Identity does not parse: {e}"))?;
    let sig = signature(&s.signature, "QE Identity")?;
    signer.verify(s.body.get().as_bytes(), &sig).map_err(|_| {
        "QE Identity signature does not verify under the TCB signing key".to_string()
    })?;
    serde_json::from_str(s.body.get()).map_err(|e| format!("QE Identity body does not parse: {e}"))
}

/// The `fmspc` of a TCB Info document, without verifying it (to pick the
/// document for a platform).
pub(crate) fn tcb_info_fmspc(doc: &[u8]) -> Option<String> {
    let s: SignedTcbInfo = serde_json::from_slice(doc).ok()?;
    let v: serde_json::Value = serde_json::from_str(s.body.get()).ok()?;
    v.get("fmspc")?.as_str().map(str::to_ascii_lowercase)
}

/// `nextUpdate` of a TCB Info or QE Identity document, without verifying it
/// (to decide whether a cached copy needs refreshing).
pub(crate) fn doc_next_update_unverified(doc: &[u8]) -> Option<i64> {
    let v: serde_json::Value = serde_json::from_slice(doc).ok()?;
    let body = v.get("tcbInfo").or_else(|| v.get("enclaveIdentity"))?;
    parse_rfc3339(body.get("nextUpdate")?.as_str()?).ok()
}

fn status_of(s: &str, what: &str) -> Result<TcbStatus, String> {
    TcbStatus::parse(s).map_err(|e| format!("{what}: {e}"))
}

fn hex_field<const N: usize>(h: &str, what: &str) -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    hex::decode_to_slice(h.trim(), &mut out)
        .map_err(|_| format!("{what} must be {N} bytes of hex"))?;
    Ok(out)
}

fn masked_eq(a: &[u8], b: &[u8], mask: &[u8]) -> bool {
    a.len() == b.len()
        && a.len() == mask.len()
        && a.iter().zip(b).zip(mask).all(|((x, y), m)| x & m == y & m)
}

/// Lower `platform` by an out-of-date or revoked QE / TDX module status.
pub fn converge(platform: TcbStatus, other: TcbStatus) -> TcbStatus {
    use TcbStatus::*;
    match other {
        Revoked => Revoked,
        OutOfDate | OutOfDateConfigurationNeeded => match platform {
            UpToDate | SWHardeningNeeded => OutOfDate,
            ConfigurationNeeded | ConfigurationAndSWHardeningNeeded => OutOfDateConfigurationNeeded,
            p => p,
        },
        _ => platform,
    }
}

/// The platform values TCB evaluation needs, from the PCK certificate and the
/// quote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformTcb {
    pub fmspc: [u8; 6],
    pub pce_id: [u8; 2],
    /// The 16 SGX TCB component SVNs from the PCK certificate.
    pub sgx_components: [u8; 16],
    /// PCESVN from the PCK certificate.
    pub pce_svn: u16,
    /// `TEE_TCB_SVN` from the TD report.
    pub tee_tcb_svn: [u8; 16],
    pub mrsigner_seam: [u8; 48],
    pub seam_attributes: u64,
}

/// The outcome of matching a platform against a (verified) TCB Info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformMatch {
    pub status: TcbStatus,
    pub tcb_date: String,
    pub advisory_ids: Vec<String>,
    pub module_identity: Option<String>,
    pub module_status: Option<TcbStatus>,
    pub module_advisory_ids: Vec<String>,
}

/// Steps 4-6 of the module documentation: applicability, TDX module, and the
/// platform TCB level. `info` must already be signature-verified.
pub fn match_platform(info: &TcbInfo, p: &PlatformTcb) -> Result<PlatformMatch, String> {
    if info.id != "TDX" {
        return Err(format!(
            "TCB Info is for '{}', not TDX (fetch it from /tdx/certification/v4/tcb)",
            info.id
        ));
    }
    if info.version < 3 {
        return Err(format!(
            "TCB Info version {} is too old for TDX (need 3)",
            info.version
        ));
    }
    if info.tcb_type != 0 {
        return Err(format!("unsupported TCB Info tcbType {}", info.tcb_type));
    }
    if !info.fmspc.eq_ignore_ascii_case(&hex::encode(p.fmspc)) {
        return Err(format!(
            "TCB Info is for FMSPC {} but the PCK certificate's FMSPC is {}",
            info.fmspc,
            hex::encode(p.fmspc)
        ));
    }
    if !info.pce_id.eq_ignore_ascii_case(&hex::encode(p.pce_id)) {
        return Err(format!(
            "TCB Info is for PCE ID {} but the PCK certificate's is {}",
            info.pce_id,
            hex::encode(p.pce_id)
        ));
    }

    // --- TDX module ---
    let seam_attr = p.seam_attributes.to_le_bytes();
    let module = info
        .tdx_module
        .as_ref()
        .ok_or("TCB Info has no tdxModule (not TDX collateral)")?;
    let check_module = |mrsigner: &str, attr: &str, mask: &str, what: &str| {
        let m: [u8; 48] = hex_field(mrsigner, &format!("{what} mrsigner"))?;
        let a: [u8; 8] = hex_field(attr, &format!("{what} attributes"))?;
        let k: [u8; 8] = hex_field(mask, &format!("{what} attributesMask"))?;
        if m != p.mrsigner_seam {
            return Err(format!(
                "TDX module signer MRSIGNERSEAM {} does not match the TCB Info's {what} ({})",
                hex::encode(p.mrsigner_seam),
                mrsigner
            ));
        }
        if !masked_eq(&seam_attr, &a, &k) {
            return Err(format!(
                "SEAMATTRIBUTES {} do not match the TCB Info's {what}",
                hex::encode(seam_attr)
            ));
        }
        Ok(())
    };
    check_module(
        &module.mrsigner,
        &module.attributes,
        &module.attributes_mask,
        "tdxModule",
    )?;

    let (major, module_svn) = (p.tee_tcb_svn[1], p.tee_tcb_svn[0]);
    let mut module_identity = None;
    let mut module_status = None;
    let mut module_advisory_ids = Vec::new();
    if major != 0 && !info.tdx_module_identities.is_empty() {
        let id = format!("TDX_{major:02X}");
        let ident = info
            .tdx_module_identities
            .iter()
            .find(|m| m.id.eq_ignore_ascii_case(&id))
            .ok_or_else(|| {
                format!(
                    "TCB not supported: the TCB Info has no TDX module identity {id} (TDX module \
                     major version {major})"
                )
            })?;
        check_module(
            &ident.mrsigner,
            &ident.attributes,
            &ident.attributes_mask,
            &format!("TDX module identity {id}"),
        )?;
        let level = ident
            .tcb_levels
            .iter()
            .find(|l| l.tcb.isvsvn <= u16::from(module_svn))
            .ok_or_else(|| {
                format!(
                    "TCB not supported: TDX module {id} SVN {module_svn} is below every TCB \
                     level in the TCB Info"
                )
            })?;
        module_status = Some(status_of(&level.tcb_status, "TDX module TCB level")?);
        module_advisory_ids = level.advisory_ids.clone();
        module_identity = Some(ident.id.clone());
    }
    // With a module identity, TEE_TCB_SVN bytes 0 and 1 (module SVN and
    // version) were judged above; the platform levels start at byte 2.
    let tdx_start = if module_identity.is_some() { 2 } else { 0 };

    for (i, level) in info.tcb_levels.iter().enumerate() {
        let c = &level.tcb;
        if c.sgxtcbcomponents.len() != 16 {
            return Err(format!(
                "TCB Info level {i} has {} SGX components, not 16",
                c.sgxtcbcomponents.len()
            ));
        }
        if c.tdxtcbcomponents.len() != 16 {
            return Err(format!(
                "TCB Info level {i} has {} TDX components, not 16",
                c.tdxtcbcomponents.len()
            ));
        }
        let sgx_ok = c
            .sgxtcbcomponents
            .iter()
            .zip(p.sgx_components)
            .all(|(l, have)| u16::from(have) >= l.svn);
        let tdx_ok = c.tdxtcbcomponents[tdx_start..]
            .iter()
            .zip(&p.tee_tcb_svn[tdx_start..])
            .all(|(l, have)| u16::from(*have) >= l.svn);
        if sgx_ok && p.pce_svn >= c.pcesvn && tdx_ok {
            return Ok(PlatformMatch {
                status: status_of(&level.tcb_status, "platform TCB level")?,
                tcb_date: level.tcb_date.clone(),
                advisory_ids: level.advisory_ids.clone(),
                module_identity,
                module_status,
                module_advisory_ids,
            });
        }
    }
    Err(format!(
        "TCB not supported: the platform TCB (SGX components {:?}, PCESVN {}, TEE_TCB_SVN {}) is \
         below every TCB level in the TCB Info for FMSPC {}",
        p.sgx_components,
        p.pce_svn,
        hex::encode(p.tee_tcb_svn),
        info.fmspc
    ))
}

/// Step 7: the Quoting Enclave against a (verified) QE Identity. Returns the
/// QE's status, its level's date and advisories.
pub fn match_qe(
    id: &QeIdentity,
    qe: &crate::tdx::QeReport,
) -> Result<(TcbStatus, String, Vec<String>), String> {
    if id.id != "TD_QE" {
        return Err(format!(
            "QE Identity is for '{}', not the TD QE (fetch it from /tdx/certification/v4/qe/identity)",
            id.id
        ));
    }
    if id.version != 2 {
        return Err(format!("unsupported QE Identity version {}", id.version));
    }
    let mrsigner: [u8; 32] = hex_field(&id.mrsigner, "QE Identity mrsigner")?;
    if mrsigner != qe.mr_signer || id.isvprodid != qe.isv_prod_id {
        return Err(format!(
            "the Quoting Enclave (MRSIGNER {}, ISVPRODID {}) is not the one the QE Identity \
             describes ({}, {})",
            hex::encode(qe.mr_signer),
            qe.isv_prod_id,
            id.mrsigner,
            id.isvprodid
        ));
    }
    let misc: [u8; 4] = hex_field(&id.miscselect, "QE Identity miscselect")?;
    let misc_mask: [u8; 4] = hex_field(&id.miscselect_mask, "QE Identity miscselectMask")?;
    let (misc, misc_mask) = (u32::from_be_bytes(misc), u32::from_be_bytes(misc_mask));
    if qe.misc_select & misc_mask != misc & misc_mask {
        return Err(format!(
            "QE MISCSELECT 0x{:08x} does not match the QE Identity",
            qe.misc_select
        ));
    }
    let attr: [u8; 16] = hex_field(&id.attributes, "QE Identity attributes")?;
    let attr_mask: [u8; 16] = hex_field(&id.attributes_mask, "QE Identity attributesMask")?;
    if !masked_eq(&qe.attributes, &attr, &attr_mask) {
        return Err(format!(
            "QE ATTRIBUTES {} do not match the QE Identity",
            hex::encode(qe.attributes)
        ));
    }
    match id.tcb_levels.iter().find(|l| l.tcb.isvsvn <= qe.isv_svn) {
        Some(l) => Ok((
            status_of(&l.tcb_status, "QE TCB level")?,
            l.tcb_date.clone(),
            l.advisory_ids.clone(),
        )),
        // Intel's QVL: an ISVSVN below every listed level is revoked.
        None => Ok((TcbStatus::Revoked, String::new(), Vec::new())),
    }
}

/// The verified certificates of a quote's PCK chain.
pub(crate) struct PckChain<'a, 'b> {
    pub root: &'a X509Certificate<'b>,
    pub pck_ca: &'a X509Certificate<'b>,
    pub pck: &'a X509Certificate<'b>,
}

/// Verify every candidate CRL issued by `ca` and keep the newest; error if
/// none is present or none verifies.
fn newest_crl(crls: &[Vec<u8>], ca: &X509Certificate, what: &str) -> Result<VerifiedCrl, String> {
    let mut best: Option<VerifiedCrl> = None;
    let mut errors = Vec::new();
    for der in crls {
        if crl::issuer_raw(der).as_deref() != Some(ca.subject().as_raw()) {
            continue;
        }
        match crl::verify_crl(der, ca) {
            Ok(v) => {
                if best
                    .as_ref()
                    .is_none_or(|b| v.info.this_update > b.info.this_update)
                {
                    best = Some(v);
                }
            }
            Err(e) => errors.push(e),
        }
    }
    best.ok_or_else(|| {
        if errors.is_empty() {
            format!(
                "the collateral has no {what} (a CRL issued by '{}')",
                x509::subject_cn(ca)
            )
        } else {
            errors.join("; ")
        }
    })
}

/// Find the TCB signing certificate: issued by the pinned root, not a CA,
/// valid at `at`, with the expected subject CN.
fn tcb_signer<'a>(
    pool: &'a [(Vec<u8>, X509Certificate<'a>)],
    root: &X509Certificate,
    want_cn: &str,
    at: i64,
) -> Result<&'a X509Certificate<'a>, String> {
    let mut errors = Vec::new();
    for (_, c) in pool {
        if c.issuer().as_raw() != root.subject().as_raw() || x509::subject_cn(c) != want_cn {
            continue;
        }
        let r = x509::verify_issued_by(c, root)
            .and_then(|_| x509::check_validity(c, at, "TCB signing certificate"))
            .and_then(|_| {
                if c.basic_constraints()
                    .ok()
                    .flatten()
                    .is_some_and(|b| b.value.ca)
                {
                    Err("TCB signing certificate is a CA".into())
                } else {
                    Ok(())
                }
            });
        match r {
            Ok(()) => return Ok(c),
            Err(e) => errors.push(e),
        }
    }
    Err(if errors.is_empty() {
        format!(
            "the collateral has no '{want_cn}' certificate issued by '{}' (the TCB Info issuer \
             chain)",
            x509::subject_cn(root)
        )
    } else {
        format!("TCB signing certificate: {}", errors.join("; "))
    })
}

/// Evaluate a TDX platform against `collateral`; see the module
/// documentation. `extra_certs` are further candidates for the TCB signing
/// certificate (e.g. from the verifier's trust store). Errors are failures
/// under `policy` (including revocation and unaccepted statuses).
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate(
    collateral: &Collateral,
    extra_certs: &[Vec<u8>],
    tcb_signer_cn: &str,
    chain: &PckChain<'_, '_>,
    platform: &PlatformTcb,
    qe: &crate::tdx::QeReport,
    policy: &TcbPolicy,
    at: i64,
) -> Result<TcbEvaluation, String> {
    let mut missing = Vec::new();
    let fmspc = hex::encode(platform.fmspc);
    let tcb_doc = collateral
        .tcb_infos
        .iter()
        .find(|d| tcb_info_fmspc(d).as_deref() == Some(fmspc.as_str()));
    if tcb_doc.is_none() {
        missing.push(format!("a TDX TCB Info for FMSPC {fmspc}"));
    }
    if collateral.qe_identities.is_empty() {
        missing.push("the TD QE Identity".to_string());
    }
    if !missing.is_empty() {
        return Err(format!(
            "incomplete Intel collateral: missing {}",
            missing.join(" and ")
        ));
    }
    let mut stale = Vec::new();
    let mut fresh = |what: &str, issued: i64, next: i64| {
        if let Err(e) = crl::check_fresh(what, issued, next, at) {
            stale.push(e);
        }
    };

    // --- CRLs ---
    let root_crl = newest_crl(&collateral.crls, chain.root, "Intel SGX Root CA CRL")?;
    fresh(
        "the Root CA CRL",
        root_crl.info.this_update,
        root_crl.info.next_update,
    );
    if root_crl.revokes(chain.pck_ca) {
        return Err(format!(
            "Revoked: the PCK CA '{}' is revoked by the Root CA CRL",
            x509::subject_cn(chain.pck_ca)
        ));
    }
    let pck_crl = newest_crl(
        &collateral.crls,
        chain.pck_ca,
        &format!("PCK CRL of '{}'", x509::subject_cn(chain.pck_ca)),
    )?;
    fresh(
        "the PCK CRL",
        pck_crl.info.this_update,
        pck_crl.info.next_update,
    );
    if pck_crl.revokes(chain.pck) {
        return Err(format!(
            "Revoked: the PCK certificate (serial {}) is revoked by the CRL of '{}'",
            hex::encode(x509::serial(chain.pck)),
            pck_crl.info.issuer
        ));
    }

    // --- TCB signing certificate ---
    let pool_der: Vec<Vec<u8>> = collateral
        .certs
        .iter()
        .chain(extra_certs)
        .cloned()
        .collect();
    let pool: Vec<(Vec<u8>, X509Certificate)> = pool_der
        .iter()
        .filter_map(|d| x509::parse(d).ok().map(|c| (d.clone(), c)))
        .collect();
    let signer = tcb_signer(&pool, chain.root, tcb_signer_cn, at)?;
    if root_crl.revokes(signer) {
        return Err(format!(
            "Revoked: the TCB signing certificate '{}' is revoked by the Root CA CRL",
            x509::subject_cn(signer)
        ));
    }
    let signer_key = x509::p256_key(signer)?;

    // --- TCB Info ---
    let info = verify_tcb_info(tcb_doc.expect("checked above"), &signer_key)?;
    let (ti_issue, ti_next) = (
        parse_rfc3339(&info.issue_date)?,
        parse_rfc3339(&info.next_update)?,
    );
    fresh("the TCB Info", ti_issue, ti_next);
    let m = match_platform(&info, platform)?;

    // --- QE Identity (the newest valid one) ---
    let mut qe_errors = Vec::new();
    let mut qe_id: Option<QeIdentity> = None;
    for d in &collateral.qe_identities {
        match verify_qe_identity(d, &signer_key) {
            Ok(q) if q.id == "TD_QE" => {
                if qe_id.as_ref().is_none_or(|b| {
                    parse_rfc3339(&q.issue_date).unwrap_or(0)
                        > parse_rfc3339(&b.issue_date).unwrap_or(0)
                }) {
                    qe_id = Some(q);
                }
            }
            Ok(q) => qe_errors.push(format!("QE Identity '{}' is not the TD QE's", q.id)),
            Err(e) => qe_errors.push(e),
        }
    }
    let qe_id = qe_id.ok_or_else(|| qe_errors.join("; "))?;
    let (qi_issue, qi_next) = (
        parse_rfc3339(&qe_id.issue_date)?,
        parse_rfc3339(&qe_id.next_update)?,
    );
    fresh("the QE Identity", qi_issue, qi_next);
    let (qe_status, _qe_date, qe_adv) = match_qe(&qe_id, qe)?;

    // --- converge ---
    let mut status = m.status;
    if let Some(ms) = m.module_status {
        status = converge(status, ms);
    }
    status = converge(status, qe_status);
    let mut advisory_ids: Vec<String> = m
        .advisory_ids
        .iter()
        .chain(&m.module_advisory_ids)
        .chain(&qe_adv)
        .cloned()
        .collect();
    advisory_ids.sort();
    advisory_ids.dedup();

    let mut warnings = Vec::new();
    if !stale.is_empty() {
        if policy.allow_stale_collateral {
            warnings.extend(stale.iter().map(|s| format!("{s} (allowed by policy)")));
        } else {
            return Err(format!("stale Intel collateral: {}", stale.join("; ")));
        }
    }
    let advisories = if advisory_ids.is_empty() {
        "none".to_string()
    } else {
        advisory_ids.join(", ")
    };
    if status == TcbStatus::Revoked {
        return Err(format!(
            "Revoked: Intel lists this platform's TCB as revoked (platform {}, TDX module {}, \
             QE {}; advisories: {advisories})",
            m.status,
            m.module_status.map(|s| s.as_str()).unwrap_or("n/a"),
            qe_status
        ));
    }
    if !policy.accepted.contains(&status) {
        return Err(format!(
            "TCB status {status} is not accepted by policy (accepted: {}); platform {}, TDX \
             module {}, QE {}; advisories: {advisories}; TCB Info for FMSPC {} issued {}, \
             evaluation data number {}",
            policy
                .accepted
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            m.status,
            m.module_status.map(|s| s.as_str()).unwrap_or("n/a"),
            qe_status,
            info.fmspc,
            info.issue_date,
            info.tcb_evaluation_data_number
        ));
    }
    if status != TcbStatus::UpToDate {
        warnings.push(format!(
            "TCB status {status} (accepted by policy); advisories: {advisories}"
        ));
    }
    Ok(TcbEvaluation {
        status,
        platform_status: m.status,
        tcb_date: m.tcb_date,
        tdx_module_identity: m.module_identity,
        tdx_module_status: m.module_status,
        qe_status,
        advisory_ids,
        fmspc: info.fmspc.clone(),
        tcb_evaluation_data_number: info.tcb_evaluation_data_number,
        tcb_info_issue_date: format_rfc3339(ti_issue),
        tcb_info_next_update: format_rfc3339(ti_next),
        qe_identity_issue_date: format_rfc3339(qi_issue),
        qe_identity_next_update: format_rfc3339(qi_next),
        qe_identity_tcb_evaluation_data_number: qe_id.tcb_evaluation_data_number,
        tcb_signer: x509::subject_cn(signer),
        pck_crl: pck_crl.info,
        root_ca_crl: root_crl.info,
        warnings,
        not_evaluated: vec![
            "no minimum tcbEvaluationDataNumber is enforced: collateral that is signed and \
             fresh is accepted even if a newer TCB recovery exists"
                .into(),
        ],
    })
}
