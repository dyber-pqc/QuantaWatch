//! Intel TDX attestation quotes (Intel DCAP, quote format v4 and v5).
//!
//! A TD guest asks the TDX module for a `TDREPORT` carrying 64 bytes of
//! guest-chosen `REPORT_DATA`; the host's Quoting Enclave (QE, an SGX enclave)
//! turns it into a **quote** signed with an ECDSA P-256 *attestation key*. The
//! QE proves that key is its own with a *QE report* (an SGX report whose
//! `REPORT_DATA` hashes the key) signed by the platform's **PCK** (Provisioning
//! Certification Key), whose certificate Intel issues:
//! `PCK <- Intel SGX PCK Platform/Processor CA <- Intel SGX Root CA`.
//!
//! [`verify_quote`] checks a quote **offline**:
//!
//! 1. structure: version 4 (TD report body) or 5 (body type 2 = TD 1.0 or
//!    3 = TD 1.5), attestation key type 2 (ECDSA-256-with-P-256), TEE type
//!    0x81 (TDX), certification data type 6 (QE report) wrapping type 5 (PEM
//!    PCK certificate chain); every length field is bounds-checked;
//! 2. the PCK certificate chains to the **pinned Intel SGX Root CA**: root
//!    self-signed, root -> PCK Platform/Processor CA -> PCK, all
//!    ECDSA P-256 / SHA-256 signatures verified, issuers are CAs, everything
//!    valid at `at`;
//! 3. the QE report signature verifies under the PCK key;
//! 4. the QE report's `REPORT_DATA` is `SHA-256(attestation key || QE
//!    authentication data)` followed by 32 zero bytes, i.e. the attestation
//!    key belongs to that QE;
//! 5. the QE is Intel's TD Quoting Enclave: its `MRSIGNER` and `ISVPRODID`
//!    equal the pinned values ([`INTEL_TD_QE_MRSIGNER`],
//!    [`INTEL_TD_QE_ISV_PROD_ID`]) and it is not a debug enclave. Without this
//!    an enclave written by the host (which, on Flexible Launch Control
//!    platforms, may launch any enclave) could obtain a PCK-certified key and
//!    sign arbitrary TD quotes;
//! 6. the quote signature over the header and TD report body verifies under
//!    the attestation key;
//! 7. `REPORT_DATA` equals the expected 32-byte binding value followed by 32
//!    zero bytes.
//!
//! [`verify_quote_with`] additionally evaluates **Intel PCS collateral**
//! ([`crate::pcs`]): the TCB Info for the PCK certificate's FMSPC and the TD
//! QE Identity (signatures chained to the pinned root), the PCK and Root CA
//! CRLs (signatures, freshness, revocation of the PCK, its CA and the TCB
//! signing certificate), and Intel's TCB-level algorithm over the PCK
//! certificate's SGX TCB components and PCESVN, the quote's `TEE_TCB_SVN`
//! and the TDX module identities. The verdict then carries the TCB status,
//! advisory IDs and collateral dates, and a [`TcbPolicy`] decides which
//! statuses pass (default: `UpToDate` only; `Revoked` never).
//!
//! Without collateral ([`verify_quote`], or no collateral supplied) none of
//! that is checked and the verdict says so ([`TcbStatus::NotEvaluated`],
//! [`NOT_EVALUATED`]): a quote from an out-of-date or revoked platform then
//! still verifies.
//!
//! Layouts follow Intel's *Intel TDX DCAP Quoting Library API* (quote v4
//! `Quote Header`, `TD Quote Body`, `ECDSA Quote Signature Data Structure`,
//! `QE Report Certification Data`) and *Intel SGX ECDSA Quote Library API*
//! (`SGX Report Body`, certification data types); the v5 framing (body type
//! and size before the body) is from the TDX 1.5 additions to the same API.
//! Integer fields are little-endian; ECDSA signatures are `r || s` and public
//! keys `x || y`, each coordinate 32 bytes big-endian.

use p256::ecdsa::signature::Verifier;
use x509_parser::der_parser::der::parse_der;
use x509_parser::prelude::*;

use crate::collateral::Collateral;
use crate::pcs::{self, PlatformTcb};
pub use crate::pcs::{TcbEvaluation, TcbPolicy, TcbStatus};
use crate::x509;

/// Subject CN of the certificate Intel signs TCB Info and QE Identity
/// documents with (issued by the Intel SGX Root CA).
pub const INTEL_TCB_SIGNING_CN: &str = "Intel SGX TCB Signing";

/// The Intel SGX Root CA (`CN=Intel SGX Root CA`, ECDSA P-256), as published
/// by Intel at
/// <https://certificates.trustedservices.intel.com/Intel_SGX_Provisioning_Certification_RootCA.cer>
/// (DER; re-encoded here as PEM).
pub const INTEL_SGX_ROOT_CA_PEM: &str = include_str!("../certs/intel_sgx_root_ca.crt");

/// SHA-256 fingerprint of the DER Intel SGX Root CA certificate QuantaWatch
/// trusts. Computed over the certificate downloaded from the Intel URL above
/// on 2026-12-07 and cross-checked against the root in the
/// `SGX-PCK-CRL-Issuer-Chain` returned by Intel PCS
/// (`api.trustedservices.intel.com/sgx/certification/v4/pckcrl`) the same
/// day. Valid 2018-05-21 to 2049-12-31; re-checked by the unit tests.
pub const INTEL_SGX_ROOT_CA_SHA256: &str =
    "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3";

/// The two Intel intermediates the root issues PCK certificates through
/// (`Intel SGX PCK Platform CA`, `Intel SGX PCK Processor CA`), from the same
/// PCS issuer chains. Quotes normally carry their own intermediate; these are
/// only extra path candidates, and trust still comes from the root pin.
pub const INTEL_SGX_PCK_CA_CHAIN_PEM: &str = include_str!("../certs/intel_sgx_pck_ca_chain.crt");

/// `MRSIGNER` of Intel's TD Quoting Enclave, from the TD QE Identity served by
/// Intel PCS (`api.trustedservices.intel.com/tdx/certification/v4/qe/identity`,
/// `"id":"TD_QE"`), retrieved 2026-12-07.
pub const INTEL_TD_QE_MRSIGNER: &str =
    "dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5";
/// `ISVPRODID` of Intel's TD Quoting Enclave (same source).
pub const INTEL_TD_QE_ISV_PROD_ID: u16 = 2;
/// The `QE_VENDOR_ID` Intel's quoting enclaves put in the quote header.
pub const INTEL_QE_VENDOR_ID: [u8; 16] = [
    0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9, 0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07,
];

pub const HEADER_LEN: usize = 48;
/// TD 1.0 report body (quote v4, or v5 body type 2).
pub const TD10_BODY_LEN: usize = 584;
/// TD 1.5 report body (quote v5 body type 3): TD 1.0 plus `TEE_TCB_SVN2` and
/// `MRSERVICETD`.
pub const TD15_BODY_LEN: usize = 648;
/// SGX report body (the QE report).
pub const QE_REPORT_LEN: usize = 384;
/// Attestation key type ECDSA-256-with-P-256.
pub const ATT_KEY_TYPE_ECDSA_P256: u16 = 2;
/// Header `TEE_TYPE` of a TDX quote (SGX is 0).
pub const TEE_TYPE_TDX: u32 = 0x81;
/// Certification data type: PEM PCK leaf || intermediate || root.
pub const CERT_DATA_PCK_CHAIN: u16 = 5;
/// Certification data type: QE report certification data.
pub const CERT_DATA_QE_REPORT: u16 = 6;

/// `TD_ATTRIBUTES.DEBUG`: the host can read and modify TD memory.
pub const TD_ATTR_DEBUG: u64 = 1 << 0;
/// `TD_ATTRIBUTES.SEPT_VE_DISABLE`.
pub const TD_ATTR_SEPT_VE_DISABLE: u64 = 1 << 28;
/// `TD_ATTRIBUTES.MIGRATABLE`.
pub const TD_ATTR_MIGRATABLE: u64 = 1 << 29;
/// `TD_ATTRIBUTES.PKS`.
pub const TD_ATTR_PKS: u64 = 1 << 30;
/// `TD_ATTRIBUTES.KL`.
pub const TD_ATTR_KL: u64 = 1 << 31;
/// `TD_ATTRIBUTES.PERFMON`.
pub const TD_ATTR_PERFMON: u64 = 1 << 63;

/// SGX enclave `ATTRIBUTES.DEBUG` (first byte, bit 1).
const SGX_ATTR_DEBUG: u8 = 0x02;

const OID_SGX_EXTENSIONS: &str = "1.2.840.113741.1.13.1";
const OID_SGX_TCB: &str = "1.2.840.113741.1.13.1.2";
const OID_SGX_PCE_ID: &str = "1.2.840.113741.1.13.1.3";
const OID_SGX_FMSPC: &str = "1.2.840.113741.1.13.1.4";
/// Present only in multi-package (platform) PCK certificates.
const OID_SGX_PLATFORM_INSTANCE_ID: &str = "1.2.840.113741.1.13.1.6";

/// What a verdict without collateral does not evaluate; see the module
/// documentation.
pub const NOT_EVALUATED: &str = "TCB status not evaluated: no Intel PCS collateral was supplied \
     (TCB Info, QE Identity, PCK and Root CA CRLs), so the platform's TCB level and the \
     revocation of its PCK certificate were not checked and an out-of-date or revoked platform \
     still verifies";

fn decode_pin(h: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    hex::decode_to_slice(h, &mut out).expect("pinned hex constant");
    out
}

/// Which Intel root, intermediates and Quoting Enclave a verifier trusts.
#[derive(Debug, Clone)]
pub struct TdxTrust {
    /// Pinned root fingerprints (SHA-256 of DER).
    pub root_sha256: Vec<[u8; 32]>,
    /// Candidate root / intermediate certificates (DER), in addition to the
    /// chain inside the quote. Only paths that end in a pinned root are
    /// accepted, so adding certificates here never adds trust.
    pub certs: Vec<Vec<u8>>,
    /// Required QE `MRSIGNER`.
    pub qe_mrsigner: [u8; 32],
    /// Required QE `ISVPRODID`.
    pub qe_isv_prod_id: u16,
    /// Subject CN the TCB Info / QE Identity signing certificate must have
    /// (it must also be issued by a pinned root).
    pub tcb_signer_cn: String,
}

impl TdxTrust {
    /// The pinned Intel SGX Root CA, Intel's PCK CAs, and Intel's TD QE.
    pub fn intel() -> Self {
        let mut certs = Vec::new();
        for pem in [INTEL_SGX_ROOT_CA_PEM, INTEL_SGX_PCK_CA_CHAIN_PEM] {
            certs.extend(
                crate::sev::certs_from_pem_or_der(pem.as_bytes()).expect("embedded Intel chain"),
            );
        }
        Self {
            root_sha256: vec![decode_pin(INTEL_SGX_ROOT_CA_SHA256)],
            certs,
            qe_mrsigner: decode_pin(INTEL_TD_QE_MRSIGNER),
            qe_isv_prod_id: INTEL_TD_QE_ISV_PROD_ID,
            tcb_signer_cn: INTEL_TCB_SIGNING_CN.into(),
        }
    }

    /// Add candidate intermediates / roots.
    pub fn add_certs(&mut self, ders: impl IntoIterator<Item = Vec<u8>>) {
        for d in ders {
            if !self.certs.contains(&d) {
                self.certs.push(d);
            }
        }
    }
}

impl Default for TdxTrust {
    fn default() -> Self {
        Self::intel()
    }
}

/// Bounds-checked little-endian reader: every read fails cleanly instead of
/// panicking on short input.
struct Reader<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or_else(|| format!("TDX quote is truncated ({what})"))?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn arr<const N: usize>(&mut self, what: &str) -> Result<[u8; N], String> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N, what)?);
        Ok(out)
    }
    fn u16(&mut self, what: &str) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.arr(what)?))
    }
    fn u32(&mut self, what: &str) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.arr(what)?))
    }
    fn u64(&mut self, what: &str) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.arr(what)?))
    }
    fn rest(&self) -> &'a [u8] {
        &self.b[self.pos.min(self.b.len())..]
    }
}

/// A TD report body (`TD_QUOTE_BODY`).
#[derive(Debug, Clone, PartialEq)]
pub struct TdReport {
    pub tee_tcb_svn: [u8; 16],
    pub mr_seam: [u8; 48],
    pub mrsigner_seam: [u8; 48],
    pub seam_attributes: u64,
    pub td_attributes: u64,
    pub xfam: u64,
    pub mr_td: [u8; 48],
    pub mr_config_id: [u8; 48],
    pub mr_owner: [u8; 48],
    pub mr_owner_config: [u8; 48],
    pub rtmr: [[u8; 48]; 4],
    pub report_data: [u8; 64],
    /// TD 1.5 bodies only.
    pub tee_tcb_svn2: Option<[u8; 16]>,
    /// TD 1.5 bodies only.
    pub mr_servicetd: Option<[u8; 48]>,
}

fn parse_td_body(b: &[u8], td15: bool) -> Result<TdReport, String> {
    let mut r = Reader::new(b);
    let w = "TD report body";
    Ok(TdReport {
        tee_tcb_svn: r.arr(w)?,
        mr_seam: r.arr(w)?,
        mrsigner_seam: r.arr(w)?,
        seam_attributes: r.u64(w)?,
        td_attributes: r.u64(w)?,
        xfam: r.u64(w)?,
        mr_td: r.arr(w)?,
        mr_config_id: r.arr(w)?,
        mr_owner: r.arr(w)?,
        mr_owner_config: r.arr(w)?,
        rtmr: [r.arr(w)?, r.arr(w)?, r.arr(w)?, r.arr(w)?],
        report_data: r.arr(w)?,
        tee_tcb_svn2: if td15 { Some(r.arr(w)?) } else { None },
        mr_servicetd: if td15 { Some(r.arr(w)?) } else { None },
    })
}

/// The SGX report body of the Quoting Enclave.
#[derive(Debug, Clone, PartialEq)]
pub struct QeReport {
    pub cpu_svn: [u8; 16],
    pub misc_select: u32,
    pub attributes: [u8; 16],
    pub mr_enclave: [u8; 32],
    pub mr_signer: [u8; 32],
    pub isv_prod_id: u16,
    pub isv_svn: u16,
    pub report_data: [u8; 64],
}

fn parse_qe_report(b: &[u8; QE_REPORT_LEN]) -> Result<QeReport, String> {
    let mut r = Reader::new(b);
    let w = "QE report";
    let cpu_svn = r.arr(w)?;
    let misc_select = r.u32(w)?;
    r.take(28, w)?;
    let attributes = r.arr(w)?;
    let mr_enclave = r.arr(w)?;
    r.take(32, w)?;
    let mr_signer = r.arr(w)?;
    r.take(96, w)?;
    let isv_prod_id = r.u16(w)?;
    let isv_svn = r.u16(w)?;
    r.take(60, w)?;
    Ok(QeReport {
        cpu_svn,
        misc_select,
        attributes,
        mr_enclave,
        mr_signer,
        isv_prod_id,
        isv_svn,
        report_data: r.arr(w)?,
    })
}

/// A decoded (not yet verified) TDX quote.
#[derive(Debug, Clone, PartialEq)]
pub struct TdxQuote {
    pub version: u16,
    pub att_key_type: u16,
    pub tee_type: u32,
    pub qe_vendor_id: [u8; 16],
    pub user_data: [u8; 20],
    /// 2 = TD 1.0, 3 = TD 1.5 (always 2 for a v4 quote).
    pub body_type: u16,
    pub body: TdReport,
    /// Bytes covered by the quote signature (header through body).
    pub signed_len: usize,
    /// Quote signature `r || s`.
    pub signature: [u8; 64],
    /// Attestation public key `x || y`.
    pub attestation_key: [u8; 64],
    pub qe_report_raw: [u8; QE_REPORT_LEN],
    pub qe_report: QeReport,
    /// QE report signature `r || s` (by the PCK).
    pub qe_report_signature: [u8; 64],
    pub qe_auth_data: Vec<u8>,
    /// Type of the certification data nested in the QE report certification
    /// data (5 = PEM PCK chain).
    pub pck_cert_data_type: u16,
    pub pck_cert_data: Vec<u8>,
}

/// Decode a TDX DCAP quote (v4, or v5 with a TD report body).
pub fn parse_quote(b: &[u8]) -> Result<TdxQuote, String> {
    let mut r = Reader::new(b);
    let version = r.u16("header")?;
    if version != 4 && version != 5 {
        return Err(format!(
            "unsupported TDX quote version {version} (expected 4 or 5)"
        ));
    }
    let att_key_type = r.u16("header")?;
    if att_key_type != ATT_KEY_TYPE_ECDSA_P256 {
        return Err(format!(
            "quote attestation key type {att_key_type} is not ECDSA-256-with-P-256"
        ));
    }
    let tee_type = r.u32("header")?;
    if tee_type != TEE_TYPE_TDX {
        return Err(format!(
            "not a TDX quote (TEE type 0x{tee_type:x}; TDX is 0x{TEE_TYPE_TDX:x})"
        ));
    }
    r.take(4, "header")?; // reserved
    let qe_vendor_id = r.arr("header")?;
    let user_data = r.arr("header")?;

    let (body_type, body) = if version == 4 {
        (
            2,
            parse_td_body(r.take(TD10_BODY_LEN, "TD report body")?, false)?,
        )
    } else {
        let body_type = r.u16("body descriptor")?;
        let size = r.u32("body descriptor")? as usize;
        let want = match body_type {
            2 => TD10_BODY_LEN,
            3 => TD15_BODY_LEN,
            1 => return Err("quote v5 carries an SGX enclave report, not a TD report".into()),
            t => return Err(format!("unknown quote v5 body type {t}")),
        };
        if size != want {
            return Err(format!(
                "quote v5 body type {body_type} must be {want} bytes, got {size}"
            ));
        }
        (
            body_type,
            parse_td_body(r.take(size, "TD report body")?, body_type == 3)?,
        )
    };
    let signed_len = r.pos;

    let sig_len = r.u32("signature data length")? as usize;
    let sig_data = r.take(sig_len, "signature data")?;
    if r.rest().iter().any(|x| *x != 0) {
        return Err("unexpected bytes after the quote signature data".into());
    }

    let mut s = Reader::new(sig_data);
    let signature = s.arr("quote signature")?;
    let attestation_key = s.arr("attestation key")?;
    let cert_type = s.u16("certification data")?;
    let cert_len = s.u32("certification data")? as usize;
    let cert = s.take(cert_len, "certification data")?;
    if !s.rest().is_empty() {
        return Err("signature data length does not match its contents".into());
    }
    if cert_type != CERT_DATA_QE_REPORT {
        return Err(format!(
            "certification data type {cert_type} is not supported (expected \
             {CERT_DATA_QE_REPORT}, QE report certification data)"
        ));
    }

    let mut c = Reader::new(cert);
    let qe_report_raw: [u8; QE_REPORT_LEN] = c.arr("QE report")?;
    let qe_report_signature = c.arr("QE report signature")?;
    let auth_len = c.u16("QE authentication data")? as usize;
    let qe_auth_data = c.take(auth_len, "QE authentication data")?.to_vec();
    let pck_cert_data_type = c.u16("PCK certification data")?;
    let pck_len = c.u32("PCK certification data")? as usize;
    let pck_cert_data = c.take(pck_len, "PCK certification data")?.to_vec();
    if !c.rest().is_empty() {
        return Err("QE report certification data length does not match its contents".into());
    }

    Ok(TdxQuote {
        version,
        att_key_type,
        tee_type,
        qe_vendor_id,
        user_data,
        body_type,
        body,
        signed_len,
        signature,
        attestation_key,
        qe_report: parse_qe_report(&qe_report_raw)?,
        qe_report_raw,
        qe_report_signature,
        qe_auth_data,
        pck_cert_data_type,
        pck_cert_data,
    })
}

/// Decoded `TD_ATTRIBUTES` flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TdAttributes {
    pub debug: bool,
    pub sept_ve_disable: bool,
    pub migratable: bool,
    pub pks: bool,
    pub kl: bool,
    pub perfmon: bool,
}

impl TdAttributes {
    pub fn from_raw(a: u64) -> Self {
        Self {
            debug: a & TD_ATTR_DEBUG != 0,
            sept_ve_disable: a & TD_ATTR_SEPT_VE_DISABLE != 0,
            migratable: a & TD_ATTR_MIGRATABLE != 0,
            pks: a & TD_ATTR_PKS != 0,
            kl: a & TD_ATTR_KL != 0,
            perfmon: a & TD_ATTR_PERFMON != 0,
        }
    }
}

/// What a successful verification established.
#[derive(Debug, Clone, PartialEq)]
pub struct TdxVerdict {
    pub version: u16,
    /// "TD 1.0" or "TD 1.5".
    pub body: &'static str,
    /// Fingerprint of the pinned root the PCK chain ended in.
    pub root_fingerprint: String,
    /// Subject CNs from the root down to the PCK certificate.
    pub chain: Vec<String>,
    /// The PCK certificate's FMSPC (selects the TCB Info to fetch from PCS).
    pub fmspc: Option<String>,
    pub pce_id: Option<String>,
    /// `platform` or `processor`: which PCK CA (and PCK CRL) the PCK
    /// certificate belongs to.
    pub pck_ca: Option<&'static str>,
    pub mr_td: String,
    pub rtmr: [String; 4],
    pub mr_config_id: String,
    pub mr_owner: String,
    pub mr_owner_config: String,
    pub mr_seam: String,
    pub mrsigner_seam: String,
    pub seam_attributes: u64,
    pub td_attributes: u64,
    pub attributes: TdAttributes,
    pub xfam: u64,
    pub tee_tcb_svn: String,
    pub tee_tcb_svn2: Option<String>,
    pub mr_servicetd: Option<String>,
    pub report_data: String,
    pub qe_vendor_id: String,
    pub qe_mrenclave: String,
    pub qe_mrsigner: String,
    pub qe_isv_prod_id: u16,
    pub qe_isv_svn: u16,
    pub attestation_key: String,
    /// The TCB status the policy accepted, or [`TcbStatus::NotEvaluated`]
    /// when no collateral was supplied.
    pub tcb_status: TcbStatus,
    /// Details of the collateral evaluation, when there was one.
    pub tcb: Option<TcbEvaluation>,
    /// What this verdict did not evaluate.
    pub not_evaluated: Vec<String>,
    pub warnings: Vec<String>,
}

impl TdxVerdict {
    /// Hex of RTMR `i` (0..=3).
    pub fn rtmr(&self, i: u32) -> Option<&str> {
        self.rtmr.get(i as usize).map(String::as_str)
    }
}

/// Every certificate in a type-5 certification data blob (PEM, leaf first;
/// a trailing NUL, as some quote generators append, is tolerated).
pub fn pck_chain_from_pem(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let end = data
        .iter()
        .rposition(|b| !matches!(b, 0 | b'\n' | b'\r' | b' ' | b'\t'))
        .map_or(0, |i| i + 1);
    let mut out = Vec::new();
    for pem in x509_parser::pem::Pem::iter_from_buffer(&data[..end]) {
        let pem = pem.map_err(|e| format!("bad PEM in the quote's PCK certificate chain: {e}"))?;
        if pem.label == "CERTIFICATE" {
            out.push(pem.contents);
        }
    }
    if out.is_empty() {
        return Err("the quote's PCK certificate chain holds no certificate".into());
    }
    Ok(out)
}

/// The (OID, value) entries of Intel's SGX extension
/// (`1.2.840.113741.1.13.1`, a SEQUENCE of SEQUENCE { OID, value }), passed
/// to `f` until it returns `Some`.
fn sgx_ext_find<T>(
    c: &X509Certificate,
    f: impl Fn(&str, &x509_parser::der_parser::ber::BerObject) -> Option<T>,
) -> Option<T> {
    let ext = c
        .iter_extensions()
        .find(|e| e.oid.to_id_string() == OID_SGX_EXTENSIONS)?;
    let (_, seq) = parse_der(ext.value).ok()?;
    for item in seq.as_sequence().ok()? {
        let Ok(pair) = item.as_sequence() else {
            continue;
        };
        if pair.len() != 2 {
            continue;
        }
        let Ok(oid) = pair[0].as_oid() else {
            continue;
        };
        if let Some(v) = f(&oid.to_id_string(), &pair[1]) {
            return Some(v);
        }
    }
    None
}

/// One value of Intel's SGX extension when the value is an OCTET STRING.
fn sgx_ext_octets(c: &X509Certificate, oid: &str) -> Option<Vec<u8>> {
    sgx_ext_find(c, |o, v| {
        (o == oid)
            .then(|| v.as_slice().ok().map(<[u8]>::to_vec))
            .flatten()
    })
}

/// The SGX TCB in a PCK certificate (`1.2.840.113741.1.13.1.2`): the 16
/// component SVNs (`.2.1` .. `.2.16`) and the PCESVN (`.2.17`).
pub fn pck_tcb(c: &X509Certificate) -> Option<([u8; 16], u16)> {
    sgx_ext_find(c, |o, v| {
        if o != OID_SGX_TCB {
            return None;
        }
        let mut comps = [None; 16];
        let mut pcesvn = None;
        for e in v.as_sequence().ok()? {
            let kv = e.as_sequence().ok()?;
            if kv.len() != 2 {
                return None;
            }
            let oid = kv[0].as_oid().ok()?.to_id_string();
            let idx: usize = oid.strip_prefix("1.2.840.113741.1.13.1.2.")?.parse().ok()?;
            match idx {
                1..=16 => comps[idx - 1] = Some(u8::try_from(kv[1].as_u64().ok()?).ok()?),
                17 => pcesvn = Some(u16::try_from(kv[1].as_u64().ok()?).ok()?),
                _ => {}
            }
        }
        let mut out = [0u8; 16];
        for (o, c) in out.iter_mut().zip(comps) {
            *o = c?;
        }
        Some((out, pcesvn?))
    })
}

/// `platform` or `processor` from the PCK CA's name (Intel issues PCK
/// certificates from the "Intel SGX PCK Platform CA" or "... Processor CA").
fn pck_ca_kind(issuer_cn: &str) -> Option<&'static str> {
    let l = issuer_cn.to_ascii_lowercase();
    if l.contains("platform") {
        Some("platform")
    } else if l.contains("processor") {
        Some("processor")
    } else {
        None
    }
}

/// What a collateral fetcher needs from a quote, without verifying it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PckInfo {
    /// Lower-case hex FMSPC.
    pub fmspc: String,
    /// `platform` or `processor`.
    pub ca: &'static str,
}

/// The FMSPC and PCK CA kind of a quote's PCK certificate (unverified: only
/// used to choose which collateral to fetch).
pub fn pck_info(quote: &[u8]) -> Result<PckInfo, String> {
    let q = parse_quote(quote)?;
    if q.pck_cert_data_type != CERT_DATA_PCK_CHAIN {
        return Err("the quote does not embed its PCK certificate chain".into());
    }
    let certs = pck_chain_from_pem(&q.pck_cert_data)?;
    let pck = x509::parse(&certs[0]).map_err(|e| format!("PCK certificate: {e}"))?;
    let fmspc = sgx_ext_octets(&pck, OID_SGX_FMSPC)
        .filter(|f| f.len() == 6)
        .ok_or("PCK certificate has no FMSPC")?;
    let issuer_cn = pck
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .unwrap_or_default()
        .to_string();
    let ca = pck_ca_kind(&issuer_cn).ok_or_else(|| {
        format!("PCK issuer '{issuer_cn}' is neither a Platform nor a Processor CA")
    })?;
    Ok(PckInfo {
        fmspc: hex::encode(fmspc),
        ca,
    })
}

/// A path pinned root -> intermediate -> PCK: indices into the pool, the
/// root fingerprint and the subject CNs.
struct ChainPath {
    root: usize,
    inter: usize,
    root_fingerprint: String,
    names: Vec<String>,
}

/// Find a path pinned root -> intermediate -> `pck`, all valid at `at`.
fn chain_to_pinned_root(
    pck: &X509Certificate,
    pool: &[(&Vec<u8>, X509Certificate)],
    trust: &TdxTrust,
    at: i64,
) -> Result<ChainPath, String> {
    let roots: Vec<usize> = (0..pool.len())
        .filter(|i| trust.root_sha256.contains(&x509::sha256(pool[*i].0)))
        .collect();
    if roots.is_empty() {
        return Err("no pinned Intel SGX root CA is available to the verifier".into());
    }
    let mut errors = Vec::new();
    for ri in roots {
        let (root_der, root) = (&pool[ri].0, &pool[ri].1);
        if let Err(e) = x509::verify_issued_by(root, root)
            .and_then(|_| x509::require_ca(root, "Intel root CA"))
            .and_then(|_| x509::check_validity(root, at, "Intel root CA"))
        {
            errors.push(e);
            continue;
        }
        for (ii, (inter_der, inter)) in pool.iter().enumerate() {
            if inter_der == root_der || inter.issuer().as_raw() != root.subject().as_raw() {
                continue;
            }
            if pck.issuer().as_raw() != inter.subject().as_raw() {
                continue;
            }
            let r = x509::verify_issued_by(inter, root)
                .and_then(|_| x509::require_ca(inter, "PCK CA"))
                .and_then(|_| x509::check_validity(inter, at, "PCK CA"))
                .and_then(|_| x509::verify_issued_by(pck, inter))
                .and_then(|_| x509::check_validity(pck, at, "PCK certificate"));
            match r {
                Ok(()) => {
                    return Ok(ChainPath {
                        root: ri,
                        inter: ii,
                        root_fingerprint: hex::encode(x509::sha256(root_der)),
                        names: vec![
                            x509::subject_cn(root),
                            x509::subject_cn(inter),
                            x509::subject_cn(pck),
                        ],
                    })
                }
                Err(e) => errors.push(e),
            }
        }
    }
    if errors.is_empty() {
        errors.push(format!(
            "no PCK CA issued by a pinned root issued '{}'",
            x509::subject_cn(pck)
        ));
    }
    Err(format!(
        "PCK certificate does not chain to a pinned Intel SGX root: {}",
        errors.join("; ")
    ))
}

fn p256_signature(rs: &[u8; 64], what: &str) -> Result<p256::ecdsa::Signature, String> {
    p256::ecdsa::Signature::from_slice(rs).map_err(|_| format!("{what} scalars are invalid"))
}

/// Verify a TDX quote offline and check that its `REPORT_DATA` =
/// `expected_report_data || 0^32`. `at` (UNIX seconds) is when certificate
/// validity is evaluated. No Intel collateral is used: the verdict's TCB
/// status is [`TcbStatus::NotEvaluated`]. See [`verify_quote_with`].
pub fn verify_quote(
    quote: &[u8],
    expected_report_data: &[u8; 32],
    trust: &TdxTrust,
    at: i64,
) -> Result<TdxVerdict, String> {
    verify_quote_with(
        quote,
        expected_report_data,
        trust,
        None,
        &TcbPolicy::default(),
        at,
    )
}

/// [`verify_quote`], plus the platform's TCB evaluated against Intel
/// `collateral` (when given) under `policy`; `at` is also when collateral
/// freshness is judged. See the module documentation and [`crate::pcs`].
pub fn verify_quote_with(
    quote: &[u8],
    expected_report_data: &[u8; 32],
    trust: &TdxTrust,
    collateral: Option<&Collateral>,
    policy: &TcbPolicy,
    at: i64,
) -> Result<TdxVerdict, String> {
    let q = parse_quote(quote)?;
    if q.pck_cert_data_type != CERT_DATA_PCK_CHAIN {
        return Err(format!(
            "the quote does not embed its PCK certificate chain (certification data type {}; \
             only type {CERT_DATA_PCK_CHAIN}, PEM chain, is supported)",
            q.pck_cert_data_type
        ));
    }

    // --- PCK certificate chain ---
    let mut certs = pck_chain_from_pem(&q.pck_cert_data)?;
    let pck_der = certs.remove(0);
    let pck = x509::parse(&pck_der).map_err(|e| format!("PCK certificate: {e}"))?;
    let mut pool_der = trust.certs.clone();
    for c in certs {
        if !pool_der.contains(&c) {
            pool_der.push(c);
        }
    }
    let pool: Vec<(&Vec<u8>, X509Certificate)> = pool_der
        .iter()
        .filter_map(|d| x509::parse(d).ok().map(|c| (d, c)))
        .collect();
    let path = chain_to_pinned_root(&pck, &pool, trust, at)?;

    // --- QE report, signed by the PCK ---
    let pck_key = x509::p256_key(&pck)?;
    let sig = p256_signature(&q.qe_report_signature, "QE report signature")?;
    pck_key
        .verify(&q.qe_report_raw, &sig)
        .map_err(|_| "QE report signature does not verify under the PCK key".to_string())?;

    // --- the attestation key belongs to that QE ---
    let mut bound = q.attestation_key.to_vec();
    bound.extend_from_slice(&q.qe_auth_data);
    let want = x509::sha256(&bound);
    if q.qe_report.report_data[..32] != want
        || q.qe_report.report_data[32..].iter().any(|b| *b != 0)
    {
        return Err(
            "QE report data does not bind the attestation key (SHA-256 of attestation key || \
             QE authentication data mismatch)"
                .into(),
        );
    }

    // --- the QE is Intel's TD Quoting Enclave ---
    if q.qe_report.mr_signer != trust.qe_mrsigner || q.qe_report.isv_prod_id != trust.qe_isv_prod_id
    {
        return Err(format!(
            "quoting enclave is not the trusted TD QE (MRSIGNER {}, ISVPRODID {}; expected {} / {})",
            hex::encode(q.qe_report.mr_signer),
            q.qe_report.isv_prod_id,
            hex::encode(trust.qe_mrsigner),
            trust.qe_isv_prod_id
        ));
    }
    if q.qe_report.attributes[0] & SGX_ATTR_DEBUG != 0 {
        return Err("quoting enclave runs in debug mode".into());
    }

    // --- quote signature, by the attestation key ---
    let mut point = vec![0x04];
    point.extend_from_slice(&q.attestation_key);
    let ak = p256::ecdsa::VerifyingKey::from_sec1_bytes(&point)
        .map_err(|_| "quote attestation key is not a valid P-256 point".to_string())?;
    let sig = p256_signature(&q.signature, "quote signature")?;
    ak.verify(&quote[..q.signed_len], &sig).map_err(|_| {
        "quote signature does not verify under the attestation key (quote tampered?)".to_string()
    })?;

    // --- binding ---
    let b = &q.body;
    if b.report_data[..32] != expected_report_data[..]
        || b.report_data[32..].iter().any(|x| *x != 0)
    {
        return Err(format!(
            "REPORT_DATA mismatch: quote carries {} but the quote payload hashes to {}",
            hex::encode(b.report_data),
            hex::encode(expected_report_data)
        ));
    }

    let attributes = TdAttributes::from_raw(b.td_attributes);
    let mut warnings = Vec::new();
    if attributes.debug {
        warnings.push("TD is in debug mode: the host can read and modify TD memory".into());
    }
    if attributes.migratable {
        warnings.push("TD is migratable".into());
    }

    // --- Intel collateral: TCB level and revocation ---
    let fmspc = sgx_ext_octets(&pck, OID_SGX_FMSPC);
    let pce_id = sgx_ext_octets(&pck, OID_SGX_PCE_ID);
    let pck_ca = pck_ca_kind(&x509::subject_cn(&pool[path.inter].1));
    let collateral = collateral.filter(|c| !c.is_empty());
    let (tcb, not_evaluated) = match collateral {
        None if policy.require_collateral => {
            return Err(format!(
                "Intel TCB collateral is required by policy but none was supplied (FMSPC {}, \
                 PCK {} CA)",
                fmspc
                    .as_deref()
                    .map(hex::encode)
                    .unwrap_or_else(|| "?".into()),
                pck_ca.unwrap_or("?")
            ))
        }
        None => (None, vec![NOT_EVALUATED.to_string()]),
        Some(c) => {
            let fmspc6: [u8; 6] = fmspc
                .as_deref()
                .and_then(|f| f.try_into().ok())
                .ok_or("PCK certificate has no FMSPC: cannot select a TCB Info")?;
            let pce2: [u8; 2] = pce_id
                .as_deref()
                .and_then(|f| f.try_into().ok())
                .ok_or("PCK certificate has no PCE ID")?;
            let (sgx_components, pce_svn) =
                pck_tcb(&pck).ok_or("PCK certificate has no (well-formed) SGX TCB extension")?;
            let platform = PlatformTcb {
                fmspc: fmspc6,
                pce_id: pce2,
                sgx_components,
                pce_svn,
                tee_tcb_svn: b.tee_tcb_svn,
                mrsigner_seam: b.mrsigner_seam,
                seam_attributes: b.seam_attributes,
            };
            let chain = pcs::PckChain {
                root: &pool[path.root].1,
                pck_ca: &pool[path.inter].1,
                pck: &pck,
            };
            let eval = pcs::evaluate(
                c,
                &trust.certs,
                &trust.tcb_signer_cn,
                &chain,
                &platform,
                &q.qe_report,
                policy,
                at,
            )?;
            let mut ne = eval.not_evaluated.clone();
            if q.body_type == 3 {
                ne.push(
                    "TEE_TCB_SVN2 (TD 1.5) is reported but not used: TCB levels were matched \
                     against TEE_TCB_SVN"
                        .into(),
                );
            }
            if sgx_ext_octets(&pck, OID_SGX_PLATFORM_INSTANCE_ID).is_some() {
                ne.push(
                    "multi-package platform PCK extensions (platform instance ID, \
                     configuration) are not evaluated"
                        .into(),
                );
            }
            warnings.extend(eval.warnings.iter().cloned());
            (Some(eval), ne)
        }
    };

    Ok(TdxVerdict {
        version: q.version,
        body: if q.body_type == 3 { "TD 1.5" } else { "TD 1.0" },
        root_fingerprint: path.root_fingerprint,
        chain: path.names,
        fmspc: fmspc.map(hex::encode),
        pce_id: pce_id.map(hex::encode),
        pck_ca,
        mr_td: hex::encode(b.mr_td),
        rtmr: [
            hex::encode(b.rtmr[0]),
            hex::encode(b.rtmr[1]),
            hex::encode(b.rtmr[2]),
            hex::encode(b.rtmr[3]),
        ],
        mr_config_id: hex::encode(b.mr_config_id),
        mr_owner: hex::encode(b.mr_owner),
        mr_owner_config: hex::encode(b.mr_owner_config),
        mr_seam: hex::encode(b.mr_seam),
        mrsigner_seam: hex::encode(b.mrsigner_seam),
        seam_attributes: b.seam_attributes,
        td_attributes: b.td_attributes,
        attributes,
        xfam: b.xfam,
        tee_tcb_svn: hex::encode(b.tee_tcb_svn),
        tee_tcb_svn2: b.tee_tcb_svn2.map(hex::encode),
        mr_servicetd: b.mr_servicetd.map(hex::encode),
        report_data: hex::encode(b.report_data),
        qe_vendor_id: hex::encode(q.qe_vendor_id),
        qe_mrenclave: hex::encode(q.qe_report.mr_enclave),
        qe_mrsigner: hex::encode(q.qe_report.mr_signer),
        qe_isv_prod_id: q.qe_report.isv_prod_id,
        qe_isv_svn: q.qe_report.isv_svn,
        attestation_key: hex::encode(q.attestation_key),
        tcb_status: tcb.as_ref().map_or(TcbStatus::NotEvaluated, |t| t.status),
        tcb,
        not_evaluated,
        warnings,
    })
}
