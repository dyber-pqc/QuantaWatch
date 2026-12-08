//! X.509 certificate revocation lists (RFC 5280 section 5), as Intel PCS (PCK
//! Platform / Processor CA CRLs, the Intel SGX Root CA CRL) and AMD KDS (one
//! CRL per product, issued by its ARK) publish them.
//!
//! [`verify_crl`] checks that a CRL is a v2 CRL named as issued by, and
//! signed by, a given (already validated) CA certificate. Freshness is a
//! separate check ([`check_fresh`]) so callers can apply their own policy for
//! stale collateral. Delta CRLs and CRLs with critical extensions other than
//! the CRL number and authority key identifier are rejected rather than
//! partially understood.

use x509_parser::prelude::*;
use x509_parser::revocation_list::CertificateRevocationList;

use crate::x509;

const OID_CRL_NUMBER: &str = "2.5.29.20";
const OID_AUTHORITY_KEY_ID: &str = "2.5.29.35";

/// What a verified CRL said, for reporting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrlInfo {
    /// Subject CN of the CA that issued and signed the CRL.
    pub issuer: String,
    /// `thisUpdate`, UNIX seconds.
    pub this_update: i64,
    /// `nextUpdate`, UNIX seconds.
    pub next_update: i64,
    /// The CRL number extension, hex, when present.
    pub number: Option<String>,
    /// How many certificates the CRL revokes.
    pub entries: usize,
}

/// A CRL whose issuer and signature were verified.
#[derive(Debug, Clone)]
pub struct VerifiedCrl {
    pub info: CrlInfo,
    serials: Vec<Vec<u8>>,
}

impl VerifiedCrl {
    /// Whether the CRL lists `c`'s serial number. Only meaningful for a
    /// certificate issued by the CRL's issuer.
    pub(crate) fn revokes(&self, c: &X509Certificate) -> bool {
        let s = x509::serial(c);
        self.serials.contains(&s)
    }
}

/// The DER of a CRL supplied as DER or PEM (`-----BEGIN X509 CRL-----`).
pub fn crl_der(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.first() == Some(&0x30) {
        return Ok(bytes.to_vec());
    }
    for pem in x509_parser::pem::Pem::iter_from_buffer(bytes) {
        let pem = pem.map_err(|e| format!("bad PEM CRL: {e}"))?;
        if pem.label == "X509 CRL" {
            return Ok(pem.contents);
        }
    }
    Err("no CRL found (expected DER or PEM 'X509 CRL')".into())
}

fn parse(der: &[u8]) -> Result<CertificateRevocationList<'_>, String> {
    match CertificateRevocationList::from_der(der) {
        Ok(([], c)) => Ok(c),
        Ok(_) => Err("trailing bytes after DER CRL".into()),
        Err(e) => Err(format!("malformed X.509 CRL: {e}")),
    }
}

/// The raw issuer name of a DER CRL (to pick the CRL that belongs to a CA).
pub(crate) fn issuer_raw(der: &[u8]) -> Option<Vec<u8>> {
    parse(der).ok().map(|c| c.issuer().as_raw().to_vec())
}

/// Human-readable issuer of a DER CRL (its CN when it has one).
pub fn issuer_name(der: &[u8]) -> Option<String> {
    let c = parse(der).ok()?;
    let cn = c
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string);
    Some(cn.unwrap_or_else(|| c.issuer().to_string()))
}

/// `nextUpdate` of a DER CRL (UNIX seconds), without verifying it. Used to
/// decide whether a cached CRL needs refreshing.
pub(crate) fn next_update_unverified(der: &[u8]) -> Option<i64> {
    parse(der).ok()?.next_update().map(|t| t.timestamp())
}

/// Verify that `der` is a v2 CRL issued and signed by `issuer`.
pub(crate) fn verify_crl(der: &[u8], issuer: &X509Certificate) -> Result<VerifiedCrl, String> {
    let crl = parse(der)?;
    let what = format!("the CRL of '{}'", x509::subject_cn(issuer));
    if crl.issuer().as_raw() != issuer.subject().as_raw() {
        return Err(format!(
            "{what}: CRL issuer name does not match the CA ('{}')",
            crl.issuer()
        ));
    }
    if crl.version() != Some(X509Version::V2) {
        return Err(format!("{what}: not a v2 CRL"));
    }
    if crl.signature_algorithm != crl.tbs_cert_list.signature {
        return Err(format!(
            "{what}: signature algorithm mismatch between TBSCertList and CRL"
        ));
    }
    x509::verify_signature(
        crl.tbs_cert_list.as_ref(),
        &crl.signature_algorithm,
        crl.signature_value.data.as_ref(),
        issuer,
        &what,
    )?;
    for ext in crl.extensions() {
        let oid = ext.oid.to_id_string();
        if ext.critical && oid != OID_CRL_NUMBER && oid != OID_AUTHORITY_KEY_ID {
            return Err(format!(
                "{what}: unsupported critical CRL extension {oid} (delta or partitioned CRL?)"
            ));
        }
    }
    let next_update = crl
        .next_update()
        .ok_or_else(|| format!("{what}: no nextUpdate"))?
        .timestamp();
    let serials: Vec<Vec<u8>> = crl
        .iter_revoked_certificates()
        .map(|r| x509::strip_zeros(r.raw_serial()))
        .collect();
    Ok(VerifiedCrl {
        info: CrlInfo {
            issuer: x509::subject_cn(issuer),
            this_update: crl.last_update().timestamp(),
            next_update,
            number: crl.crl_number().map(|n| format!("{n:x}")),
            entries: serials.len(),
        },
        serials,
    })
}

/// Collateral validity: issued at or before `at`, and `at` not past
/// `next_update`.
pub(crate) fn check_fresh(
    what: &str,
    issued: i64,
    next_update: i64,
    at: i64,
) -> Result<(), String> {
    if at < issued {
        return Err(format!(
            "{what} is not yet valid at {} (issued {})",
            crate::time::format_rfc3339(at),
            crate::time::format_rfc3339(issued)
        ));
    }
    if at > next_update {
        return Err(format!(
            "{what} is stale: its nextUpdate {} is before the verification time {}",
            crate::time::format_rfc3339(next_update),
            crate::time::format_rfc3339(at)
        ));
    }
    Ok(())
}
