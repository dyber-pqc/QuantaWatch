//! Opt-in online retrieval of verification collateral, with an on-disk cache:
//!
//! * **Intel PCS v4** (TDX): the TCB Info for an FMSPC
//!   (`/tdx/certification/v4/tcb?fmspc=`), the TD QE Identity
//!   (`/tdx/certification/v4/qe/identity`), whose issuer chain (the Intel SGX
//!   TCB Signing certificate and root) arrives URL-encoded in the
//!   `TCB-Info-Issuer-Chain` / `SGX-Enclave-Identity-Issuer-Chain` response
//!   headers, the PCK CRL of the platform's CA
//!   (`/sgx/certification/v4/pckcrl?ca=platform|processor`), and the Intel SGX
//!   Root CA CRL from `certificates.trustedservices.intel.com`;
//! * **AMD KDS** (SEV-SNP): a chip's VCEK
//!   (`/vcek/v1/{Milan|Genoa|Turin}/{hwid}?...SPL=`) and a product's CRL
//!   (`/vcek/v1/{product}/crl`).
//!
//! Nothing fetched is trusted because of where it came from: the verifiers
//! check every signature up to the pinned vendor roots, and freshness. The
//! cache only saves round trips: cached TCB Info, QE Identity and CRLs are
//! reused until a day before their `nextUpdate`; a VCEK (fixed for a chip and
//! TCB) is reused indefinitely.
//!
//! This module performs no network I/O itself. Callers pass an async `get`
//! function (the CLI and the gateway use `reqwest`), so the tests run against
//! canned responses and never touch the network.

use std::future::Future;
use std::path::{Path, PathBuf};

use crate::collateral::Collateral;
use crate::sev::{self, Product, SnpReport};
use crate::tdx::PckInfo;

/// Intel PCS (Provisioning Certification Service) API base.
pub const INTEL_PCS: &str = "https://api.trustedservices.intel.com";
/// The Intel SGX Root CA CRL.
pub const INTEL_ROOT_CA_CRL_URL: &str =
    "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";

/// Cached documents are refreshed this long before their `nextUpdate`.
const REFRESH_MARGIN_SECS: i64 = 86_400;

/// A response from the caller's HTTP client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    /// (name, value); names compared case-insensitively.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// `GET /tdx/certification/v4/tcb?fmspc=`.
pub fn tdx_tcb_info_url(fmspc: &str) -> String {
    format!(
        "{INTEL_PCS}/tdx/certification/v4/tcb?fmspc={}",
        fmspc.to_ascii_uppercase()
    )
}

/// `GET /tdx/certification/v4/qe/identity`.
pub fn tdx_qe_identity_url() -> String {
    format!("{INTEL_PCS}/tdx/certification/v4/qe/identity")
}

/// `GET /sgx/certification/v4/pckcrl?ca=platform|processor` (DER).
pub fn pck_crl_url(ca: &str) -> String {
    format!("{INTEL_PCS}/sgx/certification/v4/pckcrl?ca={ca}&encoding=der")
}

async fn get_ok<G, F>(get: &G, url: String) -> Result<HttpResponse, String>
where
    G: Fn(String) -> F,
    F: Future<Output = Result<HttpResponse, String>>,
{
    let r = get(url.clone())
        .await
        .map_err(|e| format!("GET {url}: {e}"))?;
    if r.status != 200 {
        return Err(format!("GET {url}: HTTP {}", r.status));
    }
    Ok(r)
}

fn read_cache(p: &Path) -> Option<Vec<u8>> {
    std::fs::read(p).ok()
}

fn write_cache(p: &Path, b: &[u8]) -> Result<(), String> {
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("cache {}: {e}", dir.display()))?;
    }
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, b).map_err(|e| format!("cache {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, p).map_err(|e| format!("cache {}: {e}", p.display()))
}

fn cached_if_fresh(
    path: Option<&PathBuf>,
    next_update: impl Fn(&[u8]) -> Option<i64>,
    at: i64,
) -> Option<Vec<u8>> {
    let b = read_cache(path?)?;
    (next_update(&b)? > at + REFRESH_MARGIN_SECS).then_some(b)
}

/// Fetch (or take from `cache`) the Intel collateral for a TDX platform: its
/// TCB Info and issuer chain, the TD QE Identity, its PCK CRL and the root CA
/// CRL.
pub async fn fetch_tdx_collateral<G, F>(
    get: &G,
    pck: &PckInfo,
    cache: Option<&Path>,
    at: i64,
) -> Result<Collateral, String>
where
    G: Fn(String) -> F,
    F: Future<Output = Result<HttpResponse, String>>,
{
    if !matches!(pck.ca, "platform" | "processor") {
        return Err(format!("unknown PCK CA '{}'", pck.ca));
    }
    let fmspc = pck.fmspc.to_ascii_lowercase();
    if fmspc.len() != 12 || !fmspc.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("'{}' is not an FMSPC", pck.fmspc));
    }
    let dir = cache.map(|c| c.join("intel"));
    let path = |name: &str| dir.as_ref().map(|d| d.join(name));
    let mut c = Collateral::default();

    // TCB Info + its issuer chain.
    let (tcb_p, chain_p) = (
        path(&format!("tdx_tcb_info_{fmspc}.json")),
        path("tcb_signing_chain.pem"),
    );
    let cached = cached_if_fresh(tcb_p.as_ref(), crate::pcs::doc_next_update_unverified, at)
        .zip(chain_p.as_ref().and_then(|p| read_cache(p)));
    let (tcb, chain) = match cached {
        Some(x) => x,
        None => {
            let r = get_ok(get, tdx_tcb_info_url(&fmspc)).await?;
            let chain = r
                .header("TCB-Info-Issuer-Chain")
                .or_else(|| r.header("SGX-TCB-Info-Issuer-Chain"))
                .ok_or("Intel PCS returned no TCB-Info-Issuer-Chain header")?;
            let chain = crate::collateral::percent_decode(chain.as_bytes());
            if let (Some(t), Some(ch)) = (&tcb_p, &chain_p) {
                write_cache(t, &r.body)?;
                write_cache(ch, &chain)?;
            }
            (r.body, chain)
        }
    };
    c.add(&tcb).map_err(|e| format!("Intel TCB Info: {e}"))?;
    c.add(&chain)
        .map_err(|e| format!("Intel TCB Info issuer chain: {e}"))?;

    // TD QE Identity.
    let qe_p = path("tdx_qe_identity.json");
    let qe = match cached_if_fresh(qe_p.as_ref(), crate::pcs::doc_next_update_unverified, at) {
        Some(b) => b,
        None => {
            let r = get_ok(get, tdx_qe_identity_url()).await?;
            if let Some(chain) = r.header("SGX-Enclave-Identity-Issuer-Chain") {
                c.add(&crate::collateral::percent_decode(chain.as_bytes()))
                    .map_err(|e| format!("Intel QE Identity issuer chain: {e}"))?;
            }
            if let Some(p) = &qe_p {
                write_cache(p, &r.body)?;
            }
            r.body
        }
    };
    c.add(&qe).map_err(|e| format!("Intel QE Identity: {e}"))?;

    // CRLs.
    for (name, url) in [
        (format!("pck_crl_{}.der", pck.ca), pck_crl_url(pck.ca)),
        ("root_ca_crl.der".to_string(), INTEL_ROOT_CA_CRL_URL.into()),
    ] {
        let p = path(&name);
        let der = match cached_if_fresh(p.as_ref(), crate::crl::next_update_unverified, at) {
            Some(b) => b,
            None => {
                let r = get_ok(get, url.clone()).await?;
                let der = crate::crl::crl_der(&r.body).map_err(|e| format!("{url}: {e}"))?;
                if let Some(p) = &p {
                    write_cache(p, &der)?;
                }
                der
            }
        };
        c.add(&der).map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(c)
}

/// Fetch (or take from `cache`) the VCEK for `report`. With `product` unknown
/// (`None`, e.g. a version 2 report) each product is tried in turn. Returns
/// the product whose KDS served it and the DER certificate.
pub async fn fetch_vcek<G, F>(
    get: &G,
    report: &SnpReport,
    product: Option<Product>,
    cache: Option<&Path>,
) -> Result<(Product, Vec<u8>), String>
where
    G: Fn(String) -> F,
    F: Future<Output = Result<HttpResponse, String>>,
{
    let products = match product.or_else(|| sev::product_from_report(report)) {
        Some(p) => vec![p],
        None => Product::ALL.to_vec(),
    };
    let mut errors = Vec::new();
    for p in products {
        let file = cache.map(|c| {
            c.join("amd").join("vcek").join(p.as_str()).join(format!(
                "{}_{:016x}.der",
                sev::kds_hwid(p, report),
                report.reported_tcb.raw
            ))
        });
        if let Some(b) = file.as_ref().and_then(|f| read_cache(f)) {
            if crate::x509::parse(&b).is_ok() {
                return Ok((p, b));
            }
        }
        let url = sev::kds_vcek_url(p.as_str(), report);
        match get_ok(get, url.clone()).await {
            Ok(r) => {
                let der = sev::certs_from_pem_or_der(&r.body)
                    .map_err(|e| format!("{url}: {e}"))?
                    .remove(0);
                crate::x509::parse(&der).map_err(|e| format!("{url}: {e}"))?;
                if let Some(f) = &file {
                    write_cache(f, &der)?;
                }
                return Ok((p, der));
            }
            Err(e) => errors.push(e),
        }
    }
    Err(format!(
        "could not fetch this chip's VCEK from AMD KDS: {}",
        errors.join("; ")
    ))
}

/// Fetch (or take from `cache`) the KDS CRL of `product` (DER).
pub async fn fetch_kds_crl<G, F>(
    get: &G,
    product: Product,
    cache: Option<&Path>,
    at: i64,
) -> Result<Vec<u8>, String>
where
    G: Fn(String) -> F,
    F: Future<Output = Result<HttpResponse, String>>,
{
    let file = cache.map(|c| {
        c.join("amd")
            .join("crl")
            .join(format!("{}.crl", product.as_str()))
    });
    if let Some(b) = cached_if_fresh(file.as_ref(), crate::crl::next_update_unverified, at) {
        return Ok(b);
    }
    let url = sev::kds_crl_url(product);
    let r = get_ok(get, url.clone()).await?;
    let der = crate::crl::crl_der(&r.body).map_err(|e| format!("{url}: {e}"))?;
    if let Some(f) = &file {
        write_cache(f, &der)?;
    }
    Ok(der)
}
