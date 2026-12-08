//! AMD SEV-SNP attestation reports.
//!
//! An SEV-SNP guest asks the AMD Secure Processor (via `/dev/sev-guest`,
//! `SNP_GET_REPORT`) for an `ATTESTATION_REPORT`: 1184 bytes holding the
//! launch measurement, guest policy, TCB versions, chip id and 64 bytes of
//! guest-chosen `REPORT_DATA`, signed with ECDSA P-384 / SHA-384 by a chip
//! endorsement key: the VCEK (unique per chip and TCB) or, on some clouds, the
//! VLEK. The endorsement key is certified by AMD: `VCEK <- ASK <- ARK`
//! (`VLEK <- ASVK <- ARK`), where the ARK is AMD's per-product root.
//!
//! [`verify_report`] checks a report **offline**:
//!
//! 1. structure: length 0x4A0, version >= 2, `SIGNATURE_ALGO` = 1
//!    (ECDSA P-384 with SHA-384), signature scalars in range;
//! 2. the endorsement-key certificate chains to a **pinned ARK**: ARK
//!    self-signed, ARK -> ASK/ASVK -> VCEK/VLEK, all RSASSA-PSS/SHA-384
//!    signatures verified, issuers are CAs, everything valid at `at`;
//! 3. a VCEK's `hwID` extension equals the report's `CHIP_ID` (unless the guest
//!    masked it) and its TCB extensions (`blSPL`, `teeSPL`, `snpSPL`,
//!    `ucodeSPL`) equal the report's `REPORTED_TCB`, i.e. the key really is the
//!    one this chip derives at this TCB;
//! 4. the report signature over bytes `0x000..0x2A0` verifies under the
//!    endorsement key;
//! 5. `REPORT_DATA` equals the expected 32-byte binding value followed by 32
//!    zero bytes;
//! 6. with a KDS CRL ([`verify_report_with`]): the CRL is issued and signed
//!    (RSASSA-PSS / SHA-384) by the ARK the chain ended in, is fresh, and
//!    lists neither the ASK/ASVK nor the VCEK/VLEK. A revoked certificate
//!    always fails. Without a CRL the verdict says revocation was not
//!    checked.
//!
//! Layouts follow AMD's *SEV Secure Nested Paging Firmware ABI Specification*
//! (pub. 56860: `ATTESTATION_REPORT` structure, `TCB_VERSION`, guest policy, and
//! the "ECDSA P-384 with SHA-384" signature format: R and S as 72-byte
//! little-endian fields) and the *VCEK Certificate and KDS Interface
//! Specification* (pub. 57230: certificate extensions, KDS URLs, CRLs).
//! `TCB_VERSION` is decoded per product: Milan and Genoa put the boot loader,
//! TEE, SNP and microcode SPLs in bytes 0, 1, 6 and 7; Turin puts the FMC,
//! boot loader, TEE and SNP SPLs in bytes 0..=3 and microcode in byte 7, and
//! its VCEK `hwID` is the first 8 bytes of `CHIP_ID`.

use p384::ecdsa::signature::Verifier;
use x509_parser::der_parser::der::parse_der;
use x509_parser::prelude::*;

pub use crate::crl::CrlInfo;
use crate::x509;

pub const REPORT_LEN: usize = 0x4A0;
/// Bytes covered by the report signature.
pub const SIGNED_LEN: usize = 0x2A0;

/// AMD Root Key (ARK) and AMD SEV Key (ASK) for Milan, as served by AMD's Key
/// Distribution Service at <https://kdsintf.amd.com/vcek/v1/Milan/cert_chain>
/// (ASK first, then the self-signed ARK).
pub const AMD_MILAN_CERT_CHAIN_PEM: &str = include_str!("../certs/amd_milan_cert_chain.crt");
/// The same for Genoa: <https://kdsintf.amd.com/vcek/v1/Genoa/cert_chain>.
pub const AMD_GENOA_CERT_CHAIN_PEM: &str = include_str!("../certs/amd_genoa_cert_chain.crt");
/// The same for Turin: <https://kdsintf.amd.com/vcek/v1/Turin/cert_chain>.
pub const AMD_TURIN_CERT_CHAIN_PEM: &str = include_str!("../certs/amd_turin_cert_chain.crt");

/// SHA-256 fingerprints of the AMD Root Keys QuantaWatch trusts.
///
/// AMD does not print ARK fingerprints in its documentation; these are the
/// SHA-256 digests of the DER ARK certificates served by AMD's KDS over HTTPS
/// at the `cert_chain` URLs above (KDS interface per AMD pub. 57230), retrieved
/// 2026-12-02 (Milan, Genoa) and 2026-12-08 (Turin). Each ARK is self-signed
/// (RSASSA-PSS/SHA-384, 4096-bit) and re-checked by the unit tests.
/// * `ARK-Milan`: valid 2020-10-22 to 2045-10-22
/// * `ARK-Genoa`: valid 2022-01-26 to 2047-01-26
/// * `ARK-Turin`: valid 2023-05-15 to 2048-05-15
pub const AMD_ARK_SHA256: [(&str, &str); 3] = [
    (
        "ARK-Milan",
        "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd",
    ),
    (
        "ARK-Genoa",
        "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1",
    ),
    (
        "ARK-Turin",
        "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a",
    ),
];

/// The AMD EPYC product lines AMD KDS serves VCEKs for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Product {
    Milan,
    Genoa,
    Turin,
}

impl Product {
    pub const ALL: [Product; 3] = [Product::Milan, Product::Genoa, Product::Turin];

    /// The KDS path component (`Milan`, `Genoa`, `Turin`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Product::Milan => "Milan",
            Product::Genoa => "Genoa",
            Product::Turin => "Turin",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|p| p.as_str().eq_ignore_ascii_case(s.trim()))
    }

    /// The product of an ARK, from its CN (`ARK-Milan`, ...).
    pub fn from_ark_cn(cn: &str) -> Option<Self> {
        Self::parse(cn.strip_prefix("ARK-")?)
    }
}

impl std::fmt::Display for Product {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The product a report comes from, from its CPUID family / model (report
/// version 3 and later; `None` for older reports or unknown CPUs).
pub fn product_from_report(r: &SnpReport) -> Option<Product> {
    let (fam, model) = (r.cpuid_fam?, r.cpuid_mod?);
    match (fam, model) {
        (0x19, 0x00..=0x0F) => Some(Product::Milan),
        (0x19, 0x10..=0x1F) | (0x19, 0xA0..=0xAF) => Some(Product::Genoa),
        (0x1A, 0x00..=0x1F) | (0x1A, 0x90..=0xAF) => Some(Product::Turin),
        _ => None,
    }
}

/// The product of a VCEK/VLEK (DER), from its issuer's CN (`SEV-Milan`,
/// `SEV-VLEK-Genoa`, ...). Unverified: only used to choose what to fetch.
pub fn product_from_ek_cert(der: &[u8]) -> Option<Product> {
    let c = x509::parse(der).ok()?;
    let cn = c
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())?
        .to_string();
    Product::parse(cn.rsplit('-').next()?)
}

const OID_BL_SPL: &str = "1.3.6.1.4.1.3704.1.3.1";
const OID_TEE_SPL: &str = "1.3.6.1.4.1.3704.1.3.2";
const OID_SNP_SPL: &str = "1.3.6.1.4.1.3704.1.3.3";
const OID_UCODE_SPL: &str = "1.3.6.1.4.1.3704.1.3.8";
const OID_FMC_SPL: &str = "1.3.6.1.4.1.3704.1.3.9";
const OID_HW_ID: &str = "1.3.6.1.4.1.3704.1.4";

/// Decode every certificate in a PEM (or concatenated PEM) buffer, or accept a
/// single DER certificate as-is.
pub fn certs_from_pem_or_der(bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if bytes.first() == Some(&0x30) {
        return Ok(vec![bytes.to_vec()]);
    }
    let mut out = Vec::new();
    for pem in x509_parser::pem::Pem::iter_from_buffer(bytes) {
        let pem = pem.map_err(|e| format!("bad PEM: {e}"))?;
        if pem.label == "CERTIFICATE" {
            out.push(pem.contents);
        }
    }
    if out.is_empty() {
        return Err("no certificates found (expected PEM or DER)".into());
    }
    Ok(out)
}

/// Which AMD roots, and which candidate intermediates, a verifier trusts.
#[derive(Debug, Clone)]
pub struct SevTrust {
    /// Pinned ARK fingerprints (SHA-256 of DER).
    pub ark_sha256: Vec<[u8; 32]>,
    /// Candidate ARK / ASK / ASVK certificates (DER). Only paths that end in a
    /// pinned ARK are accepted, so adding certificates here never adds trust.
    pub certs: Vec<Vec<u8>>,
}

impl SevTrust {
    /// The pinned Milan, Genoa and Turin ARKs, with their ASKs.
    pub fn amd() -> Self {
        let ark_sha256 = AMD_ARK_SHA256
            .iter()
            .map(|(_, h)| {
                let mut fp = [0u8; 32];
                hex::decode_to_slice(h, &mut fp).expect("pinned fingerprint");
                fp
            })
            .collect();
        let mut certs = Vec::new();
        for pem in [
            AMD_MILAN_CERT_CHAIN_PEM,
            AMD_GENOA_CERT_CHAIN_PEM,
            AMD_TURIN_CERT_CHAIN_PEM,
        ] {
            certs.extend(certs_from_pem_or_der(pem.as_bytes()).expect("embedded AMD chain"));
        }
        Self { ark_sha256, certs }
    }

    /// Add candidate intermediates/roots (e.g. a KDS `cert_chain` file for the
    /// VLEK's ASVK, or for a product not embedded here).
    pub fn add_certs(&mut self, ders: impl IntoIterator<Item = Vec<u8>>) {
        for d in ders {
            if !self.certs.contains(&d) {
                self.certs.push(d);
            }
        }
    }
}

impl Default for SevTrust {
    fn default() -> Self {
        Self::amd()
    }
}

/// `TCB_VERSION`: the security patch levels (SPLs) of the firmware
/// components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbVersion {
    /// Turin only.
    pub fmc: Option<u8>,
    pub boot_loader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
    pub raw: u64,
}

impl TcbVersion {
    /// Milan / Genoa layout.
    pub fn from_raw(raw: u64) -> Self {
        let b = raw.to_le_bytes();
        Self {
            fmc: None,
            boot_loader: b[0],
            tee: b[1],
            snp: b[6],
            microcode: b[7],
            raw,
        }
    }

    /// Turin layout: FMC, boot loader, TEE, SNP in bytes 0..=3, microcode in
    /// byte 7.
    pub fn from_raw_turin(raw: u64) -> Self {
        let b = raw.to_le_bytes();
        Self {
            fmc: Some(b[0]),
            boot_loader: b[1],
            tee: b[2],
            snp: b[3],
            microcode: b[7],
            raw,
        }
    }

    /// The layout of `product`.
    pub fn for_product(raw: u64, product: Product) -> Self {
        match product {
            Product::Turin => Self::from_raw_turin(raw),
            Product::Milan | Product::Genoa => Self::from_raw(raw),
        }
    }
}

impl std::fmt::Display for TcbVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(fmc) = self.fmc {
            write!(f, "fmc {fmc} ")?;
        }
        write!(
            f,
            "bootloader {} tee {} snp {} microcode {}",
            self.boot_loader, self.tee, self.snp, self.microcode
        )
    }
}

/// A decoded (not yet verified) SEV-SNP `ATTESTATION_REPORT`.
#[derive(Debug, Clone, PartialEq)]
pub struct SnpReport {
    pub version: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub family_id: [u8; 16],
    pub image_id: [u8; 16],
    pub vmpl: u32,
    pub signature_algo: u32,
    pub current_tcb: TcbVersion,
    pub platform_info: u64,
    pub author_key_en: bool,
    pub mask_chip_key: bool,
    /// 0 = VCEK, 1 = VLEK, 7 = none.
    pub signing_key: u8,
    pub report_data: [u8; 64],
    pub measurement: [u8; 48],
    pub host_data: [u8; 32],
    pub id_key_digest: [u8; 48],
    pub author_key_digest: [u8; 48],
    pub report_id: [u8; 32],
    pub report_id_ma: [u8; 32],
    pub reported_tcb: TcbVersion,
    /// CPUID family / model / stepping, report version >= 3 only.
    pub cpuid_fam: Option<u8>,
    pub cpuid_mod: Option<u8>,
    pub cpuid_step: Option<u8>,
    pub chip_id: [u8; 64],
    pub committed_tcb: TcbVersion,
    /// Firmware (major, minor, build), report version >= 3 only.
    pub current_version: (u8, u8, u8),
    pub committed_version: (u8, u8, u8),
    pub launch_tcb: TcbVersion,
    /// Signature scalars, big-endian.
    pub signature_r: [u8; 48],
    pub signature_s: [u8; 48],
}

fn arr<const N: usize>(b: &[u8], off: usize) -> [u8; N] {
    b[off..off + N].try_into().expect("in bounds")
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(arr(b, off))
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(arr(b, off))
}

/// One 72-byte little-endian signature component -> 48-byte big-endian scalar.
fn sig_component(b: &[u8], off: usize) -> Result<[u8; 48], String> {
    let le = &b[off..off + 72];
    if le[48..].iter().any(|x| *x != 0) {
        return Err("report signature component exceeds 384 bits".into());
    }
    let mut be: [u8; 48] = le[..48].try_into().expect("48 bytes");
    be.reverse();
    Ok(be)
}

/// Decode an `ATTESTATION_REPORT`.
pub fn parse_report(b: &[u8]) -> Result<SnpReport, String> {
    if b.len() != REPORT_LEN {
        return Err(format!(
            "SEV-SNP report must be {REPORT_LEN} bytes, got {}",
            b.len()
        ));
    }
    let version = u32_at(b, 0x00);
    if !(2..=5).contains(&version) {
        return Err(format!("unsupported SEV-SNP report version {version}"));
    }
    let key_info = u32_at(b, 0x48);
    let ver3 = version >= 3;
    Ok(SnpReport {
        version,
        guest_svn: u32_at(b, 0x04),
        policy: u64_at(b, 0x08),
        family_id: arr(b, 0x10),
        image_id: arr(b, 0x20),
        vmpl: u32_at(b, 0x30),
        signature_algo: u32_at(b, 0x34),
        current_tcb: TcbVersion::from_raw(u64_at(b, 0x38)),
        platform_info: u64_at(b, 0x40),
        author_key_en: key_info & 1 != 0,
        mask_chip_key: key_info & 2 != 0,
        signing_key: ((key_info >> 2) & 7) as u8,
        report_data: arr(b, 0x50),
        measurement: arr(b, 0x90),
        host_data: arr(b, 0xC0),
        id_key_digest: arr(b, 0xE0),
        author_key_digest: arr(b, 0x110),
        report_id: arr(b, 0x140),
        report_id_ma: arr(b, 0x160),
        reported_tcb: TcbVersion::from_raw(u64_at(b, 0x180)),
        cpuid_fam: ver3.then(|| b[0x188]),
        cpuid_mod: ver3.then(|| b[0x189]),
        cpuid_step: ver3.then(|| b[0x18A]),
        chip_id: arr(b, 0x1A0),
        committed_tcb: TcbVersion::from_raw(u64_at(b, 0x1E0)),
        current_version: if ver3 {
            (b[0x1EA], b[0x1E9], b[0x1E8])
        } else {
            (0, 0, 0)
        },
        committed_version: if ver3 {
            (b[0x1EE], b[0x1ED], b[0x1EC])
        } else {
            (0, 0, 0)
        },
        launch_tcb: TcbVersion::from_raw(u64_at(b, 0x1F0)),
        signature_r: sig_component(b, 0x2A0)?,
        signature_s: sig_component(b, 0x2A0 + 0x48)?,
    })
}

/// Decoded guest policy flags (ABI spec, `GUEST_POLICY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestPolicy {
    pub abi_major: u8,
    pub abi_minor: u8,
    pub smt_allowed: bool,
    pub migrate_ma: bool,
    pub debug_allowed: bool,
    pub single_socket: bool,
}

impl GuestPolicy {
    pub fn from_raw(p: u64) -> Self {
        Self {
            abi_minor: (p & 0xff) as u8,
            abi_major: ((p >> 8) & 0xff) as u8,
            smt_allowed: p & (1 << 16) != 0,
            migrate_ma: p & (1 << 18) != 0,
            debug_allowed: p & (1 << 19) != 0,
            single_socket: p & (1 << 20) != 0,
        }
    }
}

/// What a successful verification established.
#[derive(Debug, Clone, PartialEq)]
pub struct SevVerdict {
    pub version: u32,
    /// "VCEK" or "VLEK".
    pub signing_key: &'static str,
    /// Root the chain ended in, e.g. "ARK-Milan".
    pub product_root: String,
    /// The product of that root, when it is one AMD KDS serves.
    pub product: Option<Product>,
    pub ark_fingerprint: String,
    /// Subject CNs from the ARK down to the endorsement key.
    pub chain: Vec<String>,
    pub measurement: String,
    pub host_data: String,
    pub report_data: String,
    pub chip_id: String,
    pub vmpl: u32,
    pub guest_svn: u32,
    pub policy: u64,
    pub policy_flags: GuestPolicy,
    pub family_id: String,
    pub image_id: String,
    pub id_key_digest: String,
    pub author_key_digest: String,
    pub reported_tcb: TcbVersion,
    pub current_tcb: TcbVersion,
    pub committed_tcb: TcbVersion,
    pub launch_tcb: TcbVersion,
    pub platform_info: u64,
    pub firmware_version: (u8, u8, u8),
    /// The AMD KDS CRL the ASK/ASVK and VCEK/VLEK were checked against, or
    /// `None` when revocation was not checked.
    pub revocation: Option<CrlInfo>,
    /// What this verdict did not evaluate.
    pub not_evaluated: Vec<String>,
    pub warnings: Vec<String>,
}

/// How SEV-SNP revocation is checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevocationPolicy {
    /// Fail when no CRL for the chain's ARK is available.
    pub require_crl: bool,
    /// Treat a CRL past its `nextUpdate` as a warning instead of a failure.
    pub allow_stale_crl: bool,
}

/// What a verdict without a KDS CRL does not evaluate.
pub const REVOCATION_NOT_CHECKED: &str = "revocation not checked: no AMD KDS CRL was supplied, \
     so a revoked ASK/ASVK or VCEK/VLEK still verifies";

/// AMD publishes no TCB status service for SEV-SNP: the verdict reports the
/// TCB but nothing judges whether it is current.
pub const TCB_NOT_JUDGED: &str = "the reported TCB (SPLs) is shown but not judged: no minimum \
     TCB policy is applied";

/// The KDS hardware id of a chip: the whole 64-byte `CHIP_ID` (Milan,
/// Genoa) or its first 8 bytes (Turin), hex.
pub fn kds_hwid(product: Product, r: &SnpReport) -> String {
    match product {
        Product::Turin => hex::encode(&r.chip_id[..8]),
        Product::Milan | Product::Genoa => hex::encode(r.chip_id),
    }
}

/// The KDS URL a VCEK for this report can be fetched from, per AMD pub.
/// 57230. `product` is `Milan`, `Genoa` or `Turin`; Turin takes the 8-byte
/// hardware id and an additional `fmcSPL`.
pub fn kds_vcek_url(product: &str, r: &SnpReport) -> String {
    let p = Product::parse(product).unwrap_or(Product::Milan);
    let t = TcbVersion::for_product(r.reported_tcb.raw, p);
    let fmc = match t.fmc {
        Some(f) => format!("fmcSPL={f}&"),
        None => String::new(),
    };
    format!(
        "https://kdsintf.amd.com/vcek/v1/{}/{}?{fmc}blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
        p.as_str(),
        kds_hwid(p, r),
        t.boot_loader,
        t.tee,
        t.snp,
        t.microcode
    )
}

/// The KDS URL of a product's CRL (issued by its ARK).
pub fn kds_crl_url(product: Product) -> String {
    format!("https://kdsintf.amd.com/vcek/v1/{}/crl", product.as_str())
}

/// An AMD extension's value: a DER INTEGER (SPLs) per pub. 57230, tolerating a
/// bare byte.
fn ext_int(c: &X509Certificate, oid: &str) -> Option<u64> {
    let ext = c.iter_extensions().find(|e| e.oid.to_id_string() == oid)?;
    if let Ok((_, obj)) = parse_der(ext.value) {
        if let Ok(v) = obj.as_u64() {
            return Some(v);
        }
    }
    (ext.value.len() == 1).then(|| ext.value[0] as u64)
}

/// The VCEK `hwID` extension: raw bytes (64, or 8 on Turin), or a DER OCTET
/// STRING of them.
fn ext_hwid(c: &X509Certificate) -> Option<Vec<u8>> {
    let ext = c
        .iter_extensions()
        .find(|e| e.oid.to_id_string() == OID_HW_ID)?;
    if ext.value.len() == 64 || ext.value.len() == 8 {
        return Some(ext.value.to_vec());
    }
    parse_der(ext.value)
        .ok()
        .and_then(|(_, o)| o.as_slice().ok().map(<[u8]>::to_vec))
}

/// A path pinned ARK -> intermediate -> endorsement key: indices into the
/// pool, and the subject CNs.
struct ArkPath {
    ark: usize,
    ask: usize,
    names: Vec<String>,
}

/// Find a path pinned ARK -> intermediate -> `ek`, all valid at `at`.
fn chain_to_pinned_ark(
    ek: &X509Certificate,
    pool: &[(&Vec<u8>, X509Certificate)],
    trust: &SevTrust,
    at: i64,
) -> Result<ArkPath, String> {
    let arks: Vec<usize> = (0..pool.len())
        .filter(|i| trust.ark_sha256.contains(&x509::sha256(pool[*i].0)))
        .collect();
    if arks.is_empty() {
        return Err("no pinned AMD root key (ARK) is available to the verifier".into());
    }
    let mut errors = Vec::new();
    for ai in arks {
        let (ark_der, ark) = (&pool[ai].0, &pool[ai].1);
        if let Err(e) = x509::verify_issued_by(ark, ark)
            .and_then(|_| x509::require_ca(ark, "ARK"))
            .and_then(|_| x509::check_validity(ark, at, "ARK"))
        {
            errors.push(e);
            continue;
        }
        for (ii, (inter_der, inter)) in pool.iter().enumerate() {
            if inter_der == ark_der || inter.issuer().as_raw() != ark.subject().as_raw() {
                continue;
            }
            if ek.issuer().as_raw() != inter.subject().as_raw() {
                continue;
            }
            let r = x509::verify_issued_by(inter, ark)
                .and_then(|_| x509::require_ca(inter, "ASK"))
                .and_then(|_| x509::check_validity(inter, at, "ASK"))
                .and_then(|_| x509::verify_issued_by(ek, inter))
                .and_then(|_| x509::check_validity(ek, at, "endorsement key certificate"));
            match r {
                Ok(()) => {
                    return Ok(ArkPath {
                        ark: ai,
                        ask: ii,
                        names: vec![
                            x509::subject_cn(ark),
                            x509::subject_cn(inter),
                            x509::subject_cn(ek),
                        ],
                    })
                }
                Err(e) => errors.push(e),
            }
        }
    }
    if errors.is_empty() {
        errors.push(format!(
            "no ASK/ASVK issued by a pinned ARK issued '{}'",
            x509::subject_cn(ek)
        ));
    }
    Err(format!(
        "endorsement key certificate does not chain to a pinned AMD root: {}",
        errors.join("; ")
    ))
}

/// Verify an SEV-SNP report offline against its VCEK/VLEK certificate (DER),
/// and check that `REPORT_DATA` = `expected_report_data || 0^32`. `at` (UNIX
/// seconds) is when certificate validity is evaluated. Revocation is not
/// checked; see [`verify_report_with`].
pub fn verify_report(
    report: &[u8],
    ek_cert_der: &[u8],
    expected_report_data: &[u8; 32],
    trust: &SevTrust,
    at: i64,
) -> Result<SevVerdict, String> {
    verify_report_with(
        report,
        ek_cert_der,
        expected_report_data,
        trust,
        &[],
        &RevocationPolicy::default(),
        at,
    )
}

/// [`verify_report`], plus revocation: `crls` (DER or PEM; any number, e.g.
/// the KDS CRLs of several products) are searched for the one issued by the
/// chain's ARK, which must verify, be fresh at `at`, and list neither the
/// ASK/ASVK nor the VCEK/VLEK.
pub fn verify_report_with(
    report: &[u8],
    ek_cert_der: &[u8],
    expected_report_data: &[u8; 32],
    trust: &SevTrust,
    crls: &[Vec<u8>],
    policy: &RevocationPolicy,
    at: i64,
) -> Result<SevVerdict, String> {
    let mut r = parse_report(report)?;
    if r.signature_algo != 1 {
        return Err(format!(
            "report signature algorithm {} is not ECDSA P-384 with SHA-384",
            r.signature_algo
        ));
    }
    let signing_key = match r.signing_key {
        0 => "VCEK",
        1 => "VLEK",
        k => {
            return Err(format!(
                "report is not signed by an AMD endorsement key (SIGNING_KEY={k})"
            ))
        }
    };

    // --- certificate chain ---
    let ek = x509::parse(ek_cert_der).map_err(|e| format!("{signing_key}: {e}"))?;
    let pool: Vec<(&Vec<u8>, X509Certificate)> = trust
        .certs
        .iter()
        .filter_map(|d| x509::parse(d).ok().map(|c| (d, c)))
        .collect();
    let path = chain_to_pinned_ark(&ek, &pool, trust, at)?;
    let (ark_der, ark) = (&pool[path.ark].0, &pool[path.ark].1);
    let ask = &pool[path.ask].1;
    let product_root = x509::subject_cn(ark);
    let product = Product::from_ark_cn(&product_root);
    // Decode the TCBs in the layout of the product the chain belongs to.
    if let Some(p) = product {
        for t in [
            &mut r.current_tcb,
            &mut r.reported_tcb,
            &mut r.committed_tcb,
            &mut r.launch_tcb,
        ] {
            *t = TcbVersion::for_product(t.raw, p);
        }
    }

    // --- the certified key is the one this chip derives at this TCB ---
    if signing_key == "VCEK" {
        let hwid = ext_hwid(&ek).ok_or("VCEK certificate has no hwID extension")?;
        let want: &[u8] = if hwid.len() == 8 {
            &r.chip_id[..8]
        } else {
            &r.chip_id
        };
        if !r.mask_chip_key && r.chip_id.iter().any(|b| *b != 0) && hwid != want {
            return Err("VCEK hwID does not match the report's CHIP_ID".into());
        }
    }
    let tcb = r.reported_tcb;
    let mut spls = vec![
        (OID_BL_SPL, "blSPL", tcb.boot_loader),
        (OID_TEE_SPL, "teeSPL", tcb.tee),
        (OID_SNP_SPL, "snpSPL", tcb.snp),
        (OID_UCODE_SPL, "ucodeSPL", tcb.microcode),
    ];
    if let Some(fmc) = tcb.fmc {
        spls.push((OID_FMC_SPL, "fmcSPL", fmc));
    }
    for (oid, name, want) in spls {
        match ext_int(&ek, oid) {
            Some(v) if v == want as u64 => {}
            Some(v) => {
                return Err(format!(
                    "{signing_key} {name} {v} does not match the report's REPORTED_TCB ({want})"
                ))
            }
            None if signing_key == "VCEK" => {
                return Err(format!("VCEK certificate has no {name} extension"))
            }
            None => {}
        }
    }

    // --- report signature ---
    let key = x509::p384_key(&ek)?;
    let sig = p384::ecdsa::Signature::from_scalars(r.signature_r, r.signature_s)
        .map_err(|_| "report signature scalars are invalid".to_string())?;
    key.verify(&report[..SIGNED_LEN], &sig).map_err(|_| {
        format!("report signature does not verify under the {signing_key} (report tampered?)")
    })?;

    // --- binding ---
    if r.report_data[..32] != expected_report_data[..]
        || r.report_data[32..].iter().any(|b| *b != 0)
    {
        return Err(format!(
            "REPORT_DATA mismatch: report carries {} but the quote payload hashes to {}",
            hex::encode(r.report_data),
            hex::encode(expected_report_data)
        ));
    }

    let policy_flags = GuestPolicy::from_raw(r.policy);
    let mut warnings = Vec::new();
    if policy_flags.debug_allowed {
        warnings.push(
            "guest policy allows debugging: the hypervisor can read and modify guest memory".into(),
        );
    }
    if policy_flags.migrate_ma {
        warnings.push("guest policy allows a migration agent".into());
    }
    if r.vmpl != 0 {
        warnings.push(format!("report requested at VMPL{}", r.vmpl));
    }

    // --- revocation (AMD KDS CRL, issued by the ARK) ---
    let mut not_evaluated = vec![TCB_NOT_JUDGED.to_string()];
    let mut best: Option<crate::crl::VerifiedCrl> = None;
    let mut crl_errors = Vec::new();
    for c in crls {
        let der = crate::crl::crl_der(c)?;
        if crate::crl::issuer_raw(&der).as_deref() != Some(ark.subject().as_raw()) {
            continue;
        }
        match crate::crl::verify_crl(&der, ark) {
            Ok(v) => {
                if best
                    .as_ref()
                    .is_none_or(|b| v.info.this_update > b.info.this_update)
                {
                    best = Some(v);
                }
            }
            Err(e) => crl_errors.push(e),
        }
    }
    let revocation = match best {
        Some(crl) => {
            if let Err(e) = crate::crl::check_fresh(
                &format!("the AMD KDS CRL of {product_root}"),
                crl.info.this_update,
                crl.info.next_update,
                at,
            ) {
                if policy.allow_stale_crl {
                    warnings.push(format!("{e} (allowed by policy)"));
                } else {
                    return Err(e);
                }
            }
            if crl.revokes(ask) {
                return Err(format!(
                    "Revoked: '{}' (serial {}) is revoked by the AMD KDS CRL of {product_root}",
                    x509::subject_cn(ask),
                    hex::encode(x509::serial(ask))
                ));
            }
            // The KDS CRL is issued by the ARK, so by X.509 rules it covers the
            // certificates the ARK issues (ASK/ASVK). It is also searched for
            // the endorsement key's serial in case AMD lists one there.
            if crl.revokes(&ek) {
                return Err(format!(
                    "Revoked: the {signing_key} (serial {}) is listed in the AMD KDS CRL of \
                     {product_root}",
                    hex::encode(x509::serial(&ek))
                ));
            }
            Some(crl.info)
        }
        None if !crl_errors.is_empty() => return Err(crl_errors.join("; ")),
        None if policy.require_crl => {
            return Err(format!(
                "an AMD KDS CRL for {product_root} is required by policy but none was supplied \
                 (fetch it from {})",
                product.map(kds_crl_url).unwrap_or_else(|| "AMD KDS".into())
            ))
        }
        None => {
            not_evaluated.insert(0, REVOCATION_NOT_CHECKED.to_string());
            None
        }
    };

    Ok(SevVerdict {
        version: r.version,
        signing_key,
        product_root,
        product,
        ark_fingerprint: hex::encode(x509::sha256(ark_der)),
        chain: path.names,
        measurement: hex::encode(r.measurement),
        host_data: hex::encode(r.host_data),
        report_data: hex::encode(r.report_data),
        chip_id: hex::encode(r.chip_id),
        vmpl: r.vmpl,
        guest_svn: r.guest_svn,
        policy: r.policy,
        policy_flags,
        family_id: hex::encode(r.family_id),
        image_id: hex::encode(r.image_id),
        id_key_digest: hex::encode(r.id_key_digest),
        author_key_digest: hex::encode(r.author_key_digest),
        reported_tcb: r.reported_tcb,
        current_tcb: r.current_tcb,
        committed_tcb: r.committed_tcb,
        launch_tcb: r.launch_tcb,
        platform_info: r.platform_info,
        firmware_version: r.current_version,
        revocation,
        not_evaluated,
        warnings,
    })
}

/// Decode the `/dev/sev-guest` `SNP_GET_REPORT` response buffer
/// (`MSG_REPORT_RSP`: status u32, report_size u32, 24 reserved bytes, report).
pub fn parse_report_response(resp: &[u8]) -> Result<Vec<u8>, String> {
    if resp.len() < 0x20 {
        return Err("SNP report response too short".into());
    }
    let status = u32_at(resp, 0);
    if status != 0 {
        return Err(format!("SNP firmware returned status 0x{status:x}"));
    }
    let size = u32_at(resp, 4) as usize;
    if size != REPORT_LEN || resp.len() < 0x20 + size {
        return Err(format!("SNP report response has bad report size {size}"));
    }
    Ok(resp[0x20..0x20 + size].to_vec())
}
