//! Federal quantum-vulnerable cryptographic inventory (OMB M-23-02).
//!
//! OMB Memorandum M-23-02, *Migrating to Post-Quantum Cryptography* (Nov 18,
//! 2022), Section II.A directs agencies to submit to ONCD and CISA, by May 4,
//! 2023 and annually thereafter until 2035, a prioritized inventory of
//! information systems and assets (excluding national security systems) that
//! contain CRQC-vulnerable cryptographic systems. For each system the memo
//! requires nine items; [`M2302_FIELDS`] maps every exported column to its item.
//! "CRQC-vulnerable" follows the memo's Appendix B (ECDH, MQV, ECDSA, DH, RSA,
//! DSA, and any other non-PQC asymmetric algorithm).
//!
//! Source: <https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf>
//!
//! Per footnote 13, agencies submit *identifiers* for systems and HVAs, not
//! names that reveal the function or location of the system — so the export
//! omits asset locations and finding ids unless `include_internal` is set (for
//! the agency's own tracking copy).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use qw_scanner::{CryptoAssetType, FindingRecord, FindingStatus, PqcStatus};

pub const M2302_SOURCE: &str = "OMB M-23-02, Migrating to Post-Quantum Cryptography (Nov 18, 2022), Section II.A and Appendix B — https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf";

/// Federal system metadata an agency declares per asset (`assets[].federal`
/// in config). Only the agency knows these; the scanner supplies the crypto.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FederalSystemInfo {
    /// Item 1: FISMA system identifier.
    #[serde(default, alias = "fismaId")]
    pub fisma_id: Option<String>,
    /// Item 2: FIPS 199 categorization (low | moderate | high).
    #[serde(default)]
    pub fips199: Option<String>,
    /// Item 3: HVA identifier, if a High Value Asset.
    #[serde(default, alias = "hvaId")]
    pub hva_id: Option<String>,
    /// Item 5: cots | gots | other (custom).
    #[serde(default, alias = "softwareType")]
    pub software_type: Option<String>,
    /// Item 5: vendor / developer of the software package.
    #[serde(default)]
    pub vendor: Option<String>,
    /// Item 6: operating system(s) incl. major/minor version.
    #[serde(default, alias = "operatingSystem")]
    pub operating_system: Option<String>,
    /// Item 7: agency | commercial_cloud | government_cloud | hybrid.
    #[serde(default)]
    pub hosting: Option<String>,
    /// Item 7: cloud service provider name (when cloud/hybrid hosted).
    #[serde(default, alias = "cloudProvider")]
    pub cloud_provider: Option<String>,
    /// Item 8: data types (national records management categories).
    #[serde(default, alias = "dataTypes")]
    pub data_types: Option<String>,
    /// Item 8: how long the data and metadata need protection ("time to live").
    #[serde(default, alias = "dataTimeToLive")]
    pub data_time_to_live: Option<String>,
    /// Item 9: any additional notes.
    #[serde(default)]
    pub notes: Option<String>,
    /// National security systems are excluded from the M-23-02 inventory.
    #[serde(default, alias = "nationalSecuritySystem")]
    pub national_security_system: bool,
    /// Agency determination that the system is "particularly vulnerable to
    /// CRQC-based attacks" (e.g. data still mission-sensitive in 2035).
    #[serde(default, alias = "particularlyVulnerable")]
    pub particularly_vulnerable: bool,
}

/// Documentation for one exported column.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FieldDoc {
    pub column: &'static str,
    pub memo_item: &'static str,
    pub description: &'static str,
    pub source: &'static str,
}

pub const M2302_FIELDS: &[FieldDoc] = &[
    FieldDoc {
        column: "fisma_system_id",
        memo_item: "1",
        description: "FISMA system identifier",
        source: "declared (assets[].federal.fisma_id)",
    },
    FieldDoc {
        column: "fips199_categorization",
        memo_item: "2",
        description: "FIPS 199 system categorization (Low, Moderate, or High)",
        source: "declared (fips199)",
    },
    FieldDoc {
        column: "hva_id",
        memo_item: "3",
        description: "If an HVA, the HVA identifier",
        source: "declared (hva_id)",
    },
    FieldDoc {
        column: "cryptographic_algorithm",
        memo_item: "4",
        description: "Cryptographic algorithm used (Appendix B class)",
        source: "scanned",
    },
    FieldDoc {
        column: "algorithm_detail",
        memo_item: "4",
        description: "Algorithm as observed (cipher suite, signature algorithm, library)",
        source: "scanned",
    },
    FieldDoc {
        column: "service_provided",
        memo_item: "4",
        description: "Service provided by the cryptographic system",
        source: "scanned",
    },
    FieldDoc {
        column: "key_length",
        memo_item: "4",
        description: "Length of associated cryptographic keys or modules",
        source: "scanned",
    },
    FieldDoc {
        column: "software_package_type",
        memo_item: "5",
        description: "COTS, GOTS, or Other (e.g. custom software)",
        source: "declared (software_type)",
    },
    FieldDoc {
        column: "vendor",
        memo_item: "5",
        description: "Name of the vendor/developer of the software package",
        source: "declared (vendor)",
    },
    FieldDoc {
        column: "operating_system",
        memo_item: "6",
        description: "Operating system(s), including major and minor version",
        source: "declared (operating_system)",
    },
    FieldDoc {
        column: "hosting",
        memo_item: "7",
        description:
            "Hosted by the agency (on premise), a commercial CSP, a government CSP, or hybrid",
        source: "declared (hosting)",
    },
    FieldDoc {
        column: "cloud_provider",
        memo_item: "7",
        description: "Name of the cloud service provider(s), if cloud or hybrid hosted",
        source: "declared (cloud_provider)",
    },
    FieldDoc {
        column: "data_types",
        memo_item: "8",
        description: "Types of data (national records management categories)",
        source: "declared (data_types)",
    },
    FieldDoc {
        column: "data_time_to_live",
        memo_item: "8",
        description: "How long the data and metadata need protection (time to live)",
        source: "declared (data_time_to_live)",
    },
    FieldDoc {
        column: "notes",
        memo_item: "9",
        description: "Additional notes deemed relevant by the agency",
        source: "declared (notes) + scanner observations",
    },
    FieldDoc {
        column: "scope_basis",
        memo_item: "II.A scope",
        description:
            "Why the system is in scope: high-impact, HVA, PKI logical access, or agency-determined",
        source: "derived",
    },
];

/// What the caller knows about the system a finding belongs to.
#[derive(Debug, Clone, Default)]
pub struct SystemContext {
    /// Stable grouping key for the system (declared asset id, or the host).
    pub system_key: String,
    pub federal: FederalSystemInfo,
    /// True when the asset is a logical-access PKI (CA / issuance) — in scope
    /// per Section II.A even when not high-impact or an HVA.
    pub is_pki: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub struct M2302Row {
    pub fisma_system_id: String,
    pub fips199_categorization: String,
    pub hva_id: String,
    pub cryptographic_algorithm: String,
    pub algorithm_detail: String,
    pub service_provided: String,
    pub key_length: String,
    pub software_package_type: String,
    pub vendor: String,
    pub operating_system: String,
    pub hosting: String,
    pub cloud_provider: String,
    pub data_types: String,
    pub data_time_to_live: String,
    pub notes: String,
    pub scope_basis: String,
    /// Internal tracking only (omitted unless `include_internal`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset_locations: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding_ids: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Completeness {
    pub system: String,
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct M2302Inventory {
    pub generated_at: DateTime<Utc>,
    pub source: &'static str,
    pub fields: &'static [FieldDoc],
    pub systems: u32,
    pub cryptographic_systems: u32,
    pub excluded_national_security_systems: u32,
    pub excluded_out_of_scope: u32,
    /// Declared fields still missing per system (fill these before submitting).
    pub incomplete: Vec<Completeness>,
    pub rows: Vec<M2302Row>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct M2302Options {
    /// Add asset locations and finding ids (agency-internal copy only).
    pub include_internal: bool,
    /// Keep only systems the memo puts in scope (high-impact, HVA, PKI, or
    /// agency-flagged as particularly vulnerable).
    pub in_scope_only: bool,
}

/// Appendix B class of a CRQC-vulnerable algorithm, or None when the finding
/// is post-quantum / hybrid or not an asymmetric primitive.
pub fn appendix_b_class(f: &FindingRecord) -> Option<&'static str> {
    if matches!(f.pqc_status, PqcStatus::PqcReady | PqcStatus::Hybrid) {
        return None;
    }
    let a = f.algorithm.clone().unwrap_or_default().to_uppercase();
    let pqc = [
        "MLKEM",
        "ML-KEM",
        "ML_KEM",
        "ML-DSA",
        "MLDSA",
        "SLH-DSA",
        "KYBER",
        "DILITHIUM",
        "LMS",
        "XMSS",
    ];
    if pqc.iter().any(|p| a.contains(p)) {
        return None;
    }
    // MACs (e.g. an SSH hmac-sha1 finding) are symmetric, not CRQC-vulnerable.
    if a.contains("HMAC") || a.contains("UMAC") || (a.contains("POLY1305") && !a.contains("TLS")) {
        return None;
    }
    let is_tls = matches!(
        f.asset_type,
        CryptoAssetType::TlsConnection | CryptoAssetType::ProtocolEndpoint
    );
    if a.contains("MQV") {
        return Some("MQV");
    }
    if a.contains("ECDSA") {
        return Some("ECDSA");
    }
    if a.contains("ED25519") || a.contains("ED448") || a.contains("EDDSA") {
        return Some("Other non-PQC asymmetric");
    }
    if a.contains("ECDH") || a.contains("X25519") || a.contains("X448") {
        return Some("ECDH");
    }
    // TLS 1.2 static-RSA suites (TLS_RSA_WITH_*) use RSA key transport.
    if is_tls && (a.contains("TLS_RSA_") || a.starts_with("RSA_") || a.contains("_RSA_WITH")) {
        return Some("RSA");
    }
    if a.contains("RSA") {
        return Some("RSA");
    }
    if a.contains("DSA") {
        return Some("DSA");
    }
    if a.contains("DHE") || a.contains("FFDHE") || a.contains("DIFFIE") || a.starts_with("DH") {
        return Some("DH");
    }
    if ["P-256", "P-384", "P-521", "SECP", "PRIME256", "BRAINPOOL"]
        .iter()
        .any(|c| a.contains(c))
    {
        return Some(match f.asset_type {
            CryptoAssetType::Certificate | CryptoAssetType::SigningKey => "ECDSA",
            _ => "ECDH",
        });
    }
    // A classical TLS session without a hybrid group: TLS 1.3 / ECDHE suites
    // establish keys with (EC)DHE — CRQC-vulnerable key exchange.
    if is_tls
        && matches!(
            f.pqc_status,
            PqcStatus::ClassicalSecure | PqcStatus::ClassicalWeak
        )
    {
        return Some("ECDH");
    }
    // Asymmetric-bearing assets whose algorithm we can't name precisely.
    let symmetric_only = ["AES", "CHACHA", "3DES", "DES", "RC4", "SHA", "MD5", "NONE"]
        .iter()
        .any(|s| a.contains(s));
    match f.asset_type {
        CryptoAssetType::Certificate | CryptoAssetType::SigningKey => {
            Some("Other non-PQC asymmetric")
        }
        CryptoAssetType::CryptoLibrary if !symmetric_only => Some("Other non-PQC asymmetric"),
        _ => None,
    }
}

fn service_of(f: &FindingRecord, class: &str) -> &'static str {
    match f.asset_type {
        CryptoAssetType::TlsConnection
        | CryptoAssetType::ProtocolEndpoint
        | CryptoAssetType::AiService => "Encrypted connections (key establishment)",
        CryptoAssetType::MlModel => "Creation and validation of digital signatures",
        CryptoAssetType::Certificate | CryptoAssetType::SigningKey => {
            if class == "RSA" && matches!(f.asset_type, CryptoAssetType::SigningKey) {
                "Digital signatures / key transport"
            } else {
                "Creation and validation of digital signatures"
            }
        }
        CryptoAssetType::EncryptionKey | CryptoAssetType::DataStore => {
            "Creation and exchange of encryption keys (key wrapping)"
        }
        CryptoAssetType::CryptoLibrary => {
            "Cryptographic library (key establishment / digital signatures)"
        }
        CryptoAssetType::HashFunction => "Creation and validation of digital signatures",
    }
}

/// Placeholder for a system with no declared FISMA id. The submission copy
/// gets an opaque stable id (footnote 13: no names revealing function or
/// location); the internal copy names the asset so it can be fixed.
fn unassigned_id(system: &str, internal: bool) -> String {
    if internal {
        format!("UNASSIGNED ({system})")
    } else {
        format!(
            "UNASSIGNED-{}",
            &qw_crypto::sha3_256_hex(system.as_bytes())[..8]
        )
    }
}

fn or_blank(v: &Option<String>) -> String {
    v.clone().unwrap_or_default()
}

fn hosting_label(h: &Option<String>) -> String {
    match h.as_deref().map(|s| s.trim().to_lowercase()).as_deref() {
        Some("agency") | Some("on_premise") | Some("on-premise") | Some("onprem") => {
            "Agency (on premise)".into()
        }
        Some("commercial_cloud") | Some("commercial") | Some("csp") => {
            "Commercial cloud service provider".into()
        }
        Some("government_cloud") | Some("government") => "Government cloud service provider".into(),
        Some("hybrid") => "Hybrid".into(),
        Some(other) => other.to_string(),
        None => String::new(),
    }
}

fn software_label(s: &Option<String>) -> String {
    match s.as_deref().map(|s| s.trim().to_lowercase()).as_deref() {
        Some("cots") => "COTS".into(),
        Some("gots") => "GOTS".into(),
        Some("other") | Some("custom") => "Other".into(),
        Some(o) => o.to_string(),
        None => String::new(),
    }
}

fn fips199_label(s: &Option<String>) -> String {
    match s.as_deref().map(|s| s.trim().to_lowercase()).as_deref() {
        Some("low") => "Low".into(),
        Some("moderate") | Some("medium") => "Moderate".into(),
        Some("high") => "High".into(),
        Some(o) => o.to_string(),
        None => String::new(),
    }
}

fn scope_basis(ctx: &SystemContext) -> Option<String> {
    let mut v = Vec::new();
    if fips199_label(&ctx.federal.fips199) == "High" {
        v.push("high-impact system");
    }
    if ctx.federal.hva_id.as_deref().is_some_and(|s| !s.is_empty()) {
        v.push("HVA");
    }
    if ctx.is_pki {
        v.push("PKI-based logical access control");
    }
    if ctx.federal.particularly_vulnerable {
        v.push("agency-determined particularly vulnerable");
    }
    if v.is_empty() {
        None
    } else {
        Some(v.join("; "))
    }
}

/// Build the M-23-02 inventory from the tenant's findings.
pub fn build_m2302(
    findings: &[FindingRecord],
    context_for: impl Fn(&FindingRecord) -> SystemContext,
    opts: M2302Options,
    now: DateTime<Utc>,
) -> M2302Inventory {
    // (system, class, service, key length, detail) -> (ctx, locations, ids)
    type Key = (String, String, String, String, String);
    let mut groups: BTreeMap<Key, (SystemContext, BTreeSet<String>, BTreeSet<String>)> =
        BTreeMap::new();
    let mut nss: BTreeSet<String> = BTreeSet::new();
    let mut out_of_scope: BTreeSet<String> = BTreeSet::new();

    for f in findings {
        if f.status == FindingStatus::Suppressed {
            continue; // not an actively used system (false positive / retired)
        }
        let Some(class) = appendix_b_class(f) else {
            continue;
        };
        let ctx = context_for(f);
        if ctx.federal.national_security_system {
            nss.insert(ctx.system_key.clone());
            continue;
        }
        if opts.in_scope_only && scope_basis(&ctx).is_none() {
            out_of_scope.insert(ctx.system_key.clone());
            continue;
        }
        let key_len = crate::migration_program::key_bits(f)
            .map(|b| format!("{b}-bit"))
            .unwrap_or_default();
        let key = (
            ctx.system_key.clone(),
            class.to_string(),
            service_of(f, class).to_string(),
            key_len,
            f.algorithm.clone().unwrap_or_default(),
        );
        let e = groups
            .entry(key)
            .or_insert_with(|| (ctx.clone(), BTreeSet::new(), BTreeSet::new()));
        e.1.insert(f.location.clone());
        e.2.insert(f.id.clone());
    }

    let mut rows = Vec::new();
    let mut systems: BTreeMap<String, SystemContext> = BTreeMap::new();
    for ((system, class, service, key_len, detail), (ctx, locs, ids)) in groups {
        systems.entry(system.clone()).or_insert_with(|| ctx.clone());
        let fed = &ctx.federal;
        let mut notes = Vec::new();
        if let Some(n) = &fed.notes {
            notes.push(n.clone());
        }
        notes.push(format!(
            "{} instance(s) observed by QuantaWatch scans",
            locs.len()
        ));
        rows.push(M2302Row {
            fisma_system_id: fed
                .fisma_id
                .clone()
                .unwrap_or_else(|| unassigned_id(&system, opts.include_internal)),
            fips199_categorization: fips199_label(&fed.fips199),
            hva_id: or_blank(&fed.hva_id),
            cryptographic_algorithm: class,
            algorithm_detail: detail,
            service_provided: service,
            key_length: key_len,
            software_package_type: software_label(&fed.software_type),
            vendor: or_blank(&fed.vendor),
            operating_system: or_blank(&fed.operating_system),
            hosting: hosting_label(&fed.hosting),
            cloud_provider: or_blank(&fed.cloud_provider),
            data_types: or_blank(&fed.data_types),
            data_time_to_live: or_blank(&fed.data_time_to_live),
            notes: notes.join("; "),
            scope_basis: scope_basis(&ctx).unwrap_or_else(|| "not yet determined".into()),
            asset_locations: opts
                .include_internal
                .then(|| locs.into_iter().collect::<Vec<_>>().join(" ")),
            finding_ids: opts
                .include_internal
                .then(|| ids.into_iter().collect::<Vec<_>>().join(" ")),
        });
    }

    let incomplete = systems
        .iter()
        .filter_map(|(sys, ctx)| {
            let f = &ctx.federal;
            let mut missing = Vec::new();
            let blank = |v: &Option<String>| v.as_deref().is_none_or(|s| s.trim().is_empty());
            if blank(&f.fisma_id) {
                missing.push("fisma_id (item 1)".to_string());
            }
            if blank(&f.fips199) {
                missing.push("fips199 (item 2)".to_string());
            }
            if blank(&f.software_type) || blank(&f.vendor) {
                missing.push("software_type/vendor (item 5)".to_string());
            }
            if blank(&f.operating_system) {
                missing.push("operating_system (item 6)".to_string());
            }
            if blank(&f.hosting) {
                missing.push("hosting (item 7)".to_string());
            }
            if blank(&f.data_types) || blank(&f.data_time_to_live) {
                missing.push("data_types/data_time_to_live (item 8)".to_string());
            }
            (!missing.is_empty()).then(|| Completeness {
                system: f
                    .fisma_id
                    .clone()
                    .unwrap_or_else(|| unassigned_id(sys, opts.include_internal)),
                missing,
            })
        })
        .collect();

    M2302Inventory {
        generated_at: now,
        source: M2302_SOURCE,
        fields: M2302_FIELDS,
        systems: systems.len() as u32,
        cryptographic_systems: rows.len() as u32,
        excluded_national_security_systems: nss.len() as u32,
        excluded_out_of_scope: out_of_scope.len() as u32,
        incomplete,
        rows,
    }
}

fn csv_field(s: &str) -> String {
    // Neutralize spreadsheet formula injection, then RFC 4180 quoting.
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Render the inventory as CSV (header = the documented column names).
pub fn m2302_to_csv(inv: &M2302Inventory, include_internal: bool) -> String {
    let mut cols: Vec<&str> = M2302_FIELDS.iter().map(|f| f.column).collect();
    if include_internal {
        cols.push("asset_locations");
        cols.push("finding_ids");
    }
    let mut out = cols.join(",");
    out.push_str("\r\n");
    for r in &inv.rows {
        let mut vals = vec![
            r.fisma_system_id.as_str(),
            &r.fips199_categorization,
            &r.hva_id,
            &r.cryptographic_algorithm,
            &r.algorithm_detail,
            &r.service_provided,
            &r.key_length,
            &r.software_package_type,
            &r.vendor,
            &r.operating_system,
            &r.hosting,
            &r.cloud_provider,
            &r.data_types,
            &r.data_time_to_live,
            &r.notes,
            &r.scope_basis,
        ];
        if include_internal {
            vals.push(r.asset_locations.as_deref().unwrap_or(""));
            vals.push(r.finding_ids.as_deref().unwrap_or(""));
        }
        out.push_str(
            &vals
                .iter()
                .map(|v| csv_field(v))
                .collect::<Vec<_>>()
                .join(","),
        );
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_scanner::{Confidence, FindingCategory, FindingSeverity};

    fn f(id: &str, at: CryptoAssetType, algo: &str, loc: &str, pqc: PqcStatus) -> FindingRecord {
        FindingRecord {
            id: id.into(),
            scan_id: "s".into(),
            category: FindingCategory::MissingPqc,
            severity: FindingSeverity::Medium,
            title: "t".into(),
            description: String::new(),
            asset_type: at,
            algorithm: Some(algo.into()),
            pqc_status: pqc,
            location: loc.into(),
            remediation: None,
            created_at: Utc::now(),
            confidence: Confidence::High,
            evidence: vec!["Key length: 2048 bits".into()],
            status: FindingStatus::Open,
            note: None,
        }
    }

    #[test]
    fn appendix_b_classes() {
        use CryptoAssetType::*;
        use PqcStatus::*;
        assert_eq!(
            appendix_b_class(&f("1", Certificate, "RSA-SHA256", "h", ClassicalSecure)),
            Some("RSA")
        );
        assert_eq!(
            appendix_b_class(&f("2", Certificate, "ECDSA-SHA384", "h", ClassicalSecure)),
            Some("ECDSA")
        );
        assert_eq!(
            appendix_b_class(&f(
                "3",
                TlsConnection,
                "TLS13_AES_256_GCM_SHA384",
                "h",
                ClassicalSecure
            )),
            Some("ECDH")
        );
        assert_eq!(
            appendix_b_class(&f(
                "4",
                TlsConnection,
                "TLS_RSA_WITH_AES_128_CBC_SHA",
                "h",
                ClassicalWeak
            )),
            Some("RSA")
        );
        assert_eq!(
            appendix_b_class(&f("5", TlsConnection, "X25519MLKEM768", "h", Hybrid)),
            None
        );
        // Symmetric-only at rest is not CRQC-vulnerable asymmetric crypto.
        assert_eq!(
            appendix_b_class(&f("6", DataStore, "aes-128", "db", ClassicalSecure)),
            None
        );
        assert_eq!(
            appendix_b_class(&f("7", SigningKey, "Ed25519", "k", ClassicalSecure)),
            Some("Other non-PQC asymmetric")
        );
        // An SSH MAC is symmetric: not part of the CRQC-vulnerable inventory.
        assert_eq!(
            appendix_b_class(&f(
                "8",
                ProtocolEndpoint,
                "hmac-sha1",
                "h:22",
                ClassicalWeak
            )),
            None
        );
    }

    #[test]
    fn export_groups_by_system_and_redacts_locations() {
        use CryptoAssetType::*;
        use PqcStatus::*;
        let findings = vec![
            f(
                "a",
                Certificate,
                "RSA-SHA256",
                "payroll.agency.gov:443",
                ClassicalSecure,
            ),
            f(
                "b",
                Certificate,
                "RSA-SHA256",
                "payroll2.agency.gov:443",
                ClassicalSecure,
            ),
            f(
                "c",
                TlsConnection,
                "TLS13_AES_128_GCM_SHA256",
                "payroll.agency.gov:443",
                ClassicalSecure,
            ),
            f(
                "n",
                Certificate,
                "RSA-SHA256",
                "classified.agency.gov:443",
                ClassicalSecure,
            ),
        ];
        let ctx = |r: &FindingRecord| {
            if r.location.starts_with("classified") {
                SystemContext {
                    system_key: "nss".into(),
                    federal: FederalSystemInfo {
                        national_security_system: true,
                        ..Default::default()
                    },
                    is_pki: false,
                }
            } else {
                SystemContext {
                    system_key: "payroll".into(),
                    federal: FederalSystemInfo {
                        fisma_id: Some("AGY-0042".into()),
                        fips199: Some("high".into()),
                        hosting: Some("commercial_cloud".into()),
                        cloud_provider: Some("AWS GovCloud".into()),
                        ..Default::default()
                    },
                    is_pki: false,
                }
            }
        };
        let inv = build_m2302(&findings, ctx, M2302Options::default(), Utc::now());
        assert_eq!(inv.systems, 1);
        assert_eq!(inv.excluded_national_security_systems, 1);
        // RSA signature (2 instances grouped) + ECDH key establishment.
        assert_eq!(inv.rows.len(), 2);
        let rsa = inv
            .rows
            .iter()
            .find(|r| r.cryptographic_algorithm == "RSA")
            .unwrap();
        assert_eq!(rsa.fisma_system_id, "AGY-0042");
        assert_eq!(rsa.fips199_categorization, "High");
        assert_eq!(rsa.key_length, "2048-bit");
        assert_eq!(rsa.hosting, "Commercial cloud service provider");
        assert_eq!(rsa.scope_basis, "high-impact system");
        assert!(rsa.notes.contains("2 instance"));
        assert!(
            rsa.asset_locations.is_none(),
            "locations redacted by default"
        );
        assert!(!inv.incomplete.is_empty());

        let csv = m2302_to_csv(&inv, false);
        let header = csv.lines().next().unwrap();
        assert!(header.starts_with("fisma_system_id,fips199_categorization,hva_id,"));
        assert!(!csv.contains("payroll.agency.gov"));

        let internal = build_m2302(
            &findings,
            ctx,
            M2302Options {
                include_internal: true,
                in_scope_only: true,
            },
            Utc::now(),
        );
        let csv = m2302_to_csv(&internal, true);
        assert!(csv.contains("payroll.agency.gov:443"));
    }

    #[test]
    fn csv_neutralizes_formulas() {
        assert_eq!(csv_field("=cmd()"), "'=cmd()");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        // Unassigned systems: opaque id for submission, named internally.
        let opaque = unassigned_id("hr.agency.gov", false);
        assert!(opaque.starts_with("UNASSIGNED-") && !opaque.contains("hr."));
        assert_eq!(opaque, unassigned_id("hr.agency.gov", false));
        assert_eq!(
            unassigned_id("hr.agency.gov", true),
            "UNASSIGNED (hr.agency.gov)"
        );
    }
}
