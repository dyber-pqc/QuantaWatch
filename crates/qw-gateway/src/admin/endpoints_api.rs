//! Host-agent endpoints: firmware / boot-chain crypto inventory.
//!
//! A network scan sees exposed ports; an SSH deep-scan sees listening services.
//! Neither can see the crypto rooted in a machine's *hardware and boot chain* —
//! the TPM's algorithms, how Secure Boot signs the loader, the measured-boot PCR
//! hash bank, the disk-encryption cipher. Those are almost universally classical
//! RSA/ECC/SHA and are the hardest of all to migrate (they need firmware, not a
//! config change), which makes them a first-order harvest-now/decrypt-later and
//! forge-later blind spot. A small agent runs on the host and posts this
//! inventory here (authenticated by the enrollment token); the gateway
//! classifies it and folds it into posture.

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use serde::Deserialize;
use serde_json::json;

use qw_scanner::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus, ScanResult, ScanStatus, ScanTarget,
};
use qw_store::{EndpointComponent, EndpointRow};

use super::endpoint_host::{classify_host, comp, HostSections};
use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

fn pqc_rank(s: &str) -> u8 {
    match s {
        "classical_weak" => 0,
        "classical_secure" => 1,
        "unknown" => 2,
        "hybrid" => 3,
        "pqc_ready" => 4,
        _ => 2,
    }
}
#[allow(dead_code)]
fn sev_rank(s: &str) -> u8 {
    match s {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

// ---- The inventory an agent posts ----

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct EndpointReport {
    hostname: String,
    #[serde(default)]
    os: Option<String>,
    #[serde(default)]
    os_kind: Option<String>,
    #[serde(default)]
    agent_version: Option<String>,
    #[serde(default)]
    tpm: Option<Tpm>,
    #[serde(default)]
    secure_boot: Option<SecureBoot>,
    #[serde(default)]
    measured_boot: Option<MeasuredBoot>,
    #[serde(default)]
    disk_encryption: Option<DiskEncryption>,
    #[serde(default)]
    crypto_libraries: Vec<CryptoLib>,
    #[serde(default)]
    ssh_host_keys: Vec<SshHostKey>,
    #[serde(default)]
    certificates: Vec<CertInfo>,
    /// v2 sections: OS crypto, TLS config, services, listeners, containers,
    /// runtimes (see `endpoint_host`). Absent in v1 reports.
    #[serde(flatten)]
    host: HostSections,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct Tpm {
    present: bool,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    #[allow(dead_code)] // accepted wire field, not read yet
    manufacturer: Option<String>,
    #[serde(default)]
    algorithms: Vec<String>,
    /// "tpm" (default) | "secure-enclave" (Apple) | "pluton"
    #[serde(default)]
    kind: Option<String>,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SecureBoot {
    enabled: bool,
    #[serde(default)]
    signature_algorithm: Option<String>,
    #[serde(default)]
    #[allow(dead_code)] // accepted wire field, not read yet
    setup_mode: Option<bool>,
    /// Windows: whether the UEFI db already trusts "Windows UEFI CA 2023". The
    /// Microsoft 2011 Secure Boot CAs expired June–Oct 2026; a db without the
    /// 2023 CA cannot accept newly-signed boot managers.
    #[serde(default)]
    ca2023: Option<bool>,
    /// The raw key stores as the agent read them (base64 of `PK`, `KEK`,
    /// `db`, `dbx`). Consumed on ingest and replaced by `keys`.
    #[serde(default)]
    variables: std::collections::BTreeMap<String, String>,
    /// What the key stores hold, measured from the certificates.
    #[serde(default)]
    keys: Option<qw_scanner::scanners::firmware::secure_boot::SecureBootInventory>,
}

/// Largest Secure Boot variable accepted from an agent (decoded).
const MAX_SB_VARIABLE: usize = 1 << 20;

/// Parse the Secure Boot variables an agent sent into a key-store summary,
/// and in the stored inventory replace the raw blobs with that summary.
fn measure_secure_boot(body: &mut EndpointReport, raw: &mut serde_json::Value) {
    use base64::Engine as _;
    let Some(sb) = body.secure_boot.as_mut() else {
        return;
    };
    if sb.variables.is_empty() {
        return;
    }
    let decoded: Vec<(String, Vec<u8>)> = sb
        .variables
        .iter()
        .filter_map(|(k, v)| {
            let b = base64::engine::general_purpose::STANDARD
                .decode(v.trim())
                .ok()?;
            (b.len() <= MAX_SB_VARIABLE).then(|| (k.clone(), b))
        })
        .collect();
    let refs: Vec<(&str, &[u8])> = decoded
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    let inv = qw_scanner::scanners::firmware::secure_boot::inventory(&refs);
    if inv.variables.is_empty() {
        return;
    }
    if sb.ca2023.is_none() && inv.microsoft_ca_2011 {
        sb.ca2023 = Some(inv.microsoft_ca_2023);
    }
    if let Some(o) = raw.get_mut("secureBoot").and_then(|v| v.as_object_mut()) {
        o.remove("variables");
        if let Ok(v) = serde_json::to_value(&inv) {
            o.insert("keys".into(), v);
        }
        if let Some(c) = sb.ca2023 {
            o.insert("ca2023".into(), c.into());
        }
    }
    sb.variables.clear();
    sb.keys = Some(inv);
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct MeasuredBoot {
    present: bool,
    /// "SHA-1" | "SHA-256" | ...
    #[serde(default)]
    pcr_bank: Option<String>,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct DiskEncryption {
    enabled: bool,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    cipher: Option<String>,
    #[serde(default)]
    key_bits: Option<u32>,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CryptoLib {
    name: String,
    #[serde(default)]
    version: Option<String>,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct SshHostKey {
    #[serde(rename = "type")]
    key_type: String,
    #[serde(default)]
    #[allow(dead_code)] // accepted wire field, not read yet
    bits: Option<u32>,
}
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CertInfo {
    #[serde(default)]
    subject: Option<String>,
    #[serde(default)]
    signature_algorithm: Option<String>,
    #[serde(default)]
    not_after: Option<String>,
    /// RSA | ECC | ML-DSA ...
    #[serde(default)]
    key_algorithm: Option<String>,
    #[serde(default)]
    key_bits: Option<u32>,
    /// Where it was found, e.g. "LocalMachine\\My".
    #[serde(default)]
    store: Option<String>,
}

// ---- Classification ----

fn classify(r: &EndpointReport) -> Vec<EndpointComponent> {
    let mut out = Vec::new();

    // Secure Boot — the signature over the boot chain.
    if let Some(sb) = &r.secure_boot {
        if !sb.enabled {
            out.push(comp(
                "secure_boot",
                "Secure Boot",
                "Secure Boot is disabled — the boot chain is unsigned and can be tampered with."
                    .into(),
                None,
                "classical_weak",
                "high",
            ));
        } else if let Some(k) = sb.keys.as_ref().filter(|k| !k.anchor_algorithms.is_empty()) {
            // Measured from the enrolled PK / KEK / db certificates.
            let alg = k.anchor_algorithms.join(", ");
            let per_var: Vec<String> = k
                .variables
                .iter()
                .filter(|v| matches!(v.name.as_str(), "PK" | "KEK" | "db"))
                .map(|v| {
                    let mut a: Vec<&str> = v
                        .certificates
                        .iter()
                        .map(|c| c.key_algorithm.as_str())
                        .collect();
                    a.sort_unstable();
                    a.dedup();
                    format!(
                        "{}: {} cert(s) {}",
                        v.name,
                        v.certificates.len(),
                        a.join("/")
                    )
                })
                .collect();
            let (status, sev, what) = match (k.pqc_anchor, k.classical_anchor) {
                (true, false) => ("pqc_ready", "info", "post-quantum"),
                (true, true) => ("hybrid", "medium", "a mix of post-quantum and classical"),
                _ => ("classical_secure", "high", "classical"),
            };
            out.push(comp(
                "secure_boot", "Secure Boot",
                format!("Secure Boot trust anchors are {what} ({alg}), measured from the enrolled key stores ({}). Classical signatures are forgeable by a quantum computer, and these keys can only be rotated by a firmware or key-store update — a slow, hardware-pinned migration.", per_var.join("; ")),
                Some(alg), status, sev,
            ));
            if k.test_platform_key {
                let who = k
                    .variables
                    .iter()
                    .flat_map(|v| {
                        v.certificates
                            .iter()
                            .filter(|c| c.test_key)
                            .map(move |c| format!("{} in {}", c.subject, v.name))
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                out.push(comp(
                    "secure_boot",
                    "Secure Boot test platform key (PKfail)",
                    format!("A test key marked as untrusted is enrolled ({who}). Its private key has been published for some vendors (PKfail, CVE-2024-8105), so anyone holding it can sign boot code this machine will run. Enroll a vendor production PK through a firmware update."),
                    None,
                    "classical_weak",
                    "critical",
                ));
            }
        } else {
            let alg = sb
                .signature_algorithm
                .clone()
                .unwrap_or_else(|| "RSA-2048/SHA-256".into());
            out.push(comp(
                "secure_boot", "Secure Boot",
                format!("Boot chain signed with {alg}. Classical signatures are forgeable by a quantum computer, and boot-signing keys can only be rotated by a firmware update — a slow, hardware-pinned migration."),
                Some(alg), "classical_secure", "high",
            ));
        }
        if sb.enabled && sb.ca2023 == Some(false) {
            out.push(comp(
                    "secure_boot",
                    "Secure Boot CA 2023 rollover",
                    "The UEFI db does not yet trust 'Windows UEFI CA 2023'. Microsoft's 2011 Secure Boot CAs expired in June–Oct 2026, so this machine cannot accept boot managers and DBX revocations signed under the new CA. Apply the Secure Boot certificate update (KB5025885 / AvailableUpdates) before the next boot-manager servicing.".into(),
                    Some("Microsoft PCA 2011 (RSA-2048)".into()),
                    "classical_weak",
                    "high",
                ));
        }
    }

    // TPM — the hardware root of trust.
    if let Some(t) = &r.tpm {
        if !t.present && t.kind.as_deref() == Some("secure-enclave") {
            // macOS without a Secure Enclave: an Intel Mac without a T2 chip,
            // or a macOS virtual machine (the agent reports how it decided).
            out.push(comp(
                "tpm",
                "Secure Enclave",
                "No Apple Secure Enclave (Intel Mac without T2, or a virtual machine) — no hardware root of trust for keys or attestation.".into(),
                None,
                "unknown",
                "medium",
            ));
        } else if !t.present {
            out.push(comp(
                "tpm",
                "TPM",
                "No TPM — no hardware root of trust for keys or attestation.".into(),
                None,
                "unknown",
                "medium",
            ));
        } else if t.kind.as_deref() == Some("secure-enclave") {
            let algs = if t.algorithms.is_empty() {
                "ECC P-256".to_string()
            } else {
                t.algorithms.join(", ")
            };
            out.push(comp(
                "tpm", "Secure Enclave",
                format!("Apple Secure Enclave root of trust offers {algs}. Keys generated in the enclave are classical elliptic-curve keys — quantum-vulnerable and not re-keyable to PQC without new silicon."),
                Some(algs), "classical_secure", "medium",
            ));
        } else {
            let algs = if t.algorithms.is_empty() {
                "RSA-2048, ECC P-256".to_string()
            } else {
                t.algorithms.join(", ")
            };
            let ver = t.version.clone().unwrap_or_else(|| "2.0".into());
            out.push(comp(
                "tpm", &format!("TPM {ver}"),
                format!("Hardware root of trust offers {algs}. TPMs implement only classical algorithms today; keys sealed to the TPM are quantum-vulnerable and cannot be re-keyed to PQC without new silicon."),
                Some(algs), "classical_secure", "medium",
            ));
        }
    }

    // Measured boot / PCR hash bank.
    if let Some(mb) = &r.measured_boot {
        if mb.present {
            let bank = mb.pcr_bank.clone().unwrap_or_else(|| "SHA-256".into());
            if bank.to_uppercase().contains("SHA-1") || bank.to_uppercase().contains("SHA1") {
                out.push(comp("measured_boot", "Measured Boot", "Measured boot uses the SHA-1 PCR bank — SHA-1 is broken; switch to the SHA-256 bank.".into(), Some(bank), "classical_weak", "high"));
            } else {
                out.push(comp(
                    "measured_boot",
                    "Measured Boot",
                    format!("Measured boot uses the {bank} PCR bank."),
                    Some(bank),
                    "classical_secure",
                    "info",
                ));
            }
        }
    }

    // Disk encryption (symmetric — quantum-resilient at AES-256, note the margin).
    if let Some(de) = &r.disk_encryption {
        if !de.enabled {
            out.push(comp(
                "disk_encryption",
                "Disk encryption",
                "Disk is not encrypted — data at rest is exposed if the device is lost or seized."
                    .into(),
                None,
                "classical_weak",
                "high",
            ));
        } else {
            let cipher = de.cipher.clone().unwrap_or_else(|| "AES-256-XTS".into());
            let bits = de.key_bits.unwrap_or(256);
            let kind = de.kind.clone().unwrap_or_default();
            if bits >= 256 {
                out.push(comp("disk_encryption", "Disk encryption", format!("{kind} with {cipher}. AES-256 is symmetric — Grover only halves its strength, so it stays quantum-safe (~128-bit)."), Some(cipher), "classical_secure", "info"));
            } else {
                out.push(comp("disk_encryption", "Disk encryption", format!("{kind} with {cipher} ({bits}-bit). Under Grover, an {bits}-bit key drops to ~{}-bit — move to a 256-bit key.", bits / 2), Some(cipher), "classical_secure", "medium"));
            }
        }
    }

    // SSH host keys.
    for k in &r.ssh_host_keys {
        let n = k.key_type.to_lowercase();
        let (pqc, sev, note) = if n.contains("ssh-rsa") || n.contains("ssh-dss") {
            (
                "classical_weak",
                "medium",
                "SHA-1 RSA / DSA host key — deprecated.",
            )
        } else if n.contains("ed25519") || n.contains("ecdsa") || n.contains("rsa-sha2") {
            (
                "classical_secure",
                "info",
                "Classical host key — no PQC host-key format ships yet.",
            )
        } else {
            ("unknown", "low", "Unrecognized host key type.")
        };
        out.push(comp(
            "ssh_host_key",
            &format!("SSH host key {}", k.key_type),
            note.to_string(),
            Some(k.key_type.clone()),
            pqc,
            sev,
        ));
    }

    // Certificates from the host store.
    for c in &r.certificates {
        let sig = c.signature_algorithm.clone().unwrap_or_default();
        let sl = sig.to_lowercase();
        let key_alg = c.key_algorithm.clone().unwrap_or_default();
        let bits = c.key_bits.unwrap_or(0);
        let short_rsa = key_alg.to_lowercase().contains("rsa") && bits > 0 && bits < 2048;
        let expired = c
            .not_after
            .as_deref()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|t| t < chrono::Utc::now())
            .unwrap_or(false);
        let (pqc, sev) =
            if sl.contains("ml-dsa") || sl.contains("mldsa") || sl.contains("dilithium") {
                ("pqc_ready", "info")
            } else if sl.contains("sha1") || sl.contains("md5") || short_rsa {
                ("classical_weak", "medium")
            } else if sl.is_empty() {
                ("unknown", "low")
            } else {
                ("classical_secure", "info")
            };
        let subj = c.subject.clone().unwrap_or_else(|| "(certificate)".into());
        let mut detail = format!(
            "Signature: {}",
            if sig.is_empty() {
                "unknown".into()
            } else {
                sig.clone()
            }
        );
        if !key_alg.is_empty() {
            detail.push_str(&format!(
                "; key {key_alg}{}",
                if bits > 0 {
                    format!("-{bits}")
                } else {
                    String::new()
                }
            ));
        }
        if let Some(s) = &c.store {
            detail.push_str(&format!("; store {s}"));
        }
        if let Some(na) = &c.not_after {
            detail.push_str(&format!(
                "; {} {na}",
                if expired { "EXPIRED" } else { "expires" }
            ));
        }
        out.push(comp(
            "certificate",
            &subj,
            detail,
            Some(sig),
            pqc,
            if expired && sev == "info" { "low" } else { sev },
        ));
    }

    // Crypto libraries (informational inventory).
    for l in &r.crypto_libraries {
        let v = l.version.clone().unwrap_or_default();
        out.push(comp(
            "crypto_library",
            &l.name,
            format!(
                "version {}",
                if v.is_empty() { "unknown".into() } else { v }
            ),
            None,
            "unknown",
            "info",
        ));
    }

    // v2: OS crypto provider, TLS stack, services, listeners, containers,
    // runtimes.
    classify_host(&r.host, &mut out);

    out
}

fn asset_type_for(category: &str) -> CryptoAssetType {
    match category {
        "certificate" => CryptoAssetType::Certificate,
        "runtime" | "crypto_library" | "container" => CryptoAssetType::CryptoLibrary,
        "adcs" | "dnssec" => CryptoAssetType::SigningKey,
        "disk_encryption" => CryptoAssetType::DataStore,
        "listener" => CryptoAssetType::TlsConnection,
        _ => CryptoAssetType::ProtocolEndpoint,
    }
}

fn remediation_for(category: &str) -> &'static str {
    match category {
        "secure_boot" | "tpm" | "measured_boot" => "Track as a firmware/boot-chain migration item — plan a PQC-capable firmware/TPM refresh.",
        "disk_encryption" => "Symmetric at-rest crypto only needs a 256-bit key: re-encrypt with AES-256 (XTS).",
        "tls_config" => "Harden the OS TLS stack: disable SSL/TLS<1.2 and static-RSA/weak suites, enable TLS 1.3 and a hybrid ML-KEM group (X25519MLKEM768) where the OS supports it.",
        "os_crypto" => "Update the OS to a release whose crypto provider ships ML-KEM/ML-DSA (Windows 11 24H2+/Server 2025 with current updates; OpenSSL 3.5 on Linux).",
        "service" => "Apply the service hardening in the finding (Group Policy / registry), then re-run the agent to confirm.",
        "adcs" => "Plan a CA re-key: classical floor RSA-3072+/SHA-256 now, a hybrid or ML-DSA hierarchy as relying parties gain support.",
        "dnssec" => "Roll the zone keys to a SHA-256 algorithm (ECDSAP256SHA256); track PQC DNSSEC standardization.",
        "virtualization" => "Enable a virtual TPM and VM state / live-migration encryption (shielded or encryption-supported VMs).",
        "listener" => "Upgrade the service's TLS library/config to negotiate X25519MLKEM768, or front it with the QuantaWatch PQC overlay.",
        "container_engine" => "Never expose the container API on TCP without mutual TLS; prefer the local named pipe / unix socket.",
        "container" | "runtime" | "crypto_library" => "Upgrade the runtime / base image to a PQC-capable release (OpenSSL 3.5 LTS, Go 1.24+, Java 24+, .NET 10) and rebuild.",
        _ => "Migrate to NIST PQC (ML-KEM / ML-DSA) or AES-256 as appropriate.",
    }
}

fn components_to_findings(hostname: &str, comps: &[EndpointComponent]) -> Vec<Finding> {
    comps
        .iter()
        // Informational inventory rows don't need a finding.
        .filter(|c| c.severity != "info")
        .map(|c| {
            let sev = match c.severity.as_str() {
                "critical" => FindingSeverity::Critical,
                "high" => FindingSeverity::High,
                "medium" => FindingSeverity::Medium,
                _ => FindingSeverity::Low,
            };
            let pqc = match c.pqc_status.as_str() {
                "pqc_ready" => PqcStatus::PqcReady,
                "hybrid" => PqcStatus::Hybrid,
                "classical_secure" => PqcStatus::ClassicalSecure,
                "classical_weak" => PqcStatus::ClassicalWeak,
                _ => PqcStatus::Unknown,
            };
            Finding {
                id: uuid::Uuid::new_v4().to_string(),
                category: if c.pqc_status == "classical_weak" {
                    FindingCategory::WeakAlgorithm
                } else {
                    FindingCategory::MissingPqc
                },
                severity: sev,
                title: format!("{} on {hostname}: {}", c.category.replace('_', " "), c.name),
                description: c.detail.clone(),
                asset: CryptoAsset {
                    id: uuid::Uuid::new_v4().to_string(),
                    asset_type: asset_type_for(&c.category),
                    name: format!("{} ({hostname})", c.name),
                    algorithm: c.algorithm.clone(),
                    key_length: None,
                    protocol_version: None,
                    location: AssetLocation {
                        source_type: "endpoint-agent".into(),
                        path: format!("endpoint/{hostname}"),
                        line: None,
                    },
                    discovered_by: "host-agent".into(),
                    discovered_at: chrono::Utc::now(),
                },
                remediation: Some(remediation_for(&c.category).into()),
                pqc_status: pqc,
                metadata: std::collections::HashMap::from([(
                    "category".to_string(),
                    c.category.clone(),
                )]),
            }
        })
        .collect()
}

// ---- Handlers ----

/// GET /api/endpoints — enrolled endpoints with firmware posture (admin).
pub async fn list_endpoints(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    let eps = state.store.list_endpoints(&tenant);
    let vulnerable = eps
        .iter()
        .filter(|e| matches!(e.pqc_status.as_str(), "classical_weak" | "classical_secure"))
        .count();
    Json(json!({
        "endpoints": eps,
        "total": eps.len(),
        "quantumVulnerable": vulnerable,
    }))
}

/// GET /api/endpoints/enroll — the enrollment token + ready-to-run install
/// commands (admin only; this is the secret an agent presents).
pub async fn enroll_info(State(state): State<AppState>) -> impl IntoResponse {
    let token = state.agent_enroll_token.as_str();
    // Download-and-run one-liners: the gateway serves the agent script itself
    // (see agent_script_ps1/sh), so a host enrolls with no repo checkout. The
    // dashboard substitutes <gateway-url> with its own origin before display.
    Json(json!({
        "token": token,
        "reportPath": "/api/endpoints/report",
        "linux": format!("QW_URL='<gateway-url>' QW_TOKEN='{token}' sh -c \"$(curl -fsSL '<gateway-url>/api/endpoints/agent.sh')\""),
        "windows": format!("$env:QW_URL='<gateway-url>'; $env:QW_TOKEN='{token}'; irm '<gateway-url>/api/endpoints/agent.ps1' | iex"),
        "windowsActive": format!("$env:QW_URL='<gateway-url>'; $env:QW_TOKEN='{token}'; $env:QW_MODE='active'; irm '<gateway-url>/api/endpoints/agent.ps1' | iex"),
        "linuxActive": format!("QW_URL='<gateway-url>' QW_TOKEN='{token}' QW_MODE=active sh -c \"$(curl -fsSL '<gateway-url>/api/endpoints/agent.sh')\""),
        "note": "Passive mode (default) reads firmware/boot-chain, OS TLS and service configuration, certificate stores, listening ports, containers and language runtimes without sending a packet. Active mode additionally handshake-probes this host's own listening services over loopback and looks inside running containers. Works on Windows 10/11, Windows Server 2016-2025 (incl. Datacenter and Server Core), Linux and macOS. Run the Windows line in an elevated PowerShell. The token authenticates the report; it grants report-only access, not admin.",
    }))
}

/// GET /api/endpoints/agent.ps1 — the Windows host-agent script, bundled into
/// the binary and served so a host can enroll with a one-line download-and-run
/// (no repo checkout). The script is not a secret; the enrollment token that the
/// caller presents at runtime is. Public route (see the auth-layer allowlist).
pub async fn agent_script_ps1() -> impl IntoResponse {
    const SCRIPT: &str = include_str!("../../../../deploy/agent/qw-agent.ps1");
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        SCRIPT,
    )
}

/// GET /api/endpoints/agent.sh — the POSIX host-agent script (see agent_script_ps1).
pub async fn agent_script_sh() -> impl IntoResponse {
    const SCRIPT: &str = include_str!("../../../../deploy/agent/qw-agent.sh");
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        SCRIPT,
    )
}

/// DELETE /api/endpoints/{id}
pub async fn delete_endpoint(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    state.store.delete_endpoint(&tenant, &id);
    Json(json!({ "id": id, "deleted": true }))
}

/// POST /api/endpoints/report — an agent posts its inventory. Authenticated by
/// the enrollment token (X-QW-Agent-Token), NOT an admin session; this route is
/// exempt from RBAC in the auth layer.
pub async fn report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(raw): Json<serde_json::Value>,
) -> impl IntoResponse {
    // Validate the agent token if auth is enabled.
    if state.auth_manager.enabled() {
        let presented = headers
            .get("x-qw-agent-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if presented.is_empty() || presented != state.agent_enroll_token.as_str() {
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "invalid or missing agent token" })),
            )
                .into_response();
        }
    }
    let mut raw = raw;
    let mut body: EndpointReport = match serde_json::from_value(raw.clone()) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid report: {e}") })),
            )
                .into_response()
        }
    };
    if body.hostname.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "hostname is required" })),
        )
            .into_response();
    }

    measure_secure_boot(&mut body, &mut raw);
    let tenant = qw_store::DEFAULT_TENANT.to_string();
    let components = classify(&body);
    // Pure inventory rows (info severity, unknown posture — "3 listening
    // ports", "Docker 29.2") don't get to drag the host's posture down.
    let worst = components
        .iter()
        .filter(|c| !(c.severity == "info" && c.pqc_status == "unknown"))
        .map(|c| c.pqc_status.as_str())
        .min_by_key(|s| pqc_rank(s))
        .unwrap_or("unknown")
        .to_string();
    let findings = components_to_findings(&body.hostname, &components);
    let findings_count = findings.len() as u32;

    // Reuse an existing endpoint (same hostname) so re-reports update in place.
    let now = chrono::Utc::now();
    let existing = state
        .store
        .find_endpoint_by_hostname(&tenant, &body.hostname);
    let (id, enrolled_at) = match &existing {
        Some(e) => (e.id.clone(), e.enrolled_at),
        None => (uuid::Uuid::new_v4().to_string(), now),
    };

    let inventory = raw;
    let row = EndpointRow {
        id: id.clone(),
        hostname: body.hostname.clone(),
        os: body.os.clone().unwrap_or_default(),
        os_kind: body.os_kind.clone().unwrap_or_else(|| "other".into()),
        agent_version: body.agent_version.clone(),
        enrolled_at,
        last_report: now,
        pqc_status: worst.clone(),
        findings_count,
        components: components.clone(),
        inventory,
    };
    state.store.upsert_endpoint(&tenant, &row);

    // Fold the firmware findings into scan history + posture + graph.
    let mut sr_findings = findings;
    let result = ScanResult {
        scanner_id: "host-agent".to_string(),
        target_id: format!("endpoint:{}", row.id),
        started_at: now,
        completed_at: now,
        findings: std::mem::take(&mut sr_findings),
        status: ScanStatus::Completed,
        error: None,
    };
    let scan_target = ScanTarget::network_host(&body.hostname);
    state.store.record_scan(&tenant, &result, &scan_target);
    crate::background::recompute_and_snapshot(
        &state,
        &tenant,
        std::slice::from_ref(&result),
        "host-agent",
    )
    .await;

    let _ = state
        .audit_logger
        .log(
            "agent",
            qw_audit::AuditEvent::ScanCompleted {
                scan_id: result.target_id.clone(),
                scanner_id: "host-agent".to_string(),
                target: body.hostname.clone(),
                finding_count: findings_count,
                status: "endpoint-report".to_string(),
            },
        )
        .await;

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "endpointId": id,
            "hostname": body.hostname,
            "pqcStatus": worst,
            "components": components.len(),
            "findings": findings_count,
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PQC: [&str; 5] = [
        "pqc_ready",
        "hybrid",
        "classical_secure",
        "classical_weak",
        "unknown",
    ];
    const SEV: [&str; 5] = ["critical", "high", "medium", "low", "info"];

    fn esl(cn: &str) -> Vec<u8> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        let der = p.self_signed(&key).unwrap().der().to_vec();
        let mut l = qw_scanner::scanners::firmware::efi::CERT_X509.to_vec();
        l.extend(((28 + 16 + der.len()) as u32).to_le_bytes());
        l.extend(0u32.to_le_bytes());
        l.extend(((16 + der.len()) as u32).to_le_bytes());
        l.extend([0u8; 16]);
        l.extend(der);
        l
    }

    #[test]
    fn secure_boot_variables_are_measured_and_not_stored_raw() {
        use base64::Engine as _;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        // Linux efivarfs keeps a 4-byte attribute prefix.
        let mut pk = 0x27u32.to_le_bytes().to_vec();
        pk.extend(esl("DO NOT TRUST - AMI Test PK"));
        let mut raw = json!({
            "hostname": "h1",
            "secureBoot": {
                "enabled": true,
                "variables": { "PK": b64(&pk), "db": b64(&esl("Example db CA")), "dbx": "!!not base64" }
            }
        });
        let mut body: EndpointReport = serde_json::from_value(raw.clone()).unwrap();
        measure_secure_boot(&mut body, &mut raw);
        let sb = &raw["secureBoot"];
        assert!(sb.get("variables").is_none(), "raw blobs are not stored");
        assert_eq!(sb["keys"]["testPlatformKey"], true);
        assert_eq!(sb["keys"]["anchorAlgorithms"], json!(["ECDSA-P256"]));
        let comps = classify(&body);
        let main = comps.iter().find(|c| c.name == "Secure Boot").unwrap();
        assert_eq!(main.algorithm.as_deref(), Some("ECDSA-P256"));
        assert!(main.detail.contains("measured"), "{}", main.detail);
        let pkfail = comps.iter().find(|c| c.name.contains("PKfail")).unwrap();
        assert_eq!(pkfail.severity, "critical");
        // The stored inventory deserializes again (re-classification, facts).
        let again: EndpointReport = serde_json::from_value(raw).unwrap();
        assert!(classify(&again).iter().any(|c| c.name.contains("PKfail")));
    }

    #[test]
    fn secure_boot_without_variables_keeps_the_declared_algorithm() {
        let raw = json!({ "hostname": "h2", "secureBoot": { "enabled": true } });
        let mut r: EndpointReport = serde_json::from_value(raw.clone()).unwrap();
        measure_secure_boot(&mut r, &mut raw.clone());
        let c = classify(&r);
        let main = c.iter().find(|c| c.name == "Secure Boot").unwrap();
        assert_eq!(main.algorithm.as_deref(), Some("RSA-2048/SHA-256"));
    }

    /// CI feeds this the reports real agents produced on Windows Server
    /// Datacenter, Ubuntu and macOS runners (`QW_AGENT_REPORTS=<dir>`), so the
    /// classifier is exercised against genuine output, not just fixtures.
    /// Without the variable it is a no-op.
    #[test]
    fn classifies_real_agent_reports() {
        let Ok(dir) = std::env::var("QW_AGENT_REPORTS") else {
            return;
        };
        let mut seen = 0;
        let mut paths: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|e| panic!("read {dir}: {e}"))
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        paths.sort();
        for p in paths {
            let bytes = std::fs::read(&p).unwrap();
            let raw: serde_json::Value = serde_json::from_slice(&bytes)
                .unwrap_or_else(|e| panic!("{}: invalid JSON: {e}", p.display()));
            let mut raw = raw;
            let mut r: EndpointReport = serde_json::from_value(raw.clone()).unwrap_or_else(|e| {
                panic!("{}: does not match the report schema: {e}", p.display())
            });
            let sent_vars = r
                .secure_boot
                .as_ref()
                .is_some_and(|s| !s.variables.is_empty());
            measure_secure_boot(&mut r, &mut raw);
            if sent_vars {
                let k = r.secure_boot.as_ref().and_then(|s| s.keys.as_ref());
                let k = k
                    .unwrap_or_else(|| panic!("{}: Secure Boot variables not parsed", p.display()));
                for v in &k.variables {
                    eprintln!(
                        "    secure boot {}: parsed={} {} cert(s) {} hash(es) [{}]",
                        v.name,
                        v.parsed,
                        v.certificates.len(),
                        v.hashes,
                        v.certificates
                            .iter()
                            .map(|c| format!("{} {}", c.subject, c.key_algorithm))
                            .collect::<Vec<_>>()
                            .join("; ")
                    );
                    assert!(
                        v.parsed || v.size == 0,
                        "{}: {} did not parse",
                        p.display(),
                        v.name
                    );
                }
            }
            let comps = classify(&r);
            let findings = components_to_findings(&r.hostname, &comps);
            eprintln!(
                "{}: {} [{}] -> {} components, {} findings",
                p.display(),
                r.hostname,
                r.os_kind.as_deref().unwrap_or("?"),
                comps.len(),
                findings.len()
            );
            for c in &comps {
                assert!(PQC.contains(&c.pqc_status.as_str()), "{c:?}");
                assert!(SEV.contains(&c.severity.as_str()), "{c:?}");
                eprintln!(
                    "    [{}/{}] {}: {}",
                    c.severity, c.pqc_status, c.category, c.name
                );
            }
            assert!(!comps.is_empty(), "{}: no components", p.display());
            let has = |cat: &str| comps.iter().any(|c| c.category == cat);
            assert!(has("runtime"), "{}: no runtime components", p.display());
            if r.os_kind.as_deref() == Some("windows-server") {
                for cat in ["tls_config", "service", "listener", "certificate"] {
                    assert!(
                        has(cat),
                        "{}: Windows Server report lacks {cat}",
                        p.display()
                    );
                }
                if r.host
                    .service_config
                    .as_ref()
                    .is_some_and(|s| !s.adcs.is_empty())
                {
                    assert!(has("adcs"), "{}: AD CS not classified", p.display());
                }
            }
            seen += 1;
        }
        assert!(seen > 0, "no *.json reports in {dir}");
    }
}
