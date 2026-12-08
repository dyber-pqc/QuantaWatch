//! Interfaces view and CBOM profile validation (tenant-scoped).
//!
//! * `GET /api/interfaces` — one row per cryptographic interface in the
//!   tenant's CBOM (TLS / SSH endpoints, keys at rest, HSM links, certificate
//!   issuance, key-management surfaces): key-exchange and authentication
//!   capability, enablement, next step and who acts (judgements), blocker,
//!   owner and the evidence components, plus the verdict of the PKIC CBOM WG
//!   draft profiles (`baseline`, `pqc-migration`) for the whole document.
//!   `?format=csv` downloads the table.
//! * `POST /api/cbom/validate?profile=<name>` — validate the CBOM in the
//!   body (any producer; an empty body validates the tenant's own) against a
//!   built-in profile: PASS / FAIL per named rule and the overall verdict.
//!   `&format=text` returns the `qw cbom validate` report.
//!
//! Both are readings of the CBOM (RBAC `cbom:read`).

use std::collections::BTreeMap;

use axum::{
    body::Bytes,
    extract::{Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use qw_cbom::interfaces::{
    AssuranceSource, HardwareDevice, ImplementationEvidence, InterfaceContext, ManagementSurface,
    SubjectInfo,
};
use qw_cbom::migration_program::DeclaredAsset;
use qw_cbom::profile;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

/// The profiles the Interfaces view reports a verdict for.
pub const VIEW_PROFILES: &[&str] = &["baseline", "pqc-migration"];

/// Q5 (module validation / certification): the `qw-assurance` snapshot the
/// assurance API serves (`GET /api/assurance`), including any refreshed
/// CMVP status. Only a high-confidence match is stated as validation; other
/// matches are recorded as candidates, not established.
pub fn assurance_source(state: &AppState) -> Option<std::sync::Arc<dyn AssuranceSource>> {
    Some(std::sync::Arc::new(
        qw_cbom::interfaces::SnapshotAssurance::new(crate::admin::assurance_api::current(state)),
    ))
}

/// Everything the tenant's interface records are derived from beyond the
/// inventory itself: the subject, interop canary runs, hardware-engine
/// verdicts for HSMs / VPN gateways, Vault PKI mounts, the assurance
/// snapshot, and operator-declared implementations (an `assets:` or CMDB tag
/// `implementation:<package URL>`).
pub fn interface_context(
    state: &AppState,
    tenant: &str,
    declared: &[DeclaredAsset],
) -> InterfaceContext {
    let mut implementations = BTreeMap::new();
    let mut artifacts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for a in declared {
        let host = qw_cbom::migration_program::host_of(&a.address);
        for t in &a.tags {
            if let Some(purl) = t.strip_prefix("implementation:").filter(|p| !p.is_empty()) {
                // A library's bom-ref is its package URL without the version.
                let base = purl
                    .split(['@', '?', '#'])
                    .next()
                    .unwrap_or(purl)
                    .to_string();
                implementations.insert(a.address.clone(), base.clone());
                implementations.insert(host.clone(), base);
            }
            // The image or source tree the asset runs: libraries the image /
            // dependency scanners found in it are implementation candidates.
            if let Some(x) = t
                .strip_prefix("image:")
                .or_else(|| t.strip_prefix("source:"))
                .filter(|x| !x.trim().is_empty())
            {
                for k in [a.address.clone(), host.clone()] {
                    if !k.is_empty() {
                        artifacts.entry(k).or_default().push(x.trim().to_string());
                    }
                }
            }
        }
    }
    let implementation_evidence = implementation_evidence(
        &state.store.list_endpoints(tenant),
        &state.store.all_findings(tenant),
    );
    InterfaceContext {
        subject: Some(SubjectInfo {
            name: format!("{tenant} deployment"),
            identifier: format!(
                "tag:quantawatch.local,2026:deployment/{}",
                qw_cbom::correlate::slug(tenant)
            ),
            description: Some(format!(
                "Cryptographic interfaces QuantaWatch observed for tenant {tenant}"
            )),
        }),
        canaries: state.store.list_canaries(tenant),
        hardware: hardware_devices(state, tenant),
        management: vault_mounts(&state.store.list_assets(tenant)),
        assurance: assurance_source(state),
        implementations,
        implementation_evidence,
        artifacts,
        today: None,
    }
}

/// `OpenSSH_9.6p1 Ubuntu-3ubuntu13` / `SSH-2.0-dropbear_2022.83` ->
/// (software, version). The identification string is what the server
/// says it runs (RFC 4253 section 4.2).
pub fn parse_ssh_software(ident: &str) -> Option<(String, Option<String>)> {
    let s = ident.trim();
    let s = s
        .strip_prefix("SSH-2.0-")
        .or_else(|| s.strip_prefix("SSH-1.99-"))
        .unwrap_or(s);
    let soft = s.split([' ', ',']).next().filter(|x| !x.is_empty())?;
    let (name, version) = match soft.split_once('_') {
        Some((n, rest)) => {
            // OpenSSH_for_Windows_9.5 -> OpenSSH 9.5.
            let v = rest
                .rsplit('_')
                .next()
                .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()));
            (n.to_string(), v.map(str::to_string))
        }
        None => match soft.rsplit_once('-') {
            Some((n, v)) if v.starts_with(|c: char| c.is_ascii_digit()) => {
                (n.to_string(), Some(v.to_string()))
            }
            _ => (soft.to_string(), None),
        },
    };
    // golang.org/x/crypto/ssh identifies itself as plain "Go".
    let name = if name == "Go" {
        "golang.org/x/crypto/ssh".to_string()
    } else {
        name
    };
    Some((name, version))
}

/// "OpenSSL 3.0.13 30 Jan 2024" -> ("OpenSSL", Some("3.0.13")).
fn parse_library(s: &str) -> Option<(String, Option<String>)> {
    let mut it = s.split_whitespace();
    let name = it.next()?.to_string();
    let version = it
        .next()
        .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        .map(str::to_string);
    Some((name, version))
}

/// Runtime names that are themselves TLS libraries.
const TLS_RUNTIMES: &[&str] = &[
    "openssl",
    "libressl",
    "boringssl",
    "wolfssl",
    "gnutls",
    "nss",
];

/// The TLS library a runtime is or links ("node" -> its bundled OpenSSL).
fn runtime_tls_library(
    r: &crate::admin::endpoint_host::Runtime,
) -> Option<(String, Option<String>)> {
    if TLS_RUNTIMES.contains(&r.name.to_lowercase().as_str()) {
        return Some((r.name.clone(), r.version.clone()));
    }
    r.tls_library.as_deref().and_then(parse_library)
}

/// Evidence about the libraries that implement interfaces, beyond the
/// inventory's library components:
///
/// * measured: the SSH identification string an SSH scan received, the
///   `sshd` version and SSH probe banner a host agent read, and the TLS
///   library a listening process has loaded (agent `listeners[].tlsLibrary`);
/// * inferred: the TLS library of the runtimes in the container that
///   publishes a listener, of the host runtime the listening process is,
///   and of the host's TLS-library runtimes (host-level).
///
/// Agent evidence is keyed by the hostname the agent reports, so it meets a
/// scanned interface only when the scan used the same name.
pub fn implementation_evidence(
    endpoints: &[qw_store::EndpointRow],
    findings: &[qw_scanner::FindingRecord],
) -> Vec<ImplementationEvidence> {
    use qw_cbom::interfaces::ImplementationConfidence::{Inferred, Measured};
    let mut out = Vec::new();
    let ev = |location: String,
              (name, version): (String, Option<String>),
              confidence: qw_cbom::interfaces::ImplementationConfidence,
              source: &str,
              basis: String| ImplementationEvidence {
        location,
        name,
        version,
        purl: None,
        confidence,
        source: source.into(),
        basis,
    };
    // SSH scans: the identification string is per host (SSH interfaces are).
    for f in findings {
        let Some(ident) = f
            .evidence
            .iter()
            .find_map(|e| e.strip_prefix("server_ident: "))
        else {
            continue;
        };
        if let Some(sw) = parse_ssh_software(ident) {
            let host = qw_cbom::migration_program::host_of(&f.location);
            if !out.iter().any(|e: &ImplementationEvidence| {
                e.location == host && e.source == "ssh-banner" && e.name == sw.0
            }) {
                out.push(ev(
                    host,
                    sw,
                    Measured,
                    "ssh-banner",
                    format!(
                        "SSH identification string \"{ident}\" received from {}",
                        f.location
                    ),
                ));
            }
        }
    }
    for ep in endpoints {
        let Ok(h) = serde_json::from_value::<crate::admin::endpoint_host::HostSections>(
            ep.inventory.clone(),
        ) else {
            continue;
        };
        let host = ep.hostname.to_lowercase();
        if let Some(v) = h
            .service_config
            .as_ref()
            .and_then(|s| s.sshd.as_ref())
            .and_then(|s| s.version.as_deref())
        {
            if let Some(sw) = parse_ssh_software(v) {
                out.push(ev(
                    host.clone(),
                    sw,
                    Measured,
                    "host-agent:sshd",
                    format!(
                        "the host agent on {} read the sshd version \"{v}\"",
                        ep.hostname
                    ),
                ));
            }
        }
        for l in &h.listeners {
            let at = format!("{host}:{}", l.port);
            if let Some(b) = l
                .probe
                .as_ref()
                .filter(|p| p.kind == "ssh")
                .and_then(|p| p.banner.as_deref())
            {
                if let Some(sw) = parse_ssh_software(b) {
                    out.push(ev(
                        host.clone(),
                        sw,
                        Measured,
                        "host-agent:ssh-probe",
                        format!("the host agent's SSH probe of port {} read \"{b}\"", l.port),
                    ));
                }
            }
            if let Some(lib) = l.tls_library.as_deref().and_then(parse_library) {
                out.push(ev(
                    at.clone(),
                    lib,
                    Measured,
                    "host-agent:process-modules",
                    format!(
                        "the process listening on port {}{} has {} loaded",
                        l.port,
                        l.process
                            .as_deref()
                            .map(|p| format!(" ({p})"))
                            .unwrap_or_default(),
                        l.tls_library.as_deref().unwrap_or_default()
                    ),
                ));
                continue;
            }
            // The container that publishes the port: its TLS libraries.
            if let Some(c) = l.container.as_deref().and_then(|name| {
                h.containers
                    .as_ref()
                    .and_then(|cs| cs.items.iter().find(|c| c.name == name))
            }) {
                for lib in c.runtimes.iter().filter_map(runtime_tls_library) {
                    out.push(ev(
                        at.clone(),
                        lib,
                        Inferred,
                        "host-agent:container-runtime",
                        format!(
                            "container {} (image {}) publishes port {} and carries this TLS library",
                            c.name,
                            c.image.as_deref().unwrap_or("unknown"),
                            l.port
                        ),
                    ));
                }
                continue;
            }
            // The listening process is a known runtime ("node", "java").
            if let Some(p) = l.process.as_deref() {
                let stem = p
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or(p)
                    .trim_end_matches(".exe")
                    .to_lowercase();
                for r in h.runtimes.iter().filter(|r| r.name.to_lowercase() == stem) {
                    if let Some(lib) = runtime_tls_library(r) {
                        out.push(ev(
                            at.clone(),
                            lib,
                            Inferred,
                            "host-agent:process-runtime",
                            format!(
                                "the process listening on port {} is the {} runtime, which uses this TLS library",
                                l.port, r.name
                            ),
                        ));
                    }
                }
            }
        }
        // Host-level TLS libraries.
        for r in &h.runtimes {
            if TLS_RUNTIMES.contains(&r.name.to_lowercase().as_str()) {
                out.push(ev(
                    host.clone(),
                    (r.name.clone(), r.version.clone()),
                    Inferred,
                    "host-agent:runtimes",
                    format!(
                        "the host agent found {}{} on {}",
                        r.name,
                        r.version
                            .as_deref()
                            .map(|v| format!(" {v}"))
                            .unwrap_or_default(),
                        ep.hostname
                    ),
                ));
            }
        }
    }
    out
}

/// HSMs and VPN gateways the hardware engine assessed.
fn hardware_devices(state: &AppState, tenant: &str) -> Vec<HardwareDevice> {
    crate::admin::hardware_api::assessments(state, tenant)
        .into_iter()
        .filter(|a| matches!(a.class.as_str(), "hsm" | "vpn_gateway"))
        .map(|a| HardwareDevice {
            algorithms: a
                .facts
                .get("crypto.hw_algorithms")
                .and_then(Value::as_array)
                .map(|x| {
                    x.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default(),
            firmware_version: a
                .facts
                .get("firmware.version")
                .and_then(Value::as_str)
                .map(str::to_string),
            id: a.id,
            name: a.name,
            class: a.class,
            address: a.address,
            manufacturer: a.manufacturer,
            model: a.model,
            verdict: a.verdict.as_str().to_string(),
            summary: a.summary,
            replace_before: a.lifecycle.replace_before,
        })
        .collect()
}

/// Vault PKI mounts (`vault_pki` connector rows) as key-management surfaces.
fn vault_mounts(rows: &[qw_store::AssetRow]) -> Vec<ManagementSurface> {
    let tag = |r: &qw_store::AssetRow, k: &str| -> Option<String> {
        r.tags
            .iter()
            .find_map(|t| t.strip_prefix(k).and_then(|x| x.strip_prefix(':')))
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    let mut mounts: BTreeMap<String, ManagementSurface> = BTreeMap::new();
    for r in rows.iter().filter(|r| r.source == "vault_pki") {
        let Some(mount) = tag(r, "vault_mount") else {
            continue;
        };
        let ns = tag(r, "vault_namespace");
        let address = match &ns {
            Some(ns) => format!("vault:{ns}/{mount}"),
            None => format!("vault:{mount}"),
        };
        let m = mounts
            .entry(address.clone())
            .or_insert_with(|| ManagementSurface {
                id: address.clone(),
                name: format!("Vault PKI mount {mount}"),
                address: address.clone(),
                protocol: "Vault PKI API".into(),
                // Vault's issue endpoint generates the key; sign takes a CSR.
                key_operations: vec!["generate".into(), "request-certificate".into()],
                source: "vault_pki".into(),
                ..Default::default()
            });
        match r.kind.as_str() {
            "pki_role" => {
                if let Some(kt) = tag(r, "allowed_key_type") {
                    let v = match (tag(r, "allowed_parameter_set"), tag(r, "allowed_key_bits")) {
                        (Some(p), _) => format!("{kt}-{p}"),
                        (None, Some(b)) if kt != "any" => format!("{kt}-{b}"),
                        _ => kt,
                    };
                    if !m.key_types_supported.contains(&v) {
                        m.key_types_supported.push(v);
                    }
                }
            }
            "pki_issuer" => {
                if let Some(k) = tag(r, "key") {
                    if !m.key_types.contains(&k) {
                        m.key_types.push(k);
                    }
                }
            }
            _ => {}
        }
    }
    mounts.into_values().collect()
}

#[derive(Debug, Default, Deserialize)]
pub struct InterfacesQuery {
    /// `csv` downloads the table.
    pub format: Option<String>,
}

/// The verdict of each view profile for a document.
fn verdicts(doc: &Value) -> Vec<Value> {
    VIEW_PROFILES
        .iter()
        .filter_map(|n| profile::load_builtin(n).ok().map(|p| (n, p)))
        .map(|(n, p)| {
            let r = profile::validate(doc, &p);
            let failed = r.failed_must();
            json!({
                "profile": n,
                "profileId": p.id(),
                "version": p.version(),
                "title": p.title(),
                "verdict": r.verdict,
                "conforms": r.conforms,
                "failedMustCount": failed.len(),
                "failedMust": failed.into_iter().take(100).collect::<Vec<_>>(),
            })
        })
        .collect()
}

/// `GET /api/interfaces`.
pub async fn list_interfaces(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<InterfacesQuery>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let doc = crate::admin::cbom::build_unattested(&state, &tenant).to_cyclonedx_value();
    let rows = qw_cbom::interfaces::rows(&doc);
    if q.format.as_deref() == Some("csv") {
        return (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"quantawatch-interfaces.csv\"".to_string(),
                ),
            ],
            qw_cbom::interfaces::rows_to_csv(&rows),
        )
            .into_response();
    }
    Json(json!({
        "total": rows.len(),
        "interfaces": rows,
        "validation": verdicts(&doc),
        "profileSource": format!(
            "PKI Consortium CBOM Profiles WG DRAFT rules (pkic/cbom@{}); not an official PKIC release",
            &profile::WG_SOURCE_COMMIT[..7]
        ),
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct ValidateQuery {
    /// A built-in profile name (`baseline`, `pqc-migration`, ...).
    pub profile: Option<String>,
    /// `text`: the `qw cbom validate` report as plain text.
    pub format: Option<String>,
}

/// `POST /api/cbom/validate`.
pub async fn validate_cbom(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<ValidateQuery>,
    body: Bytes,
) -> Response {
    let name = q.profile.unwrap_or_else(|| "baseline".into());
    // Built-in profiles only: a name is never resolved as a server path.
    let p = match profile::load_builtin(&name) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": e.to_string(), "profiles": profile::builtin_names() })),
            )
                .into_response()
        }
    };
    let text = String::from_utf8_lossy(&body);
    let text = text.trim().trim_start_matches('\u{feff}');
    let (doc, label) = if text.is_empty() {
        let tenant = tenant_of(&ctx);
        (
            crate::admin::cbom::build_unattested(&state, &tenant).to_cyclonedx_value(),
            format!("tenant {tenant} CBOM"),
        )
    } else {
        match serde_json::from_str::<Value>(text) {
            Ok(v) => (v, "request body".to_string()),
            Err(e) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    Json(json!({ "error": format!("body is not JSON: {e}") })),
                )
                    .into_response()
            }
        }
    };
    let report = profile::validate(&doc, &p);
    if q.format.as_deref() == Some("text") {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            report.render_text(&label),
        )
            .into_response();
    }
    Json(json!({
        "profile": name,
        "claim": p.claim_value(),
        "failedMust": report.failed_must(),
        "report": report,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: &str, tags: &[&str]) -> qw_store::AssetRow {
        qw_store::AssetRow {
            id: format!("v-{kind}-{}", tags.len()),
            kind: kind.into(),
            address: "vault:pki_int/roles/web".into(),
            environment: "prod".into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            pqc_status: "classical_secure".into(),
            tls_version: None,
            last_scanned: None,
            source: "vault_pki".into(),
        }
    }

    #[test]
    fn vault_rows_group_into_one_surface_per_mount() {
        let m = vault_mounts(&[
            row(
                "pki_role",
                &[
                    "vault_mount:pki_int",
                    "allowed_key_type:rsa",
                    "allowed_key_bits:2048",
                ],
            ),
            row("pki_role", &["vault_mount:pki_int", "allowed_key_type:any"]),
            row("pki_issuer", &["vault_mount:pki_int", "key:RSA-4096"]),
        ]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].address, "vault:pki_int");
        assert_eq!(m[0].key_types_supported, vec!["rsa-2048", "any"]);
        assert_eq!(m[0].key_types, vec!["RSA-4096"]);
    }

    #[test]
    fn ssh_identification_strings_name_the_software() {
        let p = |s: &str| parse_ssh_software(s).unwrap();
        assert_eq!(
            p("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"),
            ("OpenSSH".into(), Some("9.6p1".into()))
        );
        assert_eq!(
            p("SSH-2.0-dropbear_2022.83"),
            ("dropbear".into(), Some("2022.83".into()))
        );
        assert_eq!(
            p("OpenSSH_for_Windows_9.5, LibreSSL 3.8.2"),
            ("OpenSSH".into(), Some("9.5".into()))
        );
        assert_eq!(p("SSH-2.0-Go"), ("golang.org/x/crypto/ssh".into(), None));
        assert_eq!(
            p("SSH-2.0-Cisco-1.25"),
            ("Cisco".into(), Some("1.25".into()))
        );
        assert!(parse_ssh_software("").is_none());
    }

    fn endpoint(inventory: Value) -> qw_store::EndpointRow {
        qw_store::EndpointRow {
            id: "ep-1".into(),
            hostname: "Web-1".into(),
            os: "Ubuntu 24.04".into(),
            os_kind: "linux".into(),
            agent_version: Some("2.3.0".into()),
            enrolled_at: chrono::Utc::now(),
            last_report: chrono::Utc::now(),
            pqc_status: "classical_secure".into(),
            findings_count: 0,
            components: Vec::new(),
            inventory,
        }
    }

    #[test]
    fn agent_reports_and_ssh_scans_become_implementation_evidence() {
        use qw_cbom::interfaces::ImplementationConfidence::{Inferred, Measured};
        let ep = endpoint(json!({
            "serviceConfig": {"sshd": {"version": "OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13 30 Jan 2024"}},
            "listeners": [
                {"port": 443, "process": "nginx", "tlsLibrary": "OpenSSL 3.0.13 30 Jan 2024"},
                {"port": 8443, "process": "docker-proxy", "container": "api"},
                {"port": 3000, "process": "/usr/bin/node"},
                {"port": 9000, "process": "unknownd"}
            ],
            "containers": {"items": [{"name": "api", "image": "registry.example/api:7",
                "runtimes": [{"name": "python", "version": "3.12.1", "tlsLibrary": "OpenSSL 3.0.11 19 Sep 2023"}]}]},
            "runtimes": [
                {"name": "node", "version": "20.11.0", "tlsLibrary": "OpenSSL 3.0.13+quic 30 Jan 2024"},
                {"name": "openssl", "version": "3.0.13"}
            ]
        }));
        let ssh = qw_scanner::FindingRecord {
            id: "f1".into(),
            scan_id: "s1".into(),
            category: qw_scanner::FindingCategory::MissingPqc,
            severity: qw_scanner::FindingSeverity::High,
            title: "SSH key exchange on 10.0.0.9".into(),
            description: String::new(),
            asset_type: qw_scanner::CryptoAssetType::TlsConnection,
            algorithm: Some("curve25519-sha256".into()),
            pqc_status: qw_scanner::PqcStatus::ClassicalSecure,
            location: "10.0.0.9:22".into(),
            remediation: None,
            created_at: chrono::Utc::now(),
            confidence: Default::default(),
            evidence: vec![
                "Probe: ssh scanner".into(),
                "server_ident: SSH-2.0-dropbear_2022.83".into(),
            ],
            status: Default::default(),
            note: None,
        };
        let ev = implementation_evidence(&[ep], &[ssh.clone(), ssh]);
        let find = |loc: &str, src: &str| {
            ev.iter()
                .filter(|e| e.location == loc && e.source == src)
                .collect::<Vec<_>>()
        };
        // SSH scan: one measured record per host, however many findings.
        let s = find("10.0.0.9", "ssh-banner");
        assert_eq!(s.len(), 1);
        assert_eq!(
            (s[0].name.as_str(), s[0].confidence),
            ("dropbear", Measured)
        );
        // The agent's sshd version: measured, per host.
        let s = find("web-1", "host-agent:sshd");
        assert_eq!(s[0].name, "OpenSSH");
        assert_eq!(s[0].version.as_deref(), Some("9.6p1"));
        // A listener's loaded TLS library: measured at host:port.
        let s = find("web-1:443", "host-agent:process-modules");
        assert_eq!(
            (s[0].name.as_str(), s[0].version.as_deref(), s[0].confidence),
            ("OpenSSL", Some("3.0.13"), Measured)
        );
        // The publishing container's runtimes: inferred.
        let s = find("web-1:8443", "host-agent:container-runtime");
        assert_eq!(
            (s[0].version.as_deref(), s[0].confidence),
            (Some("3.0.11"), Inferred)
        );
        assert!(s[0].basis.contains("registry.example/api:7"));
        // The listening process is the node runtime: its OpenSSL, inferred.
        let s = find("web-1:3000", "host-agent:process-runtime");
        assert_eq!(s[0].name, "OpenSSL");
        assert_eq!(s[0].confidence, Inferred);
        // No evidence for an unknown process; host-level libraries inferred.
        assert!(ev.iter().all(|e| e.location != "web-1:9000"));
        let s = find("web-1", "host-agent:runtimes");
        assert_eq!((s[0].name.as_str(), s[0].confidence), ("openssl", Inferred));
    }
}
