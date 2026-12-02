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
    AssuranceSource, HardwareDevice, InterfaceContext, ManagementSurface, SubjectInfo,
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
    for a in declared {
        for t in &a.tags {
            if let Some(purl) = t.strip_prefix("implementation:").filter(|p| !p.is_empty()) {
                // A library's bom-ref is its package URL without the version.
                let base = purl
                    .split(['@', '?', '#'])
                    .next()
                    .unwrap_or(purl)
                    .to_string();
                implementations.insert(a.address.clone(), base.clone());
                implementations.insert(qw_cbom::migration_program::host_of(&a.address), base);
            }
        }
    }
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
        today: None,
    }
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
}
