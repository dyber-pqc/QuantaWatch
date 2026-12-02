//! AI inventory (AI-BOM) view, tenant-scoped (RBAC `cbom:read`).
//!
//! `GET /api/ai/inventory` reads the tenant's CBOM and returns:
//! * `models` - `machine-learning-model` components (model files found by the
//!   `ai_model` scanner): format, digest, architecture, whether loading runs
//!   code, signature status and the signing algorithm's PQC status;
//! * `services` - AI service endpoints (`ai_endpoint` scanner): what is
//!   running, transport, authentication, the negotiated TLS group;
//! * `providers` - the AI providers the gateway forwards to, with the key
//!   exchange the gateway's upstream TLS negotiates (hybrid X25519MLKEM768
//!   where the provider supports it);
//! * `findings` - the open AI findings (unsafe formats, unsigned models,
//!   exposed services, classical signatures / key exchange).
//!
//! `?format=aibom` downloads a CycloneDX document holding only the AI parts.

use axum::{
    extract::{Query, State},
    http::header,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct AiQuery {
    pub format: Option<String>,
}

fn prop<'a>(props: &'a [qw_cbom::Property], name: &str) -> Option<&'a str> {
    props
        .iter()
        .find(|p| p.name == name)
        .map(|p| p.value.as_str())
}

pub async fn inventory(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<AiQuery>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let bom = crate::admin::cbom::build_unattested(&state, &tenant);

    if q.format.as_deref() == Some("aibom") {
        let mut doc = bom.to_cyclonedx_value();
        // Models, AI services and AI providers, plus what they depend on (a
        // model's signature algorithm, a provider's TLS configuration).
        let roots: Vec<String> = bom
            .components
            .iter()
            .filter(|c| c.component_type == "machine-learning-model")
            .map(|c| c.bom_ref.clone())
            .chain(
                bom.services
                    .iter()
                    .filter(|s| !s.bom_ref.starts_with("interface/"))
                    .map(|s| s.bom_ref.clone()),
            )
            .collect();
        let mut keep: std::collections::HashSet<String> = roots.iter().cloned().collect();
        for r in &roots {
            if let Some(d) = bom.dependencies.iter().find(|d| &d.reference == r) {
                keep.extend(d.depends_on.iter().cloned());
            }
        }
        if let Some(arr) = doc["components"].as_array_mut() {
            arr.retain(|c| c["bom-ref"].as_str().is_some_and(|r| keep.contains(r)));
        }
        if let Some(arr) = doc["services"].as_array_mut() {
            arr.retain(|s| s["bom-ref"].as_str().is_some_and(|r| keep.contains(r)));
        }
        if let Some(arr) = doc["dependencies"].as_array_mut() {
            arr.retain(|d| d["ref"].as_str().is_some_and(|r| keep.contains(r)));
        }
        if let Some(o) = doc.as_object_mut() {
            o.remove("compositions");
            o.remove("annotations");
        }
        return (
            [
                (header::CONTENT_TYPE, "application/vnd.cyclonedx+json"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"quantawatch-aibom.cdx.json\"",
                ),
            ],
            serde_json::to_string_pretty(&doc).unwrap_or_default(),
        )
            .into_response();
    }

    let alg_status = |r: &str| -> Option<(String, String)> {
        bom.components
            .iter()
            .find(|c| c.bom_ref == r)
            .map(|c| (c.name.clone(), c.pqc_status.to_string()))
    };
    let models: Vec<Value> = bom
        .components
        .iter()
        .filter(|c| c.component_type == "machine-learning-model")
        .map(|c| {
            let p = &c.properties;
            let sig = bom
                .dependencies
                .iter()
                .find(|d| d.reference == c.bom_ref)
                .and_then(|d| d.depends_on.first())
                .and_then(|r| alg_status(r));
            json!({
                "bomRef": c.bom_ref,
                "name": c.name,
                "format": prop(p, "quantawatch:model:format"),
                "sha256": c.hashes.first().map(|h| h.content.clone()),
                "architecture": c.model_card.as_ref()
                    .and_then(|m| m["modelParameters"]["modelArchitecture"].as_str().map(str::to_string)),
                "parameters": prop(p, "quantawatch:model:parameters"),
                "quantization": prop(p, "quantawatch:model:quantization"),
                "license": prop(p, "quantawatch:model:license"),
                "executesCodeOnLoad": prop(p, "quantawatch:model:executesCodeOnLoad") == Some("true"),
                "signature": prop(p, "quantawatch:model:signature").unwrap_or("none"),
                "signatureIdentity": prop(p, "quantawatch:model:signatureIdentity"),
                "signatureDigestMatch": prop(p, "quantawatch:model:signatureDigestMatch"),
                "signatureAlgorithm": sig.as_ref().map(|s| s.0.clone()),
                "signaturePqcStatus": sig.as_ref().map(|s| s.1.clone()),
                "locations": c.occurrences().iter().map(|o| o.location.clone()).collect::<Vec<_>>(),
            })
        })
        .collect();
    let services: Vec<Value> = bom
        .services
        .iter()
        .filter(|s| s.bom_ref.starts_with("service/ai/"))
        .map(|s| {
            let p = &s.properties;
            json!({
                "bomRef": s.bom_ref,
                "name": s.name,
                "endpoint": s.endpoints.first(),
                "kind": prop(p, "quantawatch:ai:service"),
                "transport": prop(p, "quantawatch:ai:transport"),
                "authenticated": prop(p, "quantawatch:ai:authenticated"),
                "modelsExposed": prop(p, "quantawatch:ai:modelsExposed"),
                "serverVersion": prop(p, "quantawatch:ai:serverVersion"),
                "tlsVersion": s.tls_version,
                "pqcStatus": s.pqc_status.to_string(),
            })
        })
        .collect();
    let providers: Vec<Value> = state
        .provider_crypto
        .iter()
        .map(|e| {
            let p = e.value();
            json!({
                "name": p.provider_name,
                "endpoint": p.endpoint,
                "tlsVersion": p.tls_version,
                "cipherSuite": p.cipher_suite,
                "keyExchangeGroup": p.key_exchange_group,
                "pqcStatus": p.pqc_status.to_string(),
                "lastSeen": p.last_seen,
            })
        })
        .collect();
    let findings: Vec<Value> = state
        .store
        .all_findings(&tenant)
        .into_iter()
        .filter(|f| {
            matches!(
                f.asset_type,
                qw_scanner::CryptoAssetType::MlModel | qw_scanner::CryptoAssetType::AiService
            ) && f.status != qw_scanner::FindingStatus::Suppressed
        })
        .map(|f| {
            json!({
                "id": f.id, "title": f.title, "severity": f.severity, "category": f.category,
                "location": f.location, "remediation": f.remediation, "pqcStatus": f.pqc_status,
            })
        })
        .collect();
    let count = |pred: &dyn Fn(&Value) -> bool| models.iter().filter(|m| pred(m)).count();
    Json(json!({
        "summary": {
            "models": models.len(),
            "unsafeFormats": count(&|m| m["executesCodeOnLoad"] == true),
            "unsigned": count(&|m| m["signature"] == "none"),
            "classicalSignatures": count(&|m| m["signaturePqcStatus"].as_str()
                .is_some_and(|s| s != "pqc_ready" && s != "hybrid" && s != "unknown")),
            "services": services.len(),
            "exposedServices": services.iter().filter(|s| s["transport"] == "http" || s["authenticated"] == "false").count(),
            "providers": providers.len(),
            "hybridProviders": providers.iter().filter(|p| p["pqcStatus"] == "hybrid" || p["pqcStatus"] == "pqc_ready").count(),
        },
        "models": models,
        "services": services,
        "providers": providers,
        "findings": findings,
        "upstreamGroups": crate::upstream_tls::UPSTREAM_GROUPS,
    }))
    .into_response()
}
