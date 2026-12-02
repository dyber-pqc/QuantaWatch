//! `POST /api/assets/passive-tls` — upload Zeek / Suricata TLS logs.
//!
//! The body is raw log text, streamed (never buffered whole): Zeek `ssl.log`
//! and `x509.log` in JSON or TSV, and/or Suricata `eve.json`. Several logs can
//! be concatenated in one body (`cat ssl.log x509.log | curl --data-binary
//! @- …`) — TSV header blocks may switch mid-stream and JSON lines are typed
//! individually. Certificates from x509.log are also remembered per tenant
//! (bounded) so a later ssl.log upload can still be joined.
//!
//! Query parameters: `environment` (default `production`) and `tags`
//! (comma-separated, added to every discovered asset).
//!
//! RBAC: the path maps to `assets:write` (operator/admin); data is written to
//! the caller's tenant.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use axum::{
    body::Body,
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;

use super::passive_tls::{self, CertCache, Limits, PassiveTlsIngest};
use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

static TENANT_CERTS: LazyLock<Mutex<HashMap<String, CertCache>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Debug, Default, Deserialize)]
pub struct UploadParams {
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    tags: Option<String>,
}

pub async fn upload(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<UploadParams>,
    body: Body,
) -> Response {
    let tenant = tenant_of(&ctx);
    let started = chrono::Utc::now();
    let limits = Limits::default();
    let certs = TENANT_CERTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&tenant)
        .unwrap_or_else(|| CertCache::new(limits.max_certs));
    let mut ing = PassiveTlsIngest::with_cert_cache(limits, certs);

    let mut stream = body.into_data_stream();
    let mut read_error = None;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(b) => {
                ing.feed_bytes(&b);
                if ing.is_full() {
                    break;
                }
            }
            Err(e) => {
                read_error = Some(e.to_string());
                break;
            }
        }
    }
    let (summaries, certs, stats) = ing.finish();
    TENANT_CERTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(tenant.clone(), certs);

    if let Some(e) = read_error {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": format!("reading upload failed: {e}"), "stats": stats })),
        )
            .into_response();
    }
    if stats.zeek_ssl + stats.zeek_x509 + stats.suricata_tls == 0 {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({
                "error": "no Zeek ssl.log/x509.log or Suricata eve.json TLS records recognised",
                "stats": stats,
            })),
        )
            .into_response();
    }

    let environment = q
        .environment
        .filter(|e| !e.trim().is_empty())
        .unwrap_or_else(|| "production".to_string());
    let mut extra: Vec<String> = q
        .tags
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(String::from)
        .collect();
    extra.push("upload".into());

    let existing = super::log_watch::existing_rows(&state, &tenant);
    let merged = passive_tls::merge_with_existing(summaries, &existing);
    let (assets, result) = passive_tls::materialize(&merged, &environment, &extra, started);

    let mut by_status: HashMap<String, usize> = HashMap::new();
    for a in &assets {
        *by_status.entry(a.pqc_status.clone()).or_insert(0) += 1;
        state.store.upsert_asset(&tenant, a);
    }
    let results: Vec<_> = result.into_iter().collect();
    for r in &results {
        let target = qw_scanner::ScanTarget {
            id: r.target_id.clone(),
            target_type: qw_scanner::TargetType::TlsEndpoint,
            address: "passive_tls:upload".into(),
            metadata: Default::default(),
        };
        state.store.record_scan(&tenant, r, &target);
    }
    let findings = results.iter().map(|r| r.findings.len()).sum::<usize>();
    let _ =
        crate::background::recompute_and_snapshot(&state, &tenant, &results, "passive-tls").await;
    crate::admin::graph::snapshot_and_alert(&state, &tenant).await;

    Json(json!({
        "servers": assets.len(),
        "findings": findings,
        "byStatus": by_status,
        "stats": stats,
        "assets": assets.iter().map(|a| json!({
            "id": a.id,
            "address": a.address,
            "pqcStatus": a.pqc_status,
            "tlsVersion": a.tls_version,
        })).collect::<Vec<_>>(),
    }))
    .into_response()
}
