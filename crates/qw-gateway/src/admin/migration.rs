//! Post-quantum migration program API.
//!
//! Turns the tenant's findings into dependency-ordered migration waves
//! (`qw_cbom::migration_program`), scheduled against CNSA 2.0 / NIST IR 8547,
//! with a burn-down recorded after every scan, an interop canary for
//! hybrid-required readiness, and the OMB M-23-02 federal inventory export.
//!
//! Routes (merged into the admin router):
//! - `GET  /api/migration/program`         waves, schedule, deadlines, canaries
//! - `GET  /api/migration/burndown`        snapshots + velocity + projections
//! - `GET  /api/migration/timelines`       the timeline data with sources
//! - `GET|PUT /api/migration/settings`     timeline, capacity, teams, wave status
//! - `GET|POST /api/migration/canary`      stored results / run a canary
//! - `GET  /api/migration/export/m-23-02`  `?format=csv|json&internal=1&inScopeOnly=1`

use std::collections::HashMap;

use axum::{
    extract::{Query, State},
    http::{header, StatusCode},
    response::IntoResponse,
    routing::get,
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::json;

use qw_cbom::migration_program::{host_of, DeclaredAsset};
use qw_cbom::{MigrationProgram, ProgramSettings};

use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/migration/program", get(get_program))
        .route("/api/migration/burndown", get(get_burndown))
        .route("/api/migration/timelines", get(get_timelines))
        .route(
            "/api/migration/settings",
            get(get_settings).put(put_settings),
        )
        .route("/api/migration/canary", get(list_canaries).post(run_canary))
        .route("/api/migration/export/m-23-02", get(export_m2302))
}

/// Declared `assets:` in the shape the shared migration engine reads (config
/// only; `connectors::cmdb::effective_assets` adds CMDB context on top).
pub(crate) fn declared_assets(state: &AppState) -> Vec<DeclaredAsset> {
    state
        .config
        .assets
        .iter()
        .map(|a| DeclaredAsset {
            id: a.id.clone(),
            kind: a.kind.clone(),
            address: a.address.clone(),
            environment: a.environment.clone(),
            tags: a.tags.clone(),
            application: a.application.clone(),
            criticality: a.criticality.clone(),
            owner: a.owner.clone(),
            data_classification: a.data_classification.clone(),
            federal: a.federal.clone(),
            business_service: None,
            source: Some("config".into()),
        })
        .collect()
}

/// Per-host harvest-now-decrypt-later exposure (0..=1) from the attack-path
/// graph: the highest-scoring HNDL path through each host.
fn hndl_by_host(state: &AppState, tenant: &str) -> HashMap<String, f64> {
    let g = crate::admin::graph::build_graph(state, tenant, &HashMap::new());
    let mut out: HashMap<String, f64> = HashMap::new();
    for p in g.paths.iter().filter(|p| p.hndl) {
        let host = host_of(&p.provider);
        if host.is_empty() {
            continue;
        }
        let v = (p.score / 100.0).clamp(0.0, 1.0);
        let e = out.entry(host).or_insert(0.0);
        if v > *e {
            *e = v;
        }
    }
    out
}

pub(crate) fn compute_program(state: &AppState, tenant: &str) -> MigrationProgram {
    let findings = state.store.all_findings(tenant);
    // Config `assets:` plus CMDB context (config wins).
    let assets = crate::connectors::cmdb::effective_assets(state, tenant);
    let hndl = hndl_by_host(state, tenant);
    let settings = state.store.migration_settings(tenant);
    qw_cbom::build_migration_program(
        &findings,
        |f| qw_cbom::migration_program::hints_for(&assets, &hndl, f),
        &settings,
        chrono::Utc::now(),
    )
}

/// Record a burn-down snapshot for `tenant` (called after each scan). Skipped
/// when the remaining work is unchanged, so the series stays meaningful.
pub async fn record_snapshot(state: &AppState, tenant: &str) {
    let program = compute_program(state, tenant);
    state
        .store
        .record_migration_snapshot(tenant, &qw_cbom::migration_snapshot(&program));
}

pub async fn get_program(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    let program = compute_program(&state, &tenant);
    let canaries = state.store.list_canaries(&tenant);
    let mut body = serde_json::to_value(&program).unwrap_or_else(|_| json!({}));
    body["canaries"] = json!(canaries);
    Json(body)
}

pub async fn get_burndown(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    let program = compute_program(&state, &tenant);
    let snaps = state.store.migration_snapshots(&tenant, 1000);
    Json(qw_cbom::migration_burndown(
        &snaps,
        &program,
        chrono::Utc::now(),
    ))
}

pub async fn get_timelines() -> impl IntoResponse {
    Json(json!({ "timelines": qw_cbom::migration_timelines() }))
}

pub async fn get_settings(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> impl IntoResponse {
    Json(state.store.migration_settings(&tenant_of(&ctx)))
}

pub async fn put_settings(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Json(body): Json<ProgramSettings>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    if qw_cbom::migration_timeline(&body.timeline).is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": format!("unknown timeline '{}'", body.timeline),
                "timelines": qw_cbom::migration_timelines().iter().map(|t| t.id.clone()).collect::<Vec<_>>(),
            })),
        )
            .into_response();
    }
    let mut settings = body.normalized();
    settings.updated_at = Some(chrono::Utc::now());
    state.store.put_migration_settings(&tenant, &settings);
    // The schedule changed; refresh the burn-down baseline for the new timeline.
    record_snapshot(&state, &tenant).await;
    Json(settings).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanaryRequest {
    /// host[:port] (default 443).
    target: String,
    #[serde(default)]
    timeout_secs: Option<u64>,
}

/// Run the hybrid interop canary against a target and keep the result.
pub async fn run_canary(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Json(body): Json<CanaryRequest>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    if qw_scanner::canary::parse_target(&body.target).is_none() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "target must be host[:port]" })),
        )
            .into_response();
    }
    let timeout = std::time::Duration::from_secs(body.timeout_secs.unwrap_or(10).clamp(1, 60));
    let report = qw_scanner::canary::run_canary(&body.target, timeout).await;
    if !report.host.is_empty() {
        state.store.record_canary(&tenant, &report);
    }
    Json(report).into_response()
}

pub async fn list_canaries(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> impl IntoResponse {
    let canaries = state.store.list_canaries(&tenant_of(&ctx));
    Json(json!({ "total": canaries.len(), "canaries": canaries }))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportQuery {
    /// csv (default) | json
    format: Option<String>,
    /// 1 = include asset locations and finding ids (agency-internal copy).
    internal: Option<u8>,
    /// 1 = only systems in the memo's scope (high-impact, HVA, PKI, flagged).
    in_scope_only: Option<u8>,
}

/// OMB M-23-02 quantum-vulnerable cryptographic system inventory.
pub async fn export_m2302(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<ExportQuery>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    let findings = state.store.all_findings(&tenant);
    let assets = crate::connectors::cmdb::effective_assets(&state, &tenant);
    let opts = qw_cbom::M2302Options {
        include_internal: q.internal.unwrap_or(0) == 1,
        in_scope_only: q.in_scope_only.unwrap_or(0) == 1,
    };
    let inv = qw_cbom::build_m2302(
        &findings,
        |f| qw_cbom::migration_program::system_context_for(&assets, f),
        opts,
        chrono::Utc::now(),
    );
    let date = inv.generated_at.format("%Y-%m-%d");
    if q.format.as_deref() == Some("json") {
        return Json(inv).into_response();
    }
    (
        [
            (header::CONTENT_TYPE, "text/csv; charset=utf-8".to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"m-23-02-inventory-{date}.csv\""),
            ),
        ],
        qw_cbom::m2302_to_csv(&inv, opts.include_internal),
    )
        .into_response()
}
