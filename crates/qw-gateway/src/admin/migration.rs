//! Post-quantum migration program API.
//!
//! Turns the tenant's findings into dependency-ordered migration waves
//! (`qw_cbom::migration_program`), scheduled against CNSA 2.0 / NIST IR 8547,
//! with a burn-down recorded after every scan, an interop canary for
//! hybrid-required readiness, and the OMB M-23-02 federal inventory export.
//!
//! Routes (merged into the admin router):
//! - `GET  /api/migration/program`         waves (with entry gates), schedule, deadlines, canaries
//! - `GET  /api/migration/burndown`        snapshots + velocity + projections
//! - `POST /api/migration/backfill`        rebuild burn-down points from older scans (`?dryRun=1`)
//! - `GET  /api/migration/timelines`       the timeline data with sources
//! - `GET|PUT /api/migration/settings`     timeline, capacity, teams, wave status, entry rules
//! - `POST|DELETE /api/migration/waves/{id}/override`  admin override of a blocking entry gate
//! - `GET|POST /api/migration/canary`      stored results / run a canary
//! - `GET  /api/migration/export/m-23-02`  `?format=csv|json&internal=1&inScopeOnly=1`

use std::collections::{BTreeMap, HashMap};

use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Extension, Json, Router,
};
use serde::Deserialize;
use serde_json::json;

use qw_cbom::migration_gate::{
    effective_rule, evaluate_gate, DEFAULT_OVERRIDE_DAYS, MAX_OVERRIDE_DAYS,
};
use qw_cbom::migration_program::{host_of, DeclaredAsset};
use qw_cbom::{GateOverride, MigrationProgram, ProgramSettings, WaveEntryRule};

use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/migration/program", get(get_program))
        .route("/api/migration/burndown", get(get_burndown))
        .route("/api/migration/backfill", post(backfill))
        .route(
            "/api/migration/waves/{id}/override",
            post(grant_override).delete(revoke_override),
        )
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
    let settings = state.store.migration_settings(tenant);
    compute_program_with(state, tenant, &settings)
}

fn compute_program_with(
    state: &AppState,
    tenant: &str,
    settings: &ProgramSettings,
) -> MigrationProgram {
    let findings = state.store.all_findings(tenant);
    // Config `assets:` plus CMDB context (config wins).
    let assets = crate::connectors::cmdb::effective_assets(state, tenant);
    let hndl = hndl_by_host(state, tenant);
    qw_cbom::build_migration_program(
        &findings,
        |f| qw_cbom::migration_program::hints_for(&assets, &hndl, f),
        settings,
        chrono::Utc::now(),
    )
}

/// Gateway-wide wave entry rules (`migration.waves.<id>.entry`).
fn config_rules(state: &AppState) -> BTreeMap<String, WaveEntryRule> {
    state.config.migration.entry_rules()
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
    let mut program = compute_program(&state, &tenant);
    let canaries = state.store.list_canaries(&tenant);
    qw_cbom::apply_entry_gates(
        &mut program,
        &config_rules(&state),
        &canaries,
        chrono::Utc::now(),
    );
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
    let wave_ids = qw_cbom::migration_program::wave_ids();
    if let Some(bad) = body
        .wave_entry
        .keys()
        .find(|id| !wave_ids.contains(&id.as_str()))
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                json!({ "error": format!("unknown wave '{bad}' in waveEntry"), "waves": wave_ids }),
            ),
        )
            .into_response();
    }
    let previous = state.store.migration_settings(&tenant);
    let mut settings = body.normalized();
    // Overrides are granted only through the audited override endpoint.
    settings.gate_overrides = previous.gate_overrides.clone();
    // A wave cannot be marked started while its entry gate blocks.
    let now = chrono::Utc::now();
    let program = compute_program_with(&state, &tenant, &settings);
    let blocked = qw_cbom::blocked_entries(
        &previous,
        &settings,
        &program.waves,
        &config_rules(&state),
        &state.store.list_canaries(&tenant),
        now,
    );
    if !blocked.is_empty() {
        let message = blocked
            .iter()
            .map(|b| b.message.clone())
            .collect::<Vec<_>>()
            .join(" | ");
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": message,
                "blocked": blocked,
                "hint": "Run the interop canary for each target through the gateway (POST /api/migration/canary) so the result is stored, or have an admin record an override (POST /api/migration/waves/{id}/override).",
            })),
        )
            .into_response();
    }
    settings.updated_at = Some(now);
    state.store.put_migration_settings(&tenant, &settings);
    // The schedule changed; refresh the burn-down baseline for the new timeline.
    record_snapshot(&state, &tenant).await;
    Json(settings).into_response()
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackfillQuery {
    /// 1 = report what would be written without writing it.
    dry_run: Option<u8>,
}

/// Rebuild burn-down points for `tenant` from the scans the store holds from
/// before live snapshots began (see `qw_cbom::migration_backfill`). Idempotent;
/// never touches a live snapshot.
pub(crate) fn run_backfill(state: &AppState, tenant: &str, dry_run: bool) -> serde_json::Value {
    let cutoff = state.store.first_live_migration_snapshot(tenant);
    let scans = state.store.list_scans(tenant, 1_000_000);
    let findings = state.store.all_findings(tenant);
    let assets = crate::connectors::cmdb::effective_assets(state, tenant);
    // HNDL exposure only ranks items within a wave; counts do not use it.
    let hndl = HashMap::new();
    let settings = state.store.migration_settings(tenant);
    let plan = qw_cbom::plan_migration_backfill(
        &scans,
        &findings,
        |f| qw_cbom::migration_program::hints_for(&assets, &hndl, f),
        &settings,
        cutoff,
    );
    let write = if dry_run || plan.points.is_empty() {
        qw_store::DerivedWrite::default()
    } else {
        state
            .store
            .insert_derived_migration_snapshots(tenant, &plan.points)
    };
    let summary = plan.summary((!dry_run).then_some((write.inserted, write.already_present)));
    tracing::info!(%tenant, dry_run, inserted = write.inserted, "migration burn-down backfill");
    json!({
        "tenant": tenant,
        "dryRun": dry_run,
        "noOlderData": plan.no_older_data(),
        "summary": summary,
        "inserted": write.inserted,
        "alreadyPresent": write.already_present,
        "refused": write.refused,
        "plan": plan,
    })
}

/// `POST /api/migration/backfill[?dryRun=1]`
pub async fn backfill(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<BackfillQuery>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    Json(run_backfill(&state, &tenant, q.dry_run.unwrap_or(0) == 1))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverrideRequest {
    /// Why the gate may be bypassed (required; kept in the audit log).
    reason: String,
    /// Lifetime in days (default 7, at most 30).
    #[serde(default)]
    expires_in_days: Option<u32>,
}

fn principal_of(ctx: &Option<Extension<AuthContext>>) -> String {
    ctx.as_ref()
        .map(|c| c.principal.clone())
        .unwrap_or_else(|| "local".to_string())
}

/// `POST /api/migration/waves/{id}/override` (admin): let a wave start while
/// its entry gate blocks, for a limited time, with a recorded reason.
pub async fn grant_override(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(wave_id): Path<String>,
    Json(body): Json<OverrideRequest>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    if !qw_cbom::migration_program::wave_ids().contains(&wave_id.as_str()) {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("unknown wave '{wave_id}'") })),
        )
            .into_response();
    }
    let reason = body.reason.trim().to_string();
    if reason.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "an override needs a reason" })),
        )
            .into_response();
    }
    let days = body
        .expires_in_days
        .unwrap_or(DEFAULT_OVERRIDE_DAYS)
        .clamp(1, MAX_OVERRIDE_DAYS);
    let now = chrono::Utc::now();
    let mut settings = state.store.migration_settings(&tenant);
    let program = compute_program_with(&state, &tenant, &settings);
    let canaries = state.store.list_canaries(&tenant);
    let rule = effective_rule(&settings, &config_rules(&state), &wave_id);
    let wave = program.waves.iter().find(|w| w.id == wave_id);
    let before = evaluate_gate(&wave_id, wave, &rule, None, &canaries, now);
    let ov = GateOverride {
        by: principal_of(&ctx),
        reason: reason.clone(),
        granted_at: now,
        expires_at: now + chrono::Duration::days(days as i64),
        blocked_reasons: if before.satisfied {
            Vec::new()
        } else {
            before.reasons.clone()
        },
    };
    settings.gate_overrides.insert(wave_id.clone(), ov.clone());
    settings.updated_at = Some(now);
    state.store.put_migration_settings(&tenant, &settings);
    let _ = state
        .audit_logger
        .log(
            &ov.by,
            qw_audit::AuditEvent::MigrationGateOverride {
                principal: ov.by.clone(),
                tenant: tenant.clone(),
                wave_id: wave_id.clone(),
                action: "granted".into(),
                reason,
                expires_at: Some(ov.expires_at.to_rfc3339()),
                blocked_reasons: ov.blocked_reasons.clone(),
            },
        )
        .await;
    let gate = evaluate_gate(&wave_id, wave, &rule, Some(&ov), &canaries, now);
    Json(json!({ "waveId": wave_id, "override": ov, "gate": gate })).into_response()
}

/// `DELETE /api/migration/waves/{id}/override` (admin).
pub async fn revoke_override(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(wave_id): Path<String>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    let mut settings = state.store.migration_settings(&tenant);
    let removed = settings.gate_overrides.remove(&wave_id);
    if removed.is_some() {
        settings.updated_at = Some(chrono::Utc::now());
        state.store.put_migration_settings(&tenant, &settings);
        let principal = principal_of(&ctx);
        let _ = state
            .audit_logger
            .log(
                &principal,
                qw_audit::AuditEvent::MigrationGateOverride {
                    principal: principal.clone(),
                    tenant: tenant.clone(),
                    wave_id: wave_id.clone(),
                    action: "revoked".into(),
                    reason: String::new(),
                    expires_at: None,
                    blocked_reasons: Vec::new(),
                },
            )
            .await;
    }
    Json(json!({ "waveId": wave_id, "removed": removed.is_some() }))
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
