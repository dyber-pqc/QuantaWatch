//! Migration program: the burn-down backfill and the interop-canary entry gate
//! through the admin API (RBAC, idempotency, overrides, audit).

use std::collections::HashMap;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::{Duration, Utc};
use tower::ServiceExt;

use qw_audit::AuditBackend;
use qw_gateway::config::{ApiKeyConfig, GatewayConfig};
use qw_gateway::router::build_admin_router;
use qw_gateway::state::AppState;
use qw_scanner::canary::{CanaryReport, CanaryVerdict};
use qw_scanner::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus, ScanResult, ScanStatus, ScanTarget,
};

const ORG: &str = "acme";

async fn state(configure: impl FnOnce(&mut GatewayConfig)) -> AppState {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = GatewayConfig::default();
    config.identity.key_dir = tmp.path().join("keys").display().to_string();
    config.audit.path = tmp.path().join("audit").display().to_string();
    config.scanner.store_path = tmp.path().display().to_string();
    std::fs::create_dir_all(&config.identity.key_dir).unwrap();
    std::fs::create_dir_all(&config.audit.path).unwrap();
    config.policy.default = "allow".into();
    config.rate_limit.enabled = false;
    config.auth.enabled = true;
    for (name, role) in [
        ("viewer", "viewer"),
        ("operator", "operator"),
        ("admin", "admin"),
    ] {
        config.auth.api_keys.push(ApiKeyConfig {
            name: name.into(),
            key_hash: qw_crypto::sha3_256_hex(format!("key-{name}").as_bytes()),
            role: role.into(),
            org: ORG.into(),
        });
    }
    configure(&mut config);
    let s = Box::pin(AppState::new(config)).await.unwrap();
    std::mem::forget(tmp);
    s
}

async fn call(
    app: &axum::Router,
    method: Method,
    uri: &str,
    key: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("x-api-key", format!("key-{key}"));
    let body = match body {
        Some(v) => {
            req = req.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 16 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

fn tls_finding(host: &str) -> Finding {
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category: FindingCategory::MissingPqc,
        severity: FindingSeverity::Medium,
        title: format!("TLS 1.3 on {host}"),
        description: String::new(),
        asset: CryptoAsset {
            id: "a".into(),
            asset_type: CryptoAssetType::TlsConnection,
            name: host.into(),
            algorithm: Some("TLS13_AES_256_GCM_SHA384".into()),
            key_length: None,
            protocol_version: None,
            location: AssetLocation {
                source_type: "tls".into(),
                path: host.into(),
                line: None,
            },
            discovered_by: "tls".into(),
            discovered_at: Utc::now(),
        },
        remediation: None,
        pqc_status: PqcStatus::ClassicalSecure,
        metadata: HashMap::new(),
    }
}

/// One TLS scan of `host` that completed `days_ago` days ago.
fn scan(state: &AppState, host: &str, days_ago: i64) {
    let target = ScanTarget::tls(host);
    let at = Utc::now() - Duration::days(days_ago);
    let result = ScanResult {
        scanner_id: "tls".into(),
        target_id: target.id.clone(),
        started_at: at,
        completed_at: at,
        findings: vec![tls_finding(host)],
        status: ScanStatus::Completed,
        error: None,
    };
    state.store.record_scan(ORG, &result, &target);
}

fn canary(host: &str, verdict: CanaryVerdict, days_ago: i64) -> CanaryReport {
    CanaryReport {
        target: format!("{host}:443"),
        host: host.into(),
        port: 443,
        tested_at: Utc::now() - Duration::days(days_ago),
        verdict,
        safe_to_require_hybrid: matches!(
            verdict,
            CanaryVerdict::ReadyForHybridRequired | CanaryVerdict::AlreadyHybridRequired
        ),
        summary: String::new(),
        observations: vec![],
        probes: vec![],
    }
}

#[tokio::test]
async fn backfill_is_idempotent_derived_and_never_overwrites_live_snapshots() {
    let st = state(|_| {}).await;
    let app = build_admin_router(st.clone());

    // No older data: reported, nothing written.
    let (s, b) = call(
        &app,
        Method::POST,
        "/api/migration/backfill",
        "operator",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["noOlderData"], true);
    assert_eq!(b["inserted"], 0);
    assert!(b["summary"]
        .as_str()
        .unwrap()
        .contains("Nothing to backfill"));

    // RBAC: viewers cannot run it (migration:write, like the settings PUT).
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/migration/backfill",
        "viewer",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Two hosts onboarded 20 and 10 days ago, each scanned once.
    scan(&st, "a.example.com:443", 20);
    scan(&st, "b.example.com:443", 10);

    // Dry run writes nothing.
    let (_, b) = call(
        &app,
        Method::POST,
        "/api/migration/backfill?dryRun=1",
        "operator",
        None,
    )
    .await;
    assert_eq!(b["inserted"], 0);
    assert_eq!(b["plan"]["points"].as_array().unwrap().len(), 2);
    let (_, bd) = call(&app, Method::GET, "/api/migration/burndown", "viewer", None).await;
    assert_eq!(bd["derivedPoints"], 0);

    let (s, b) = call(
        &app,
        Method::POST,
        "/api/migration/backfill",
        "operator",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["inserted"], 2, "{b}");
    let pts = b["plan"]["points"].as_array().unwrap();
    assert!(pts
        .iter()
        .all(|p| p["derived"] == true && p["source"] == "backfill"));
    assert_eq!(pts[0]["remainingAssets"], 1);
    assert_eq!(pts[1]["remainingAssets"], 2);

    // Idempotent.
    let (_, b) = call(
        &app,
        Method::POST,
        "/api/migration/backfill",
        "operator",
        None,
    )
    .await;
    assert_eq!(
        (b["inserted"].as_u64(), b["alreadyPresent"].as_u64()),
        (Some(0), Some(2))
    );

    // The burn-down shows the derived points before the live "now" point.
    let (_, bd) = call(&app, Method::GET, "/api/migration/burndown", "viewer", None).await;
    assert_eq!(bd["derivedPoints"], 2, "{bd}");
    let points = bd["points"].as_array().unwrap();
    assert_eq!(points[0]["derived"], true);
    assert!(points.last().unwrap().get("derived").is_none());

    // Live snapshots begin (a settings save records one). A scan from before
    // that is backfilled; the live row is left exactly as it was.
    let (s, _) = call(
        &app,
        Method::PUT,
        "/api/migration/settings",
        "operator",
        Some(serde_json::json!({ "timeline": "cnsa2" })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let live_before = st.store.live_migration_snapshots(ORG, 100);
    assert_eq!(live_before.len(), 1);
    scan(&st, "c.example.com:443", 5);
    let (_, b) = call(
        &app,
        Method::POST,
        "/api/migration/backfill",
        "operator",
        None,
    )
    .await;
    assert_eq!(b["inserted"], 1, "{b}");
    assert_eq!(st.store.live_migration_snapshots(ORG, 100), live_before);
    assert!(!live_before[0].derived);
    // Nothing derived is ever at or after the first live snapshot.
    let first_live = live_before[0].timestamp;
    assert!(st
        .store
        .derived_migration_snapshots(ORG, 100)
        .iter()
        .all(|p| p.timestamp < first_live && p.derived));
}

async fn start_w4(
    app: &axum::Router,
    key: &str,
    entry: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut body = serde_json::json!({
        "timeline": "cnsa2",
        "waveStatus": { "w4-servers": "in_progress" },
    });
    if let Some(e) = entry {
        body["waveEntry"] = serde_json::json!({ "w4-servers": e });
    }
    call(app, Method::PUT, "/api/migration/settings", key, Some(body)).await
}

#[tokio::test]
async fn canary_gate_default_advisory_blocks_passes_and_goes_stale() {
    let st = state(|_| {}).await;
    let app = build_admin_router(st.clone());
    scan(&st, "shop.example.com:443", 1);

    // Default: advisory. The gate is reported, the wave can start.
    let (_, p) = call(&app, Method::GET, "/api/migration/program", "viewer", None).await;
    let w4 = p["waves"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["id"] == "w4-servers")
        .unwrap();
    assert_eq!(w4["entryGate"]["requireCanary"], "advisory");
    assert_eq!(w4["entryGate"]["blocking"], false);
    assert_eq!(w4["entryGate"]["targets"][0]["state"], "never_run");
    let (s, b) = start_w4(&app, "operator", None).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // Back to planned, then require a passing canary: never run -> 409.
    let (s, _) = call(
        &app,
        Method::PUT,
        "/api/migration/settings",
        "operator",
        Some(serde_json::json!({ "timeline": "cnsa2", "waveStatus": { "w4-servers": "planned" } })),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let rule = serde_json::json!({ "requireCanary": "pass", "maxCanaryAgeDays": 14 });
    let (s, b) = start_w4(&app, "operator", Some(rule.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    let err = b["error"].as_str().unwrap();
    assert!(
        err.contains("wave w4-servers cannot be marked in_progress"),
        "{err}"
    );
    assert!(
        err.contains("shop.example.com:443: canary never run"),
        "{err}"
    );
    assert_eq!(b["blocked"][0]["gate"]["targets"][0]["state"], "never_run");
    // Nothing was saved.
    assert!(st.store.migration_settings(ORG).wave_entry.is_empty());

    // Failing canary -> 409 with the verdict.
    st.store.record_canary(
        ORG,
        &canary("shop.example.com", CanaryVerdict::PathIntolerant, 1),
    );
    let (s, b) = start_w4(&app, "operator", Some(rule.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(b["error"]
        .as_str()
        .unwrap()
        .contains("canary failing (path_intolerant"));

    // Stale pass -> 409.
    st.store.record_canary(
        ORG,
        &canary(
            "shop.example.com",
            CanaryVerdict::ReadyForHybridRequired,
            30,
        ),
    );
    let (s, b) = start_w4(&app, "operator", Some(rule.clone())).await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(b["error"].as_str().unwrap().contains("canary stale"), "{b}");

    // Fresh pass -> the wave starts.
    st.store.record_canary(
        ORG,
        &canary("shop.example.com", CanaryVerdict::ReadyForHybridRequired, 1),
    );
    let (s, b) = start_w4(&app, "operator", Some(rule)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["waveStatus"]["w4-servers"], "in_progress");
    assert_eq!(b["waveEntry"]["w4-servers"]["requireCanary"], "pass");

    // Unknown wave ids in waveEntry are rejected.
    let (s, _) = call(
        &app,
        Method::PUT,
        "/api/migration/settings",
        "operator",
        Some(serde_json::json!({ "timeline": "cnsa2", "waveEntry": { "w9": { "requireCanary": "pass" } } })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn config_gate_binds_and_admin_override_is_audited() {
    let st = state(|c| {
        c.migration.waves.insert(
            "w4-servers".into(),
            qw_gateway::config::MigrationWaveConfig {
                entry: qw_cbom::WaveEntryRule {
                    require_canary: qw_cbom::CanaryRequirement::Pass,
                    ..Default::default()
                },
            },
        );
    })
    .await;
    let app = build_admin_router(st.clone());
    scan(&st, "shop.example.com:443", 1);

    // The tenant says advisory; the config gate still binds.
    let (s, b) = start_w4(
        &app,
        "operator",
        Some(serde_json::json!({ "requireCanary": "advisory" })),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");

    // Overrides are admin-only.
    let ov =
        serde_json::json!({ "reason": "CAB-1234: change window approved", "expiresInDays": 3 });
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/migration/waves/w4-servers/override",
        "operator",
        Some(ov.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/migration/waves/w4-servers/override",
        "admin",
        Some(serde_json::json!({ "reason": "  " })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a reason is required");
    let (s, b) = call(
        &app,
        Method::POST,
        "/api/migration/waves/w4-servers/override",
        "admin",
        Some(ov),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert_eq!(b["override"]["by"], "apikey:admin");
    assert_eq!(b["gate"]["blocking"], false);
    assert!(b["override"]["blockedReasons"][0]
        .as_str()
        .unwrap()
        .contains("never run"));

    // A settings PUT cannot forge or drop overrides.
    let (s, b) = start_w4(&app, "operator", None).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b["gateOverrides"]["w4-servers"].is_object());

    // The grant is in the audit log.
    let mut found = false;
    for _ in 0..50 {
        found = st.store.list_entries(500).iter().any(|e| {
            matches!(
                &e.event,
                qw_audit::AuditEvent::MigrationGateOverride { wave_id, action, reason, .. }
                    if wave_id == "w4-servers" && action == "granted" && reason.starts_with("CAB-1234")
            )
        });
        if found {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(found, "override grant was not audited");

    // Revoke (admin), audited too.
    let (s, b) = call(
        &app,
        Method::DELETE,
        "/api/migration/waves/w4-servers/override",
        "admin",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(b["removed"], true);
    assert!(st.store.migration_settings(ORG).gate_overrides.is_empty());
}

#[test]
fn rbac_maps_backfill_and_override_routes() {
    use qw_gateway::rbac::route_permission;
    assert_eq!(
        route_permission(&Method::POST, "/api/migration/backfill"),
        "migration:write"
    );
    assert_eq!(
        route_permission(&Method::POST, "/api/migration/waves/w4-servers/override"),
        "config:write"
    );
    assert_eq!(
        route_permission(&Method::DELETE, "/api/migration/waves/w4-servers/override"),
        "config:write"
    );
}

#[test]
fn yaml_migration_section_parses_and_defaults_to_advisory() {
    let cfg: GatewayConfig = serde_yaml::from_str(
        r#"
migration:
  waves:
    w4-servers:
      entry:
        require_canary: path_tolerant
        max_canary_age_days: 21
"#,
    )
    .unwrap();
    let rules = cfg.migration.entry_rules();
    assert_eq!(
        rules["w4-servers"].require_canary,
        qw_cbom::CanaryRequirement::PathTolerant
    );
    assert_eq!(rules["w4-servers"].max_canary_age_days, Some(21));
    // No section: no rules, every wave advisory.
    let cfg: GatewayConfig = serde_yaml::from_str("{}").unwrap();
    assert!(cfg.migration.entry_rules().is_empty());
}
