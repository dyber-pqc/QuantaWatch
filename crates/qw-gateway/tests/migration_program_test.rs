//! Migration-program API: waves, settings, burn-down, M-23-02 export, RBAC.

use std::collections::HashMap;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use tower::ServiceExt;

use qw_gateway::config::{AssetConfig, GatewayConfig};
use qw_gateway::router::build_admin_router;
use qw_gateway::state::AppState;
use qw_scanner::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus, ScanResult, ScanStatus, ScanTarget,
};

async fn state_with_assets() -> AppState {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = GatewayConfig::default();
    config.identity.key_dir = tmp.path().join("keys").to_str().unwrap().to_string();
    config.audit.path = tmp.path().join("audit").to_str().unwrap().to_string();
    config.scanner.store_path = tmp.path().to_str().unwrap().to_string();
    config.policy.default = "allow".to_string();
    let asset: AssetConfig = serde_yaml::from_str(
        r#"
id: checkout
address: shop.example.com:443
application: checkout-api
criticality: critical
owner: payments-team
federal:
  fisma_id: AGY-0042
  fips199: high
  hosting: commercial_cloud
  cloud_provider: AWS GovCloud
"#,
    )
    .unwrap();
    config.assets.push(asset);
    std::fs::create_dir_all(tmp.path().join("keys")).unwrap();
    std::fs::create_dir_all(tmp.path().join("audit")).unwrap();
    let state = Box::pin(AppState::new(config)).await.unwrap();
    std::mem::forget(tmp);
    state
}

fn finding(at: CryptoAssetType, algo: &str, path: &str, title: &str) -> Finding {
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category: FindingCategory::MissingPqc,
        severity: FindingSeverity::Medium,
        title: title.into(),
        description: String::new(),
        asset: CryptoAsset {
            id: "a".into(),
            asset_type: at,
            name: title.into(),
            algorithm: Some(algo.into()),
            key_length: Some(2048),
            protocol_version: None,
            location: AssetLocation {
                source_type: "tls".into(),
                path: path.into(),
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

fn seed(state: &AppState) {
    let target = ScanTarget::tls("shop.example.com:443");
    let result = ScanResult {
        scanner_id: "tls".into(),
        target_id: target.id.clone(),
        started_at: Utc::now(),
        completed_at: Utc::now(),
        findings: vec![
            finding(
                CryptoAssetType::Certificate,
                "RSA-SHA256",
                "shop.example.com:443",
                "Certificate #1 for shop.example.com",
            ),
            finding(
                CryptoAssetType::TlsConnection,
                "TLS13_AES_256_GCM_SHA384",
                "shop.example.com:443",
                "TLS 1.3 on shop.example.com",
            ),
            finding(
                CryptoAssetType::Certificate,
                "RSA-SHA256",
                "pki/issuing-ca.pem",
                "Intermediate CA certificate (issuing CA)",
            ),
        ],
        status: ScanStatus::Completed,
        error: None,
    };
    state
        .store
        .record_scan(qw_store::DEFAULT_TENANT, &result, &target);
}

async fn call(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, String) {
    let mut req = Request::builder().method(method).uri(uri);
    let body = match body {
        Some(v) => {
            req = req.header("content-type", "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

#[tokio::test]
async fn program_waves_settings_burndown_and_export() {
    let state = state_with_assets().await;
    seed(&state);
    let app = build_admin_router(state.clone());

    // Waves in dependency order, owners from asset context.
    let (s, body) = call(&app, Method::GET, "/api/migration/program", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let p: serde_json::Value = serde_json::from_str(&body).unwrap();
    let ids: Vec<&str> = p["waves"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["w1-foundations", "w4-servers", "w5-leaf-certs"]);
    let leaf = &p["waves"][2];
    assert_eq!(leaf["owners"][0]["owner"], "payments-team");
    assert_eq!(p["timeline"]["id"], "cnsa2");
    assert!(p["canaries"].is_array());

    // Switch to NIST IR 8547 with two teams.
    let (s, body) = call(
        &app,
        Method::PUT,
        "/api/migration/settings",
        Some(serde_json::json!({ "timeline": "nist-ir-8547", "parallelTeams": 2 })),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let (_, body) = call(&app, Method::GET, "/api/migration/program", None).await;
    let p: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(p["timeline"]["id"], "nist-ir-8547");
    assert_eq!(p["settings"]["parallelTeams"], 2);
    let (s, _) = call(
        &app,
        Method::PUT,
        "/api/migration/settings",
        Some(serde_json::json!({ "timeline": "made-up" })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Burn-down has at least the current point.
    let (s, body) = call(&app, Method::GET, "/api/migration/burndown", None).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let b: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(!b["points"].as_array().unwrap().is_empty());
    assert_eq!(b["remainingAssets"], 2);

    // Timelines with sources.
    let (_, body) = call(&app, Method::GET, "/api/migration/timelines", None).await;
    assert!(body.contains("media.defense.gov") && body.contains("NIST.IR.8547"));

    // M-23-02 CSV: FISMA id from the declared asset, locations redacted.
    let (s, csv) = call(&app, Method::GET, "/api/migration/export/m-23-02", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(csv.starts_with("fisma_system_id,fips199_categorization,hva_id,"));
    assert!(csv.contains("AGY-0042") && csv.contains("High"));
    assert!(!csv.contains("shop.example.com"));
    let (_, json) = call(
        &app,
        Method::GET,
        "/api/migration/export/m-23-02?format=json&internal=1",
        None,
    )
    .await;
    let inv: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert!(inv["rows"].as_array().unwrap().len() >= 2);
    assert!(json.contains("shop.example.com:443"));
}

#[test]
fn rbac_maps_migration_routes() {
    use qw_gateway::rbac::route_permission;
    assert_eq!(
        route_permission(&Method::GET, "/api/migration/program"),
        "migration:read"
    );
    assert_eq!(
        route_permission(&Method::PUT, "/api/migration/settings"),
        "migration:write"
    );
    assert_eq!(
        route_permission(&Method::POST, "/api/migration/canary"),
        "scans:write"
    );
    assert_eq!(
        route_permission(&Method::GET, "/api/migration/canary"),
        "migration:read"
    );
}
