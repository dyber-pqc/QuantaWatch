//! CMDB context over the admin API: upload / connector sync, merged business
//! context with provenance, config precedence, and the risk ranking and
//! migration program reading it.

use std::collections::HashMap;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use serde_json::Value;
use tower::ServiceExt;

use qw_gateway::config::{AssetConfig, ConnectorConfig, GatewayConfig};
use qw_gateway::router::build_admin_router;
use qw_gateway::state::AppState;
use qw_scanner::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus, ScanResult, ScanStatus, ScanTarget,
};

const ARCH_CSV: &str = "\
CI Name,FQDN,IP Address,Port,Owner,Application,Business Service,Environment,Criticality
shop,shop.example.com,,443,Storefront Team,storefront,E-commerce,production,low
api,api.internal.example,,443,Edge Team,api-gateway,Customer Portal,production,1 - most critical
batch,,10.9.9.9,,Data Team,nightly-batch,Reporting,staging,4 - not critical
";

async fn state(connectors: Vec<ConnectorConfig>) -> AppState {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = GatewayConfig::default();
    config.identity.key_dir = tmp.path().join("keys").to_str().unwrap().to_string();
    config.audit.path = tmp.path().join("audit").to_str().unwrap().to_string();
    config.scanner.store_path = tmp.path().to_str().unwrap().to_string();
    config.policy.default = "allow".to_string();
    // Declared asset: application + criticality set, owner left empty.
    let asset: AssetConfig = serde_yaml::from_str(
        "id: checkout\naddress: shop.example.com:443\napplication: checkout-api\ncriticality: critical\n",
    )
    .unwrap();
    config.assets.push(asset);
    config.connectors = connectors;
    std::fs::create_dir_all(tmp.path().join("keys")).unwrap();
    std::fs::create_dir_all(tmp.path().join("audit")).unwrap();
    let state = Box::pin(AppState::new(config)).await.unwrap();
    std::mem::forget(tmp);
    state
}

fn finding(path: &str) -> Finding {
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category: FindingCategory::MissingPqc,
        severity: FindingSeverity::Medium,
        title: format!("Certificate for {path}"),
        description: String::new(),
        asset: CryptoAsset {
            id: "a".into(),
            asset_type: CryptoAssetType::Certificate,
            name: path.into(),
            algorithm: Some("RSA-SHA256".into()),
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
    for loc in [
        "shop.example.com:443",
        "api.internal.example:443",
        "10.9.9.9:8443",
        "unknown.example.net:443",
    ] {
        let target = ScanTarget::tls(loc);
        let result = ScanResult {
            scanner_id: "tls".into(),
            target_id: target.id.clone(),
            started_at: Utc::now(),
            completed_at: Utc::now(),
            findings: vec![finding(loc)],
            status: ScanStatus::Completed,
            error: None,
        };
        state
            .store
            .record_scan(qw_store::DEFAULT_TENANT, &result, &target);
    }
    // One inventory asset, so the match report has something to show.
    state.store.upsert_asset(
        qw_store::DEFAULT_TENANT,
        &qw_store::AssetRow {
            id: "inv-api".into(),
            kind: "tls_endpoint".into(),
            address: "api.internal.example:443".into(),
            environment: "default".into(),
            tags: vec![],
            pqc_status: "classical_secure".into(),
            tls_version: None,
            last_scanned: None,
            source: "kubernetes".into(),
        },
    );
}

async fn call(app: &axum::Router, method: Method, uri: &str, body: Body) -> (StatusCode, Value) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .body(body)
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).to_string())),
    )
}

fn action<'a>(risk: &'a Value, location: &str) -> &'a Value {
    risk["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["location"] == location)
        .unwrap()
}

#[tokio::test]
async fn upload_merges_context_with_config_precedence() {
    let state = state(vec![]).await;
    seed(&state);
    let app = build_admin_router(state.clone());

    // Before any CMDB: only the declared asset has context.
    let (s, risk) = call(&app, Method::GET, "/api/risk", Body::empty()).await;
    assert_eq!(s, StatusCode::OK, "{risk}");
    assert_eq!(risk["mappedToApplications"], 1);
    assert_eq!(
        action(&risk, "shop.example.com:443")["businessContext"]["source"],
        "config"
    );

    let (s, r) = call(
        &app,
        Method::POST,
        "/api/context/cmdb?name=arch",
        Body::from(ARCH_CSV),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["cis"], 3);
    assert_eq!(r["matchedAssets"], 1);

    let (_, risk) = call(&app, Method::GET, "/api/risk", Body::empty()).await;
    assert_eq!(risk["mappedToApplications"], 3);

    // Config wins on application + criticality; the CMDB fills the owner.
    let shop = &action(&risk, "shop.example.com:443")["businessContext"];
    assert_eq!(shop["application"], "checkout-api");
    assert_eq!(shop["criticality"], "critical");
    assert_eq!(shop["owner"], "Storefront Team");
    assert_eq!(shop["businessService"], "E-commerce");
    assert_eq!(shop["source"], "config+cmdb:arch");

    // CMDB-only context, ServiceNow-style criticality normalized.
    let api = action(&risk, "api.internal.example:443");
    assert_eq!(api["businessContext"]["owner"], "Edge Team");
    assert_eq!(api["businessContext"]["criticality"], "critical");
    assert_eq!(api["businessContext"]["source"], "cmdb:arch");
    // Host-level CI match by IP for a finding outside the inventory.
    let batch = action(&risk, "10.9.9.9:8443");
    assert_eq!(batch["businessContext"]["criticality"], "low");
    assert_eq!(batch["businessContext"]["environment"], "staging");
    assert!(action(&risk, "unknown.example.net:443")["businessContext"]["source"].is_null());
    // The critical CMDB asset outranks the low-criticality batch host.
    assert!(api["businessRiskScore"].as_u64() > batch["businessRiskScore"].as_u64());

    // Merged view + match report.
    let (s, m) = call(&app, Method::GET, "/api/context/assets", Body::empty()).await;
    assert_eq!(s, StatusCode::OK);
    let matches = m["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["assetId"], "inv-api");
    assert_eq!(matches[0]["matchedOn"], "fqdn");
    assert_eq!(matches[0]["confidence"], "high");
    assert!(m["assets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|a| a["source"] == "config+cmdb:arch"));

    // The migration program's owners come from the merged context too.
    let (_, p) = call(&app, Method::GET, "/api/migration/program", Body::empty()).await;
    assert!(p.to_string().contains("Edge Team"), "{p}");

    // So do the CBOM's context facts, with their provenance.
    let (_, bom) = call(
        &app,
        Method::GET,
        "/api/cbom?format=cyclonedx",
        Body::empty(),
    )
    .await;
    let shop_cert = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| {
            c["cryptoProperties"]["assetType"] == "certificate"
                && c["evidence"]["occurrences"]
                    .as_array()
                    .is_some_and(|o| o.iter().any(|o| o["location"] == "shop.example.com:443"))
        })
        .expect("certificate seen at shop.example.com:443");
    let props = |name: &str| -> Vec<String> {
        shop_cert["properties"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["name"] == name)
            .map(|p| p["value"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(props("quantawatch:owner"), vec!["Storefront Team"]);
    assert_eq!(props("quantawatch:application"), vec!["checkout-api"]);
    assert_eq!(props("quantawatch:businessService"), vec!["E-commerce"]);
    assert_eq!(props("quantawatch:contextSource"), vec!["config+cmdb:arch"]);

    // Sources listing, CI listing, delete.
    let (_, l) = call(&app, Method::GET, "/api/context/cmdb", Body::empty()).await;
    assert_eq!(l["sources"][0]["name"], "arch");
    assert_eq!(l["sources"][0]["cisWithContext"], 3);
    let (s, one) = call(
        &app,
        Method::GET,
        "/api/context/cmdb/arch?limit=1",
        Body::empty(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(one["total"], 3);
    assert_eq!(one["cis"].as_array().unwrap().len(), 1);
    let (s, _) = call(
        &app,
        Method::DELETE,
        "/api/context/cmdb/arch",
        Body::empty(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (_, risk) = call(&app, Method::GET, "/api/risk", Body::empty()).await;
    assert_eq!(risk["mappedToApplications"], 1);
}

#[tokio::test]
async fn upload_validation() {
    let state = state(vec![]).await;
    let app = build_admin_router(state);
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/context/cmdb?name=bad/name",
        Body::from(ARCH_CSV),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/context/cmdb?map=ownr=x",
        Body::from(ARCH_CSV),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/context/cmdb",
        Body::from("{\"nope\": 1}"),
    )
    .await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    let (s, _) = call(
        &app,
        Method::DELETE,
        "/api/context/cmdb/missing",
        Body::empty(),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // JSON export with a field override.
    let json = r#"{"result":[{"u_host":"x.example","u_team":"Team X"}]}"#;
    let (s, r) = call(
        &app,
        Method::POST,
        "/api/context/cmdb?name=json1&map=fqdn%3Du_host%3Bowner%3Du_team",
        Body::from(json),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["kind"], "json");
}

#[tokio::test]
async fn file_connector_syncs_and_rbac() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("cmdb.csv");
    std::fs::write(&path, ARCH_CSV).unwrap();
    let c = ConnectorConfig {
        name: "arch-file".into(),
        connector_type: "cmdb".into(),
        environment: "default".into(),
        endpoints: vec![path.to_string_lossy().into_owned()],
        tags: vec![],
    };
    let state = state(vec![c]).await;
    seed(&state);
    let app = build_admin_router(state.clone());

    // An upload can't take over a configured connector's name.
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/context/cmdb?name=arch-file",
        Body::from(ARCH_CSV),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, r) = call(&app, Method::POST, "/api/context/cmdb/sync", Body::empty()).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["connectors"][0]["ok"], true);
    assert_eq!(r["connectors"][0]["cis"], 3);
    let (_, risk) = call(&app, Method::GET, "/api/risk", Body::empty()).await;
    assert_eq!(
        action(&risk, "api.internal.example:443")["businessContext"]["source"],
        "cmdb:arch-file"
    );

    use qw_gateway::rbac::route_permission;
    assert_eq!(
        route_permission(&Method::GET, "/api/context/assets"),
        "context:read"
    );
    assert_eq!(
        route_permission(&Method::POST, "/api/context/cmdb"),
        "context:write"
    );
    drop(dir);
}
