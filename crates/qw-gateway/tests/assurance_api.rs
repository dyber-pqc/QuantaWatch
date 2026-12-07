//! Crypto-module assurance over the admin API: lookup, per-finding / per-HSM
//! verdicts, and the air-gapped refusal of the online refresh.

use std::collections::HashMap;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use chrono::Utc;
use serde_json::{json, Value};
use tower::ServiceExt;

use qw_gateway::config::GatewayConfig;
use qw_gateway::router::build_admin_router;
use qw_gateway::state::AppState;
use qw_scanner::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus, ScanResult, ScanStatus, ScanTarget,
};

async fn state(air_gapped: bool) -> AppState {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = GatewayConfig::default();
    config.identity.key_dir = tmp.path().join("keys").to_str().unwrap().to_string();
    config.audit.path = tmp.path().join("audit").to_str().unwrap().to_string();
    config.scanner.store_path = tmp.path().to_str().unwrap().to_string();
    config.policy.default = "allow".to_string();
    config.air_gapped = air_gapped;
    std::fs::create_dir_all(tmp.path().join("keys")).unwrap();
    std::fs::create_dir_all(tmp.path().join("audit")).unwrap();
    let state = Box::pin(AppState::new(config)).await.unwrap();
    std::mem::forget(tmp);
    state
}

async fn call(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn library_finding(title: &str, version: &str, path: &str) -> Finding {
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category: FindingCategory::ClassicalCrypto,
        severity: FindingSeverity::Low,
        title: title.into(),
        description: String::new(),
        asset: CryptoAsset {
            id: "lib".into(),
            asset_type: CryptoAssetType::CryptoLibrary,
            name: title.into(),
            algorithm: None,
            key_length: None,
            protocol_version: Some(version.into()),
            location: AssetLocation {
                source_type: "container_image".into(),
                path: path.into(),
                line: None,
            },
            discovered_by: "image".into(),
            discovered_at: Utc::now(),
        },
        remediation: None,
        pqc_status: PqcStatus::ClassicalSecure,
        metadata: HashMap::new(),
    }
}

#[tokio::test]
async fn lookup_findings_and_hsms() {
    let state = state(false).await;
    let app = build_admin_router(state.clone());

    // Single lookup.
    let (s, a) = call(
        &app,
        Method::GET,
        "/api/assurance?library=openssl&version=3.1.2&markers=fips%20provider",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{a}");
    assert_eq!(a["fips140"]["verdict"], "validated");
    assert_eq!(a["fips140"]["matches"][0]["module"]["certificate"], "4985");
    assert_eq!(a["fips140"]["matches"][0]["claimsValidation"], true);
    assert!(a["snapshot"]["sources"]
        .as_array()
        .unwrap()
        .iter()
        .any(|s| s["id"] == "nist-cmvp"));

    // Without the FIPS marker it is only a candidate.
    let (_, a) = call(
        &app,
        Method::GET,
        "/api/assurance?library=openssl&version=3.1.2",
        None,
    )
    .await;
    assert_eq!(a["fips140"]["verdict"], "candidate");
    assert_eq!(a["fips140"]["basis"], "curated");

    // No library: snapshot info, register index + families.
    let (s, info) = call(&app, Method::GET, "/api/assurance", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(info["families"].as_array().unwrap().len() > 20);
    assert!(info["snapshot"]["modules"].as_u64().unwrap() >= 70);
    let as_of = info["registerAsOf"].as_str().unwrap().to_string();
    assert_eq!(info["snapshot"]["register"]["retrieved"], as_of);
    assert!(info["snapshot"]["register"]["entries"].as_u64().unwrap() > 10_000);

    // Not in the curated layer: the full register index decides.
    let (_, a) = call(&app, Method::GET, "/api/assurance?library=libsodium", None).await;
    assert_eq!(a["fips140"]["verdict"], "not_listed", "{a}");
    assert_eq!(a["fips140"]["basis"], "register");
    assert_eq!(a["registerAsOf"], as_of);
    assert!(a["fips140"]["summary"]
        .as_str()
        .unwrap()
        .contains(&format!("as of {as_of}")));
    let (_, a) = call(
        &app,
        Method::GET,
        "/api/assurance?library=Alibaba%20Cloud%20Crypto",
        None,
    )
    .await;
    assert_eq!(a["fips140"]["verdict"], "in_process", "{a}");
    assert_eq!(a["fips140"]["register"]["outcome"], "in_process");
    let (_, a) = call(
        &app,
        Method::GET,
        "/api/assurance?library=Tintri%20Cryptographic%20Module",
        None,
    )
    .await;
    assert_eq!(a["fips140"]["verdict"], "listed_historical", "{a}");
    assert_eq!(
        a["fips140"]["register"]["matches"][0]["entry"]["register"],
        "cmvp"
    );

    // Library findings from the image scanner, plus a declared HSM.
    let target = ScanTarget::tls("image:app");
    let result = ScanResult {
        scanner_id: "image".into(),
        target_id: target.id.clone(),
        started_at: Utc::now(),
        completed_at: Utc::now(),
        findings: vec![
            library_finding(
                "PQC-capable crypto library (not enabled by default): OpenSSL 3.1.2",
                "3.1.2",
                "app.tar!/usr/lib64/ossl-modules/fips.so",
            ),
            library_finding(
                "End-of-life crypto library: OpenSSL 1.1.1w (support ended 2023-09-11)",
                "1.1.1w",
                "legacy.tar!/usr/lib/libssl.so.1.1",
            ),
        ],
        status: ScanStatus::Completed,
        error: None,
    };
    state
        .store
        .record_scan(qw_store::DEFAULT_TENANT, &result, &target);
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/hardware/devices",
        Some(json!({
            "id": "hsm-1",
            "name": "Payments HSM",
            "class": "hsm",
            "facts": {
                "device.model": "Thales Luna K7",
                "device.manufacturer": "Thales",
                "firmware.version": "7.8.4"
            }
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    let (s, r) = call(&app, Method::GET, "/api/assurance/findings", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let items = r["items"].as_array().unwrap();
    assert_eq!(items.len(), 3, "{r}");
    let fips = items
        .iter()
        .find(|i| {
            i["location"]
                .as_str()
                .is_some_and(|l| l.contains("fips.so"))
        })
        .unwrap();
    assert_eq!(fips["fips140"]["verdict"], "validated");
    assert_eq!(fips["fips140"]["certificate"], "4985");
    let eol = items
        .iter()
        .find(|i| i["query"]["version"] == "1.1.1w")
        .unwrap();
    assert_eq!(eol["fips140"]["claimsValidation"], false);
    let hsm = items.iter().find(|i| i["kind"] == "hsm").unwrap();
    assert_eq!(hsm["fips140"]["verdict"], "validated");
    assert_eq!(hsm["fips140"]["certificate"], "4684");
    assert_eq!(r["fipsValidated"], 2);
    assert_eq!(r["fipsNotListed"], 0);
    assert_eq!(r["registerAsOf"], as_of);
    assert_eq!(fips["fips140"]["registerAsOf"], as_of);

    // Snapshot refresh needs a configured URL.
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/assurance/refresh",
        Some(json!({ "mode": "snapshot" })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    let (s, _) = call(
        &app,
        Method::POST,
        "/api/assurance/refresh",
        Some(json!({ "mode": "bogus" })),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    use qw_gateway::rbac::route_permission;
    assert_eq!(
        route_permission(&Method::GET, "/api/assurance"),
        "assurance:read"
    );
    assert_eq!(
        route_permission(&Method::POST, "/api/assurance/refresh"),
        "assurance:write"
    );
}

#[tokio::test]
async fn refresh_is_refused_air_gapped() {
    let state = state(true).await;
    let app = build_admin_router(state);
    let (s, r) = call(
        &app,
        Method::POST,
        "/api/assurance/refresh",
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert!(r["error"].as_str().unwrap().contains("air-gapped"));
    // Offline lookup still works.
    let (s, a) = call(
        &app,
        Method::GET,
        "/api/assurance?library=bc-fips&version=2.1.1",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(a["fips140"]["verdict"], "validated");
}

/// Against the real NIST CMVP site:
/// `cargo test -p qw-gateway --test assurance_api live_nist_refresh -- --ignored`.
#[tokio::test]
#[ignore = "reaches csrc.nist.gov"]
async fn live_nist_refresh() {
    let state = state(false).await;
    let app = build_admin_router(state);
    let (s, r) = call(
        &app,
        Method::POST,
        "/api/assurance/refresh",
        Some(json!({ "mode": "nist", "certificates": ["4985", "4282"] })),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{r}");
    let mut status = Value::Null;
    for _ in 0..120 {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        let (_, st) = call(&app, Method::GET, "/api/assurance/refresh", None).await;
        if st["running"] == false {
            status = st;
            break;
        }
    }
    println!("{status}");
    assert_eq!(status["checked"], 2, "{status}");
    assert!(status["failed"].as_array().unwrap().is_empty(), "{status}");
    let (_, a) = call(
        &app,
        Method::GET,
        "/api/assurance?library=openssl&version=3.1.2&markers=fips",
        None,
    )
    .await;
    let m = &a["fips140"]["matches"][0]["module"];
    assert_eq!(m["status_source"], "nist-cmvp-live", "{m}");
    assert_eq!(m["status"], "active", "{m}");
}
