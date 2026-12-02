//! Hardware upgrade engine over the admin API: agent report in, verdicts,
//! overrides, manual devices and procurement export out.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

use qw_gateway::config::GatewayConfig;
use qw_gateway::router::build_admin_router;
use qw_gateway::state::AppState;

async fn app() -> axum::Router {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = GatewayConfig::default();
    config.identity.key_dir = tmp.path().join("keys").to_string_lossy().into_owned();
    config.audit.path = tmp.path().join("audit").to_string_lossy().into_owned();
    config.scanner.store_path = tmp.path().to_string_lossy().into_owned();
    config.policy.default = "allow".into();
    std::fs::create_dir_all(&config.identity.key_dir).unwrap();
    std::fs::create_dir_all(&config.audit.path).unwrap();
    let state = Box::pin(AppState::new(config)).await.unwrap();
    std::mem::forget(tmp);
    build_admin_router(state)
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Vec<u8>) {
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
    (status, bytes.to_vec())
}

async fn json_call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (s, b) = call(app, method, uri, body).await;
    (s, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

fn fixture(name: &str) -> Value {
    let p = format!(
        "{}/../qw-hardware/testdata/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

#[tokio::test]
async fn agent_report_to_verdict_override_and_export() {
    let app = app().await;

    // An agent reports a Windows 10 desktop with a TPM 1.2.
    let (s, r) = json_call(
        &app,
        "POST",
        "/api/endpoints/report",
        Some(fixture("agent-win10-tpm12.json")),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let id = r["endpointId"].as_str().unwrap().to_string();

    let (s, list) = json_call(&app, "GET", "/api/hardware", None).await;
    assert_eq!(s, StatusCode::OK);
    let dev = &list["devices"][0];
    assert_eq!(dev["id"], id);
    assert_eq!(dev["verdict"], "replace");
    assert_eq!(list["summary"]["verdicts"]["replace"], 1);
    assert_eq!(list["catalogLoaded"], false);
    assert!(dev["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule"] == "tpm-1.2-fixed-algorithms"));
    assert!(dev["recommendations"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r.get("catalogMatches").is_none()));

    // Record the in-service date: refresh = 2019-01-15 + 4y, already past.
    let (s, o) = json_call(
        &app,
        "PUT",
        &format!("/api/hardware/devices/{id}/override"),
        Some(json!({"inServiceDate": "2019-01-15", "notes": "finance desk"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{o}");
    assert_eq!(o["assessment"]["lifecycle"]["refreshDate"], "2023-01-15");
    assert_eq!(o["assessment"]["lifecycle"]["priority"], "P0");
    let (_, one) = json_call(&app, "GET", &format!("/api/hardware/devices/{id}"), None).await;
    assert_eq!(one["override"]["notes"], "finance desk");
    assert_eq!(one["assessment"]["hasOverride"], true);

    let (s, _) = json_call(
        &app,
        "PUT",
        &format!("/api/hardware/devices/{id}/override"),
        Some(json!({"deviceClass": "toaster"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = json_call(
        &app,
        "PUT",
        "/api/hardware/devices/nope/override",
        Some(json!({})),
    )
    .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, d) = json_call(
        &app,
        "DELETE",
        &format!("/api/hardware/devices/{id}/override"),
        None,
    )
    .await;
    assert_eq!((s, d["removed"].clone()), (StatusCode::OK, json!(true)));

    // A manually declared HSM with a fixed classical algorithm set.
    let (s, m) = json_call(
        &app,
        "POST",
        "/api/hardware/devices",
        Some(json!({
            "name": "PKI root HSM",
            "class": "hsm",
            "facts": {"crypto.hw_algorithms": ["RSA-4096", "ECDSA-P384"], "crypto.firmware_updatable": false}
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{m}");
    assert_eq!(m["assessment"]["verdict"], "replace");
    assert_eq!(
        m["assessment"]["recommendations"][0]["capability"],
        "hsm-pqc"
    );
    let hsm_id = m["assessment"]["id"].as_str().unwrap().to_string();
    let (_, list) = json_call(&app, "GET", "/api/hardware", None).await;
    assert_eq!(list["summary"]["total"], 2);

    // Agent devices cannot be deleted here; manual ones can.
    let (s, _) = json_call(&app, "DELETE", &format!("/api/hardware/devices/{id}"), None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = json_call(
        &app,
        "DELETE",
        &format!("/api/hardware/devices/{hsm_id}"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // Procurement export.
    let (s, md) = call(
        &app,
        "GET",
        "/api/hardware/requirements?class=vpn_gateway&format=md",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let md = String::from_utf8(md).unwrap();
    assert!(md.contains("RFC 9370") && md.contains("ML-KEM-1024"));
    let (s, j) = json_call(&app, "GET", "/api/hardware/requirements?class=hsm", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(j["deviceClass"], "hsm");
    let (s, _) = json_call(
        &app,
        "GET",
        "/api/hardware/requirements?class=toaster",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (s, rules) = json_call(&app, "GET", "/api/hardware/rules", None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(rules["rules"]["rules"].as_array().unwrap().len() >= 20);
}
