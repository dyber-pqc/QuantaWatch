//! End-to-end: upload Zeek / Suricata TLS logs through the admin API and see
//! them land, tenant-scoped and RBAC-gated, in the asset inventory + findings.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use qw_gateway::config::{ApiKeyConfig, GatewayConfig};
use qw_gateway::router::build_admin_router;
use qw_gateway::state::AppState;

const ZEEK_SSL: &str = r#"{"ts":1733140800.1,"uid":"C1","id.orig_h":"10.1.1.10","id.orig_p":51000,"id.resp_h":"10.2.0.5","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"X25519MLKEM768","server_name":"pq.internal.example","established":true}
{"ts":1733140801.2,"uid":"C2","id.orig_h":"10.1.1.11","id.orig_p":51001,"id.resp_h":"10.2.0.6","id.resp_p":443,"version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","curve":"secp256r1","server_name":"classic.internal.example","established":true,"cert_chain_fps":["fp1"]}
"#;
const ZEEK_X509: &str = r#"{"ts":1733140801.2,"fingerprint":"fp1","certificate.subject":"CN=classic.internal.example","certificate.issuer":"CN=Corp CA","certificate.not_valid_after":1900000000.0,"certificate.key_alg":"rsaEncryption","certificate.sig_alg":"sha256WithRSAEncryption","certificate.key_type":"rsa","certificate.key_length":2048,"host_cert":true,"client_cert":false}
"#;
const SURICATA: &str = r#"{"timestamp":"2024-12-02T12:00:00.000000+0000","event_type":"tls","src_ip":"10.9.0.10","src_port":40000,"dest_ip":"10.9.1.1","dest_port":443,"tls":{"sni":"old.example","version":"TLSv1","server_handshake":{"cipher":10}}}
"#;

async fn state() -> AppState {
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
    for (name, role, org) in [
        ("viewer", "viewer", "acme"),
        ("operator", "operator", "acme"),
        ("other", "operator", "globex"),
    ] {
        config.auth.api_keys.push(ApiKeyConfig {
            name: name.into(),
            key_hash: qw_crypto::sha3_256_hex(format!("key-{name}").as_bytes()),
            role: role.into(),
            org: org.into(),
        });
    }
    let s = Box::pin(AppState::new(config)).await.unwrap();
    std::mem::forget(tmp);
    s
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    key: &str,
    body: &str,
) -> (StatusCode, serde_json::Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("x-api-key", format!("key-{key}"))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 16 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn upload_is_rbac_gated_tenant_scoped_and_classified() {
    let app = build_admin_router(state().await);

    // Viewers can't write.
    let (st, _) = call(&app, "POST", "/api/assets/passive-tls", "viewer", ZEEK_SSL).await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Operator uploads concatenated Zeek ssl + x509 + Suricata logs.
    let body = format!("{ZEEK_SSL}{ZEEK_X509}{SURICATA}");
    let (st, j) = call(
        &app,
        "POST",
        "/api/assets/passive-tls?environment=dmz&tags=site:fra1",
        "operator",
        &body,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{j}");
    assert_eq!(j["servers"], 3);
    assert_eq!(j["stats"]["zeekSsl"], 2);
    assert_eq!(j["stats"]["zeekX509"], 1);
    assert_eq!(j["stats"]["suricataTls"], 1);
    assert_eq!(j["byStatus"]["hybrid"], 1);
    assert_eq!(j["byStatus"]["classical_secure"], 1);
    assert_eq!(j["byStatus"]["classical_weak"], 1);

    // The rows are in the tenant's inventory, with the request's env + tags.
    let (_, inv) = call(&app, "GET", "/api/assets", "viewer", "").await;
    let assets = inv["assets"].as_array().unwrap();
    let pq = assets
        .iter()
        .find(|a| a["address"] == "pq.internal.example@10.2.0.5:443")
        .expect("hybrid server row");
    assert_eq!(pq["pqcStatus"], "hybrid");
    assert_eq!(pq["source"], "passive_tls");
    assert_eq!(pq["environment"], "dmz");
    let tags: Vec<&str> = pq["tags"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|t| t.as_str())
        .collect();
    assert!(tags.contains(&"site:fra1"));
    assert!(tags.contains(&"seen_group:X25519MLKEM768=1"));

    // Findings (feed compliance / graph / posture) are recorded too,
    // including the certificate joined from x509.log.
    let (_, f) = call(&app, "GET", "/api/findings", "viewer", "").await;
    let titles: Vec<&str> = f["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["title"].as_str())
        .collect();
    assert!(titles.contains(&"Passive TLS: pq.internal.example@10.2.0.5:443"));
    assert!(titles.contains(&"Passive TLS certificate: classic.internal.example@10.2.0.6:443"));

    // Re-upload merges counters into the same rows instead of duplicating.
    let (st, _) = call(
        &app,
        "POST",
        "/api/assets/passive-tls",
        "operator",
        ZEEK_SSL,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (_, inv) = call(&app, "GET", "/api/assets", "viewer", "").await;
    let passive: Vec<_> = inv["assets"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["source"] == "passive_tls")
        .collect();
    assert_eq!(passive.len(), 3);
    let pq = passive
        .iter()
        .find(|a| a["address"] == "pq.internal.example@10.2.0.5:443")
        .unwrap();
    assert!(pq["tags"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t == "connections:2"));

    // Another tenant sees none of it.
    let (_, other) = call(&app, "GET", "/api/assets", "other", "").await;
    assert!(other["assets"]
        .as_array()
        .unwrap()
        .iter()
        .all(|a| a["source"] != "passive_tls"));

    // Unrecognised input is rejected.
    let (st, j) = call(
        &app,
        "POST",
        "/api/assets/passive-tls",
        "operator",
        "hello\nworld\n",
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(j["stats"]["lines"], 2);
}

/// The `passive_tls` watch connector runs inside the normal asset sync — even
/// air-gapped — and its rows are never actively probed.
#[tokio::test]
async fn watch_connector_runs_in_asset_sync_when_air_gapped() {
    let logs = tempfile::tempdir().unwrap();
    std::fs::write(logs.path().join("ssl.log"), ZEEK_SSL).unwrap();
    std::fs::write(logs.path().join("x509.log"), ZEEK_X509).unwrap();
    std::fs::write(logs.path().join("conn.log"), "ignored\n").unwrap();

    let tmp = tempfile::tempdir().unwrap();
    let mut config = GatewayConfig::default();
    config.identity.key_dir = tmp.path().join("keys").display().to_string();
    config.audit.path = tmp.path().join("audit").display().to_string();
    config.scanner.store_path = tmp.path().display().to_string();
    std::fs::create_dir_all(&config.identity.key_dir).unwrap();
    std::fs::create_dir_all(&config.audit.path).unwrap();
    config.air_gapped = true;
    config.connectors.push(qw_gateway::config::ConnectorConfig {
        name: "zeek".into(),
        connector_type: "passive_tls".into(),
        environment: "dmz".into(),
        endpoints: vec![logs.path().display().to_string()],
        tags: vec!["site:lab".into(), "max_servers:100".into()],
    });
    let state = Box::pin(AppState::new(config)).await.unwrap();

    let (total, scanned) = qw_gateway::assets::sync_assets(&state, "default").await;
    assert_eq!((total, scanned), (2, 0), "two servers, no active probes");
    let rows = state.store.list_assets("default");
    let classic = rows
        .iter()
        .find(|a| a.address == "classic.internal.example@10.2.0.6:443")
        .unwrap();
    assert_eq!(classic.pqc_status, "classical_secure");
    assert!(classic.tags.contains(&"site:lab".to_string()));
    assert!(!classic.tags.iter().any(|t| t.starts_with("max_servers")));
    assert!(classic.tags.contains(&"cert_key:RSA".to_string()));
    assert!(state
        .store
        .all_findings("default")
        .iter()
        .any(|f| f.title == "Passive TLS: pq.internal.example@10.2.0.5:443"));

    // A second sync with no new log lines adds nothing.
    let (total, _) = qw_gateway::assets::sync_assets(&state, "default").await;
    assert_eq!(total, 0);
    std::mem::forget(tmp);
}
