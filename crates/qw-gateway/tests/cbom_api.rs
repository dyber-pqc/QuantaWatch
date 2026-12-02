//! The gateway CBOM end to end: stored scan findings and connector assets
//! correlated into one inventory, the ML-DSA attestation still verifying over
//! the new document, and the import / diff APIs.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

use qw_gateway::config::GatewayConfig;
use qw_gateway::router::build_admin_router;
use qw_gateway::state::AppState;
use qw_scanner::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus, ScanResult, ScanStatus, ScanTarget,
};
use serde_json::{json, Value};

async fn state() -> AppState {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = GatewayConfig::default();
    config.identity.key_dir = tmp.path().join("keys").to_str().unwrap().to_string();
    config.audit.path = tmp.path().join("audit").to_str().unwrap().to_string();
    config.scanner.store_path = tmp.path().to_str().unwrap().to_string();
    config.policy.default = "allow".to_string();
    std::fs::create_dir_all(tmp.path().join("keys")).unwrap();
    std::fs::create_dir_all(tmp.path().join("audit")).unwrap();
    let state = Box::pin(AppState::new(config)).await.unwrap();
    std::mem::forget(tmp);
    state
}

async fn call(
    app: &axum::Router,
    method: &str,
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
    (status, serde_json::from_slice(&bytes).unwrap_or_default())
}

const FP: &str = "4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e";

fn seed(state: &AppState) {
    let cert = Finding {
        id: "f1".into(),
        category: FindingCategory::ClassicalCrypto,
        severity: FindingSeverity::Info,
        title: "Certificate #1 for api.example.com".into(),
        description: "d".into(),
        asset: CryptoAsset {
            id: "a1".into(),
            asset_type: CryptoAssetType::Certificate,
            name: "Certificate for CN=api.example.com".into(),
            algorithm: Some("ECDSA-SHA256".into()),
            key_length: None,
            protocol_version: None,
            location: AssetLocation {
                source_type: "endpoint".into(),
                path: "api.example.com:443".into(),
                line: None,
            },
            discovered_by: "tls".into(),
            discovered_at: chrono::Utc::now(),
        },
        remediation: None,
        pqc_status: PqcStatus::ClassicalSecure,
        metadata: [
            ("cert_sha256".to_string(), FP.to_string()),
            ("subject".to_string(), "CN=api.example.com".to_string()),
        ]
        .into_iter()
        .collect(),
    };
    let result = ScanResult {
        scanner_id: "tls".into(),
        target_id: "t".into(),
        started_at: chrono::Utc::now(),
        completed_at: chrono::Utc::now(),
        findings: vec![cert],
        status: ScanStatus::Completed,
        error: None,
    };
    state.store.record_scan(
        qw_store::DEFAULT_TENANT,
        &result,
        &ScanTarget::tls("api.example.com"),
    );
    // The same certificate, discovered by the Kubernetes connector.
    state.store.upsert_asset(
        qw_store::DEFAULT_TENANT,
        &qw_store::AssetRow {
            id: "k8s-tls-default-api".into(),
            kind: "certificate".into(),
            address: "CN=api.example.com".into(),
            environment: "prod".into(),
            tags: vec![
                "secret:default/api".into(),
                "algo:ECDSA-SHA256".into(),
                format!("cert_sha256:{FP}"),
            ],
            pqc_status: "classical_secure".into(),
            tls_version: None,
            last_scanned: None,
            source: "kubernetes".into(),
        },
    );
}

/// What `qw verify-attestation` checks: digest over the document minus the
/// envelope member, and the ML-DSA-65 signature over digest|nonce|measurements.
fn verify_attestation(doc: &Value) {
    let mut doc = doc.clone();
    let att = doc
        .as_object_mut()
        .unwrap()
        .remove("x-quantawatch-attestation")
        .expect("attested");
    let digest = qw_crypto::sha3_256_hex(&serde_json::to_vec(&doc).unwrap());
    assert_eq!(
        att["bomDigest"].as_str().unwrap(),
        digest,
        "digest covers the CBOM"
    );
    let measure = att["measurements"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| {
            format!(
                "{}={}",
                m["name"].as_str().unwrap(),
                m["value"].as_str().unwrap()
            )
        })
        .collect::<Vec<_>>()
        .join(";");
    let payload = format!("{digest}|{}|{measure}", att["nonce"].as_str().unwrap());
    let pk = hex::decode(att["publicKey"].as_str().unwrap()).unwrap();
    let sig = hex::decode(att["signature"].as_str().unwrap()).unwrap();
    assert!(qw_crypto::verify(&pk, payload.as_bytes(), &sig).unwrap());
}

#[tokio::test]
async fn gateway_cbom_correlates_stored_findings_and_assets_and_stays_attested() {
    let state = state().await;
    seed(&state);
    let app = build_admin_router(state);

    let (status, bom) = call(&app, "GET", "/api/cbom", None).await;
    assert_eq!(status, StatusCode::OK);
    verify_attestation(&bom);
    let cert = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["bom-ref"] == format!("crypto/certificate/sha256:{FP}"))
        .expect("the stored TLS finding is in the gateway CBOM");
    let occ = cert["evidence"]["occurrences"].as_array().unwrap();
    assert_eq!(
        occ.len(),
        2,
        "TLS endpoint + Kubernetes secret, one component: {cert}"
    );

    // Strict CycloneDX form: no envelope member.
    let (_, strict) = call(&app, "GET", "/api/cbom?format=cyclonedx", None).await;
    assert!(strict.get("x-quantawatch-attestation").is_none());
    assert_eq!(strict["specVersion"], "1.6");

    // Import a third-party CBOM; it merges into the tenant's CBOM.
    let external = json!({
      "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
      "metadata": { "tools": { "components": [ { "type": "application", "name": "CBOMkit" } ] } },
      "components": [ { "type": "cryptographic-asset", "bom-ref": "x", "name": "SHA-1",
        "evidence": { "occurrences": [ { "location": "src/Legacy.java", "line": 3 } ] },
        "cryptoProperties": { "assetType": "algorithm",
          "algorithmProperties": { "primitive": "hash" } } } ]
    });
    let (status, res) = call(
        &app,
        "POST",
        "/api/cbom/import?label=cbomkit",
        Some(external),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{res}");
    assert_eq!(res["report"]["kind"], "cyclonedx-cbom");
    let id = res["id"].as_str().unwrap().to_string();

    let (_, list) = call(&app, "GET", "/api/cbom/imports", None).await;
    assert_eq!(list["total"], 1);

    let (_, after) = call(&app, "GET", "/api/cbom", None).await;
    verify_attestation(&after);
    let sha1 = after["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["bom-ref"] == "crypto/algorithm/sha-1")
        .expect("imported asset merged");
    assert!(sha1["properties"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "quantawatch:source" && p["value"] == "import:cbomkit"));

    // Diff the pre-import CBOM against the current one.
    let (status, d) = call(&app, "POST", "/api/cbom/diff", Some(json!({ "base": bom }))).await;
    assert_eq!(status, StatusCode::OK, "{d}");
    let added: Vec<&str> = d["diff"]["added"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["bomRef"].as_str().unwrap())
        .collect();
    assert_eq!(added, vec!["crypto/algorithm/sha-1"]);
    assert_eq!(d["diff"]["regressions"], 1, "SHA-1 is weak");

    let (status, _) = call(&app, "DELETE", &format!("/api/cbom/imports/{id}"), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, list) = call(&app, "GET", "/api/cbom/imports", None).await;
    assert_eq!(list["total"], 0);

    // Garbage is rejected.
    let (status, _) = call(
        &app,
        "POST",
        "/api/cbom/import",
        Some(json!({"nope": true})),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}
