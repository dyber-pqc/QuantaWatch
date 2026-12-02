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

/// The four ambiguity gaps, end to end: interface context, owner from the
/// `assets:` config, policy judgements as dated annotations (and a facts-only
/// variant), coverage compositions — with the attestation verifying over each.
#[tokio::test]
async fn gateway_cbom_carries_context_judgements_and_coverage_and_stays_attested() {
    let tmp = tempfile::tempdir().unwrap();
    let mut config = GatewayConfig::default();
    config.identity.key_dir = tmp.path().join("keys").to_str().unwrap().to_string();
    config.audit.path = tmp.path().join("audit").to_str().unwrap().to_string();
    config.scanner.store_path = tmp.path().to_str().unwrap().to_string();
    config.policy.default = "allow".to_string();
    config.assets = vec![serde_json::from_value(json!({
        "id": "payments-api", "address": "api.example.com:443", "environment": "production",
        "application": "payments-api", "criticality": "critical", "owner": "payments-team"
    }))
    .unwrap()];
    config.crypto_policy = qw_cbom::CryptoPolicy {
        name: "acme-pqc-2030".into(),
        forbidden: vec!["SHA-1".into()],
        deprecated: vec!["ECDSA".into(), "RSA".into()],
        target: vec!["ML-DSA".into()],
        deadline: chrono::DateTime::parse_from_rfc3339("2030-01-01T00:00:00Z")
            .ok()
            .map(|d| d.with_timezone(&chrono::Utc)),
    };
    std::fs::create_dir_all(tmp.path().join("keys")).unwrap();
    std::fs::create_dir_all(tmp.path().join("audit")).unwrap();
    let state = Box::pin(AppState::new(config)).await.unwrap();
    seed(&state);
    let app = build_admin_router(state);

    let (status, bom) = call(&app, "GET", "/api/cbom", None).await;
    assert_eq!(status, StatusCode::OK);
    verify_attestation(&bom);

    let component = |r: &str| -> Value {
        bom["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["bom-ref"] == r)
            .cloned()
            .unwrap_or_else(|| panic!("{r} missing"))
    };
    let prop = |c: &Value, n: &str| -> Vec<String> {
        c["properties"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["name"] == n)
            .map(|p| p["value"].as_str().unwrap().to_string())
            .collect()
    };
    let cert_ref = format!("crypto/certificate/sha256:{FP}");

    // Owner: a context fact on the component.
    let cert = component(&cert_ref);
    assert_eq!(prop(&cert, "quantawatch:owner"), vec!["payments-team"]);
    assert_eq!(prop(&cert, "quantawatch:criticality"), vec!["critical"]);
    assert!(
        prop(&cert, "quantawatch:lifecycle").is_empty(),
        "no judgement among the facts"
    );

    // Interface: the signature algorithm's use names the certificate.
    let sig = component("crypto/algorithm/sha256withecdsa");
    assert!(sig["evidence"]["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .any(|o| o["location"] == "api.example.com:443"
            && o["additionalContext"]
                .as_str()
                .unwrap()
                .contains(&format!("usedBy={cert_ref}"))));

    // Judgement: a dated annotation by the tenant, naming the tenant policy.
    let anns = bom["annotations"].as_array().expect("judgements");
    let on_cert = anns
        .iter()
        .find(|a| {
            a["subjects"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s.as_str() == Some(cert_ref.as_str()))
        })
        .expect("the certificate is judged");
    assert_eq!(on_cert["annotator"]["organization"]["name"], "default");
    assert!(on_cert["timestamp"].is_string());
    let j: Value = serde_json::from_str(on_cert["text"].as_str().unwrap()).unwrap();
    assert_eq!(j["type"], "quantawatch:lifecycle/v1");
    assert_eq!(j["policy"]["name"], "acme-pqc-2030");
    assert_eq!(j["policyStatus"], "deprecated", "{j}");
    // The migration program schedules the leaf certificate's replacement.
    assert_eq!(j["lifecycle"], "replacement-planned", "{j}");
    assert!(j["migrationWave"].is_string(), "{j}");
    assert!(j["replaceBy"].is_string(), "{j}");
    assert_eq!(j["replaceWith"], "ML-DSA-65", "{j}");

    // Coverage: the TLS scan ran, the built-in PKI is authoritative, key
    // storage was never assessed.
    let comp = |s: &str| -> Value {
        bom["compositions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["bom-ref"] == format!("composition/scope/{s}"))
            .cloned()
            .unwrap()
    };
    assert_eq!(comp("tls")["aggregate"], "complete");
    assert_eq!(comp("pki")["aggregate"], "complete");
    assert_eq!(comp("kms")["aggregate"], "unknown");
    let not_assessed = bom["metadata"]["properties"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "quantawatch:coverage:notAssessedCategories")
        .unwrap()["value"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(not_assessed.contains("key-storage"), "{not_assessed}");

    // Facts only: no judgements, still attested.
    let (_, facts) = call(&app, "GET", "/api/cbom?facts=1", None).await;
    verify_attestation(&facts);
    assert!(facts.get("annotations").is_none());
    assert!(facts.get("compositions").is_some());
}

async fn call_text(
    app: &axum::Router,
    method: &str,
    uri: &str,
    body: &str,
) -> (StatusCode, String) {
    let req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

/// Interface records in the tenant CBOM, the Interfaces view with the
/// profile verdicts, CSV export, and `POST /api/cbom/validate` on the
/// tenant's own and on a third-party CBOM — the attestation still verifying.
#[tokio::test]
async fn gateway_interfaces_view_and_profile_validation() {
    let state = state().await;
    seed(&state);
    state.store.record_canary(
        qw_store::DEFAULT_TENANT,
        &qw_scanner::canary::CanaryReport {
            target: "api.example.com:443".into(),
            host: "api.example.com".into(),
            port: 443,
            tested_at: chrono::Utc::now(),
            verdict: qw_scanner::canary::CanaryVerdict::PathIntolerant,
            safe_to_require_hybrid: false,
            summary: "split ClientHello reset".into(),
            observations: vec![],
            probes: vec![],
        },
    );
    let app = build_admin_router(state);

    // The CBOM carries the interface record and the subject, and still verifies.
    let (_, bom) = call(&app, "GET", "/api/cbom", None).await;
    verify_attestation(&bom);
    let svc = bom["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["bom-ref"] == "interface/tls/api-example-com-443")
        .expect("TLS interface record");
    assert!(svc["properties"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "pkic:profile:interfaceType" && p["value"] == "service"));
    assert_eq!(
        bom["metadata"]["component"]["bom-ref"], "subject",
        "the deployment is the document's subject"
    );
    let (_, facts) = call(&app, "GET", "/api/cbom?facts=1", None).await;
    verify_attestation(&facts);
    assert!(facts.get("annotations").is_none(), "no judgements");

    // The view.
    let (status, view) = call(&app, "GET", "/api/interfaces", None).await;
    assert_eq!(status, StatusCode::OK, "{view}");
    let row = view["interfaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["bomRef"] == "interface/tls/api-example-com-443")
        .unwrap();
    assert_eq!(row["kind"], "tls");
    assert!(row["peerConstraints"]
        .as_str()
        .unwrap()
        .contains("middlebox"));
    assert!(row["whoActs"].is_string(), "a next-step judgement: {row}");
    assert!(row["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["bomRef"] == format!("crypto/certificate/sha256:{FP}")));
    let v = view["validation"].as_array().unwrap();
    assert_eq!(v.len(), 2);
    assert_eq!(v[0]["profile"], "baseline");
    assert_eq!(
        v[1]["verdict"], "does-not-conform",
        "unknown answers fail MUST rules"
    );

    let (status, csv) = call_text(&app, "GET", "/api/interfaces?format=csv", "").await;
    assert_eq!(status, StatusCode::OK);
    assert!(csv.starts_with("interface,kind,type,key_exchange"));
    assert!(csv.contains("api.example.com:443 · TLS"));

    // Validate the tenant's CBOM (empty body) and a third-party CBOM: the WG's
    // own CycloneDX 1.7 Keycloak example conforms to the baseline.
    let (status, r) = call(
        &app,
        "POST",
        "/api/cbom/validate?profile=pqc-migration",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["report"]["verdict"], "does-not-conform");
    let keycloak = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../qw-cbom/tests/fixtures/pkic/cbom-keycloak-product-1.7.cdx.json"
    ))
    .unwrap();
    let (status, text) = call_text(
        &app,
        "POST",
        "/api/cbom/validate?profile=baseline&format=text",
        &keycloak,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("VERDICT : CONFORMS"), "{text}");
    assert!(text.contains("[PASS] interface-disclosure#P1"));
    // Profiles are built-in names only, never resolved as server paths.
    let (status, _) = call(
        &app,
        "POST",
        "/api/cbom/validate?profile=..%2Fsecret.rules.json",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
