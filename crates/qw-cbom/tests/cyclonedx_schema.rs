//! Every CBOM QuantaWatch emits must validate against the *official*
//! CycloneDX 1.6 JSON schema.
//!
//! The schema files are vendored, unmodified, from
//! <https://github.com/CycloneDX/specification> tag `1.6.1` (`schema/`), with
//! that repository's Apache-2.0 `LICENSE`, under
//! `tests/fixtures/cyclonedx-1.6/`. They are pinned by SHA-256 below so an
//! accidental edit (or line-ending conversion) fails loudly instead of
//! silently weakening the check.

use std::path::{Path, PathBuf};

use chrono::Utc;
use qw_cbom::*;
use qw_scanner::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus, ScanResult, ScanStatus,
};
use serde_json::{json, Value};

/// (file, SHA-256) of the vendored CycloneDX 1.6.1 schema set.
const PINNED: &[(&str, &str)] = &[
    (
        "bom-1.6.schema.json",
        "efc54d749e32a6e16abd19394b80b4c67d846e12c782e04505130375f94ea541",
    ),
    (
        "spdx.schema.json",
        "c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6",
    ),
    (
        "jsf-0.82.schema.json",
        "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    ),
    (
        "LICENSE",
        "6c29f22a4a7385285c6f579ec9f33c5e989f00739d6b257243a0b082ec9447ae",
    ),
];

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cyclonedx-1.6")
}

fn load(name: &str) -> Value {
    let text = std::fs::read_to_string(fixtures().join(name)).unwrap();
    serde_json::from_str(&text).unwrap()
}

/// A validator for the official schema, with its two `$ref`'d companion
/// schemas registered under the URIs the main schema resolves them to (no
/// network access).
fn validator() -> jsonschema::Validator {
    let registry = jsonschema::Registry::new()
        .add(
            "http://cyclonedx.org/schema/spdx.schema.json",
            load("spdx.schema.json"),
        )
        .unwrap()
        .add(
            "http://cyclonedx.org/schema/jsf-0.82.schema.json",
            load("jsf-0.82.schema.json"),
        )
        .unwrap()
        .prepare()
        .unwrap();
    let schema = load("bom-1.6.schema.json");
    jsonschema::options()
        .with_draft(jsonschema::Draft::Draft7)
        .should_validate_formats(true)
        .with_registry(&registry)
        .build(&schema)
        .expect("official schema compiles")
}

fn assert_valid(doc: &Value) {
    let v = validator();
    let errors: Vec<String> = v
        .iter_errors(doc)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "CBOM is not valid CycloneDX 1.6:\n{}",
        errors.join("\n")
    );
}

#[test]
fn vendored_schema_files_match_their_pinned_digests() {
    for (file, want) in PINNED {
        let bytes = std::fs::read(fixtures().join(file)).unwrap();
        let got = hex::encode(qw_tpm::sha256(&bytes));
        assert_eq!(
            &got, want,
            "{file} differs from the pinned CycloneDX 1.6.1 file"
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn finding(
    asset_type: CryptoAssetType,
    name: &str,
    algorithm: Option<&str>,
    source_type: &str,
    path: &str,
    line: Option<u32>,
    by: &str,
    pqc: PqcStatus,
    meta: &[(&str, &str)],
) -> Finding {
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category: FindingCategory::ClassicalCrypto,
        severity: FindingSeverity::Medium,
        title: name.into(),
        description: "d".into(),
        asset: CryptoAsset {
            id: uuid::Uuid::new_v4().to_string(),
            asset_type,
            name: name.into(),
            algorithm: algorithm.map(str::to_string),
            key_length: None,
            protocol_version: None,
            location: AssetLocation {
                source_type: source_type.into(),
                path: path.into(),
                line,
            },
            discovered_by: by.into(),
            discovered_at: Utc::now(),
        },
        remediation: None,
        pqc_status: pqc,
        metadata: meta
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

/// A CBOM exercising every asset type, every property block, correlation,
/// services and the dependency graph.
pub fn rich_bom() -> CryptoBom {
    let fp = "3c".repeat(32);
    let spki = "5d".repeat(32);
    let mut tls = finding(
        CryptoAssetType::TlsConnection,
        "TLS connection to api.example.com",
        Some("TLS13_AES_256_GCM_SHA384"),
        "endpoint",
        "api.example.com:443",
        None,
        "tls",
        PqcStatus::Hybrid,
        &[
            ("tls_version", "TLS 1.3"),
            ("cipher_suite", "TLS13_AES_256_GCM_SHA384"),
            ("key_exchange_group", "X25519MLKEM768"),
        ],
    );
    tls.asset.protocol_version = Some("TLS 1.3".into());
    let cert_meta = [
        ("cert_sha256", fp.as_str()),
        ("spki_sha256", spki.as_str()),
        ("subject", "CN=api.example.com, O=Example"),
        ("issuer", "CN=Example Issuing CA"),
        ("serial", "0a:1b:2c"),
        ("not_before", "2026-01-01T00:00:00Z"),
        ("not_after", "2027-01-01T00:00:00Z"),
        ("public_key_algorithm", "RSA"),
        ("public_key_bits", "2048"),
    ];
    let findings = vec![
        tls,
        finding(
            CryptoAssetType::Certificate,
            "Certificate for CN=api.example.com, O=Example",
            Some("RSA-SHA256"),
            "endpoint",
            "api.example.com:443",
            None,
            "tls",
            PqcStatus::ClassicalSecure,
            &cert_meta,
        ),
        // The same certificate, from a Kubernetes TLS secret.
        finding(
            CryptoAssetType::Certificate,
            "Certificate for CN=api.example.com, O=Example",
            Some("RSA-SHA256"),
            "kubernetes",
            "k8s://prod/payments/api-tls",
            None,
            "kubernetes",
            PqcStatus::ClassicalSecure,
            &[
                ("cert_sha256", fp.as_str()),
                ("source", "kubernetes-secret"),
            ],
        ),
        finding(
            CryptoAssetType::CryptoLibrary,
            "ring",
            None,
            "dependency_file",
            "Cargo.toml",
            None,
            "dependency",
            PqcStatus::ClassicalSecure,
            &[],
        ),
        finding(
            CryptoAssetType::CryptoLibrary,
            "ml-kem",
            None,
            "dependency_file",
            "crates/x/Cargo.toml",
            None,
            "dependency",
            PqcStatus::PqcReady,
            &[("version", "0.2.1")],
        ),
        finding(
            CryptoAssetType::HashFunction,
            "Weak algorithm: MD5",
            Some("MD5"),
            "code",
            "src/legacy.py",
            Some(42),
            "code",
            PqcStatus::ClassicalWeak,
            &[],
        ),
        finding(
            CryptoAssetType::SigningKey,
            "Hardcoded private key block",
            None,
            "code",
            "deploy/key.pem",
            Some(1),
            "code",
            PqcStatus::ClassicalWeak,
            &[],
        ),
        finding(
            CryptoAssetType::ProtocolEndpoint,
            "SSH kex on bastion",
            Some("mlkem768x25519-sha256"),
            "ssh_endpoint",
            "bastion.example.com:22",
            None,
            "ssh",
            PqcStatus::Hybrid,
            &[("family", "kex")],
        ),
        finding(
            CryptoAssetType::ProtocolEndpoint,
            "SSH host key on bastion",
            Some("ssh-ed25519"),
            "ssh_endpoint",
            "bastion.example.com:22",
            None,
            "ssh",
            PqcStatus::ClassicalSecure,
            &[("family", "host_key")],
        ),
        finding(
            CryptoAssetType::DataStore,
            "s3://payments-archive",
            Some("AES-256-GCM"),
            "data_store",
            "s3://payments-archive",
            None,
            "data_at_rest",
            PqcStatus::ClassicalSecure,
            &[],
        ),
    ];
    let results = vec![ScanResult {
        scanner_id: "mixed".into(),
        target_id: "t".into(),
        started_at: Utc::now(),
        completed_at: Utc::now(),
        findings,
        status: ScanStatus::Completed,
        error: None,
    }];
    let providers = vec![ProviderCryptoInfo {
        provider_name: "anthropic".into(),
        endpoint: "api.anthropic.com:443".into(),
        tls_version: "TLS 1.3".into(),
        cipher_suite: "TLS13_AES_128_GCM_SHA256".into(),
        pqc_status: PqcStatus::ClassicalSecure,
        last_seen: Utc::now(),
    }];
    let posture = PostureEngine::summarize(&results, &providers);
    let mut b = CbomBuilder::new();
    b.ingest_scan_results(&results);
    b.ingest_provider_info(&providers);
    // A bare key in a cloud KMS that is the certificate's key pair.
    let mut kv = Sighting::new(
        "azure-key-vault",
        "azure",
        "https://vault.example/keys/api",
        "other",
        0.9,
    );
    kv.pqc_status = Some(PqcStatus::ClassicalSecure);
    b.inventory_mut().add_key(
        &KeyFacts {
            name: "api-tls-key".into(),
            material_type: "private-key".into(),
            algorithm: Some("RSA".into()),
            size: Some(2048),
            spki_sha256: Some(spki.clone()),
            id: Some("https://vault.example/keys/api".into()),
            state: Some("active".into()),
            ..Default::default()
        },
        &kv,
    );
    b.build_with_posture("fp-test", posture)
}

#[test]
fn rich_cbom_validates_against_the_official_schema() {
    let bom = rich_bom();
    let doc = bom.to_cyclonedx_value();
    assert_valid(&doc);

    // And the document really exercises the CycloneDX crypto model.
    let types: std::collections::BTreeSet<&str> =
        bom.components.iter().map(|c| c.asset_type()).collect();
    for t in [
        "algorithm",
        "certificate",
        "protocol",
        "related-crypto-material",
        "library",
    ] {
        assert!(types.contains(t), "missing asset type {t}: {types:?}");
    }
    let cert = bom
        .component(&format!("crypto/certificate/sha256:{}", "3c".repeat(32)))
        .unwrap();
    assert_eq!(
        cert.occurrences().len(),
        2,
        "TLS endpoint + Kubernetes secret"
    );
    let key = bom
        .component(&format!("crypto/key/sha256:{}", "5d".repeat(32)))
        .unwrap();
    assert_eq!(
        key.occurrences().len(),
        2,
        "TLS endpoint (via the cert) + Key Vault"
    );
    let ssh = bom.components.iter().find(|c| c.name == "SSH 2.0").unwrap();
    let pp = ssh
        .crypto_properties
        .as_ref()
        .unwrap()
        .protocol_properties
        .as_ref()
        .unwrap();
    assert_eq!(
        pp.crypto_ref_array.len(),
        2,
        "kex + host key in one SSH asset"
    );
    assert!(!bom.dependencies.is_empty());
}

#[test]
fn deterministic_cbom_validates() {
    let mut bom = rich_bom();
    make_deterministic(&mut bom);
    assert_valid(&bom.to_cyclonedx_value());
}

#[test]
fn empty_cbom_validates() {
    assert_valid(&CbomBuilder::new().build("x").to_cyclonedx_value());
}

#[test]
fn published_self_cbom_validates() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/quantawatch.cbom.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_valid(&doc);
}

#[test]
fn the_validator_actually_rejects_invalid_documents() {
    let mut doc = rich_bom().to_cyclonedx_value();
    doc["components"][0]["cryptoProperties"]["assetType"] = json!("not-an-asset-type");
    assert!(!validator().is_valid(&doc));

    let mut doc = rich_bom().to_cyclonedx_value();
    doc["x-not-allowed"] = json!(1);
    assert!(!validator().is_valid(&doc));
}

#[test]
fn attested_envelope_strips_to_a_valid_document() {
    let mut bom = rich_bom();
    let digest_before =
        qw_crypto::sha3_256_hex(&serde_json::to_vec(&bom.to_cyclonedx_value()).unwrap());
    bom.attestation = Some(Attestation {
        attestation_type: "software-ml-dsa-65".into(),
        algorithm: "ML-DSA-65".into(),
        signer_fingerprint: "f".into(),
        bom_digest: digest_before.clone(),
        nonce: "n".into(),
        measurements: vec![],
        signature: "00".into(),
        public_key: "00".into(),
        signed_at: Utc::now(),
        note: String::new(),
        cert_chain: vec![],
        tpm_quote: None,
        tee_evidence: None,
    });
    // What `qw verify-attestation` does: parse, drop the envelope member, hash.
    let mut v = serde_json::to_value(&bom).unwrap();
    v.as_object_mut()
        .unwrap()
        .remove("x-quantawatch-attestation");
    assert_eq!(
        qw_crypto::sha3_256_hex(&serde_json::to_vec(&v).unwrap()),
        digest_before,
        "the attested digest covers exactly the strict CycloneDX document"
    );
    assert_valid(&v);
}

#[test]
fn imported_and_merged_cboms_validate() {
    // An external CBOM using CycloneDX 1.5 spellings (single-string
    // certificationLevel, legacy tools array) and a stray non-1.6 enum value:
    // the import must normalize all of it into valid 1.6.
    let fp = "3c".repeat(32);
    let external = json!({
      "bomFormat": "CycloneDX",
      "specVersion": "1.5",
      "version": 1,
      "metadata": { "tools": [ { "vendor": "IBM", "name": "sonar-cryptography", "version": "1.3" } ] },
      "components": [
        { "type": "cryptographic-asset", "bom-ref": "a1", "name": "RSA-2048",
          "evidence": { "occurrences": [ { "location": "src/Rsa.java", "line": 12 } ] },
          "cryptoProperties": { "assetType": "algorithm",
            "algorithmProperties": { "primitive": "pke", "certificationLevel": "fips140-2-l1",
              "executionEnvironment": "not-a-real-env", "parameterSetIdentifier": "2048" } } },
        { "type": "cryptographic-asset", "bom-ref": "c1", "name": "leaf",
          "hashes": [ { "alg": "SHA-256", "content": fp } ],
          "cryptoProperties": { "assetType": "certificate",
            "certificateProperties": { "subjectName": "CN=api.example.com",
              "notValidAfter": "2027-01-01T00:00:00Z", "signatureAlgorithmRef": "a1" } } },
        { "type": "cryptographic-asset", "bom-ref": "p1", "name": "TLS",
          "cryptoProperties": { "assetType": "protocol",
            "protocolProperties": { "type": "tls", "version": "1.2",
              "cipherSuites": [ { "name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" } ] } } },
        { "type": "library", "name": "openssl", "version": "3.0.13", "purl": "pkg:generic/openssl@3.0.13" }
      ]
    });
    let imported = import_document(&external, "sonar").unwrap();
    assert_eq!(imported.report.crypto_assets, 3);
    assert_eq!(imported.report.libraries, 1);
    assert_valid(&imported.bom.to_cyclonedx_value());

    // Merging it with QuantaWatch's own inventory correlates the certificate
    // QuantaWatch saw on the wire with the one the importer declared.
    let merged = merge_cboms(&[rich_bom(), imported.bom], "gw");
    assert_valid(&merged.to_cyclonedx_value());
    let cert = merged
        .component(&format!("crypto/certificate/sha256:{fp}"))
        .unwrap();
    assert!(cert.sources().contains(&"import:sonar"));
    assert!(cert.sources().contains(&"tls-endpoint"));

    let spdx = json!({
      "spdxVersion": "SPDX-2.3", "name": "svc",
      "packages": [ { "SPDXID": "SPDXRef-1", "name": "ring", "versionInfo": "0.17.8" } ]
    });
    assert_valid(
        &import_document(&spdx, "spdx")
            .unwrap()
            .bom
            .to_cyclonedx_value(),
    );
}
