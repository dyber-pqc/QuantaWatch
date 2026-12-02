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
    let (b, posture) = rich_builder();
    b.build_with_posture("fp-test", posture)
}

/// The builder behind [`rich_bom`], before it is built.
fn rich_builder() -> (CbomBuilder, PostureSummary) {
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
    // A second interface negotiating classical X25519.
    let mut legacy = finding(
        CryptoAssetType::TlsConnection,
        "TLS connection to legacy.example.com",
        Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        "endpoint",
        "legacy.example.com:443",
        None,
        "tls",
        PqcStatus::ClassicalSecure,
        &[
            ("tls_version", "TLS 1.2"),
            ("cipher_suite", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
            ("key_exchange_group", "X25519"),
        ],
    );
    legacy.asset.protocol_version = Some("TLS 1.2".into());
    // A crypto library found inside a container image.
    let image_lib = finding(
        CryptoAssetType::CryptoLibrary,
        "PQC hybrid key exchange by default: OpenSSL 3.5.0",
        Some("X25519MLKEM768"),
        "container_image",
        "registry.example/app:1.0!/usr/lib/libssl.so.3",
        None,
        "image",
        PqcStatus::Hybrid,
        &[("component", "openssl"), ("version", "3.5.0")],
    );
    let findings = vec![
        tls,
        legacy,
        image_lib,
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
        scanner_id: "tls".into(),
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
        key_exchange_group: None,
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
            state: Some("Enabled".into()),
            ..Default::default()
        },
        &kv,
    );
    // Context facts: who owns what.
    b.set_declared_assets(vec![migration_program::DeclaredAsset {
        id: "payments-api".into(),
        address: "api.example.com:443".into(),
        environment: "production".into(),
        application: Some("payments-api".into()),
        criticality: Some("critical".into()),
        owner: Some("payments-team".into()),
        ..Default::default()
    }]);
    // Judgements: the default policy, plus one scheduled replacement.
    b.set_crypto_policy(default_policy());
    b.set_planned_replacements(vec![PlannedReplacement {
        location: "api.example.com:443".into(),
        current_algorithm: "RSA-SHA256".into(),
        target_algorithm: "ML-DSA-65".into(),
        wave: Some("w5-leaf-certs".into()),
        replace_by: chrono::NaiveDate::from_ymd_opt(2030, 12, 31),
    }]);
    // Coverage beyond the scan results: a key-vault listing and the image scan.
    b.coverage_mut().assess("kms", Aggregate::Complete);
    b.coverage_mut().record_run("images", false);
    (b, posture)
}

#[test]
fn interface_records_validate_against_the_official_schema() {
    use qw_cbom::interfaces::*;
    let (mut b, posture) = rich_builder();
    b.set_interface_context(InterfaceContext {
        subject: Some(SubjectInfo {
            name: "example deployment".into(),
            identifier: "tag:example.org,2026:deployment/example".into(),
            description: Some("rich test estate".into()),
        }),
        hardware: vec![HardwareDevice {
            id: "hsm 1".into(),
            name: "payments HSM".into(),
            class: "hsm".into(),
            address: Some("10.0.0.5:1792".into()),
            verdict: "software-upgradable".into(),
            summary: "firmware 7.9 adds ML-KEM".into(),
            algorithms: vec!["RSA-2048".into()],
            ..Default::default()
        }],
        management: vec![ManagementSurface {
            id: "vault-pki".into(),
            name: "Vault PKI mount pki_int".into(),
            address: "https://vault.internal:8200/v1/pki_int".into(),
            protocol: "Vault PKI API".into(),
            key_types_supported: vec!["rsa".into(), "ec".into()],
            key_types: vec!["RSA-2048".into()],
            key_operations: vec!["generate".into(), "request-certificate".into()],
            source: "vault_pki".into(),
        }],
        ..Default::default()
    });
    let mut bom = b.build_with_posture("fp-test", posture);
    let doc = bom.to_cyclonedx_value();
    assert_valid(&doc);
    let kinds: std::collections::BTreeSet<String> =
        rows(&doc).into_iter().map(|r| r.kind).collect();
    for k in ["tls", "ssh", "storage", "kms", "pkcs11", "pki-management"] {
        assert!(kinds.contains(k), "no {k} interface: {kinds:?}");
    }
    // Interfaces carry their owner like every other asset.
    let tls = rows(&doc)
        .into_iter()
        .find(|r| r.bom_ref == "interface/tls/api-example-com-443")
        .unwrap();
    assert_eq!(tls.owner, vec!["payments-team".to_string()]);
    assert_eq!(tls.endpoints, vec!["//api.example.com:443".to_string()]);
    assert!(doc["metadata"]["component"]["properties"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "pkic:profile:subjectType"));
    make_deterministic(&mut bom);
    assert_valid(&bom.to_cyclonedx_value());
}

#[test]
fn rich_cbom_answers_interface_lifecycle_owner_and_coverage_questions() {
    let bom = rich_bom();
    let doc = bom.to_cyclonedx_value();

    // 1. Which interfaces use X25519? Every occurrence names its interface.
    let x = bom.component("crypto/algorithm/x25519").expect("X25519");
    let uses: Vec<&str> = x
        .occurrences()
        .iter()
        .filter_map(|o| o.additional_context.as_deref())
        .filter_map(|c| c.split("usedBy=").nth(1))
        .collect();
    assert!(!uses.is_empty());
    assert!(uses.iter().all(|u| u.starts_with("crypto/protocol/")));
    assert!(x
        .occurrences()
        .iter()
        .any(|o| o.location == "legacy.example.com:443"));
    // ...and algorithms only implied by a library say so, at lower confidence.
    let inferred = bom.component("crypto/algorithm/chacha20-poly1305").unwrap();
    assert!(inferred
        .properties
        .iter()
        .any(|p| p.name == PROP_PROVENANCE && p.value == "inferred-from-library:pkg:cargo/ring"));
    assert!(inferred.occurrences().is_empty());
    assert!(
        inferred.evidence.as_ref().unwrap().identity[0]
            .confidence
            .unwrap()
            < 0.4
    );

    // 3. Provider: the image's OpenSSL is a library that provides algorithms.
    let openssl = bom.component("pkg:generic/openssl").expect("image library");
    assert_eq!(openssl.component_type, "library");
    assert_eq!(openssl.version.as_deref(), Some("3.5.0"));
    let mlkem = bom.component("crypto/algorithm/x25519mlkem768").unwrap();
    assert!(mlkem
        .properties
        .iter()
        .any(|p| p.name == PROP_PROVIDED_BY && p.value == "pkg:generic/openssl"));
    // Owner: declared assets resolve; everything else says unassigned.
    let cert = bom
        .component(&format!("crypto/certificate/sha256:{}", "3c".repeat(32)))
        .unwrap();
    let owner = |c: &CryptoComponent| semantics::prop(&c.properties, PROP_OWNER).map(String::from);
    assert_eq!(owner(cert).as_deref(), Some("payments-team"));
    assert_eq!(owner(openssl).as_deref(), Some("unassigned"));
    assert!(bom
        .services
        .iter()
        .all(|s| s.properties.iter().any(|p| p.name == PROP_OWNER)));

    // 2. Lifecycle: judgements are annotations, not component properties.
    assert!(bom
        .components
        .iter()
        .all(|c| c.properties.iter().all(|p| !p.name.contains("lifecycle"))));
    let judged = semantics::judgements_by_subject(&bom);
    let of = |r: &str| {
        judged
            .iter()
            .find(|((_, s), _)| s == r)
            .map(|(_, j)| j.clone())
            .unwrap()
    };
    let cj = of(&cert.bom_ref);
    assert_eq!(cj.lifecycle, "replacement-planned");
    assert_eq!(cj.replace_with.as_deref(), Some("ML-DSA-65"));
    assert_eq!(cj.replace_by.as_deref(), Some("2030-12-31"));
    assert_eq!(cj.migration_wave.as_deref(), Some("w5-leaf-certs"));
    assert_eq!(of("crypto/algorithm/md5").lifecycle, "forbidden");
    assert_eq!(of("crypto/algorithm/ml-kem-768").lifecycle, "active");
    // Key state is a fact, in the CycloneDX field, normalized to its enum.
    let key = bom
        .component(&format!("crypto/key/sha256:{}", "5d".repeat(32)))
        .unwrap();
    let rcm = key
        .crypto_properties
        .as_ref()
        .unwrap()
        .related_crypto_material_properties
        .as_ref()
        .unwrap();
    assert_eq!(rcm.state.as_deref(), Some("active"));
    assert!(doc["annotations"].as_array().unwrap().iter().all(|a| {
        a["timestamp"].is_string()
            && a["annotator"]["service"]["name"] == "QuantaWatch policy evaluation"
    }));

    // 4. Coverage: one composition per scope.
    let comp = |s: &str| {
        bom.compositions
            .iter()
            .find(|c| c.bom_ref.as_deref() == Some(&format!("composition/scope/{s}")))
            .unwrap()
            .clone()
    };
    assert_eq!(comp("tls").aggregate, "complete");
    assert!(comp("tls")
        .assemblies
        .iter()
        .any(|r| r.starts_with("crypto/protocol/tls-1.2/")));
    assert_eq!(comp("kms").aggregate, "complete");
    assert_eq!(comp("images").aggregate, "incomplete");
    assert_eq!(comp("keystores").aggregate, "unknown");
    assert!(comp("keystores").assemblies.is_empty());
    let meta = |n: &str| {
        bom.metadata
            .properties
            .iter()
            .find(|p| p.name == n)
            .map(|p| p.value.clone())
            .unwrap()
    };
    assert!(meta("quantawatch:coverage:notAssessedScopes").contains("keystores"));
    assert!(!meta("quantawatch:coverage:notAssessedCategories").contains("key-storage"));
    assert_valid(&doc);

    // Facts only: no judgements, still valid.
    let facts = bom.clone().into_facts_only();
    assert!(facts.annotations.is_empty());
    assert_valid(&facts.to_cyclonedx_value());
}

#[test]
fn merged_coverage_and_judgements_validate() {
    // A deps-only inventory merged with a full one: the scopes only one of
    // them assessed become incomplete.
    let mut deps = CbomBuilder::new();
    deps.coverage_mut().record_run("dependencies", true);
    let deps = deps.build("cli");
    let merged = merge_cboms(&[rich_bom(), deps], "gw");
    let agg = |s: &str| {
        merged
            .compositions
            .iter()
            .find(|c| c.bom_ref.as_deref() == Some(&format!("composition/scope/{s}")))
            .map(|c| c.aggregate.clone())
            .unwrap()
    };
    assert_eq!(agg("tls"), "incomplete");
    assert_eq!(agg("keystores"), "unknown");
    assert!(!merged.annotations.is_empty(), "judgements carried as made");
    assert_valid(&merged.to_cyclonedx_value());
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

/// AI-BOM: model artifacts become `machine-learning-model` components with a
/// SHA-256 hash and a model card, depend on their signature algorithm, merge
/// across findings, and AI endpoints become services - all schema-valid.
#[test]
fn ai_bom_validates_and_links_model_signatures() {
    let sha = "ab".repeat(32);
    let model_meta = [
        ("model_name", "acme/sentiment-small"),
        ("model_format", "safetensors"),
        ("model_sha256", sha.as_str()),
        ("model_architecture", "BertForSequenceClassification"),
        ("model_parameters", "66955010"),
        ("model_license", "apache-2.0"),
        ("signature", "sigstore"),
        ("signature_identity", "release@acme.example"),
        ("signature_digest_match", "true"),
    ];
    let signed = finding(
        CryptoAssetType::MlModel,
        "acme/sentiment-small",
        Some("ECDSA-P256"),
        "model_file",
        "/models/sentiment/model.safetensors",
        None,
        "ai_model",
        PqcStatus::ClassicalSecure,
        &model_meta,
    );
    let pickle_meta = [
        ("model_name", "legacy-classifier"),
        ("model_format", "pytorch-zip"),
        ("executes_code_on_load", "true"),
        ("pickle_dangerous", "os.system"),
        ("signature", "none"),
    ];
    let mut pickle = finding(
        CryptoAssetType::MlModel,
        "legacy-classifier",
        None,
        "model_file",
        "/models/legacy/model.pt",
        None,
        "ai_model",
        PqcStatus::Unknown,
        &pickle_meta,
    );
    pickle.category = FindingCategory::UnsafeDeserialization;
    let mut unsigned = pickle.clone();
    unsigned.category = FindingCategory::UnsignedArtifact;
    let svc = finding(
        CryptoAssetType::AiService,
        "Ollama inference server",
        None,
        "ai_endpoint",
        "http://10.0.0.5:11434",
        None,
        "ai_endpoint",
        PqcStatus::ClassicalWeak,
        &[
            ("ai_service", "ollama"),
            ("transport", "http"),
            ("authenticated", "false"),
            ("models_exposed", "2"),
        ],
    );
    let results = vec![ScanResult {
        scanner_id: "ai_model".into(),
        target_id: "t".into(),
        started_at: Utc::now(),
        completed_at: Utc::now(),
        findings: vec![signed, pickle, unsigned, svc],
        status: ScanStatus::Completed,
        error: None,
    }];
    let mut b = CbomBuilder::new();
    b.ingest_scan_results(&results);
    let bom = b.build("t");
    let doc = bom.to_cyclonedx_value();
    assert_valid(&doc);

    let models: Vec<&Value> = doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["type"] == "machine-learning-model")
        .collect();
    assert_eq!(models.len(), 2, "pickle findings merge into one model");
    let m = models
        .iter()
        .find(|c| c["name"] == "acme/sentiment-small")
        .unwrap();
    assert_eq!(m["bom-ref"], format!("model/sha256:{sha}"));
    assert_eq!(m["hashes"][0]["alg"], "SHA-256");
    assert_eq!(
        m["modelCard"]["modelParameters"]["modelArchitecture"],
        "BertForSequenceClassification"
    );
    let dep = doc["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ref"] == m["bom-ref"])
        .expect("model depends on its signature algorithm");
    assert!(dep["dependsOn"][0]
        .as_str()
        .unwrap()
        .starts_with("crypto/algorithm/"));
    let svc = doc["services"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["bom-ref"] == "service/ai/http-10-0-0-5-11434")
        .expect("AI service");
    assert_eq!(svc["authenticated"], false);
}
