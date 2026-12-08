//! Interface records and the profile validator, end to end:
//!
//! * an example deployment CBOM QuantaWatch builds conforms to the
//!   Interface Disclosure Baseline and to the PQC migration profile;
//! * the WG's property: deleting any single required fact from it fails
//!   exactly one named rule;
//! * answers QuantaWatch cannot determine are explicit `unknown` markers;
//! * judgements (next step, who acts) are dated annotations, absent from a
//!   facts-only document; output stays byte-stable; diff and merge carry
//!   the records.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{TimeZone, Utc};
use qw_cbom::interfaces::{
    rows, AssuranceQuery, AssuranceSource, HardwareDevice, InterfaceContext, ModuleValidation,
    SnapshotAssurance, SubjectInfo,
};
use qw_cbom::profile::{self, Report};
use qw_cbom::*;
use qw_scanner::canary::{CanaryReport, CanaryVerdict};
use qw_scanner::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus, ScanResult, ScanStatus,
};
use serde_json::Value;

#[allow(clippy::too_many_arguments)]
fn finding(
    asset_type: CryptoAssetType,
    name: &str,
    algorithm: Option<&str>,
    source_type: &str,
    path: &str,
    by: &str,
    pqc: PqcStatus,
    meta: &[(&str, &str)],
) -> Finding {
    Finding {
        id: format!("f-{name}"),
        category: FindingCategory::ClassicalCrypto,
        severity: FindingSeverity::Medium,
        title: name.into(),
        description: "d".into(),
        asset: CryptoAsset {
            id: format!("a-{name}"),
            asset_type,
            name: name.into(),
            algorithm: algorithm.map(str::to_string),
            key_length: None,
            protocol_version: None,
            location: AssetLocation {
                source_type: source_type.into(),
                path: path.into(),
                line: None,
            },
            discovered_by: by.into(),
            discovered_at: Utc.with_ymd_and_hms(2026, 11, 30, 0, 0, 0).unwrap(),
        },
        remediation: None,
        pqc_status: pqc,
        metadata: meta
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

/// A stand-in for the gateway's assurance service (Q5). The certificate
/// number is illustrative.
struct ExampleAssurance;

impl AssuranceSource for ExampleAssurance {
    fn module_validation(&self, q: &AssuranceQuery) -> Option<ModuleValidation> {
        (q.name == "openssl").then(|| ModuleValidation {
            scheme: Some("fips-140-3".into()),
            reference: Some(
                "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/0000"
                    .into(),
            ),
            validated_mode: Some("in-validated-mode".into()),
            ..Default::default()
        })
    }
}

fn scan(findings: Vec<Finding>) -> Vec<ScanResult> {
    let t = Utc.with_ymd_and_hms(2026, 11, 30, 0, 0, 0).unwrap();
    vec![ScanResult {
        scanner_id: "tls".into(),
        target_id: "t".into(),
        started_at: t,
        completed_at: t,
        findings,
        status: ScanStatus::Completed,
        error: None,
    }]
}

fn tls_findings(host: &str, group: &str, pqc: PqcStatus, fp: &str) -> Vec<Finding> {
    let mut tls = finding(
        CryptoAssetType::TlsConnection,
        &format!("TLS connection to {host}"),
        Some("TLS13_AES_256_GCM_SHA384"),
        "endpoint",
        host,
        "tls",
        pqc,
        &[
            ("tls_version", "TLS 1.3"),
            ("cipher_suite", "TLS13_AES_256_GCM_SHA384"),
            ("key_exchange_group", group),
        ],
    );
    tls.asset.protocol_version = Some("TLS 1.3".into());
    let cert = finding(
        CryptoAssetType::Certificate,
        &format!("Certificate for CN={host}"),
        Some("RSA-SHA256"),
        "endpoint",
        host,
        "tls",
        PqcStatus::ClassicalSecure,
        &[
            ("cert_sha256", fp),
            ("subject", "CN=api.example.com"),
            ("issuer", "CN=Example CA"),
            ("not_after", "2027-01-01T00:00:00Z"),
            ("public_key_algorithm", "RSA"),
            ("public_key_bits", "2048"),
        ],
    );
    vec![tls, cert]
}

fn canary(host: &str, verdict: CanaryVerdict, summary: &str) -> CanaryReport {
    CanaryReport {
        target: format!("{host}:443"),
        host: host.into(),
        port: 443,
        tested_at: Utc.with_ymd_and_hms(2026, 11, 29, 12, 0, 0).unwrap(),
        verdict,
        safe_to_require_hybrid: verdict == CanaryVerdict::ReadyForHybridRequired,
        summary: summary.into(),
        observations: vec![],
        probes: vec![],
    }
}

fn subject() -> SubjectInfo {
    SubjectInfo {
        name: "payments production".into(),
        identifier: "tag:example.org,2026:deployment/payments-prod".into(),
        description: None,
    }
}

/// The example: one TLS interface QuantaWatch knows everything about —
/// hybrid key exchange observed, the interop canary run, the implementing
/// library declared, its module validation looked up.
fn example_bom() -> CryptoBom {
    let mut b = CbomBuilder::new();
    b.set_crypto_policy(default_policy());
    b.ingest_scan_results(&scan(tls_findings(
        "api.example.com:443",
        "X25519MLKEM768",
        PqcStatus::Hybrid,
        &"3c".repeat(32),
    )));
    let lib = b.inventory_mut().add_library(
        &LibraryFacts {
            name: "openssl".into(),
            version: Some("3.5.1".into()),
            ecosystem: None,
            purl: Some("pkg:generic/openssl@3.5.1".into()),
        },
        &Sighting::new(
            "container-image",
            "image",
            "registry.example/payments-api:1.4",
            "binary-analysis",
            0.9,
        ),
    );
    b.set_interface_context(InterfaceContext {
        subject: Some(subject()),
        canaries: vec![canary(
            "api.example.com",
            CanaryVerdict::ReadyForHybridRequired,
            "hybrid negotiated over a split ClientHello",
        )],
        assurance: Some(Arc::new(ExampleAssurance)),
        implementations: BTreeMap::from([("api.example.com:443".to_string(), lib)]),
        today: chrono::NaiveDate::from_ymd_opt(2026, 12, 1),
        ..Default::default()
    });
    let mut bom = b.build("fp-test");
    make_deterministic(&mut bom);
    bom
}

/// A realistic estate: what QuantaWatch can and cannot tell.
fn estate_bom(facts_only: bool) -> CryptoBom {
    let mut b = CbomBuilder::new();
    if !facts_only {
        b.set_crypto_policy(default_policy());
    }
    let mut f = tls_findings(
        "legacy.example.com:443",
        "X25519",
        PqcStatus::ClassicalSecure,
        &"4d".repeat(32),
    );
    f.push(finding(
        CryptoAssetType::DataStore,
        "s3://payments-archive",
        Some("AES-256-GCM"),
        "data_store",
        "s3://payments-archive",
        "data_at_rest",
        PqcStatus::ClassicalSecure,
        &[],
    ));
    b.ingest_scan_results(&scan(f));
    b.set_interface_context(InterfaceContext {
        subject: Some(subject()),
        canaries: vec![canary(
            "legacy.example.com",
            CanaryVerdict::ServerNotHybrid,
            "the server picks X25519 when offered X25519MLKEM768",
        )],
        hardware: vec![HardwareDevice {
            id: "hsm-1".into(),
            name: "payments-hsm".into(),
            class: "hsm".into(),
            address: Some("10.0.0.5:1792".into()),
            verdict: "replace".into(),
            summary: "firmware cannot add ML-KEM / ML-DSA".into(),
            algorithms: vec!["RSA-2048".into(), "ECDSA-P256".into()],
            replace_before: chrono::NaiveDate::from_ymd_opt(2029, 12, 31),
            ..Default::default()
        }],
        today: chrono::NaiveDate::from_ymd_opt(2026, 12, 1),
        ..Default::default()
    });
    let mut bom = b.build("fp-test");
    make_deterministic(&mut bom);
    bom
}

fn validate(doc: &Value, name: &str) -> Report {
    profile::validate(doc, &profile::load_builtin(name).unwrap())
}

#[test]
fn the_example_conforms_to_the_baseline_and_the_pqc_migration_profile() {
    let doc = example_bom().to_cyclonedx_value();
    for name in ["baseline", "pqc-migration"] {
        let r = validate(&doc, name);
        assert!(
            r.conforms,
            "{name}: {}\n{:?}",
            r.render_text("example"),
            r.failed_must()
        );
    }
    let ifaces = profile::extract_interfaces(&doc);
    assert_eq!(ifaces.len(), 1);
    let i = &ifaces[0];
    assert_eq!(i.id, "interface/tls/api-example-com-443");
    // Facts read the way the WG reference validator reads them.
    assert_eq!(i.text("keyExchange").as_deref(), Some("X25519MLKEM768"));
    assert_eq!(i.text("encryption").as_deref(), Some("AES-256-GCM"));
    assert_eq!(
        i.text("implementationPurl").as_deref(),
        Some("pkg:generic/openssl@3.5.1")
    );
    assert_eq!(
        i.text("enablementMethod").as_deref(),
        Some("already-enabled")
    );
    assert_eq!(i.text("coexistence").as_deref(), Some("simultaneous"));
    assert_eq!(
        i.group_value(
            "capabilityByPurpose",
            "key-establishment",
            "capabilityStatus"
        ),
        Ok(Some("available"))
    );
}

/// Every fact the example states for a profile rule.
#[derive(Debug, Clone)]
enum Fact {
    /// A `pkic:profile:` property of an element (by bom-ref, "" = subject).
    Property(String, String, String),
    /// A dependency edge (from, to).
    DependsOn(String, String),
    Provides(String, String),
    Lifecycles,
}

fn facts(doc: &Value) -> Vec<Fact> {
    let mut out = vec![Fact::Lifecycles];
    let props = |el: &Value| -> Vec<(String, String)> {
        el.get("properties")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|p| {
                let n = p["name"].as_str()?;
                (n.starts_with("pkic:profile:") && !n.starts_with("pkic:profile:disclosure:"))
                    .then(|| (n.to_string(), p["value"].as_str().unwrap_or("").to_string()))
            })
            .collect()
    };
    for (n, v) in props(&doc["metadata"]["component"]) {
        out.push(Fact::Property(String::new(), n, v));
    }
    let mut ifaces = BTreeSet::new();
    for s in doc["services"].as_array().unwrap() {
        let r = s["bom-ref"].as_str().unwrap().to_string();
        let ps = props(s);
        if !ps.is_empty() {
            ifaces.insert(r.clone());
        }
        for (n, v) in ps {
            out.push(Fact::Property(r.clone(), n, v));
        }
    }
    let comps: BTreeMap<&str, &Value> = doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["bom-ref"].as_str().unwrap(), c))
        .collect();
    for d in doc["dependencies"].as_array().unwrap() {
        let from = d["ref"].as_str().unwrap();
        if ifaces.contains(from) {
            for t in d["dependsOn"].as_array().into_iter().flatten() {
                let t = t.as_str().unwrap();
                // Only the edges a rule reads: the algorithm doing each job
                // (key exchange, encryption, signature) and the certificate
                // (authentication). The protocol configuration (layering),
                // hash algorithms and the server's key (its key type; asked of
                // management and storage interfaces only) are stated, but no
                // rule asks them of this interface.
                let c = comps[t];
                let reads = match c["cryptoProperties"]["assetType"].as_str() {
                    Some("algorithm") => matches!(
                        c["cryptoProperties"]["algorithmProperties"]["primitive"].as_str(),
                        Some(
                            "kem"
                                | "key-agree"
                                | "ae"
                                | "block-cipher"
                                | "stream-cipher"
                                | "signature"
                        )
                    ),
                    Some("certificate") => true,
                    _ => false,
                };
                if reads {
                    out.push(Fact::DependsOn(from.into(), t.into()));
                }
            }
        }
        for t in d["provides"].as_array().into_iter().flatten() {
            if ifaces.contains(t.as_str().unwrap()) {
                out.push(Fact::Provides(from.into(), t.as_str().unwrap().into()));
            }
        }
    }
    out
}

fn delete(doc: &Value, f: &Fact) -> Value {
    let mut d = doc.clone();
    let drop_prop = |el: &mut Value, n: &str, v: &str| {
        let ps = el["properties"].as_array_mut().unwrap();
        let i = ps
            .iter()
            .position(|p| p["name"] == n && p["value"] == v)
            .unwrap();
        ps.remove(i);
    };
    match f {
        Fact::Property(r, n, v) if r.is_empty() => drop_prop(&mut d["metadata"]["component"], n, v),
        Fact::Property(r, n, v) => {
            let s = d["services"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|s| s["bom-ref"] == r.as_str())
                .unwrap();
            drop_prop(s, n, v);
        }
        Fact::DependsOn(from, to) | Fact::Provides(from, to) => {
            let key = if matches!(f, Fact::Provides(..)) {
                "provides"
            } else {
                "dependsOn"
            };
            for dep in d["dependencies"].as_array_mut().unwrap() {
                if dep["ref"] == from.as_str() {
                    dep[key]
                        .as_array_mut()
                        .unwrap()
                        .retain(|x| x != to.as_str());
                }
            }
        }
        Fact::Lifecycles => {
            d["metadata"].as_object_mut().unwrap().remove("lifecycles");
        }
    }
    d
}

/// The WG's property: for the example CBOM, deleting each required fact in
/// turn fails exactly one named rule. Evaluated against every profile whose
/// rules read the facts the example states.
#[test]
fn deleting_each_required_fact_fails_exactly_one_named_rule() {
    let doc = example_bom().to_cyclonedx_value();
    let profiles: Vec<profile::Profile> = [
        "pqc-migration",
        "deployment-disclosure",
        "pkic-pqc-migration-extended",
    ]
    .iter()
    .map(|n| profile::load_builtin(n).unwrap())
    .collect();
    // (profile, rule) pairs, so a rule one profile already fails (e.g. a
    // product-only profile's subject-type rule) is still seen failing anew
    // under another; the count is of distinct named rules.
    let failing = |d: &Value| -> BTreeSet<(String, String)> {
        profiles
            .iter()
            .flat_map(|p| {
                profile::validate(d, p)
                    .failing_rules()
                    .into_iter()
                    .map(|r| (p.id().to_string(), r))
            })
            .collect()
    };
    let before = failing(&doc);
    let all = facts(&doc);
    assert!(all.len() > 30, "the example states {} facts", all.len());
    let mut results = Vec::new();
    for f in &all {
        let after = failing(&delete(&doc, f));
        let newly: Vec<String> = after
            .difference(&before)
            .map(|(_, r)| r.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        results.push((format!("{f:?}"), newly));
    }
    for (f, n) in &results {
        println!("{f} -> {}", n.join(", "));
    }
    let bad: Vec<&(String, Vec<String>)> = results.iter().filter(|(_, n)| n.len() != 1).collect();
    assert!(
        bad.is_empty(),
        "each deleted fact must fail exactly one named rule:\n{bad:#?}"
    );
    // A few spot checks, in the WG's words.
    let named = |needle: &str| -> Vec<String> {
        results
            .iter()
            .find(|(f, _)| f.contains(needle))
            .map(|(_, n)| n.clone())
            .unwrap()
    };
    assert_eq!(
        named("\"pkic:profile:coverage\""),
        vec!["interface-disclosure#P2"]
    );
    assert_eq!(
        named("\"pkic:profile:subjectType\""),
        vec!["interface-disclosure#P5"]
    );
    assert_eq!(named("Lifecycles"), vec!["interface-disclosure#P6"]);
    assert_eq!(
        named("pkic:profile:enablementMethod"),
        vec!["pqc-migration#I4"]
    );
    assert_eq!(
        named("capabilityByPurpose:key-establishment:capabilityStatus"),
        vec!["pqc-migration#G1.1[key-establishment]"]
    );
    assert_eq!(
        named("Provides"),
        vec!["interface-disclosure#I9"],
        "implementationPurl is the library's provides edge"
    );
}

#[test]
fn what_quantawatch_cannot_tell_is_stated_unknown_never_omitted() {
    let doc = estate_bom(false).to_cyclonedx_value();
    let rows = rows(&doc);
    let by_kind = |k: &str| rows.iter().find(|r| r.kind == k).unwrap();

    let tls = by_kind("tls");
    assert_eq!(
        tls.key_exchange, "unknown",
        "server not hybrid, library unknown"
    );
    assert!(tls.not_stated.contains(&"implementationPurl".to_string()));
    assert!(tls
        .not_stated
        .contains(&"capabilityByPurpose:key-establishment:capabilityStatus".to_string()));
    assert!(tls
        .peer_constraints
        .as_deref()
        .unwrap()
        .contains("requiring hybrid now would break every client"));
    assert_eq!(tls.who_acts.as_deref(), Some("you"));
    assert_eq!(tls.next_step.as_deref(), Some("investigate"));

    let storage = by_kind("storage");
    assert_eq!(storage.interface_type, "storage");
    assert_eq!(storage.key_exchange, "not-applicable");
    assert!(storage.not_stated.contains(&"keyWrapping".to_string()));
    assert_eq!(
        storage.algorithms.get("encryption"),
        Some(&vec!["AES-256-GCM".to_string()])
    );

    let hsm = by_kind("pkcs11");
    assert_eq!(hsm.name, "Link to the HSM payments-hsm · PKCS#11");
    assert_eq!(hsm.key_exchange, "not-planned");
    assert_eq!(hsm.blocker, "hardware");
    assert_eq!(hsm.enablement, "hardware-change");
    assert_eq!(hsm.who_acts.as_deref(), Some("hardware"));
    assert_eq!(
        hsm.next_step_text.as_deref(),
        Some("Order new hardware (replace before 2029-12-31)")
    );

    // A document with unknown MUST answers does not conform, and says why.
    let r = validate(&doc, "pqc-migration");
    assert!(!r.conforms);
    assert!(r.render_text("estate").contains("[UNKN]"));
    // No management interface was reached: the WG's stated absence.
    let base = validate(&doc, "baseline");
    let p2 = base
        .product
        .iter()
        .find(|r| r.id == "interface-disclosure#P2")
        .unwrap();
    assert!(p2.ok, "{}", p2.detail);
}

#[test]
fn judgements_are_dated_annotations_and_facts_only_drops_them() {
    let with = estate_bom(false);
    let plans: Vec<&Annotation> = with
        .annotations
        .iter()
        .filter(|a| a.text.contains("quantawatch:interface-plan/v1"))
        .collect();
    assert!(!plans.is_empty());
    for a in &plans {
        assert_eq!(a.annotator.name(), "QuantaWatch policy evaluation");
        assert!(a.subjects.iter().all(|s| s.starts_with("interface/")));
    }
    let facts = estate_bom(true);
    assert!(facts.annotations.is_empty());
    // The facts are the same either way.
    assert_eq!(
        serde_json::to_value(&with.services).unwrap(),
        serde_json::to_value(&facts.services).unwrap()
    );
    let rows = rows(&facts.to_cyclonedx_value());
    assert!(rows.iter().all(|r| r.who_acts.is_none()));
}

#[test]
fn interface_records_are_byte_stable() {
    let a = serde_json::to_string_pretty(&estate_bom(false)).unwrap();
    let b = serde_json::to_string_pretty(&estate_bom(false)).unwrap();
    assert_eq!(a, b);
}

#[test]
fn diff_and_merge_carry_interface_records() {
    let base = estate_bom(false);
    let head = example_bom();
    let d = diff_cboms(&base, &head);
    let added: Vec<&str> = d
        .interfaces
        .iter()
        .filter(|i| i.change == "added")
        .map(|i| i.bom_ref.as_str())
        .collect();
    assert!(added.contains(&"interface/tls/api-example-com-443"));
    assert!(d
        .interfaces
        .iter()
        .any(|i| i.change == "removed" && i.bom_ref == "interface/pkcs11/hsm-1"));
    assert!(qw_cbom::diff::to_markdown(&d).contains("### Interfaces"));

    // The same document, one answer changed.
    let mut changed = estate_bom(false);
    for s in changed.services.iter_mut() {
        for p in s.properties.iter_mut() {
            if p.name == "pkic:profile:enablementMethod" && p.value == "hardware-change" {
                p.value = "software-update".into();
            }
        }
    }
    let d = diff_cboms(&estate_bom(false), &changed);
    let hsm = d
        .interfaces
        .iter()
        .find(|i| i.bom_ref == "interface/pkcs11/hsm-1")
        .unwrap();
    assert!(hsm.fields.iter().any(|f| f.field == "enablement"
        && f.before.as_deref() == Some("hardware-change")
        && f.after.as_deref() == Some("software-update")));

    let merged = merge_cboms(&[estate_bom(false), example_bom()], "gw");
    let refs: BTreeSet<String> = rows(&merged.to_cyclonedx_value())
        .into_iter()
        .map(|r| r.bom_ref)
        .collect();
    assert!(refs.contains("interface/tls/api-example-com-443"));
    assert!(refs.contains("interface/pkcs11/hsm-1"));
}

#[test]
fn a_claim_is_written_only_for_a_document_that_validates() {
    let mut bom = example_bom();
    let p = profile::load_builtin("pqc-migration").unwrap();
    assert!(profile::validate(&bom.to_cyclonedx_value(), &p).conforms);
    bom.metadata
        .properties
        .push(Property::new(profile::CLAIM_PROPERTY, p.claim_value()));
    // The claim is a metadata property: the document still validates and
    // still conforms.
    assert!(profile::validate(&bom.to_cyclonedx_value(), &p).conforms);
    assert_eq!(p.claim_value(), "quantawatch.pqc-migration@0.8-qw.1");
    let estate = estate_bom(false);
    assert!(!profile::validate(&estate.to_cyclonedx_value(), &p).conforms);
}

/// One TLS interface implemented by `library` `version`, with the real
/// `qw-assurance` snapshot as the Q5 source.
fn assured_bom(library: &str, version: &str) -> CryptoBom {
    assured_bom_with_signals(library, version, "[]")
}

/// [`assured_bom`] with the library carrying a scanner's `fips_signals`.
fn assured_bom_with_signals(library: &str, version: &str, fips_signals: &str) -> CryptoBom {
    let mut b = CbomBuilder::new();
    b.ingest_scan_results(&scan(tls_findings(
        "pay.example.com:443",
        "X25519MLKEM768",
        PqcStatus::Hybrid,
        &"5e".repeat(32),
    )));
    let lib = b.inventory_mut().add_library(
        &LibraryFacts {
            name: library.into(),
            version: Some(version.into()),
            ecosystem: None,
            purl: None,
        },
        &Sighting::new(
            "binary",
            "binary",
            "/usr/lib/libcrypto.so",
            "binary-analysis",
            0.9,
        ),
    );
    for p in fips_signal_properties(fips_signals) {
        b.inventory_mut().annotate(&lib, p);
    }
    b.set_interface_context(InterfaceContext {
        subject: Some(subject()),
        assurance: Some(Arc::new(
            SnapshotAssurance::embedded().at(chrono::NaiveDate::from_ymd_opt(2026, 12, 1).unwrap()),
        )),
        implementations: BTreeMap::from([("pay.example.com:443".to_string(), lib)]),
        ..Default::default()
    });
    b.build("fp-test")
}

#[test]
fn measured_fips_signals_establish_and_os_policy_does_not() {
    // The binary scanner's signals for a libcrypto 3.1.2 whose FIPS provider
    // (also 3.1.2) was found and measured: established.
    let provider = r#"[{"kind":"openssl-fips-provider","scope":"module","module":"openssl","name":"OpenSSL FIPS Provider","version":"3.1.2","basis":"measured","evidence":"provider binary names itself","source":"usr/lib64/ossl-modules/fips.so"}]"#;
    let doc = assured_bom_with_signals("openssl", "3.1.2", provider).to_cyclonedx_value();
    let r = rows(&doc).into_iter().next().unwrap();
    assert_eq!(r.assurance, "fips-140-3", "{r:#?}");
    // The signal is in the document for a reader to check.
    let text = doc.to_string();
    assert!(text.contains(PROP_FIPS_SIGNAL), "{text}");

    // Only the OS FIPS policy: still a candidate.
    let policy = r#"[{"kind":"os-fips-policy","scope":"os-policy","basis":"measured","evidence":"kernel FIPS mode fips_enabled = 1","source":"/proc/sys/crypto/fips_enabled","enabled":true}]"#;
    let doc = assured_bom_with_signals("openssl", "3.1.2", policy).to_cyclonedx_value();
    let r = rows(&doc).into_iter().next().unwrap();
    assert_eq!(r.assurance, "unknown");
    assert!(
        r.assurance_candidates
            .iter()
            .any(|c| c.contains("OS policy flag alone")),
        "{:?}",
        r.assurance_candidates
    );

    // A measured provider of another version: still a candidate.
    let other = provider.replace("\"3.1.2\"", "\"3.0.9\"");
    let doc = assured_bom_with_signals("openssl", "3.1.2", &other).to_cyclonedx_value();
    let r = rows(&doc).into_iter().next().unwrap();
    assert_eq!(r.assurance, "unknown");
    assert!(r.assurance_certificates.is_empty());
}

#[test]
fn established_validation_is_a_fact_and_a_candidate_is_not_claimed() {
    // Bouncy Castle FIPS 2.1.1: a high-confidence match to a FIPS 140-3
    // certificate in the snapshot.
    let doc = assured_bom("bc-fips", "2.1.1").to_cyclonedx_value();
    let r = rows(&doc).into_iter().next().unwrap();
    assert_eq!(r.assurance, "fips-140-3", "{r:#?}");
    assert!(r.assurance_ref.as_deref().unwrap().starts_with("https://"));
    let cert = &r.assurance_certificates[0];
    assert!(cert.starts_with("FIPS 140-3 certificate "), "{cert}");
    assert!(
        cert.contains("source https://") && cert.contains("retrieved "),
        "{cert}"
    );
    assert!(r
        .assurance_candidates
        .iter()
        .all(|c| c.contains("not established")));

    // OpenSSL 3.1.2 with no sign of the FIPS provider: a candidate only.
    // The scheme stays not stated, and the candidate says why.
    let doc = assured_bom("openssl", "3.1.2").to_cyclonedx_value();
    let r = rows(&doc).into_iter().next().unwrap();
    assert_eq!(r.assurance, "unknown");
    assert!(r.not_stated.contains(&"moduleValidationScheme".to_string()));
    assert!(r.assurance_certificates.is_empty());
    assert!(!r.assurance_candidates.is_empty());
    assert!(r.assurance_candidates[0].contains("not established"));
    assert!(r.basis["moduleValidationScheme"].contains("not established"));
    let report = profile::validate(&doc, &profile::load_builtin("pqc-migration").unwrap());
    assert!(report
        .failed_must()
        .iter()
        .any(|f| f.ends_with("pqc-migration#I10")));
}

#[test]
fn register_outcomes_use_dated_wording_only_with_the_index() {
    let as_of = qw_assurance::Snapshot::embedded()
        .register
        .unwrap()
        .index
        .retrieved
        .clone();
    // Not curated, not on any register: "not listed … as of <date>", and
    // still not a scheme.
    let doc = assured_bom("libsodium", "1.0.20").to_cyclonedx_value();
    let r = rows(&doc).into_iter().next().unwrap();
    assert_eq!(r.assurance, "unknown");
    let basis = &r.basis["moduleValidationScheme"];
    assert!(basis.contains("not listed"), "{basis}");
    assert!(basis.contains(&format!("as of {as_of}")), "{basis}");
    assert!(
        basis.contains(&format!("register index of {as_of}")),
        "{basis}"
    );
    // Listed on the register by name: a candidate, never established.
    let doc = assured_bom("Tintri Cryptographic Module", "1.0").to_cyclonedx_value();
    let r = rows(&doc).into_iter().next().unwrap();
    assert_eq!(r.assurance, "unknown");
    assert!(r.assurance_certificates.is_empty());
    assert!(
        r.assurance_candidates
            .iter()
            .any(|c| c.contains("register listing by name") && c.contains("not established")),
        "{:?}",
        r.assurance_candidates
    );
    // Without a register index the record never says "not listed".
    let mut b = CbomBuilder::new();
    b.ingest_scan_results(&scan(tls_findings(
        "pay.example.com:443",
        "X25519MLKEM768",
        PqcStatus::Hybrid,
        &"5e".repeat(32),
    )));
    let lib = b.inventory_mut().add_library(
        &LibraryFacts {
            name: "libsodium".into(),
            version: Some("1.0.20".into()),
            ecosystem: None,
            purl: None,
        },
        &Sighting::new(
            "binary",
            "binary",
            "/usr/lib/libsodium.so",
            "binary-analysis",
            0.9,
        ),
    );
    b.set_interface_context(InterfaceContext {
        subject: Some(subject()),
        assurance: Some(Arc::new(SnapshotAssurance::new(Arc::new(
            qw_assurance::Snapshot::embedded().with_register(None),
        )))),
        implementations: BTreeMap::from([("pay.example.com:443".to_string(), lib)]),
        ..Default::default()
    });
    let doc = b.build("fp-test").to_cyclonedx_value();
    let r = rows(&doc).into_iter().next().unwrap();
    assert!(r
        .basis
        .get("moduleValidationScheme")
        .is_none_or(|b| !b.contains("not listed")));
}

/// A TLS interface per host, each with different implementation evidence.
fn implementation_bom() -> CryptoBom {
    use qw_cbom::interfaces::{ImplementationConfidence, ImplementationEvidence};
    let mut b = CbomBuilder::new();
    let mut f = Vec::new();
    for (i, h) in ["web-1", "web-2", "web-3", "web-4", "web-5", "web-6"]
        .iter()
        .enumerate()
    {
        f.extend(tls_findings(
            &format!("{h}:443"),
            "X25519",
            PqcStatus::ClassicalSecure,
            &format!("{i:02}").repeat(32),
        ));
    }
    b.ingest_scan_results(&scan(f));
    let lib = |b: &mut CbomBuilder, name: &str, version: &str, at: &str| {
        b.inventory_mut().add_library(
            &LibraryFacts {
                name: name.into(),
                version: Some(version.into()),
                ecosystem: None,
                purl: None,
            },
            &Sighting::new("host-agent", "agent", at, "instrumentation", 0.9),
        )
    };
    // web-2: one TLS library on the host (a host agent's library report).
    lib(&mut b, "openssl", "3.0.13", "host://web-2/crypto_library");
    // web-3: two different TLS libraries on the host.
    lib(&mut b, "openssl", "3.0.13", "host://web-3/crypto_library");
    lib(&mut b, "gnutls", "3.8.3", "host://web-3/crypto_library");
    // web-4: runs an image the image scanner found rustls in.
    lib(
        &mut b,
        "rustls",
        "0.23.12",
        "registry.example/edge:2!/app/server",
    );
    // web-6: the operator's tag names BoringSSL.
    let boring = lib(
        &mut b,
        "boringssl",
        "0.20250101",
        "host://build/crypto_library",
    );
    let measured = |loc: &str, name: &str, version: &str| ImplementationEvidence {
        location: loc.into(),
        name: name.into(),
        version: Some(version.into()),
        purl: None,
        confidence: ImplementationConfidence::Measured,
        source: "host-agent:process-modules".into(),
        basis: format!("the listening process has {name} {version} loaded"),
    };
    b.set_interface_context(InterfaceContext {
        subject: Some(subject()),
        implementations: BTreeMap::from([("web-6:443".to_string(), boring)]),
        implementation_evidence: vec![
            measured("web-1:443", "OpenSSL", "3.0.13"),
            measured("web-6:443", "OpenSSL", "3.0.13"),
        ],
        artifacts: BTreeMap::from([(
            "web-4:443".to_string(),
            vec!["registry.example/edge:2".to_string()],
        )]),
        today: chrono::NaiveDate::from_ymd_opt(2026, 12, 1),
        ..Default::default()
    });
    let mut bom = b.build("fp-test");
    make_deterministic(&mut bom);
    bom
}

#[test]
fn implementations_are_declared_measured_or_inferred_never_guessed() {
    let doc = implementation_bom().to_cyclonedx_value();
    let rows = rows(&doc);
    let row = |h: &str| {
        rows.iter()
            .find(|r| r.bom_ref == format!("interface/tls/{h}-443"))
            .unwrap_or_else(|| panic!("no interface for {h}"))
    };
    let purl_stated = |h: &str| {
        !row(h)
            .not_stated
            .contains(&"implementationPurl".to_string())
    };
    let ifaces = profile::extract_interfaces(&doc);
    let purl = |h: &str| {
        ifaces
            .iter()
            .find(|i| i.id == format!("interface/tls/{h}-443"))
            .and_then(|i| i.text("implementationPurl"))
    };

    // Measured at the interface: stated, with a generic package URL.
    let r = row("web-1");
    assert_eq!(
        (
            r.implementation.as_str(),
            r.implementation_confidence.as_str()
        ),
        ("OpenSSL 3.0.13", "measured")
    );
    assert_eq!(
        r.implementation_source.as_deref(),
        Some("host-agent:process-modules")
    );
    assert!(purl_stated("web-1"));
    assert_eq!(purl("web-1").as_deref(), Some("pkg:generic/openssl@3.0.13"));
    assert!(r.basis["implementationPurl"].starts_with("measured"));
    // A measured library is as good as a declared one for the knowledge base.
    assert_eq!(r.enablement, "software-update");

    // One TLS library on the same host: inferred, not stated.
    let r = row("web-2");
    assert_eq!(
        (
            r.implementation.as_str(),
            r.implementation_confidence.as_str()
        ),
        ("openssl 3.0.13", "inferred")
    );
    assert!(r
        .implementation_source
        .as_deref()
        .unwrap()
        .starts_with("co-located:"));
    assert!(!purl_stated("web-2"));
    assert_eq!(purl("web-2"), None);

    // Two candidates: nothing asserted, the reason recorded.
    let r = row("web-3");
    assert_eq!(
        (
            r.implementation.as_str(),
            r.implementation_confidence.as_str()
        ),
        ("unknown", "unknown")
    );
    assert!(r.basis["implementation"].contains("none asserted"));
    assert!(r.basis["implementation"].contains("gnutls"));
    assert!(!purl_stated("web-3"));

    // A library in the image the interface runs: inferred.
    let r = row("web-4");
    assert_eq!(
        (
            r.implementation.as_str(),
            r.implementation_confidence.as_str()
        ),
        ("rustls 0.23.12", "inferred")
    );
    assert_eq!(
        r.implementation_source.as_deref(),
        Some("artifact:registry.example/edge:2")
    );

    // No evidence: unknown, and said so.
    let r = row("web-5");
    assert_eq!(
        (
            r.implementation.as_str(),
            r.implementation_confidence.as_str()
        ),
        ("unknown", "unknown")
    );
    assert!(!r.basis.contains_key("implementation"));
    assert!(!purl_stated("web-5"));

    // An explicit tag wins over a measurement.
    let r = row("web-6");
    assert_eq!(
        (
            r.implementation.as_str(),
            r.implementation_confidence.as_str()
        ),
        ("boringssl 0.20250101", "declared")
    );
    assert_eq!(
        r.implementation_source.as_deref(),
        Some("implementation-tag")
    );
    assert!(purl_stated("web-6"));

    // The CSV carries the value and its confidence.
    let csv = qw_cbom::interfaces::rows_to_csv(&rows);
    assert!(csv
        .lines()
        .next()
        .unwrap()
        .contains("implementation,implementation_confidence"));
    assert!(csv.contains("OpenSSL 3.0.13,measured"));
}

#[test]
fn oidc_issuers_are_jose_interfaces() {
    let issuer = "https://login.example.com";
    let jose = |name: &str, alg: &str, meta: &[(&str, &str)]| {
        let mut m = vec![("source", "oidc-issuer"), ("analysis", "jose")];
        m.extend_from_slice(meta);
        finding(
            CryptoAssetType::CryptoLibrary,
            name,
            Some(alg),
            "oidc_issuer",
            issuer,
            "jose",
            PqcStatus::ClassicalSecure,
            &m,
        )
    };
    let key = finding(
        CryptoAssetType::SigningKey,
        "JWKS key RSA-2048",
        Some("RSA-2048"),
        "oidc_issuer",
        issuer,
        "jose",
        PqcStatus::ClassicalSecure,
        &[
            ("source", "oidc-issuer"),
            ("key_id", "jwk-thumbprint:abc"),
            ("key_type", "public-key"),
        ],
    );
    let mut b = CbomBuilder::new();
    b.set_crypto_policy(default_policy());
    b.ingest_scan_results(&scan(vec![
        jose("id_token RS256", "SHA256withRSA", &[("jose_alg", "RS256")]),
        jose("id_token ES256", "ECDSA-P256", &[("jose_alg", "ES256")]),
        key,
    ]));
    b.set_interface_context(InterfaceContext {
        subject: Some(subject()),
        today: chrono::NaiveDate::from_ymd_opt(2026, 12, 1),
        ..Default::default()
    });
    let doc = b.build("fp-test").to_cyclonedx_value();
    let rows = rows(&doc);
    let r = rows
        .iter()
        .find(|r| r.kind == "jose")
        .expect("a JOSE interface for the issuer");
    assert_eq!(r.protocol.as_deref(), Some("OIDC"));
    assert_eq!(r.interface_type, "service");
    assert_eq!(r.endpoints, vec![issuer.to_string()]);
    let auth = r
        .algorithms
        .get("authentication")
        .cloned()
        .unwrap_or_default();
    assert!(auth.contains(&"SHA256withRSA".to_string()), "{auth:?}");
    assert!(auth.contains(&"ECDSA-P256".to_string()), "{auth:?}");
    // JWS only: no key establishment or encryption, and said so.
    assert_eq!(r.key_exchange, "not-applicable");
    assert_eq!(
        r.algorithms.get("key-establishment"),
        Some(&vec!["none".to_string()])
    );
    assert_eq!(r.authentication, "unknown");
    assert_eq!(r.coexistence, "simultaneous");
    assert!(
        r.key_types.iter().any(|k| k.starts_with("RSA")),
        "{:?}",
        r.key_types
    );
    assert_eq!(r.next_step.as_deref(), Some("investigate"));
}
