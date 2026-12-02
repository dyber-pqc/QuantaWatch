//! Import and merge external CBOMs and SBOMs.
//!
//! Accepted inputs (JSON):
//!
//! * **CycloneDX CBOMs** (1.4 - 1.6) from other tools — IBM cbomkit /
//!   sonar-cryptography, cyclonedx-cli, a vendor's published CBOM. Every
//!   `cryptographic-asset` is re-read as a [`Sighting`] through the same
//!   correlation path as QuantaWatch's own scans, so an algorithm or
//!   certificate that cbomkit found in code and QuantaWatch found on the wire
//!   becomes *one* component listing both.
//! * **CycloneDX SBOMs** and **SPDX 2.x JSON SBOMs**: packages are classified
//!   with the dependency scanner's crypto-library table
//!   ([`qw_scanner::scanners::dependency::classify_crypto_package`]); crypto
//!   libraries become `library` components that `provide` their algorithms,
//!   everything else is skipped (and counted).
//! * **QuantaWatch CBOMs** merge losslessly by `bom-ref`.
//!
//! Provenance: every imported sighting carries `quantawatch:source =
//! import:<label>` and an occurrence context naming the producing tool; the
//! imported component's original `bom-ref` is kept as
//! `quantawatch:importedRef = <label>:<ref>`; and [`ImportReport`] records the
//! document kind, counts and the SHA3-256 of the input.

use std::collections::HashMap;

use qw_scanner::PqcStatus;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::catalog;
use crate::correlate::{normalize_fp, CertFacts, KeyFacts, LibraryFacts, ProtocolFacts, Sighting};
use crate::coverage::{Aggregate, Coverage};
use crate::model::*;
use crate::{CbomBuilder, PostureEngine};

/// What kind of document was imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DocumentKind {
    /// A CBOM produced by QuantaWatch (merged losslessly).
    QuantawatchCbom,
    /// A CycloneDX document with cryptographic assets.
    CyclonedxCbom,
    /// A CycloneDX document with only software components.
    CyclonedxSbom,
    /// An SPDX 2.x JSON document.
    SpdxSbom,
}

/// Summary of one import.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub label: String,
    pub kind: DocumentKind,
    /// Tool that produced the input, when it says.
    pub producer: Option<String>,
    /// SHA3-256 of the canonical input JSON.
    pub input_digest: String,
    /// Crypto assets (algorithms, certificates, protocols, keys) read.
    pub crypto_assets: usize,
    /// Crypto libraries derived from packages.
    pub libraries: usize,
    /// Packages / components not recognised as cryptographic.
    pub skipped: usize,
    /// Components in the resulting inventory (after correlation).
    pub components: usize,
    pub warnings: Vec<String>,
}

/// An imported document, normalized into a QuantaWatch CBOM.
#[derive(Debug, Clone)]
pub struct Imported {
    pub bom: CryptoBom,
    pub report: ImportReport,
}

/// Import one document under `label` (a short provenance name such as
/// `cbomkit` or `vendor-sbom`).
pub fn import_document(doc: &Value, label: &str) -> Result<Imported, String> {
    let label = sanitize_label(label);
    let digest = qw_crypto::sha3_256_hex(&serde_json::to_vec(doc).unwrap_or_default());
    let mut b = CbomBuilder::new();
    let mut report = if doc.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        if is_quantawatch(doc) {
            import_quantawatch(doc, &label, &mut b)?
        } else {
            import_cyclonedx(doc, &label, &mut b)
        }
    } else if doc
        .get("spdxVersion")
        .and_then(Value::as_str)
        .is_some_and(|v| v.starts_with("SPDX-2"))
    {
        import_spdx(doc, &label, &mut b)
    } else if doc.get("@context").is_some() {
        return Err("SPDX 3.0 JSON-LD is not supported yet; export SPDX 2.3 JSON".into());
    } else {
        return Err("not a CycloneDX or SPDX JSON document".into());
    };
    report.input_digest = digest.clone();
    b.add_metadata_property(
        "quantawatch:import",
        &format!(
            "label={}; kind={}; digest=sha3-256:{digest}",
            label,
            kind_str(report.kind)
        ),
    );
    let mut bom = b.build("import");
    bom.posture = summarize_components(&bom.components);
    report.components = bom.components.len();
    Ok(Imported { bom, report })
}

/// Merge several CBOMs into one: identities correlate across documents,
/// dependencies union, posture is recomputed over the merged components, and
/// each input's provenance is kept in `metadata.properties`.
///
/// Coverage merges per scope ([`Coverage::merge`]): a scope the inputs
/// assessed differently — or only some of them assessed — becomes
/// `incomplete`. Judgement annotations are carried as made (dated and
/// attributed); the merge adds none of its own.
pub fn merge(boms: &[CryptoBom], fingerprint: &str) -> CryptoBom {
    let mut b = CbomBuilder::new();
    b.set_coverage(Coverage::merge(
        &boms.iter().map(Coverage::from_bom).collect::<Vec<_>>(),
    ));
    for bom in boms {
        b.ingest_bom(bom);
        for p in &bom.metadata.properties {
            if p.name == "quantawatch:import" {
                b.add_metadata_property(&p.name, &p.value);
            }
        }
    }
    let mut out = b.build(fingerprint);
    out.posture = summarize_components(&out.components);
    out
}

/// A posture summary over components (for documents with no underlying
/// findings, such as imports and merges). Same categories and weights as
/// [`PostureEngine::summarize`].
pub fn summarize_components(components: &[CryptoComponent]) -> PostureSummary {
    let mut s = PostureSummary::empty();
    let mut cats: [(&str, Vec<f64>); 4] = [
        ("TLS & Protocols", Vec::new()),
        ("Certificates", Vec::new()),
        ("Dependencies", Vec::new()),
        ("Keys & Code", Vec::new()),
    ];
    for c in components {
        s.total_assets += 1;
        *s.by_status.entry(c.pqc_status.to_string()).or_insert(0) += 1;
        let i = match c.asset_type() {
            "protocol" => 0,
            "certificate" => 1,
            "library" => 2,
            _ => 3,
        };
        cats[i].1.push(c.posture_score);
    }
    let avg = |v: &[f64]| {
        if v.is_empty() {
            100.0
        } else {
            v.iter().sum::<f64>() / v.len() as f64
        }
    };
    let weights = [0.30, 0.25, 0.25, 0.20];
    let overall: f64 = cats.iter().zip(weights).map(|((_, v), w)| avg(v) * w).sum();
    s.overall_score = (overall * 10.0).round() / 10.0;
    s.by_category = cats
        .iter()
        .map(|(name, v)| CategoryScore {
            category: name.to_string(),
            score: (avg(v) * 10.0).round() / 10.0,
            asset_count: v.len() as u32,
        })
        .collect();
    s
}

/// Parse any supported document into a QuantaWatch CBOM: a QuantaWatch CBOM
/// as-is, anything else through [`import_document`].
pub fn to_cbom(doc: &Value, label: &str) -> Result<CryptoBom, String> {
    if is_quantawatch(doc) {
        return serde_json::from_value(doc.clone()).map_err(|e| e.to_string());
    }
    import_document(doc, label).map(|i| i.bom)
}

fn kind_str(k: DocumentKind) -> &'static str {
    match k {
        DocumentKind::QuantawatchCbom => "quantawatch-cbom",
        DocumentKind::CyclonedxCbom => "cyclonedx-cbom",
        DocumentKind::CyclonedxSbom => "cyclonedx-sbom",
        DocumentKind::SpdxSbom => "spdx-sbom",
    }
}

fn sanitize_label(l: &str) -> String {
    let s: String = l
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    if s.is_empty() {
        "import".into()
    } else {
        s
    }
}

/// Produced by QuantaWatch in the current (1.6, properties-based) format.
fn is_quantawatch(doc: &Value) -> bool {
    doc.get("specVersion").and_then(Value::as_str) == Some(CYCLONEDX_SPEC_VERSION)
        && doc["metadata"]["tools"]["components"]
            .as_array()
            .is_some_and(|t| t.iter().any(|c| c["name"] == "QuantaWatch"))
}

fn producer(doc: &Value) -> Option<String> {
    let tools = &doc["metadata"]["tools"];
    let first = tools["components"]
        .as_array()
        .and_then(|a| a.first())
        .or_else(|| tools.as_array().and_then(|a| a.first()))?;
    let name = first["name"].as_str()?;
    Some(match first["version"].as_str() {
        Some(v) => format!("{name} {v}"),
        None => name.to_string(),
    })
}

fn import_quantawatch(
    doc: &Value,
    label: &str,
    b: &mut CbomBuilder,
) -> Result<ImportReport, String> {
    let mut bom: CryptoBom = serde_json::from_value(doc.clone()).map_err(|e| e.to_string())?;
    let source = format!("import:{label}");
    for c in bom.components.iter_mut() {
        c.properties
            .push(Property::new(PROP_SOURCE, source.clone()));
    }
    let crypto = bom
        .components
        .iter()
        .filter(|c| c.component_type == "cryptographic-asset")
        .count();
    let libs = bom.components.len() - crypto;
    // The document's own coverage claims stay; the import itself is a scope
    // QuantaWatch did not assess.
    b.set_coverage(Coverage::from_bom(&bom));
    b.coverage_mut().assess(&source, Aggregate::NotSpecified);
    b.ingest_bom(&bom);
    Ok(ImportReport {
        label: label.to_string(),
        kind: DocumentKind::QuantawatchCbom,
        producer: producer(doc),
        input_digest: String::new(),
        crypto_assets: crypto,
        libraries: libs,
        skipped: 0,
        components: 0,
        warnings: Vec::new(),
    })
}

/// All components, including nested ones.
fn flatten_components(list: &Value, out: &mut Vec<Value>) {
    if let Some(arr) = list.as_array() {
        for c in arr {
            out.push(c.clone());
            flatten_components(&c["components"], out);
        }
    }
}

const TECHNIQUES: &[&str] = &[
    "source-code-analysis",
    "binary-analysis",
    "manifest-analysis",
    "ast-fingerprint",
    "hash-comparison",
    "instrumentation",
    "dynamic-analysis",
    "filename",
    "attestation",
    "other",
];

/// One sighting per imported occurrence (or one location-less sighting).
fn sightings_of(c: &Value, label: &str, tool: &str, pqc: Option<PqcStatus>) -> Vec<Sighting> {
    let identity = match &c["evidence"]["identity"] {
        Value::Array(a) => a.first().cloned().unwrap_or(Value::Null),
        v => v.clone(),
    };
    let technique = identity["methods"][0]["technique"]
        .as_str()
        .filter(|t| TECHNIQUES.contains(t))
        .unwrap_or("other");
    let confidence = identity["confidence"]
        .as_f64()
        .or_else(|| identity["methods"][0]["confidence"].as_f64())
        .unwrap_or(0.7);
    let source = format!("import:{label}");
    let make = |loc: &str, line: Option<u32>, symbol: Option<String>| {
        let mut s = Sighting::new(&source, tool, loc, technique, confidence);
        s.line = line;
        s.symbol = symbol;
        s.pqc_status = pqc;
        s.posture_score = pqc.map(|p| PostureEngine::score_pqc_status(&p));
        s
    };
    let occ: Vec<Sighting> = c["evidence"]["occurrences"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|o| {
                    let loc = o["location"].as_str()?;
                    Some(make(
                        loc,
                        o["line"].as_u64().map(|l| l as u32),
                        o["symbol"].as_str().map(str::to_string),
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    if occ.is_empty() {
        vec![make("", None, None)]
    } else {
        occ
    }
}

fn str_of(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string).filter(|s| !s.is_empty())
}

fn time_of(v: &Value) -> Option<chrono::DateTime<chrono::Utc>> {
    v.as_str()
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.with_timezone(&chrono::Utc))
}

/// SHA-256 from a component's `hashes`.
fn sha256_hash(c: &Value) -> Option<String> {
    c["hashes"].as_array()?.iter().find_map(|h| {
        (h["alg"].as_str()? == "SHA-256")
            .then(|| h["content"].as_str().map(normalize_fp))
            .flatten()
    })
}

/// A QuantaWatch / imported property value by name.
fn prop(c: &Value, name: &str) -> Option<String> {
    c["properties"]
        .as_array()?
        .iter()
        .find(|p| p["name"] == name)
        .and_then(|p| str_of(&p["value"]))
}

/// Keep only CycloneDX 1.6 enum values.
fn enum_ok(v: Option<String>, allowed: &[&str]) -> Option<String> {
    v.filter(|x| allowed.contains(&x.as_str()))
}

fn algorithm_props(v: &Value) -> Option<AlgorithmProperties> {
    const PRIM: &[&str] = &[
        "drbg",
        "mac",
        "block-cipher",
        "stream-cipher",
        "signature",
        "hash",
        "pke",
        "xof",
        "kdf",
        "key-agree",
        "kem",
        "ae",
        "combiner",
        "other",
        "unknown",
    ];
    const ENV: &[&str] = &[
        "software-plain-ram",
        "software-encrypted-ram",
        "software-tee",
        "hardware",
        "other",
        "unknown",
    ];
    const PLAT: &[&str] = &[
        "generic", "x86_32", "x86_64", "armv7-a", "armv7-m", "armv8-a", "armv8-m", "armv9-a",
        "armv9-m", "s390x", "ppc64", "ppc64le", "other", "unknown",
    ];
    const MODE: &[&str] = &[
        "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown",
    ];
    const PAD: &[&str] = &[
        "pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown",
    ];
    const FUNCS: &[&str] = &[
        "generate",
        "keygen",
        "encrypt",
        "decrypt",
        "digest",
        "tag",
        "keyderive",
        "sign",
        "verify",
        "encapsulate",
        "decapsulate",
        "other",
        "unknown",
    ];
    const CERT: &[&str] = &[
        "none",
        "fips140-1-l1",
        "fips140-1-l2",
        "fips140-1-l3",
        "fips140-1-l4",
        "fips140-2-l1",
        "fips140-2-l2",
        "fips140-2-l3",
        "fips140-2-l4",
        "fips140-3-l1",
        "fips140-3-l2",
        "fips140-3-l3",
        "fips140-3-l4",
        "cc-eal1",
        "cc-eal1+",
        "cc-eal2",
        "cc-eal2+",
        "cc-eal3",
        "cc-eal3+",
        "cc-eal4",
        "cc-eal4+",
        "cc-eal5",
        "cc-eal5+",
        "cc-eal6",
        "cc-eal6+",
        "cc-eal7",
        "cc-eal7+",
        "other",
        "unknown",
    ];
    if !v.is_object() {
        return None;
    }
    let list = |x: &Value, allowed: &[&str]| -> Vec<String> {
        match x {
            Value::Array(a) => a
                .iter()
                .filter_map(|e| enum_ok(str_of(e), allowed))
                .collect(),
            // CycloneDX 1.5 had certificationLevel as a single string.
            Value::String(_) => enum_ok(str_of(x), allowed).into_iter().collect(),
            _ => Vec::new(),
        }
    };
    Some(AlgorithmProperties {
        primitive: enum_ok(str_of(&v["primitive"]), PRIM).unwrap_or_else(|| "unknown".into()),
        parameter_set_identifier: str_of(&v["parameterSetIdentifier"]),
        curve: str_of(&v["curve"]),
        execution_environment: enum_ok(str_of(&v["executionEnvironment"]), ENV),
        implementation_platform: enum_ok(str_of(&v["implementationPlatform"]), PLAT),
        certification_level: list(&v["certificationLevel"], CERT),
        mode: enum_ok(str_of(&v["mode"]), MODE),
        padding: enum_ok(str_of(&v["padding"]), PAD),
        crypto_functions: list(&v["cryptoFunctions"], FUNCS),
        classical_security_level: v["classicalSecurityLevel"].as_u64().map(|x| x as u32),
        nist_quantum_security_level: v["nistQuantumSecurityLevel"]
            .as_u64()
            .filter(|x| *x <= 6)
            .map(|x| x as u8),
    })
}

fn import_cyclonedx(doc: &Value, label: &str, b: &mut CbomBuilder) -> ImportReport {
    let tool = producer(doc).unwrap_or_else(|| "unknown-tool".into());
    let mut comps = Vec::new();
    flatten_components(&doc["components"], &mut comps);
    let by_ref: HashMap<String, Value> = comps
        .iter()
        .filter_map(|c| Some((c["bom-ref"].as_str()?.to_string(), c.clone())))
        .collect();
    // Name of a referenced component (resolving algorithmRef & co).
    let name_of = |r: &Value| -> Option<String> {
        let r = r.as_str()?;
        by_ref.get(r).and_then(|c| str_of(&c["name"]))
    };
    let has_crypto = comps.iter().any(|c| c["type"] == "cryptographic-asset");
    // Where an SBOM package "was seen": the document itself.
    let doc_id = str_of(&doc["metadata"]["component"]["name"])
        .or_else(|| str_of(&doc["serialNumber"]))
        .unwrap_or_else(|| label.to_string());
    let mut report = ImportReport {
        label: label.to_string(),
        kind: if has_crypto {
            DocumentKind::CyclonedxCbom
        } else {
            DocumentKind::CyclonedxSbom
        },
        producer: producer(doc),
        input_digest: String::new(),
        crypto_assets: 0,
        libraries: 0,
        skipped: 0,
        components: 0,
        warnings: Vec::new(),
    };
    let mut ref_map: HashMap<String, String> = HashMap::new();

    for c in &comps {
        let orig_ref = c["bom-ref"].as_str().unwrap_or("").to_string();
        let name = str_of(&c["name"]).unwrap_or_else(|| "unnamed".into());
        let cp = &c["cryptoProperties"];
        let mut new_ref: Option<String> = None;
        if c["type"] == "cryptographic-asset" {
            report.crypto_assets += 1;
            let inv = b.inventory_mut();
            match cp["assetType"].as_str().unwrap_or("") {
                "algorithm" => {
                    let lookup_name = catalog::lookup(&name)
                        .or_else(|| cp["oid"].as_str().and_then(catalog::lookup))
                        .map(|i| i.name.to_string())
                        .unwrap_or_else(|| name.clone());
                    let pqc = catalog::lookup(&lookup_name).map(|i| i.pqc);
                    for s in sightings_of(c, label, &tool, pqc) {
                        let r = inv.add_algorithm(&lookup_name, Some(&s));
                        // Fill in what the importer knew that the catalog
                        // does not (execution environment, FIPS level...).
                        if let Some(ap) = algorithm_props(&cp["algorithmProperties"]) {
                            let mut patch = inv.get(&r).cloned().expect("just added");
                            if let Some(cpp) = patch.crypto_properties.as_mut() {
                                cpp.algorithm_properties = Some(ap);
                                if cpp.oid.is_none() {
                                    cpp.oid = str_of(&cp["oid"]);
                                }
                            }
                            patch.evidence = None;
                            inv.upsert(patch);
                        }
                        new_ref = Some(r);
                    }
                }
                "certificate" => {
                    let p = &cp["certificateProperties"];
                    let pk = p["subjectPublicKeyRef"]
                        .as_str()
                        .and_then(|r| by_ref.get(r).cloned());
                    let facts = CertFacts {
                        subject: str_of(&p["subjectName"]),
                        issuer: str_of(&p["issuerName"]),
                        serial: prop(c, "quantawatch:certificate:serial"),
                        not_before: time_of(&p["notValidBefore"]),
                        not_after: time_of(&p["notValidAfter"]),
                        signature_algorithm: name_of(&p["signatureAlgorithmRef"])
                            // CycloneDX 1.5 spelling.
                            .or_else(|| str_of(&p["signatureAlgorithm"])),
                        public_key_algorithm: pk
                            .as_ref()
                            .and_then(|k| {
                                name_of(
                                    &k["cryptoProperties"]["relatedCryptoMaterialProperties"]
                                        ["algorithmRef"],
                                )
                            })
                            .or_else(|| str_of(&p["subjectPublicKeyAlgorithm"])),
                        public_key_bits: pk.as_ref().and_then(|k| {
                            k["cryptoProperties"]["relatedCryptoMaterialProperties"]["size"]
                                .as_u64()
                                .map(|x| x as u32)
                        }),
                        sha256: sha256_hash(c)
                            .or_else(|| prop(c, "quantawatch:certificate:sha256")),
                        spki_sha256: pk.as_ref().and_then(sha256_hash),
                        format: str_of(&p["certificateFormat"]),
                        extension: str_of(&p["certificateExtension"]),
                    };
                    for s in sightings_of(c, label, &tool, None) {
                        new_ref = Some(inv.add_certificate(&facts, &s));
                    }
                }
                "related-crypto-material" => {
                    let p = &cp["relatedCryptoMaterialProperties"];
                    let facts = KeyFacts {
                        name: name.clone(),
                        material_type: enum_ok(
                            str_of(&p["type"]),
                            &[
                                "private-key",
                                "public-key",
                                "secret-key",
                                "key",
                                "ciphertext",
                                "signature",
                                "digest",
                                "initialization-vector",
                                "nonce",
                                "seed",
                                "salt",
                                "shared-secret",
                                "tag",
                                "additional-data",
                                "password",
                                "credential",
                                "token",
                                "other",
                                "unknown",
                            ],
                        )
                        .unwrap_or_else(|| "unknown".into()),
                        algorithm: name_of(&p["algorithmRef"]),
                        size: p["size"].as_u64().map(|x| x as u32),
                        spki_sha256: sha256_hash(c),
                        id: str_of(&p["id"]),
                        state: enum_ok(
                            str_of(&p["state"]),
                            &[
                                "pre-activation",
                                "active",
                                "suspended",
                                "deactivated",
                                "compromised",
                                "destroyed",
                            ],
                        ),
                        created: time_of(&p["creationDate"]),
                        expires: time_of(&p["expirationDate"]),
                        format: str_of(&p["format"]),
                    };
                    for s in sightings_of(c, label, &tool, None) {
                        new_ref = Some(inv.add_key(&facts, &s));
                    }
                }
                "protocol" => {
                    let p = &cp["protocolProperties"];
                    let mut facts = ProtocolFacts {
                        protocol_type: str_of(&p["type"]).unwrap_or_else(|| "unknown".into()),
                        version: str_of(&p["version"]),
                        ..Default::default()
                    };
                    for cs in p["cipherSuites"].as_array().into_iter().flatten() {
                        match str_of(&cs["name"]) {
                            Some(n) if catalog::decompose_tls_suite(&n).is_some() => {
                                facts.cipher_suites.push(n)
                            }
                            _ => facts.algorithms.extend(
                                cs["algorithms"]
                                    .as_array()
                                    .into_iter()
                                    .flatten()
                                    .filter_map(&name_of),
                            ),
                        }
                    }
                    facts.algorithms.extend(
                        p["cryptoRefArray"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(&name_of),
                    );
                    for s in sightings_of(c, label, &tool, None) {
                        new_ref = Some(inv.add_protocol(&facts, &s));
                    }
                }
                other => report.warnings.push(format!(
                    "{orig_ref}: unsupported assetType {other:?}, skipped"
                )),
            }
        } else if let Some((status, _)) = classify_package(c) {
            report.libraries += 1;
            let purl = str_of(&c["purl"]);
            let facts = LibraryFacts {
                name: name.clone(),
                version: str_of(&c["version"]),
                ecosystem: purl
                    .as_deref()
                    .and_then(|p| p.strip_prefix("pkg:"))
                    .and_then(|p| p.split('/').next())
                    .map(str::to_string),
                purl,
            };
            let mut sightings = sightings_of(c, label, &tool, Some(status));
            for s in sightings.iter_mut().filter(|s| s.location.is_empty()) {
                s.location = format!("sbom:{doc_id}");
                s.technique = "manifest-analysis".into();
            }
            for s in &sightings {
                new_ref = Some(b.inventory_mut().add_library(&facts, s));
            }
        } else {
            report.skipped += 1;
        }
        if let Some(r) = new_ref {
            if !orig_ref.is_empty() {
                b.inventory_mut().annotate(
                    &r,
                    Property::new("quantawatch:importedRef", format!("{label}:{orig_ref}")),
                );
                ref_map.insert(orig_ref, r);
            }
        }
    }

    // Relationships the importer declared between assets we mapped.
    for d in doc["dependencies"].as_array().into_iter().flatten() {
        let Some(from) = d["ref"].as_str().and_then(|r| ref_map.get(r)).cloned() else {
            continue;
        };
        for (key, provides) in [("dependsOn", false), ("provides", true)] {
            for t in d[key].as_array().into_iter().flatten() {
                if let Some(to) = t.as_str().and_then(|r| ref_map.get(r)) {
                    if provides {
                        b.inventory_mut().provide(&from, to);
                    } else {
                        b.inventory_mut().depend(&from, to);
                    }
                }
            }
        }
    }
    report
}

/// Is this SBOM component a crypto library? Classified by package name with
/// the dependency scanner's table, falling back to the CBOM catalog.
fn classify_package(c: &Value) -> Option<(PqcStatus, &'static str)> {
    let name = c["name"].as_str()?;
    let group = c["group"].as_str().unwrap_or("");
    let full = if group.is_empty() {
        name.to_string()
    } else {
        format!("{group}/{name}")
    };
    qw_scanner::scanners::dependency::classify_crypto_package(&full)
        .or_else(|| qw_scanner::scanners::dependency::classify_crypto_package(name))
        .or_else(|| {
            let algs = catalog::library_algorithms(name);
            (!algs.is_empty()).then(|| {
                (
                    catalog::worst_status(
                        algs.iter()
                            .filter_map(|a| catalog::lookup(a))
                            .map(|i| i.pqc),
                    ),
                    "crypto library",
                )
            })
        })
}

fn import_spdx(doc: &Value, label: &str, b: &mut CbomBuilder) -> ImportReport {
    let creator = doc["creationInfo"]["creators"]
        .as_array()
        .and_then(|a| a.iter().find_map(|c| c.as_str()?.strip_prefix("Tool: ")))
        .map(str::to_string);
    let tool = creator.clone().unwrap_or_else(|| "spdx".into());
    let doc_name = doc["name"].as_str().unwrap_or(label);
    let mut report = ImportReport {
        label: label.to_string(),
        kind: DocumentKind::SpdxSbom,
        producer: creator,
        input_digest: String::new(),
        crypto_assets: 0,
        libraries: 0,
        skipped: 0,
        components: 0,
        warnings: Vec::new(),
    };
    for p in doc["packages"].as_array().into_iter().flatten() {
        let purl = p["externalRefs"].as_array().and_then(|refs| {
            refs.iter().find_map(|r| {
                (r["referenceType"] == "purl")
                    .then(|| str_of(&r["referenceLocator"]))
                    .flatten()
            })
        });
        let name = match str_of(&p["name"]) {
            Some(n) => n,
            None => continue,
        };
        let pseudo = serde_json::json!({ "name": name });
        let Some((status, _)) = classify_package(&pseudo) else {
            report.skipped += 1;
            continue;
        };
        report.libraries += 1;
        let facts = LibraryFacts {
            name: name.clone(),
            version: str_of(&p["versionInfo"]),
            ecosystem: purl
                .as_deref()
                .and_then(|x| x.strip_prefix("pkg:"))
                .and_then(|x| x.split('/').next())
                .map(str::to_string),
            purl,
        };
        let loc = format!(
            "sbom:{doc_name}#{}",
            p["SPDXID"].as_str().unwrap_or("package")
        );
        let mut s = Sighting::new(
            &format!("import:{label}"),
            &tool,
            &loc,
            "manifest-analysis",
            0.8,
        );
        s.pqc_status = Some(status);
        s.posture_score = Some(PostureEngine::score_pqc_status(&status));
        let r = b.inventory_mut().add_library(&facts, &s);
        if let Some(id) = p["SPDXID"].as_str() {
            b.inventory_mut().annotate(
                &r,
                Property::new("quantawatch:importedRef", format!("{label}:{id}")),
            );
        }
    }
    report
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::json;

    /// Shaped like IBM cbomkit / sonar-cryptography output (CycloneDX 1.6).
    pub(crate) fn cbomkit_doc() -> Value {
        json!({
          "bomFormat": "CycloneDX",
          "specVersion": "1.6",
          "serialNumber": "urn:uuid:8e7b2a37-2c55-4fc9-9c1f-1f2e8d3b9a10",
          "version": 1,
          "metadata": {
            "timestamp": "2026-11-30T10:00:00Z",
            "tools": { "services": [], "components": [
              { "type": "application", "name": "CBOMkit", "version": "1.4.0" }
            ]}
          },
          "components": [
            {
              "type": "cryptographic-asset",
              "bom-ref": "c1",
              "name": "AES128-GCM",
              "evidence": {
                "occurrences": [
                  { "location": "src/main/java/Crypto.java", "line": 42, "offset": 7,
                    "additionalContext": "javax.crypto.Cipher#getInstance" }
                ]
              },
              "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                  "primitive": "ae", "mode": "gcm", "parameterSetIdentifier": "128",
                  "executionEnvironment": "software-plain-ram",
                  "implementationPlatform": "x86_64",
                  "certificationLevel": ["none"],
                  "cryptoFunctions": ["encrypt"]
                },
                "oid": "2.16.840.1.101.3.4.1.6"
              }
            },
            {
              "type": "cryptographic-asset",
              "bom-ref": "c2",
              "name": "SHA256withRSA",
              "evidence": { "occurrences": [ { "location": "src/main/java/Sign.java", "line": 9 } ] },
              "cryptoProperties": { "assetType": "algorithm",
                "algorithmProperties": { "primitive": "signature", "cryptoFunctions": ["sign"] } }
            },
            {
              "type": "cryptographic-asset",
              "bom-ref": "c3",
              "name": "secret-key",
              "cryptoProperties": { "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": { "type": "secret-key", "size": 128,
                  "algorithmRef": "c1" } }
            },
            {
              "type": "cryptographic-asset",
              "bom-ref": "c4",
              "name": "FancyPQ-9000",
              "cryptoProperties": { "assetType": "algorithm",
                "algorithmProperties": { "primitive": "kem", "variant": "legacy-1.5-field" } }
            },
            { "type": "library", "bom-ref": "lib1", "name": "bcrypt", "version": "4.1.2",
              "purl": "pkg:pypi/bcrypt@4.1.2" },
            { "type": "library", "bom-ref": "lib2", "name": "left-pad", "version": "1.3.0",
              "purl": "pkg:npm/left-pad@1.3.0" }
          ],
          "dependencies": [ { "ref": "c3", "dependsOn": ["c1"] } ]
        })
    }

    #[test]
    fn imports_a_cbomkit_cbom_with_provenance() {
        let imp = import_document(&cbomkit_doc(), "cbomkit").unwrap();
        assert_eq!(imp.report.kind, DocumentKind::CyclonedxCbom);
        assert_eq!(imp.report.crypto_assets, 4);
        assert_eq!(imp.report.libraries, 1);
        assert_eq!(imp.report.skipped, 1, "left-pad is not crypto");
        assert_eq!(imp.report.producer.as_deref(), Some("CBOMkit 1.4.0"));

        let aes = imp.bom.component("crypto/algorithm/aes-128-gcm").unwrap();
        assert_eq!(aes.occurrences()[0].line, Some(42));
        assert!(aes.sources().contains(&"import:cbomkit"));
        let ap = aes
            .crypto_properties
            .as_ref()
            .unwrap()
            .algorithm_properties
            .as_ref()
            .unwrap();
        assert_eq!(
            ap.execution_environment.as_deref(),
            Some("software-plain-ram")
        );
        assert_eq!(ap.implementation_platform.as_deref(), Some("x86_64"));
        assert!(aes
            .properties
            .iter()
            .any(|p| p.name == "quantawatch:importedRef" && p.value == "cbomkit:c1"));
        // Unknown algorithm kept, with the importer's primitive.
        let fancy = imp.bom.component("crypto/algorithm/fancypq-9000").unwrap();
        assert_eq!(
            fancy
                .crypto_properties
                .as_ref()
                .unwrap()
                .algorithm_properties
                .as_ref()
                .unwrap()
                .primitive,
            "kem"
        );
        // SBOM package -> crypto library providing bcrypt.
        let lib = imp.bom.component("pkg:pypi/bcrypt").unwrap();
        assert_eq!(lib.version.as_deref(), Some("4.1.2"));
        assert_eq!(lib.purl.as_deref(), Some("pkg:pypi/bcrypt@4.1.2"));
        // Key -> algorithm relationship preserved.
        assert!(imp
            .bom
            .dependencies
            .iter()
            .any(|d| d.reference.starts_with("crypto/key/")
                && d.depends_on
                    .contains(&"crypto/algorithm/aes-128-gcm".to_string())));
        assert!(imp
            .bom
            .metadata
            .properties
            .iter()
            .any(|p| p.name == "quantawatch:import" && p.value.contains("label=cbomkit")));
    }

    #[test]
    fn imports_an_spdx_sbom() {
        let doc = json!({
          "spdxVersion": "SPDX-2.3",
          "SPDXID": "SPDXRef-DOCUMENT",
          "name": "payments-service",
          "creationInfo": { "creators": ["Tool: syft-1.0.0"], "created": "2026-11-30T00:00:00Z" },
          "packages": [
            { "SPDXID": "SPDXRef-ring", "name": "ring", "versionInfo": "0.17.8",
              "externalRefs": [ { "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl", "referenceLocator": "pkg:cargo/ring@0.17.8" } ] },
            { "SPDXID": "SPDXRef-serde", "name": "serde", "versionInfo": "1.0.0" },
            { "SPDXID": "SPDXRef-pycrypto", "name": "pycrypto", "versionInfo": "2.6.1" }
          ]
        });
        let imp = import_document(&doc, "syft").unwrap();
        assert_eq!(imp.report.kind, DocumentKind::SpdxSbom);
        assert_eq!(imp.report.libraries, 2);
        assert_eq!(imp.report.skipped, 1);
        let ring = imp.bom.component("pkg:cargo/ring").unwrap();
        assert_eq!(ring.purl.as_deref(), Some("pkg:cargo/ring@0.17.8"));
        assert_eq!(
            ring.occurrences()[0].location,
            "sbom:payments-service#SPDXRef-ring"
        );
        let weak = imp.bom.component("pkg:generic/pycrypto").unwrap();
        assert_eq!(weak.pqc_status, PqcStatus::ClassicalWeak);
        // ring provides algorithms.
        assert!(imp
            .bom
            .dependencies
            .iter()
            .any(|d| d.reference == "pkg:cargo/ring" && !d.provides.is_empty()));
    }

    #[test]
    fn rejects_unknown_documents() {
        assert!(import_document(&json!({"hello": 1}), "x").is_err());
    }

    #[test]
    fn merge_correlates_across_documents() {
        // QuantaWatch saw AES-128-GCM on the wire; cbomkit saw it in code.
        let mut b = CbomBuilder::new();
        b.inventory_mut().add_algorithm(
            "AES-128-GCM",
            Some(&Sighting::new(
                "tls-endpoint",
                "tls",
                "api:443",
                "dynamic-analysis",
                0.95,
            )),
        );
        let ours = b.build("gw");
        let theirs = import_document(&cbomkit_doc(), "cbomkit").unwrap().bom;
        let merged = merge(&[ours, theirs], "gw");
        let aes = merged.component("crypto/algorithm/aes-128-gcm").unwrap();
        assert_eq!(
            aes.occurrences().len(),
            2,
            "wire + code sighting, one asset"
        );
        let mut src = aes.sources();
        src.sort();
        assert_eq!(src, vec!["import:cbomkit", "tls-endpoint"]);
        assert_eq!(
            merged.posture.total_assets as usize,
            merged.components.len()
        );
    }

    #[test]
    fn quantawatch_cbom_round_trips_losslessly() {
        let theirs = import_document(&cbomkit_doc(), "cbomkit").unwrap().bom;
        let json = serde_json::to_value(&theirs).unwrap();
        let again = import_document(&json, "self").unwrap();
        assert_eq!(again.report.kind, DocumentKind::QuantawatchCbom);
        let refs = |b: &CryptoBom| {
            let mut v: Vec<String> = b.components.iter().map(|c| c.bom_ref.clone()).collect();
            v.sort();
            v
        };
        assert_eq!(refs(&theirs), refs(&again.bom));
        assert_eq!(theirs.dependencies.len(), again.bom.dependencies.len());
    }
}
