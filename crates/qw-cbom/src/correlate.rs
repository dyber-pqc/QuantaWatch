//! One asset, many sightings.
//!
//! The same certificate can be seen on a TLS endpoint, in a Kubernetes TLS
//! secret, in ACM / Key Vault, in a Java keystore and by a host agent. A CBOM
//! that lists it five times overstates the inventory and hides the fact that
//! rotating it is *one* change touching five places. The [`Inventory`] keys
//! every asset by its cryptographic identity and folds each new sighting into
//! the existing component as another `evidence.occurrences` entry:
//!
//! | asset                   | identity (= `bom-ref`)                                 |
//! |-------------------------|--------------------------------------------------------|
//! | certificate             | `crypto/certificate/sha256:<DER SHA-256>`              |
//! | key (public/private)    | `crypto/key/sha256:<SubjectPublicKeyInfo SHA-256>`     |
//! | algorithm               | `crypto/algorithm/<canonical name>`                    |
//! | protocol configuration  | `crypto/protocol/<type>-<version>/<suite digest>`      |
//! | library                 | its package URL without version (`pkg:cargo/ring`)     |
//!
//! When a source cannot supply a fingerprint the identity falls back to a
//! digest of the descriptive fields (subject, issuer, serial, expiry), which
//! still collapses repeated scans of the same thing but can never merge two
//! genuinely different certificates.
//!
//! Sources supply fingerprints through the finding-metadata keys in
//! [`meta`]; the TLS and certificate scanners already do.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use qw_crypto::sha3_256_hex;
use qw_scanner::PqcStatus;

use crate::catalog::{self, AlgorithmInfo};
use crate::model::*;
use crate::PostureEngine;

/// Finding-metadata keys a scanner or connector sets so its sightings
/// correlate: the certificate / key identity keys defined next to the
/// scanners' certificate parser, plus a few protocol and provenance keys.
pub mod meta {
    pub use qw_scanner::certinfo::meta::*;
    /// TLS key-exchange group (e.g. `X25519MLKEM768`).
    pub const KEY_EXCHANGE_GROUP: &str = "key_exchange_group";
    /// Discovery source kind override (e.g. `kubernetes-secret`, `aws-acm`).
    pub const SOURCE: &str = "source";
    /// Package version for library findings.
    pub const VERSION: &str = "version";
}

/// Where and how one sighting was made.
#[derive(Debug, Clone)]
pub struct Sighting {
    /// Discovery source kind: `tls-endpoint`, `kubernetes-secret`, `aws-acm`,
    /// `azure-key-vault`, `keystore`, `host-agent`, `dependency-manifest`,
    /// `source-code`, `certificate-file`, `import:<label>`, ...
    pub source: String,
    /// Scanner / tool that made it.
    pub scanner: String,
    /// File path, `host:port`, or resource identifier.
    pub location: String,
    pub line: Option<u32>,
    pub symbol: Option<String>,
    /// CycloneDX identity technique (`dynamic-analysis`, `manifest-analysis`, ...).
    pub technique: String,
    /// 0..=1
    pub confidence: f64,
    /// PQC status the source assessed, if any (else derived from the catalog).
    pub pqc_status: Option<PqcStatus>,
    /// Posture score the source assessed, if any.
    pub posture_score: Option<f64>,
    /// `bom-ref` of the interface the asset was used through at `location`:
    /// the protocol configuration a cipher-suite algorithm was negotiated in,
    /// the certificate a signature algorithm / public key belongs to, the key
    /// an algorithm parameterizes, the service a protocol serves. Recorded in
    /// the occurrence's `additionalContext` as `usedBy=<bom-ref>`, so every
    /// observed use names the specific interface rather than appearing once
    /// globally.
    pub used_by: Option<String>,
}

impl Sighting {
    pub fn new(
        source: &str,
        scanner: &str,
        location: &str,
        technique: &str,
        confidence: f64,
    ) -> Self {
        Sighting {
            source: source.to_string(),
            scanner: scanner.to_string(),
            location: normalize_location(location),
            line: None,
            symbol: None,
            technique: technique.to_string(),
            confidence: confidence.clamp(0.0, 1.0),
            pqc_status: None,
            posture_score: None,
            used_by: None,
        }
    }

    /// This sighting, as a use through the interface `bom_ref`.
    pub fn via(&self, bom_ref: &str) -> Sighting {
        let mut s = self.clone();
        s.used_by = Some(bom_ref.to_string());
        s
    }

    fn occurrence(&self) -> Option<Occurrence> {
        if self.location.is_empty() {
            return None;
        }
        Some(Occurrence {
            location: self.location.clone(),
            line: self.line,
            offset: None,
            symbol: self.symbol.clone(),
            additional_context: Some(match &self.used_by {
                Some(u) => format!(
                    "source={}; scanner={}; usedBy={u}",
                    self.source, self.scanner
                ),
                None => format!("source={}; scanner={}", self.source, self.scanner),
            }),
        })
    }

    fn method(&self) -> IdentityMethod {
        IdentityMethod {
            technique: self.technique.clone(),
            confidence: round3(self.confidence),
            value: Some(self.source.clone()),
        }
    }
}

/// Normalize a path-like location for cross-platform stability: backslashes
/// to `/`, and a leading `./` dropped.
pub fn normalize_location(p: &str) -> String {
    let s = p.trim().replace('\\', "/");
    s.strip_prefix("./").unwrap_or(&s).to_string()
}

/// Facts about a certificate sighting.
#[derive(Debug, Clone, Default)]
pub struct CertFacts {
    pub subject: Option<String>,
    pub issuer: Option<String>,
    pub serial: Option<String>,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    /// Signature algorithm (name or OID).
    pub signature_algorithm: Option<String>,
    /// Subject public key algorithm (name or OID).
    pub public_key_algorithm: Option<String>,
    pub public_key_bits: Option<u32>,
    pub sha256: Option<String>,
    pub spki_sha256: Option<String>,
    /// `X.509` unless stated.
    pub format: Option<String>,
    /// File extension, e.g. `pem`, `crt`.
    pub extension: Option<String>,
}

/// Facts about a key / secret sighting.
#[derive(Debug, Clone, Default)]
pub struct KeyFacts {
    pub name: String,
    /// CycloneDX related-crypto-material type: private-key, public-key,
    /// secret-key, key, password, token, credential, ...
    pub material_type: String,
    pub algorithm: Option<String>,
    pub size: Option<u32>,
    pub spki_sha256: Option<String>,
    /// Provider key identifier (KMS ARN, Key Vault key id, keystore alias).
    pub id: Option<String>,
    pub state: Option<String>,
    pub created: Option<DateTime<Utc>>,
    pub expires: Option<DateTime<Utc>>,
    pub format: Option<String>,
}

/// Facts about a protocol sighting.
#[derive(Debug, Clone, Default)]
pub struct ProtocolFacts {
    /// tls | ssh | ipsec | ike | other
    pub protocol_type: String,
    /// `1.3`, `2.0`
    pub version: Option<String>,
    pub cipher_suites: Vec<String>,
    /// Algorithms negotiated outside the suite (key-exchange group, SSH kex /
    /// host-key / cipher / MAC).
    pub algorithms: Vec<String>,
    /// Identity override. A TLS configuration is identified by what it
    /// negotiates (so one config on many endpoints is one asset); an SSH
    /// server reports its algorithm families one finding at a time, so it is
    /// identified by endpoint and the families merge into one component.
    pub instance: Option<String>,
}

/// Facts about a library sighting.
#[derive(Debug, Clone, Default)]
pub struct LibraryFacts {
    pub name: String,
    pub version: Option<String>,
    /// cargo | npm | pip | go | maven | rubygems | composer | ...
    pub ecosystem: Option<String>,
    /// Explicit package URL (e.g. from an SBOM); derived when absent.
    pub purl: Option<String>,
}

/// Facts about an AI/ML model artifact (an AI-BOM entry).
#[derive(Debug, Clone, Default)]
pub struct ModelFacts {
    pub name: String,
    /// safetensors | gguf | onnx | pytorch-zip | pickle | joblib | keras | ...
    pub format: Option<String>,
    /// Lowercase hex SHA-256 of the file, when it was hashed.
    pub sha256: Option<String>,
    pub architecture: Option<String>,
    pub parameters: Option<String>,
    pub quantization: Option<String>,
    pub license: Option<String>,
    pub base_model: Option<String>,
    pub producer: Option<String>,
    pub size_bytes: Option<String>,
    /// The format runs code when loaded (pickle, Keras Lambda).
    pub executes_code_on_load: Option<bool>,
    /// none | sigstore | unknown
    pub signature: Option<String>,
    /// Key algorithm of the signer (e.g. `ECDSA-P256`), when signed.
    pub signature_algorithm: Option<String>,
    pub signature_key_size: Option<u32>,
    pub signature_identity: Option<String>,
    /// true | false | unknown: the signature bundle lists this file's digest.
    pub signature_digest_match: Option<String>,
}

/// The correlating inventory. Components are keyed by `bom-ref`, which *is*
/// the asset's identity, so adding a second sighting of the same asset merges.
#[derive(Debug, Default, Clone)]
pub struct Inventory {
    components: BTreeMap<String, CryptoComponent>,
    depends_on: BTreeMap<String, BTreeSet<String>>,
    provides: BTreeMap<String, BTreeSet<String>>,
}

impl Inventory {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.components.len()
    }

    pub fn is_empty(&self) -> bool {
        self.components.is_empty()
    }

    pub fn get(&self, bom_ref: &str) -> Option<&CryptoComponent> {
        self.components.get(bom_ref)
    }

    pub fn components(&self) -> impl Iterator<Item = &CryptoComponent> {
        self.components.values()
    }

    /// Record `from` depends on `to`.
    pub fn depend(&mut self, from: &str, to: &str) {
        if from != to {
            self.depends_on
                .entry(from.to_string())
                .or_default()
                .insert(to.to_string());
        }
    }

    /// Record `from` provides (implements) `to`.
    pub fn provide(&mut self, from: &str, to: &str) {
        if from != to {
            self.provides
                .entry(from.to_string())
                .or_default()
                .insert(to.to_string());
        }
    }

    /// Attach a property (e.g. import provenance) to an existing component.
    pub fn annotate(&mut self, bom_ref: &str, prop: Property) {
        if let Some(c) = self.components.get_mut(bom_ref) {
            c.properties.push(prop);
            tidy(c);
        }
    }

    /// Insert a component, or merge it into the existing one with the same
    /// `bom-ref` (union of occurrences, sources and identity methods; worst PQC
    /// status; missing descriptive fields filled in).
    pub fn upsert(&mut self, c: CryptoComponent) -> String {
        let r = c.bom_ref.clone();
        match self.components.get_mut(&r) {
            Some(existing) => merge_component(existing, c),
            None => {
                let mut c = c;
                tidy(&mut c);
                self.components.insert(r.clone(), c);
            }
        }
        r
    }

    /// An algorithm, by name / alias / OID. `sighting` is where it was seen
    /// in use (provenance `observed`); `None` records the algorithm with no
    /// evidence at all — prefer [`Inventory::infer_algorithm`] for one only
    /// implied by a library, so the document says where the inference came
    /// from.
    pub fn add_algorithm(&mut self, name: &str, sighting: Option<&Sighting>) -> String {
        let mut comp = algorithm_component(name);
        comp.evidence = sighting.map(|s| evidence_for(s, "name", None));
        comp.properties = source_props(sighting);
        if sighting.is_some() {
            comp.properties
                .push(Property::new(PROP_PROVENANCE, PROVENANCE_OBSERVED));
        }
        self.upsert(comp)
    }

    /// An algorithm implied by a library's catalogued capabilities (see
    /// [`catalog::library_algorithms`]), never seen in use. It carries
    /// provenance `inferred-from-library:<library bom-ref>` and identity
    /// evidence at [`INFERRED_CONFIDENCE`] — below any observed sighting — and
    /// no occurrences: the library's occurrences say where it is. When the
    /// same algorithm is also observed, the observed evidence and occurrences
    /// merge in and both provenances are listed.
    pub fn infer_algorithm(&mut self, name: &str, library_ref: &str) -> String {
        let mut comp = algorithm_component(name);
        let why = format!("{PROVENANCE_INFERRED_PREFIX}{library_ref}");
        comp.evidence = Some(ComponentEvidence {
            identity: vec![IdentityEvidence {
                field: "name".into(),
                confidence: Some(INFERRED_CONFIDENCE),
                concluded_value: None,
                methods: vec![IdentityMethod {
                    technique: "other".into(),
                    confidence: INFERRED_CONFIDENCE,
                    value: Some(why.clone()),
                }],
            }],
            occurrences: Vec::new(),
        });
        comp.properties = vec![Property::new(PROP_PROVENANCE, why)];
        self.upsert(comp)
    }

    /// A certificate plus its signature algorithm and subject public key.
    pub fn add_certificate(&mut self, f: &CertFacts, s: &Sighting) -> String {
        let fp = f.sha256.as_deref().map(normalize_fp);
        let cert_ref = match &fp {
            Some(fp) => format!("crypto/certificate/sha256:{fp}"),
            None => format!(
                "crypto/certificate/{}",
                short_digest(&[
                    f.subject.as_deref().unwrap_or(""),
                    f.issuer.as_deref().unwrap_or(""),
                    f.serial.as_deref().unwrap_or(""),
                    &f.not_after.map(|t| t.to_rfc3339()).unwrap_or_default(),
                    f.signature_algorithm.as_deref().unwrap_or(""),
                ])
            ),
        };

        // Signature algorithm and public key: in use wherever the certificate
        // is, through the certificate.
        let via_cert = s.via(&cert_ref);
        let sig_ref = f
            .signature_algorithm
            .as_deref()
            .filter(|a| !a.trim().is_empty())
            .map(|a| self.add_algorithm(a, Some(&via_cert)));

        // Subject public key: its own component, keyed by SPKI so the same key
        // found bare (Key Vault, keystore) correlates with the certificate.
        let key_alg = f
            .public_key_algorithm
            .as_deref()
            .and_then(|a| catalog::key_algorithm(a, f.public_key_bits).map(|i| i.name.to_string()))
            .or_else(|| f.public_key_algorithm.clone());
        let pk_ref = if key_alg.is_some() || f.spki_sha256.is_some() {
            let name = format!(
                "{} key ({})",
                key_alg.as_deref().unwrap_or("unknown"),
                f.subject.as_deref().map(common_name).unwrap_or_default()
            );
            let key = KeyFacts {
                name,
                material_type: "public-key".into(),
                algorithm: key_alg.clone(),
                size: f.public_key_bits,
                spki_sha256: f.spki_sha256.clone(),
                id: f
                    .spki_sha256
                    .is_none()
                    .then(|| format!("{cert_ref}#public-key")),
                format: Some("SubjectPublicKeyInfo".into()),
                ..Default::default()
            };
            Some(self.add_key(&key, &via_cert))
        } else {
            None
        };

        let sig_pqc = f
            .signature_algorithm
            .as_deref()
            .and_then(catalog::lookup)
            .map(|i| i.pqc)
            .unwrap_or(PqcStatus::Unknown);
        let pqc = s.pqc_status.unwrap_or(sig_pqc);
        let name = f
            .subject
            .as_deref()
            .map(common_name)
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| "certificate".into());
        let comp = CryptoComponent {
            bom_ref: cert_ref.clone(),
            component_type: "cryptographic-asset".into(),
            name,
            version: None,
            description: None,
            purl: None,
            hashes: Vec::new(),
            model_card: None,
            crypto_properties: Some(CryptoProperties {
                asset_type: "certificate".into(),
                certificate_properties: Some(CertificateProperties {
                    subject_name: f.subject.clone(),
                    issuer_name: f.issuer.clone(),
                    not_valid_before: f.not_before,
                    not_valid_after: f.not_after,
                    signature_algorithm_ref: sig_ref.clone(),
                    subject_public_key_ref: pk_ref.clone(),
                    certificate_format: Some(f.format.clone().unwrap_or_else(|| "X.509".into())),
                    certificate_extension: f.extension.clone(),
                }),
                ..Default::default()
            }),
            evidence: Some(evidence_for(
                s,
                if fp.is_some() { "hash" } else { "name" },
                fp.as_ref().map(|f| format!("sha256:{f}")),
            )),
            posture_score: s
                .posture_score
                .unwrap_or_else(|| PostureEngine::score_pqc_status(&pqc)),
            pqc_status: pqc,
            properties: cert_props(f, s),
        };
        let r = self.upsert(comp);
        if let Some(sr) = &sig_ref {
            self.depend(&r, sr);
        }
        if let Some(pr) = &pk_ref {
            self.depend(&r, pr);
        }
        r
    }

    /// A key or secret (related crypto material).
    pub fn add_key(&mut self, k: &KeyFacts, s: &Sighting) -> String {
        let key_ref = match (&k.spki_sha256, &k.id) {
            (Some(fp), _) => format!("crypto/key/sha256:{}", normalize_fp(fp)),
            (None, Some(id)) => format!("crypto/key/{}", short_digest(&[id])),
            (None, None) => format!(
                "crypto/key/{}",
                short_digest(&[&k.material_type, &k.name, &s.location])
            ),
        };
        let alg_ref = k
            .algorithm
            .as_deref()
            .filter(|a| !a.trim().is_empty())
            .map(|a| {
                let name = catalog::key_algorithm(a, k.size)
                    .map(|i| i.name.to_string())
                    .unwrap_or_else(|| a.to_string());
                self.add_algorithm(&name, Some(&s.via(&key_ref)))
            });
        let alg_pqc = alg_ref
            .as_deref()
            .and_then(|r| self.components.get(r))
            .map(|c| c.pqc_status)
            .unwrap_or(PqcStatus::Unknown);
        let pqc = s.pqc_status.unwrap_or(alg_pqc);
        let comp = CryptoComponent {
            bom_ref: key_ref.clone(),
            component_type: "cryptographic-asset".into(),
            name: k.name.clone(),
            version: None,
            description: None,
            purl: None,
            hashes: Vec::new(),
            model_card: None,
            crypto_properties: Some(CryptoProperties {
                asset_type: "related-crypto-material".into(),
                related_crypto_material_properties: Some(RelatedCryptoMaterialProperties {
                    material_type: k.material_type.clone(),
                    id: k.id.clone(),
                    state: k.state.as_deref().and_then(normalize_key_state),
                    algorithm_ref: alg_ref.clone(),
                    creation_date: k.created,
                    expiration_date: k.expires,
                    size: k.size,
                    format: k.format.clone(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            evidence: Some(evidence_for(
                s,
                if k.spki_sha256.is_some() {
                    "hash"
                } else {
                    "name"
                },
                k.spki_sha256
                    .as_deref()
                    .map(|f| format!("sha256:{}", normalize_fp(f))),
            )),
            posture_score: s
                .posture_score
                .unwrap_or_else(|| PostureEngine::score_pqc_status(&pqc)),
            pqc_status: pqc,
            properties: source_props(Some(s)),
        };
        let r = self.upsert(comp);
        if let Some(a) = &alg_ref {
            self.depend(&r, a);
        }
        r
    }

    /// A negotiated protocol configuration plus its cipher-suite algorithms.
    pub fn add_protocol(&mut self, p: &ProtocolFacts, s: &Sighting) -> String {
        let ptype = match p.protocol_type.to_lowercase().as_str() {
            t @ ("tls" | "ssh" | "ipsec" | "ike" | "sstp" | "wpa") => t.to_string(),
            "" => "unknown".to_string(),
            _ => "other".to_string(),
        };
        // Resolve every suite and algorithm to its identity first, without
        // inserting anything: the protocol's own identity depends on them, and
        // each algorithm's occurrence must name the protocol it was used in.
        let mut suites = Vec::new();
        let mut suite_algs: Vec<String> = Vec::new();
        for raw in p.cipher_suites.iter().filter(|c| !c.trim().is_empty()) {
            match catalog::decompose_tls_suite(raw).filter(|_| ptype == "tls") {
                Some(d) => {
                    suite_algs.extend(d.algorithms.iter().map(|a| a.to_string()));
                    suites.push(CipherSuite {
                        name: Some(d.name),
                        algorithms: d.algorithms.iter().map(|a| algorithm_ref(a)).collect(),
                        identifiers: d
                            .identifier
                            .map(|i| vec![i.to_string()])
                            .unwrap_or_default(),
                    });
                }
                None => {
                    suite_algs.push(raw.to_string());
                    suites.push(CipherSuite {
                        name: Some(raw.trim().to_string()),
                        algorithms: vec![algorithm_ref(raw)],
                        identifiers: Vec::new(),
                    });
                }
            }
        }
        let extra_algs: Vec<&String> = p
            .algorithms
            .iter()
            .filter(|a| !a.trim().is_empty())
            .collect();
        let mut extra = Vec::new();
        for a in &extra_algs {
            let r = algorithm_ref(a);
            if !extra.contains(&r) {
                extra.push(r);
            }
        }
        let version = p.version.as_deref().map(protocol_version);
        let suite_key: Vec<String> = suites
            .iter()
            .filter_map(|c| c.name.clone())
            .chain(extra.iter().cloned())
            .collect();
        let identity = match &p.instance {
            Some(i) => short_digest(&[i]),
            None => short_digest(&suite_key.iter().map(String::as_str).collect::<Vec<_>>()),
        };
        let bom_ref = format!(
            "crypto/protocol/{ptype}-{}/{identity}",
            version.as_deref().unwrap_or("unknown"),
        );
        let name = match &version {
            Some(v) => format!("{} {v}", ptype.to_uppercase()),
            None => ptype.to_uppercase(),
        };
        // Now record each algorithm as used *through this protocol* here.
        let via_proto = s.via(&bom_ref);
        let mut alg_refs: BTreeSet<String> = BTreeSet::new();
        for a in suite_algs.iter().chain(extra_algs.iter().copied()) {
            alg_refs.insert(self.add_algorithm(a, Some(&via_proto)));
        }
        let alg_pqc = catalog::worst_status(
            alg_refs
                .iter()
                .filter_map(|r| self.components.get(r))
                .map(|c| c.pqc_status),
        );
        let pqc = s.pqc_status.unwrap_or(alg_pqc);
        let comp = CryptoComponent {
            bom_ref: bom_ref.clone(),
            component_type: "cryptographic-asset".into(),
            name,
            version: version.clone(),
            description: None,
            purl: None,
            hashes: Vec::new(),
            model_card: None,
            crypto_properties: Some(CryptoProperties {
                asset_type: "protocol".into(),
                protocol_properties: Some(ProtocolProperties {
                    protocol_type: ptype,
                    version,
                    cipher_suites: suites,
                    crypto_ref_array: extra,
                }),
                ..Default::default()
            }),
            evidence: Some(evidence_for(s, "name", None)),
            posture_score: s
                .posture_score
                .unwrap_or_else(|| PostureEngine::score_pqc_status(&pqc)),
            pqc_status: pqc,
            properties: source_props(Some(s)),
        };
        let r = self.upsert(comp);
        for a in &alg_refs {
            self.depend(&r, a);
        }
        r
    }

    /// A crypto library, plus the algorithms it provides.
    pub fn add_library(&mut self, l: &LibraryFacts, s: &Sighting) -> String {
        let ptype = purl_type(l.ecosystem.as_deref().unwrap_or(""));
        let base = l
            .purl
            .as_deref()
            .map(|p| p.split(['@', '?', '#']).next().unwrap_or(p).to_string())
            .unwrap_or_else(|| format!("pkg:{ptype}/{}", purl_name(&l.name)));
        let purl = match (&l.purl, &l.version) {
            (Some(p), _) => Some(p.clone()),
            (None, Some(v)) => Some(format!("{base}@{v}")),
            (None, None) => Some(base.clone()),
        };
        let pqc = s.pqc_status.unwrap_or(PqcStatus::Unknown);
        let comp = CryptoComponent {
            bom_ref: base.clone(),
            component_type: "library".into(),
            name: l.name.clone(),
            version: l.version.clone(),
            description: None,
            purl,
            hashes: Vec::new(),
            model_card: None,
            crypto_properties: None,
            evidence: Some(evidence_for(s, "purl", None)),
            posture_score: s
                .posture_score
                .unwrap_or_else(|| PostureEngine::score_pqc_status(&pqc)),
            pqc_status: pqc,
            properties: source_props(Some(s)),
        };
        let r = self.upsert(comp);
        for a in catalog::library_algorithms(&l.name) {
            let ar = self.infer_algorithm(a, &r);
            self.provide(&r, &ar);
        }
        r
    }

    /// An AI/ML model artifact: a CycloneDX `machine-learning-model`
    /// component with its file digest and a model card, depending on the
    /// algorithm of the key that signed it (if any), so a classical model
    /// signature joins the crypto migration like any other signature.
    pub fn add_model(&mut self, m: &ModelFacts, s: &Sighting) -> String {
        let sha = m
            .sha256
            .as_deref()
            .map(normalize_fp)
            .filter(|h| h.len() == 64);
        let model_ref = match &sha {
            Some(h) => format!("model/sha256:{h}"),
            None => format!("model/{}", short_digest(&[&m.name, &s.location])),
        };
        let alg_ref = m
            .signature_algorithm
            .as_deref()
            .filter(|a| !a.trim().is_empty() && !a.eq_ignore_ascii_case("unknown"))
            .map(|a| {
                let name = catalog::key_algorithm(a, m.signature_key_size)
                    .map(|i| i.name.to_string())
                    .unwrap_or_else(|| a.to_string());
                self.add_algorithm(&name, Some(&s.via(&model_ref)))
            });
        let pqc = alg_ref
            .as_deref()
            .and_then(|r| self.components.get(r))
            .map(|c| c.pqc_status)
            .unwrap_or(PqcStatus::Unknown);

        let mut props = source_props(Some(s));
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.trim().is_empty()) {
                props.push(Property::new(format!("quantawatch:model:{k}"), v));
            }
        };
        put("format", m.format.clone());
        put("parameters", m.parameters.clone());
        put("quantization", m.quantization.clone());
        put("license", m.license.clone());
        put("baseModel", m.base_model.clone());
        put("producer", m.producer.clone());
        put("sizeBytes", m.size_bytes.clone());
        put(
            "executesCodeOnLoad",
            m.executes_code_on_load.map(|b| b.to_string()),
        );
        put("signature", m.signature.clone());
        put("signatureIdentity", m.signature_identity.clone());
        put("signatureDigestMatch", m.signature_digest_match.clone());

        let mut params = serde_json::Map::new();
        if let Some(a) = m.architecture.as_deref().filter(|a| !a.is_empty()) {
            params.insert("modelArchitecture".into(), a.into());
        }
        let model_card =
            (!params.is_empty()).then(|| serde_json::json!({ "modelParameters": params }));

        let comp = CryptoComponent {
            bom_ref: model_ref.clone(),
            component_type: "machine-learning-model".into(),
            name: m.name.clone(),
            version: None,
            description: None,
            purl: None,
            hashes: sha
                .iter()
                .map(|h| ComponentHash {
                    alg: "SHA-256".into(),
                    content: h.clone(),
                })
                .collect(),
            model_card,
            crypto_properties: None,
            evidence: Some(evidence_for(
                s,
                if sha.is_some() { "hash" } else { "name" },
                sha.as_ref().map(|h| format!("sha256:{h}")),
            )),
            // A signed model's readiness is its signature algorithm's.
            posture_score: match (&alg_ref, s.posture_score) {
                (None, Some(p)) => p,
                _ => PostureEngine::score_pqc_status(&pqc),
            },
            pqc_status: match alg_ref {
                Some(_) => pqc,
                None => s.pqc_status.unwrap_or(pqc),
            },
            properties: props,
        };
        let r = self.upsert(comp);
        if let Some(a) = &alg_ref {
            self.depend(&r, a);
        }
        r
    }

    /// The components (sorted by `bom-ref`) and the dependency graph. Each
    /// algorithm a library `provides` also names that library in a
    /// `quantawatch:providedBy` property, so the algorithm -> implementation
    /// link reads in both directions.
    pub fn into_parts(mut self) -> (Vec<CryptoComponent>, Vec<Dependency>) {
        for (lib, algs) in &self.provides {
            if !self.components.contains_key(lib) {
                continue;
            }
            for a in algs {
                if let Some(c) = self.components.get_mut(a) {
                    c.properties
                        .push(Property::new(PROP_PROVIDED_BY, lib.clone()));
                    tidy(c);
                }
            }
        }
        let mut refs: BTreeSet<String> = BTreeSet::new();
        refs.extend(self.depends_on.keys().cloned());
        refs.extend(self.provides.keys().cloned());
        let deps = refs
            .into_iter()
            .map(|r| Dependency {
                depends_on: self
                    .depends_on
                    .get(&r)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default(),
                provides: self
                    .provides
                    .get(&r)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default(),
                reference: r,
            })
            .collect();
        (self.components.into_values().collect(), deps)
    }

    /// Seed from an existing document (components + dependencies), so further
    /// sightings merge into it.
    pub fn from_bom(bom: &CryptoBom) -> Self {
        let mut inv = Inventory::new();
        for c in &bom.components {
            inv.upsert(c.clone());
        }
        for d in &bom.dependencies {
            for t in &d.depends_on {
                inv.depend(&d.reference, t);
            }
            for t in &d.provides {
                inv.provide(&d.reference, t);
            }
        }
        inv
    }
}

/// Provenance value of an asset a source saw in use.
pub const PROVENANCE_OBSERVED: &str = "observed";
/// Provenance prefix of an algorithm only implied by a library.
pub const PROVENANCE_INFERRED_PREFIX: &str = "inferred-from-library:";
/// Identity confidence of an inferred algorithm: below the lowest confidence
/// a real sighting gets (0.4 for a low-confidence finding).
pub const INFERRED_CONFIDENCE: f64 = 0.3;

/// The `bom-ref` an algorithm name resolves to, without inserting it.
pub fn algorithm_ref(name: &str) -> String {
    let display = catalog::lookup(name)
        .map(|i| i.name.to_string())
        .unwrap_or_else(|| name.trim().to_string());
    format!("crypto/algorithm/{}", slug(&display))
}

/// A bare algorithm component (no evidence, no properties).
fn algorithm_component(name: &str) -> CryptoComponent {
    let info = catalog::lookup(name);
    let display = info
        .map(|i| i.name.to_string())
        .unwrap_or_else(|| name.trim().to_string());
    let pqc = info.map(|i| i.pqc).unwrap_or(PqcStatus::Unknown);
    let props = match info {
        Some(i) => algorithm_properties(i),
        None => AlgorithmProperties {
            primitive: "unknown".into(),
            execution_environment: Some("unknown".into()),
            implementation_platform: Some("unknown".into()),
            certification_level: vec!["unknown".into()],
            crypto_functions: vec!["unknown".into()],
            ..Default::default()
        },
    };
    CryptoComponent {
        bom_ref: format!("crypto/algorithm/{}", slug(&display)),
        component_type: "cryptographic-asset".into(),
        name: display,
        version: None,
        description: None,
        purl: None,
        hashes: Vec::new(),
        model_card: None,
        crypto_properties: Some(CryptoProperties {
            asset_type: "algorithm".into(),
            algorithm_properties: Some(props),
            oid: info.and_then(|i| i.oid).map(str::to_string),
            ..Default::default()
        }),
        evidence: None,
        // The algorithm's own readiness, not the sighting's: a TLS finding
        // scores the whole connection, not each primitive in it.
        posture_score: PostureEngine::score_pqc_status(&pqc),
        pqc_status: pqc,
        properties: Vec::new(),
    }
}

/// Map a provider's key-state spelling (AWS KMS `Enabled`, Key Vault
/// `enabled: false`, ...) onto the CycloneDX 1.6 `state` enum. Anything that
/// does not map is dropped rather than emitted invalid.
pub fn normalize_key_state(state: &str) -> Option<String> {
    let s: String = state
        .trim()
        .to_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let v = match s.as_str() {
        "active" | "enabled" | "inuse" | "true" => "active",
        "preactivation" | "pending" | "pendingimport" | "creating" | "notyetvalid" => {
            "pre-activation"
        }
        "suspended" | "disabled" | "false" => "suspended",
        "deactivated"
        | "inactive"
        | "expired"
        | "pendingdeletion"
        | "pendingreplicadeletion"
        | "revoked" => "deactivated",
        "compromised" => "compromised",
        "destroyed" | "deleted" => "destroyed",
        _ => return None,
    };
    Some(v.to_string())
}

fn algorithm_properties(i: &AlgorithmInfo) -> AlgorithmProperties {
    AlgorithmProperties {
        primitive: i.primitive.into(),
        parameter_set_identifier: i.parameter_set.map(str::to_string),
        curve: i.curve.map(str::to_string),
        // What runs the algorithm is a property of the deployment, which a
        // scan does not observe: say so explicitly rather than omit it.
        execution_environment: Some("unknown".into()),
        implementation_platform: Some("unknown".into()),
        certification_level: vec!["unknown".into()],
        mode: i.mode.map(str::to_string),
        padding: i.padding.map(str::to_string),
        crypto_functions: i.functions.iter().map(|f| f.to_string()).collect(),
        classical_security_level: i.classical_bits,
        nist_quantum_security_level: Some(i.nist_level),
    }
}

fn evidence_for(s: &Sighting, field: &str, concluded: Option<String>) -> ComponentEvidence {
    ComponentEvidence {
        identity: vec![IdentityEvidence {
            field: field.into(),
            confidence: Some(round3(s.confidence)),
            concluded_value: concluded,
            methods: vec![s.method()],
        }],
        occurrences: s.occurrence().into_iter().collect(),
    }
}

fn source_props(s: Option<&Sighting>) -> Vec<Property> {
    s.map(|s| vec![Property::new(PROP_SOURCE, s.source.clone())])
        .unwrap_or_default()
}

fn cert_props(f: &CertFacts, s: &Sighting) -> Vec<Property> {
    let mut p = source_props(Some(s));
    if let Some(serial) = &f.serial {
        p.push(Property::new(
            "quantawatch:certificate:serial",
            serial.clone(),
        ));
    }
    if let Some(fp) = &f.sha256 {
        p.push(Property::new(
            "quantawatch:certificate:sha256",
            normalize_fp(fp),
        ));
    }
    p
}

/// Merge `b` into `a` (same identity).
fn merge_component(a: &mut CryptoComponent, b: CryptoComponent) {
    if a.version.is_none() {
        a.version = b.version;
    }
    if a.description.is_none() {
        a.description = b.description;
    }
    for h in b.hashes {
        if !a.hashes.contains(&h) {
            a.hashes.push(h);
        }
    }
    if a.model_card.is_none() {
        a.model_card = b.model_card;
    }
    match (&a.purl, b.purl) {
        // Prefer the versioned purl.
        (Some(pa), Some(pb)) if !pa.contains('@') && pb.contains('@') => a.purl = Some(pb),
        (None, pb) => a.purl = pb,
        _ => {}
    }
    match (&mut a.crypto_properties, b.crypto_properties) {
        (Some(ca), Some(cb)) => merge_crypto(ca, cb),
        (None, cb) => a.crypto_properties = cb,
        _ => {}
    }
    match (&mut a.evidence, b.evidence) {
        (Some(ea), Some(eb)) => {
            for idb in eb.identity {
                match ea.identity.iter_mut().find(|i| i.field == idb.field) {
                    Some(ia) => {
                        ia.confidence = max_opt(ia.confidence, idb.confidence);
                        if ia.concluded_value.is_none() {
                            ia.concluded_value = idb.concluded_value;
                        }
                        for m in idb.methods {
                            match ia
                                .methods
                                .iter_mut()
                                .find(|x| x.technique == m.technique && x.value == m.value)
                            {
                                Some(x) => x.confidence = x.confidence.max(m.confidence),
                                None => ia.methods.push(m),
                            }
                        }
                    }
                    None => ea.identity.push(idb),
                }
            }
            ea.occurrences.extend(eb.occurrences);
        }
        (None, eb) => a.evidence = eb,
        _ => {}
    }
    // Worst case wins: a certificate weak anywhere is weak.
    if PostureEngine::score_pqc_status(&b.pqc_status)
        < PostureEngine::score_pqc_status(&a.pqc_status)
        || a.pqc_status == PqcStatus::Unknown
    {
        a.pqc_status = b.pqc_status;
    }
    a.posture_score = a.posture_score.min(b.posture_score);
    a.properties.extend(b.properties);
    tidy(a);
}

fn merge_crypto(a: &mut CryptoProperties, b: CryptoProperties) {
    if a.oid.is_none() {
        a.oid = b.oid;
    }
    match (&mut a.algorithm_properties, b.algorithm_properties) {
        (None, x) => a.algorithm_properties = x,
        (Some(pa), Some(pb)) if pa.primitive == "unknown" && pb.primitive != "unknown" => {
            *pa = pb;
        }
        (Some(pa), Some(pb)) => {
            // Fill what one source knows and the other does not (an imported
            // CBOM may know the execution environment or FIPS level).
            let unknown = |v: &Option<String>| v.as_deref().is_none_or(|x| x == "unknown");
            if unknown(&pa.execution_environment) && !unknown(&pb.execution_environment) {
                pa.execution_environment = pb.execution_environment;
            }
            if unknown(&pa.implementation_platform) && !unknown(&pb.implementation_platform) {
                pa.implementation_platform = pb.implementation_platform;
            }
            let lvl_unknown = |v: &Vec<String>| v.is_empty() || v.iter().all(|x| x == "unknown");
            if lvl_unknown(&pa.certification_level) && !lvl_unknown(&pb.certification_level) {
                pa.certification_level = pb.certification_level;
            }
            fill(
                &mut pa.parameter_set_identifier,
                pb.parameter_set_identifier,
            );
            fill(&mut pa.curve, pb.curve);
            fill(&mut pa.mode, pb.mode);
            fill(&mut pa.padding, pb.padding);
            fill(
                &mut pa.classical_security_level,
                pb.classical_security_level,
            );
            fill(
                &mut pa.nist_quantum_security_level,
                pb.nist_quantum_security_level,
            );
        }
        _ => {}
    }
    match (&mut a.certificate_properties, b.certificate_properties) {
        (None, x) => a.certificate_properties = x,
        (Some(pa), Some(pb)) => {
            fill(&mut pa.subject_name, pb.subject_name);
            fill(&mut pa.issuer_name, pb.issuer_name);
            fill(&mut pa.not_valid_before, pb.not_valid_before);
            fill(&mut pa.not_valid_after, pb.not_valid_after);
            fill(&mut pa.signature_algorithm_ref, pb.signature_algorithm_ref);
            fill(&mut pa.subject_public_key_ref, pb.subject_public_key_ref);
            fill(&mut pa.certificate_format, pb.certificate_format);
            fill(&mut pa.certificate_extension, pb.certificate_extension);
        }
        _ => {}
    }
    match (
        &mut a.related_crypto_material_properties,
        b.related_crypto_material_properties,
    ) {
        (None, x) => a.related_crypto_material_properties = x,
        (Some(pa), Some(pb)) => {
            // A private key seen alongside its public half is still one key
            // pair; keep the more specific type.
            if pa.material_type == "public-key" && pb.material_type == "private-key" {
                pa.material_type = pb.material_type;
            }
            fill(&mut pa.id, pb.id);
            fill(&mut pa.state, pb.state);
            fill(&mut pa.algorithm_ref, pb.algorithm_ref);
            fill(&mut pa.creation_date, pb.creation_date);
            fill(&mut pa.activation_date, pb.activation_date);
            fill(&mut pa.expiration_date, pb.expiration_date);
            fill(&mut pa.size, pb.size);
            fill(&mut pa.format, pb.format);
        }
        _ => {}
    }
    match (&mut a.protocol_properties, b.protocol_properties) {
        (None, x) => a.protocol_properties = x,
        (Some(pa), Some(pb)) => {
            fill(&mut pa.version, pb.version);
            for cs in pb.cipher_suites {
                if !pa.cipher_suites.iter().any(|x| x.name == cs.name) {
                    pa.cipher_suites.push(cs);
                }
            }
            for r in pb.crypto_ref_array {
                if !pa.crypto_ref_array.contains(&r) {
                    pa.crypto_ref_array.push(r);
                }
            }
        }
        _ => {}
    }
}

fn fill<T>(a: &mut Option<T>, b: Option<T>) {
    if a.is_none() {
        *a = b;
    }
}

fn max_opt(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Canonical order for set-like fields, so output is reproducible.
fn tidy(c: &mut CryptoComponent) {
    if let Some(e) = &mut c.evidence {
        e.occurrences.sort();
        e.occurrences.dedup();
        for i in &mut e.identity {
            i.methods
                .sort_by(|a, b| (&a.technique, &a.value).cmp(&(&b.technique, &b.value)));
        }
    }
    c.properties.sort();
    c.properties.dedup();
    // Single-valued lifecycle / ownership properties that two sources (or two
    // merged documents) disagree on resolve to one value.
    crate::semantics::resolve_conflicts(&mut c.properties);
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

/// Lowercase hex without separators.
pub fn normalize_fp(fp: &str) -> String {
    let s = fp.trim();
    let s = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .unwrap_or(s);
    s.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// First 16 hex chars of SHA3-256 over the `|`-joined parts.
fn short_digest(parts: &[&str]) -> String {
    sha3_256_hex(parts.join("|").as_bytes())[..16].to_string()
}

/// A `bom-ref`-friendly slug: lowercase, runs of other characters to `-`.
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    let mut dash = false;
    for ch in s.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            dash = false;
        } else if !dash && !out.is_empty() {
            out.push('-');
            dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "unknown".into()
    } else {
        out
    }
}

/// The CN of an X.500 subject (`CN=example.com, O=Acme` -> `example.com`),
/// or the whole subject when it has none.
pub fn common_name(subject: &str) -> String {
    subject
        .split([',', '/'])
        .map(str::trim)
        .find_map(|rdn| {
            rdn.strip_prefix("CN=")
                .or_else(|| rdn.strip_prefix("cn="))
                .map(str::to_string)
        })
        .unwrap_or_else(|| subject.trim().to_string())
}

/// `TLS 1.3` / `TLSv1_3` / `SSH-2.0` -> `1.3` / `1.3` / `2.0`.
pub fn protocol_version(v: &str) -> String {
    let digits: String = v
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .map(|c| if c == '_' { '.' } else { c })
        .collect();
    if digits.is_empty() {
        v.trim().to_string()
    } else {
        digits
    }
}

/// Package-URL type for an ecosystem name.
pub fn purl_type(ecosystem: &str) -> &'static str {
    match ecosystem.to_lowercase().as_str() {
        "cargo" | "crates" | "crates.io" | "rust" | "cargo_lock" => "cargo",
        "npm" | "node" | "javascript" => "npm",
        "pip" | "pypi" | "python" => "pypi",
        "go" | "golang" => "golang",
        "maven" | "java" => "maven",
        "rubygems" | "gem" | "ruby" => "gem",
        "composer" | "php" => "composer",
        "nuget" | ".net" | "dotnet" => "nuget",
        _ => "generic",
    }
}

/// Percent-encode the characters a purl name may not carry raw.
fn purl_name(name: &str) -> String {
    name.replace('@', "%40")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls(loc: &str) -> Sighting {
        Sighting::new("tls-endpoint", "tls", loc, "dynamic-analysis", 0.95)
    }

    fn cert(fp: &str) -> CertFacts {
        CertFacts {
            subject: Some("CN=api.example.com, O=Example".into()),
            issuer: Some("CN=Example CA".into()),
            signature_algorithm: Some("ECDSA-SHA256".into()),
            public_key_algorithm: Some("ECDSA P-256".into()),
            sha256: Some(fp.into()),
            spki_sha256: Some("ab".repeat(32)),
            ..Default::default()
        }
    }

    #[test]
    fn same_certificate_from_five_sources_is_one_component() {
        let mut inv = Inventory::new();
        let fp = "AA:".repeat(31) + "AA";
        let sources = [
            tls("api.example.com:443"),
            Sighting::new(
                "kubernetes-secret",
                "kubernetes",
                "k8s://prod/default/api-tls",
                "other",
                0.9,
            ),
            Sighting::new(
                "aws-acm",
                "aws",
                "arn:aws:acm:us-east-1:1:certificate/x",
                "other",
                0.9,
            ),
            Sighting::new(
                "keystore",
                "keystore",
                "conf/server.jks",
                "binary-analysis",
                0.9,
            ),
            Sighting::new(
                "host-agent",
                "agent",
                "host-1:/etc/ssl/api.pem",
                "instrumentation",
                0.9,
            ),
        ];
        let refs: Vec<String> = sources
            .iter()
            .map(|s| inv.add_certificate(&cert(&fp), s))
            .collect();
        assert!(refs.iter().all(|r| r == &refs[0]), "one identity");
        let c = inv.get(&refs[0]).unwrap();
        assert_eq!(c.occurrences().len(), 5);
        assert_eq!(c.sources().len(), 5);
        assert_eq!(c.name, "api.example.com");
        assert!(refs[0].ends_with(&"aa".repeat(32)));
        let methods = &c.evidence.as_ref().unwrap().identity[0].methods;
        assert_eq!(methods.len(), 5);
    }

    #[test]
    fn different_fingerprints_stay_separate() {
        let mut inv = Inventory::new();
        let a = inv.add_certificate(&cert(&"01".repeat(32)), &tls("a:443"));
        let b = inv.add_certificate(&cert(&"02".repeat(32)), &tls("b:443"));
        assert_ne!(a, b);
    }

    #[test]
    fn certificate_links_signature_algorithm_and_public_key() {
        let mut inv = Inventory::new();
        let r = inv.add_certificate(&cert(&"01".repeat(32)), &tls("a:443"));
        let c = inv.get(&r).unwrap().clone();
        let cp = c.crypto_properties.unwrap().certificate_properties.unwrap();
        assert_eq!(
            cp.signature_algorithm_ref.as_deref(),
            Some("crypto/algorithm/sha256withecdsa")
        );
        let pk = cp.subject_public_key_ref.unwrap();
        assert_eq!(pk, format!("crypto/key/sha256:{}", "ab".repeat(32)));
        // The same public key seen bare (e.g. in Key Vault) correlates.
        let kv = KeyFacts {
            name: "api-key".into(),
            material_type: "private-key".into(),
            algorithm: Some("ECDSA-P256".into()),
            spki_sha256: Some("AB".repeat(32)),
            id: Some("https://vault/keys/api".into()),
            ..Default::default()
        };
        let kr = inv.add_key(
            &kv,
            &Sighting::new(
                "azure-key-vault",
                "azure",
                "https://vault/keys/api",
                "other",
                0.9,
            ),
        );
        assert_eq!(kr, pk);
        let key = inv.get(&kr).unwrap();
        assert_eq!(key.occurrences().len(), 2);
        let rcm = key
            .crypto_properties
            .as_ref()
            .unwrap()
            .related_crypto_material_properties
            .as_ref()
            .unwrap();
        assert_eq!(rcm.material_type, "private-key");
        assert_eq!(
            rcm.algorithm_ref.as_deref(),
            Some("crypto/algorithm/ecdsa-p256")
        );
        let (_, deps) = inv.into_parts();
        let cert_dep = deps.iter().find(|d| d.reference == r).unwrap();
        assert!(cert_dep.depends_on.contains(&pk));
        assert!(cert_dep
            .depends_on
            .contains(&"crypto/algorithm/sha256withecdsa".to_string()));
    }

    #[test]
    fn algorithms_correlate_across_sightings() {
        let mut inv = Inventory::new();
        let mut code = Sighting::new(
            "source-code",
            "code",
            "src/a.py",
            "source-code-analysis",
            0.7,
        );
        code.line = Some(10);
        let a = inv.add_algorithm("MD5", Some(&code));
        code.location = "src/b.py".into();
        code.line = Some(3);
        let b = inv.add_algorithm("md5", Some(&code));
        assert_eq!(a, b);
        assert_eq!(inv.get(&a).unwrap().occurrences().len(), 2);
        assert_eq!(inv.get(&a).unwrap().pqc_status, PqcStatus::ClassicalWeak);
    }

    #[test]
    fn protocol_links_cipher_suite_algorithms() {
        let mut inv = Inventory::new();
        let p = ProtocolFacts {
            protocol_type: "tls".into(),
            version: Some("TLS 1.3".into()),
            cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".into()],
            algorithms: vec!["X25519MLKEM768".into()],
            instance: None,
        };
        let r1 = inv.add_protocol(&p, &tls("a:443"));
        let r2 = inv.add_protocol(&p, &tls("b:443"));
        assert_eq!(r1, r2, "same TLS configuration on two endpoints");
        let c = inv.get(&r1).unwrap();
        assert_eq!(c.occurrences().len(), 2);
        let pp = c
            .crypto_properties
            .as_ref()
            .unwrap()
            .protocol_properties
            .as_ref()
            .unwrap();
        assert_eq!(pp.version.as_deref(), Some("1.3"));
        assert_eq!(pp.cipher_suites[0].identifiers, vec!["0x13,0x02"]);
        assert_eq!(
            pp.cipher_suites[0].algorithms,
            vec!["crypto/algorithm/aes-256-gcm", "crypto/algorithm/sha-384"]
        );
        assert_eq!(pp.crypto_ref_array, vec!["crypto/algorithm/x25519mlkem768"]);
    }

    #[test]
    fn every_use_names_its_interface_and_inference_is_labelled() {
        let mut inv = Inventory::new();
        let facts = |inst: &str| ProtocolFacts {
            protocol_type: "tls".into(),
            version: Some("1.3".into()),
            cipher_suites: vec!["TLS_AES_128_GCM_SHA256".into()],
            algorithms: vec!["X25519".into()],
            instance: Some(inst.into()),
        };
        let p1 = inv.add_protocol(&facts("a"), &tls("a:443"));
        let p2 = inv.add_protocol(&facts("b"), &tls("b:443"));
        let lib = inv.add_library(
            &LibraryFacts {
                name: "ring".into(),
                ecosystem: Some("cargo".into()),
                ..Default::default()
            },
            &Sighting::new(
                "dependency-manifest",
                "dependency",
                "Cargo.toml",
                "manifest-analysis",
                0.7,
            ),
        );
        let (comps, _) = inv.into_parts();
        let x = comps
            .iter()
            .find(|c| c.bom_ref == "crypto/algorithm/x25519")
            .unwrap();
        let used_by: BTreeSet<String> = x
            .occurrences()
            .iter()
            .filter_map(|o| o.additional_context.as_deref())
            .filter_map(|c| c.split("usedBy=").nth(1))
            .map(str::to_string)
            .collect();
        assert_eq!(used_by, [p1, p2].into_iter().collect());
        // Observed and (via ring) inferred: both provenances, and the provider.
        let prov: Vec<&str> = x
            .properties
            .iter()
            .filter(|p| p.name == PROP_PROVENANCE)
            .map(|p| p.value.as_str())
            .collect();
        assert!(prov.contains(&PROVENANCE_OBSERVED));
        assert!(prov.contains(&format!("{PROVENANCE_INFERRED_PREFIX}{lib}").as_str()));
        assert!(x
            .properties
            .iter()
            .any(|p| p.name == PROP_PROVIDED_BY && p.value == lib));
        // Only inferred: no occurrences, lower confidence.
        let only = comps
            .iter()
            .find(|c| c.bom_ref == "crypto/algorithm/chacha20-poly1305")
            .unwrap();
        assert!(only.occurrences().is_empty());
        assert_eq!(
            only.evidence.as_ref().unwrap().identity[0].confidence,
            Some(INFERRED_CONFIDENCE)
        );
        assert_eq!(normalize_key_state("Enabled").as_deref(), Some("active"));
        assert_eq!(
            normalize_key_state("PendingDeletion").as_deref(),
            Some("deactivated")
        );
        assert_eq!(normalize_key_state("weird"), None);
    }

    #[test]
    fn library_provides_its_algorithms() {
        let mut inv = Inventory::new();
        let s = Sighting::new(
            "dependency-manifest",
            "dependency",
            "Cargo.toml",
            "manifest-analysis",
            0.8,
        );
        let r = inv.add_library(
            &LibraryFacts {
                name: "ml-dsa".into(),
                ecosystem: Some("cargo".into()),
                ..Default::default()
            },
            &s,
        );
        assert_eq!(r, "pkg:cargo/ml-dsa");
        let (comps, deps) = inv.into_parts();
        let d = deps.iter().find(|d| d.reference == r).unwrap();
        assert_eq!(d.provides.len(), 3);
        let mldsa = comps
            .iter()
            .find(|c| c.bom_ref == "crypto/algorithm/ml-dsa-65")
            .unwrap();
        let ap = mldsa
            .crypto_properties
            .as_ref()
            .unwrap()
            .algorithm_properties
            .as_ref()
            .unwrap();
        assert_eq!(ap.nist_quantum_security_level, Some(3));
        assert_eq!(mldsa.pqc_status, PqcStatus::PqcReady);
    }

    #[test]
    fn helpers() {
        assert_eq!(common_name("CN=x.example, O=Acme"), "x.example");
        assert_eq!(common_name("O=Acme"), "O=Acme");
        assert_eq!(protocol_version("TLS 1.3"), "1.3");
        assert_eq!(protocol_version("SSH-2.0"), "2.0");
        assert_eq!(slug("SHA256withECDSA"), "sha256withecdsa");
        assert_eq!(slug("AES-256-GCM"), "aes-256-gcm");
        assert_eq!(normalize_fp("SHA256:AB:cd"), "abcd");
        assert_eq!(normalize_location(".\\crates\\x"), "crates/x");
    }
}
