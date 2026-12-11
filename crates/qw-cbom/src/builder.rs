use chrono::{DateTime, Utc};
use qw_scanner::{Confidence, CryptoAssetType, Finding, FindingRecord, PqcStatus, ScanResult};
use std::collections::HashMap;

use crate::correlate::{
    meta, normalize_location, slug, CertFacts, Inventory, KeyFacts, LibraryFacts, ModelFacts,
    ProtocolFacts, Sighting,
};
use crate::coverage::{is_coverage_property, Coverage};
use crate::governance::CryptoPolicy;
use crate::migration_program::DeclaredAsset;
use crate::model::*;
use crate::posture::PostureEngine;
use crate::semantics::{
    annotate_ownership, default_policy, evaluate_lifecycle, judgement_annotations,
    mark_live_keys_active, PlannedReplacement, POLICY_EVALUATION_SERVICE,
};

/// Builds a CycloneDX 1.6 CBOM from scan findings, live provider telemetry,
/// stored finding records and imported BOMs. Every input becomes a
/// [`Sighting`] of an asset in a correlating [`Inventory`], so the same asset
/// seen through several sources is one component with several occurrences.
///
/// On build, every asset also gets its context facts — its owner from the
/// declared `assets:` (`unassigned` when none claims it) — and the document
/// declares which scopes were assessed and how completely (see
/// [`crate::coverage`]). Judgements are separate: only when a policy is set
/// ([`CbomBuilder::set_crypto_policy`]) does the build add dated, attributed
/// lifecycle `annotations` (see [`crate::semantics`]); judgements carried by
/// ingested documents are kept as they were made.
pub struct CbomBuilder {
    inventory: Inventory,
    services: Vec<CryptoService>,
    /// (service bom-ref, protocol bom-ref)
    service_deps: Vec<(String, String)>,
    metadata_properties: Vec<Property>,
    coverage: Coverage,
    /// Policy to judge lifecycle under; `None` = facts only.
    policy: Option<CryptoPolicy>,
    annotator: Annotator,
    planned: Vec<PlannedReplacement>,
    declared: Vec<DeclaredAsset>,
    /// Annotations carried over from ingested documents.
    annotations: Vec<Annotation>,
    /// When set, the build derives interface records (see
    /// [`crate::interfaces`]).
    interface_ctx: Option<crate::interfaces::InterfaceContext>,
}

impl CbomBuilder {
    pub fn new() -> Self {
        Self {
            inventory: Inventory::new(),
            services: Vec::new(),
            service_deps: Vec::new(),
            metadata_properties: Vec::new(),
            coverage: Coverage::new(),
            policy: None,
            annotator: Annotator::service(POLICY_EVALUATION_SERVICE),
            planned: Vec::new(),
            declared: Vec::new(),
            annotations: Vec::new(),
            interface_ctx: None,
        }
    }

    /// Derive one interface record per cryptographic interface on build
    /// (TLS / SSH endpoints, keys at rest, HSM links, certificate issuance,
    /// key-management surfaces), each answering the PKIC CBOM WG PQC
    /// migration questions, plus the document's subject. With a policy set,
    /// each interface also gets a dated next-step judgement.
    pub fn set_interface_context(&mut self, ctx: crate::interfaces::InterfaceContext) {
        self.interface_ctx = Some(ctx);
    }

    /// Direct access to the correlating inventory (for connectors that build
    /// sightings themselves).
    pub fn inventory_mut(&mut self) -> &mut Inventory {
        &mut self.inventory
    }

    /// The coverage record (for callers that know what ran: connectors,
    /// agents, stored scan history).
    pub fn coverage_mut(&mut self) -> &mut Coverage {
        &mut self.coverage
    }

    /// Replace the coverage record (e.g. with [`Coverage::merge`]).
    pub fn set_coverage(&mut self, coverage: Coverage) {
        self.coverage = coverage;
    }

    /// Judge every algorithm, certificate, protocol and key under this policy
    /// and record the verdicts as lifecycle annotations. An empty policy
    /// (nothing forbidden, deprecated or targeted) means the built-in
    /// default. Without a policy the build adds no judgements (facts only).
    pub fn set_crypto_policy(&mut self, policy: CryptoPolicy) {
        let empty =
            policy.forbidden.is_empty() && policy.deprecated.is_empty() && policy.target.is_empty();
        self.policy = Some(if empty { default_policy() } else { policy });
    }

    /// Who the lifecycle judgements are attributed to (default: the
    /// "QuantaWatch policy evaluation" service). A tenant's own policy is
    /// attributed to the tenant organization.
    pub fn set_judgement_annotator(&mut self, annotator: Annotator) {
        self.annotator = annotator;
    }

    /// Replacements the migration program has scheduled.
    pub fn set_planned_replacements(&mut self, planned: Vec<PlannedReplacement>) {
        self.planned = planned;
    }

    /// Declared `assets:` (business context) to resolve owners against.
    pub fn set_declared_assets(&mut self, declared: Vec<DeclaredAsset>) {
        self.declared = declared;
    }

    /// Add a document-level `metadata.properties` entry (e.g. import provenance).
    pub fn add_metadata_property(&mut self, name: &str, value: &str) {
        self.metadata_properties.push(Property::new(name, value));
    }

    /// Ingest scan results. Findings are *correlated*, not dropped: a library
    /// declared in ten manifests is one component with ten occurrences.
    /// Each result is also a run of its scanner's scope in the coverage
    /// record.
    pub fn ingest_scan_results(&mut self, results: &[ScanResult]) {
        self.coverage.record_scan_results(results);
        for result in results {
            for finding in &result.findings {
                self.ingest_finding(finding, &result.scanner_id);
            }
        }
    }

    /// Ingest one finding. Returns the `bom-ref` of the asset it describes, or
    /// `None` when it describes no cryptographic asset (e.g. an unencrypted
    /// data store).
    pub fn ingest_finding(&mut self, f: &Finding, scanner_id: &str) -> Option<String> {
        let s = sighting_for(f, scanner_id);
        let inv = &mut self.inventory;
        let source_type = f.asset.location.source_type.as_str();
        match f.asset.asset_type {
            CryptoAssetType::CryptoLibrary
                if source_type == "dependency_file" || f.asset.discovered_by == "dependency" =>
            {
                let facts = LibraryFacts {
                    name: f.asset.name.clone(),
                    version: f.metadata.get(meta::VERSION).cloned(),
                    ecosystem: f
                        .metadata
                        .get("ecosystem")
                        .cloned()
                        .or_else(|| ecosystem_from_manifest(&f.asset.location.path)),
                    purl: f.metadata.get("purl").cloned(),
                };
                let r = inv.add_library(&facts, &s);
                annotate_fips_signals(inv, &r, f);
                Some(r)
            }
            // A crypto library found inside a container image or binary
            // (OpenSSL, BoringSSL, Go's crypto, ...): a library component, not
            // an algorithm, providing its catalogued algorithms plus the
            // hybrid group it negotiates by default, if any.
            CryptoAssetType::CryptoLibrary if is_artifact_library(source_type) => {
                let (name, version) = artifact_library_identity(f);
                let s = Sighting {
                    source: if source_type == "binary" || source_type == "firmware" {
                        source_type.into()
                    } else {
                        "container-image".into()
                    },
                    technique: "binary-analysis".into(),
                    ..s
                };
                let facts = LibraryFacts {
                    name,
                    version,
                    ecosystem: None,
                    purl: f.metadata.get("purl").cloned(),
                };
                let r = inv.add_library(&facts, &s);
                annotate_fips_signals(inv, &r, f);
                if let Some(a) = f.asset.algorithm.as_deref().filter(|a| !a.is_empty()) {
                    let ar = inv.infer_algorithm(a, &r);
                    inv.provide(&r, &ar);
                }
                Some(r)
            }
            CryptoAssetType::CryptoLibrary | CryptoAssetType::HashFunction => {
                let name = f
                    .asset
                    .algorithm
                    .clone()
                    .unwrap_or_else(|| algorithm_from_title(&f.asset.name));
                Some(inv.add_algorithm(&name, Some(&s)))
            }
            CryptoAssetType::TlsConnection | CryptoAssetType::ProtocolEndpoint => {
                let is_ssh = source_type == "ssh_endpoint" || f.asset.discovered_by == "ssh";
                let facts = if is_ssh {
                    ProtocolFacts {
                        protocol_type: "ssh".into(),
                        version: f.asset.protocol_version.clone().or(Some("2.0".into())),
                        cipher_suites: Vec::new(),
                        algorithms: f.asset.algorithm.clone().into_iter().collect(),
                        instance: Some(s.location.clone()),
                    }
                } else {
                    let suite = f
                        .metadata
                        .get("cipher_suite")
                        .cloned()
                        .or_else(|| f.asset.algorithm.clone());
                    ProtocolFacts {
                        protocol_type: "tls".into(),
                        version: f
                            .asset
                            .protocol_version
                            .clone()
                            .or_else(|| f.metadata.get("tls_version").cloned()),
                        cipher_suites: suite.into_iter().filter(|c| c != "unknown").collect(),
                        algorithms: f
                            .metadata
                            .get(meta::KEY_EXCHANGE_GROUP)
                            .cloned()
                            .into_iter()
                            .collect(),
                        instance: None,
                    }
                };
                Some(inv.add_protocol(&facts, &s))
            }
            CryptoAssetType::Certificate => {
                let facts = cert_facts(f);
                Some(inv.add_certificate(&facts, &s))
            }
            CryptoAssetType::SigningKey | CryptoAssetType::EncryptionKey => {
                let facts = KeyFacts {
                    name: f.asset.name.clone(),
                    material_type: key_material_type(f),
                    algorithm: f.asset.algorithm.clone(),
                    size: f.asset.key_length,
                    spki_sha256: f.metadata.get(meta::SPKI_SHA256).cloned(),
                    id: f.metadata.get("key_id").cloned(),
                    state: f.metadata.get("key_state").cloned(),
                    created: meta_time(&f.metadata, "created"),
                    expires: meta_time(&f.metadata, "expires"),
                    format: None,
                };
                Some(inv.add_key(&facts, &s))
            }
            CryptoAssetType::MlModel => Some(inv.add_model(&model_facts(f), &s)),
            CryptoAssetType::AiService => Some(self.add_ai_service(f, &s)),
            CryptoAssetType::DataStore => {
                // At-rest encryption: the data-encryption key is the asset. A
                // store with no encryption has no crypto asset to list (its
                // risk is in the posture summary and findings).
                let alg = f.asset.algorithm.clone()?;
                let facts = KeyFacts {
                    name: format!("{} data-encryption key", f.asset.name),
                    material_type: "secret-key".into(),
                    algorithm: Some(alg),
                    id: Some(f.asset.location.path.clone()),
                    ..Default::default()
                };
                Some(inv.add_key(&facts, &s))
            }
        }
    }

    /// An AI service endpoint (inference server, vector DB, MCP server) as a
    /// CycloneDX service: endpoint, whether it demanded authentication, and
    /// its transport. Plaintext HTTP has no TLS version.
    fn add_ai_service(&mut self, f: &Finding, s: &Sighting) -> String {
        let m = &f.metadata;
        let endpoint = f.asset.location.path.clone();
        let bom_ref = format!("service/ai/{}", slug(&endpoint));
        let kind = m
            .get("ai_service")
            .cloned()
            .unwrap_or_else(|| "ai-service".into());
        let mut properties = vec![
            Property::new(PROP_SOURCE, s.source.clone()),
            Property::new("quantawatch:ai:service", kind),
        ];
        for (k, p) in [
            ("transport", "quantawatch:ai:transport"),
            ("authenticated", "quantawatch:ai:authenticated"),
            ("models_exposed", "quantawatch:ai:modelsExposed"),
            ("server_version", "quantawatch:ai:serverVersion"),
        ] {
            if let Some(v) = m.get(k) {
                properties.push(Property::new(p, v.clone()));
            }
        }
        let svc = CryptoService {
            bom_ref: bom_ref.clone(),
            name: m
                .get("service_name")
                .cloned()
                .unwrap_or_else(|| f.asset.name.clone()),
            endpoints: vec![endpoint],
            authenticated: m.get("authenticated").map(String::as_str) == Some("true"),
            tls_version: f.asset.protocol_version.clone(),
            cipher_suite: m.get("cipher_suite").cloned(),
            pqc_status: f.pqc_status,
            posture_score: s
                .posture_score
                .unwrap_or_else(|| PostureEngine::score_pqc_status(&f.pqc_status)),
            properties,
        };
        match self.services.iter_mut().find(|x| x.bom_ref == bom_ref) {
            Some(existing) => {
                if svc.posture_score < existing.posture_score {
                    existing.posture_score = svc.posture_score;
                    existing.pqc_status = svc.pqc_status;
                }
                for p in svc.properties {
                    if !existing.properties.contains(&p) {
                        existing.properties.push(p);
                    }
                }
            }
            None => self.services.push(svc),
        }
        bom_ref
    }

    /// Ingest findings persisted by the gateway store. Records lose the raw
    /// scanner metadata, but keep the facts the CBOM needs in their evidence
    /// trail (`key: value` lines such as `cert_sha256: ...`).
    pub fn ingest_finding_records(&mut self, records: &[FindingRecord]) {
        for r in records {
            if r.status == qw_scanner::FindingStatus::Suppressed {
                continue; // a triaged false positive is not inventory
            }
            let f = finding_from_record(r);
            let scanner = f.asset.discovered_by.clone();
            self.ingest_finding(&f, &scanner);
        }
    }

    /// Ingest live provider crypto info as services, each depending on the
    /// TLS protocol configuration it negotiated.
    pub fn ingest_provider_info(&mut self, providers: &[ProviderCryptoInfo]) {
        for provider in providers {
            let score = PostureEngine::score_service(provider);
            let mut s = Sighting::new(
                "ai-provider-traffic",
                "gateway",
                &provider.endpoint,
                "instrumentation",
                0.95,
            );
            s.pqc_status = Some(provider.pqc_status);
            s.posture_score = Some(score);
            let bom_ref = format!("service/{}", slug(&provider.provider_name));
            // The protocol is used through this service at its endpoint.
            let proto = self.inventory.add_protocol(
                &ProtocolFacts {
                    protocol_type: "tls".into(),
                    version: Some(provider.tls_version.clone()),
                    cipher_suites: vec![provider.cipher_suite.clone()],
                    algorithms: provider.key_exchange_group.clone().into_iter().collect(),
                    instance: None,
                },
                &s.via(&bom_ref),
            );
            self.service_deps.push((bom_ref.clone(), proto));
            self.services.push(CryptoService {
                bom_ref,
                name: format!("{} API", capitalize(&provider.provider_name)),
                endpoints: vec![provider.endpoint.clone()],
                authenticated: true,
                tls_version: Some(provider.tls_version.clone()),
                cipher_suite: Some(provider.cipher_suite.clone()),
                pqc_status: provider.pqc_status,
                posture_score: score,
                properties: vec![Property::new(PROP_SOURCE, "ai-provider-traffic")],
            });
        }
    }

    /// Merge an existing CBOM (e.g. an import already tagged with provenance)
    /// into this inventory: same identities merge, new ones are added.
    pub fn ingest_bom(&mut self, bom: &CryptoBom) {
        for c in &bom.components {
            self.inventory.upsert(c.clone());
        }
        for d in &bom.dependencies {
            for t in &d.depends_on {
                self.inventory.depend(&d.reference, t);
            }
            for t in &d.provides {
                self.inventory.provide(&d.reference, t);
            }
        }
        for s in &bom.services {
            if !self.services.iter().any(|x| x.bom_ref == s.bom_ref) {
                self.services.push(s.clone());
            }
        }
        // Judgements are dated and attributed, so another party's stay
        // valid statements: keep them as made.
        self.annotations.extend(bom.annotations.iter().cloned());
    }

    /// Build the final CBOM document with an empty posture summary.
    pub fn build(self, gateway_fingerprint: &str) -> CryptoBom {
        let posture = PostureEngine::summarize(&[], &[]);
        self.build_with_posture(gateway_fingerprint, posture)
    }

    /// Build with a pre-computed posture summary.
    pub fn build_with_posture(
        self,
        gateway_fingerprint: &str,
        posture: PostureSummary,
    ) -> CryptoBom {
        let (mut components, mut dependencies) = self.inventory.into_parts();
        for (svc, proto) in self.service_deps {
            match dependencies.iter_mut().find(|d| d.reference == svc) {
                Some(d) if !d.depends_on.contains(&proto) => d.depends_on.push(proto),
                Some(_) => {}
                None => dependencies.push(Dependency {
                    reference: svc,
                    depends_on: vec![proto],
                    provides: Vec::new(),
                }),
            }
        }
        // Only keep edges between things the document actually contains.
        let known: std::collections::HashSet<&str> = components
            .iter()
            .map(|c| c.bom_ref.as_str())
            .chain(self.services.iter().map(|s| s.bom_ref.as_str()))
            .collect();
        let mut dependencies: Vec<Dependency> = dependencies
            .into_iter()
            .filter(|d| known.contains(d.reference.as_str()))
            .map(|mut d| {
                d.depends_on.retain(|r| known.contains(r.as_str()));
                d.provides.retain(|r| known.contains(r.as_str()));
                d
            })
            .filter(|d| !d.depends_on.is_empty() || !d.provides.is_empty())
            .collect();
        dependencies.sort_by(|a, b| a.reference.cmp(&b.reference));

        // Interface records (facts), derived from the final components.
        let mut services = self.services;
        let mut plans = Vec::new();
        let mut subject = None;
        if let Some(ctx) = &self.interface_ctx {
            use crate::interfaces::INTERFACE_REF_PREFIX;
            // Interfaces of an ingested QuantaWatch document are re-derived.
            services.retain(|s| !s.bom_ref.starts_with(INTERFACE_REF_PREFIX));
            dependencies.retain(|d| !d.reference.starts_with(INTERFACE_REF_PREFIX));
            let derived = crate::interfaces::derive(&components, &dependencies, ctx);
            if !derived.services.is_empty() {
                subject = derived.subject;
            }
            services.extend(derived.services);
            dependencies.extend(derived.dependencies);
            for (lib, iface) in derived.provides {
                match dependencies.iter_mut().find(|d| d.reference == lib) {
                    Some(d) => {
                        if !d.provides.contains(&iface) {
                            d.provides.push(iface);
                            d.provides.sort();
                        }
                    }
                    None => dependencies.push(Dependency {
                        reference: lib,
                        depends_on: Vec::new(),
                        provides: vec![iface],
                    }),
                }
            }
            dependencies.sort_by(|a, b| a.reference.cmp(&b.reference));
            plans = derived.plans;
        }
        // Facts: evident key state, ownership context, what was assessed.
        mark_live_keys_active(&mut components);
        annotate_ownership(&mut components, &mut services, &self.declared);
        // Judgements: dated, attributed annotations, apart from the facts.
        let now = Utc::now();
        let mut annotations = self.annotations;
        if let Some(policy) = &self.policy {
            let judged = evaluate_lifecycle(&components, &dependencies, policy, &self.planned);
            annotations.extend(judgement_annotations(judged, &self.annotator, now));
            annotations.extend(crate::interfaces::plan_annotations(
                plans,
                &self.annotator,
                now,
            ));
        }
        let known_refs: std::collections::HashSet<&str> = components
            .iter()
            .map(|c| c.bom_ref.as_str())
            .chain(services.iter().map(|s| s.bom_ref.as_str()))
            .collect();
        annotations.retain(|a| a.subjects.iter().any(|s| known_refs.contains(s.as_str())));
        for a in annotations.iter_mut() {
            a.subjects.retain(|s| known_refs.contains(s.as_str()));
        }
        annotations.sort();
        annotations.dedup();
        let compositions = self
            .coverage
            .compositions(&components, &services, &dependencies);
        let mut metadata_properties = self.metadata_properties;
        metadata_properties.retain(|p| !is_coverage_property(&p.name));
        metadata_properties.extend(self.coverage.metadata_properties(&components, &services));

        CryptoBom {
            schema: CYCLONEDX_SCHEMA.to_string(),
            bom_format: "CycloneDX".to_string(),
            spec_version: CYCLONEDX_SPEC_VERSION.to_string(),
            serial_number: format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            version: 1,
            metadata: BomMetadata {
                timestamp: Utc::now(),
                lifecycles: vec![Lifecycle {
                    phase: "discovery".into(),
                }],
                tools: BomTools {
                    components: vec![ToolInfo {
                        tool_type: "application".into(),
                        bom_ref: Some("tool/quantawatch".into()),
                        manufacturer: Some(OrganizationalEntity {
                            name: "Dyber, Inc.".into(),
                        }),
                        name: "QuantaWatch".into(),
                        version: Some(env!("CARGO_PKG_VERSION").to_string()),
                        properties: vec![Property::new(
                            "quantawatch:gatewayFingerprint",
                            gateway_fingerprint,
                        )],
                    }],
                },
                component: subject,
                properties: metadata_properties,
            },
            components,
            services,
            dependencies,
            compositions,
            annotations,
            posture,
            attestation: None,
        }
    }

    /// Export CBOM as JSON string
    pub fn export_json(bom: &CryptoBom) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(bom)
    }
}

impl Default for CbomBuilder {
    fn default() -> Self {
        Self::new()
    }
}

/// How (and how confidently) a finding was made.
fn sighting_for(f: &Finding, scanner_id: &str) -> Sighting {
    let loc = &f.asset.location;
    let by = if scanner_id.is_empty() {
        f.asset.discovered_by.as_str()
    } else {
        scanner_id
    };
    let (source, technique) = match loc.source_type.as_str() {
        "dependency_file" => ("dependency-manifest".to_string(), "manifest-analysis"),
        "code" => ("source-code".to_string(), "source-code-analysis"),
        "endpoint" => (
            format!("{}-endpoint", slug(&f.asset.discovered_by)),
            "dynamic-analysis",
        ),
        "ssh_endpoint" => ("ssh-endpoint".to_string(), "dynamic-analysis"),
        "file" => ("certificate-file".to_string(), "binary-analysis"),
        "data_store" => ("data-store".to_string(), "other"),
        "model_file" => ("model-file".to_string(), "binary-analysis"),
        "ai_endpoint" => ("ai-endpoint".to_string(), "dynamic-analysis"),
        "oidc_issuer" => ("oidc-issuer".to_string(), "dynamic-analysis"),
        other => (slug(other), "other"),
    };
    // An explicit source (connector / CT log / agent) wins.
    let source = f
        .metadata
        .get(meta::SOURCE)
        .map(|s| slug(s))
        .unwrap_or(source);
    let confidence = match qw_scanner::confidence_of(f) {
        Confidence::High => 0.95,
        Confidence::Medium => 0.7,
        Confidence::Low => 0.4,
    };
    let mut s = Sighting::new(&source, by, &loc.path, technique, confidence);
    s.line = loc.line;
    s.pqc_status = Some(f.pqc_status);
    s.posture_score = Some(PostureEngine::score_finding(f));
    s
}

/// Model facts from an `ai_model` finding's metadata (see the scanner's
/// findings contract).
fn model_facts(f: &Finding) -> ModelFacts {
    let m = &f.metadata;
    let g = |k: &str| m.get(k).filter(|v| !v.trim().is_empty()).cloned();
    ModelFacts {
        name: g("model_name").unwrap_or_else(|| f.asset.name.clone()),
        format: g("model_format"),
        sha256: g("model_sha256"),
        architecture: g("model_architecture"),
        parameters: g("model_parameters"),
        quantization: g("model_quantization"),
        license: g("model_license"),
        base_model: g("model_base"),
        producer: g("model_producer"),
        size_bytes: g("size_bytes"),
        executes_code_on_load: g("executes_code_on_load").map(|v| v == "true"),
        signature: g("signature"),
        signature_algorithm: f
            .asset
            .algorithm
            .clone()
            .or_else(|| g("signature_algorithm")),
        signature_key_size: f.asset.key_length,
        signature_identity: g("signature_identity"),
        signature_digest_match: g("signature_digest_match"),
    }
}

fn meta_time(m: &HashMap<String, String>, key: &str) -> Option<DateTime<Utc>> {
    m.get(key)
        .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
        .map(|t| t.with_timezone(&Utc))
}

fn cert_facts(f: &Finding) -> CertFacts {
    let m = &f.metadata;
    let subject = m.get(meta::SUBJECT).cloned().or_else(|| {
        ["Certificate for ", "CT certificate for "]
            .iter()
            .find_map(|p| f.asset.name.strip_prefix(p))
            .map(str::to_string)
    });
    let extension = (f.asset.location.source_type == "file")
        .then(|| {
            std::path::Path::new(&f.asset.location.path)
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_lowercase)
        })
        .flatten();
    CertFacts {
        subject,
        issuer: m.get(meta::ISSUER).cloned(),
        serial: m.get(meta::SERIAL).cloned(),
        not_before: meta_time(m, meta::NOT_BEFORE),
        not_after: meta_time(m, meta::NOT_AFTER),
        signature_algorithm: f.asset.algorithm.clone(),
        public_key_algorithm: m.get(meta::PUBLIC_KEY_ALGORITHM).cloned(),
        public_key_bits: f
            .asset
            .key_length
            .or_else(|| m.get(meta::PUBLIC_KEY_BITS).and_then(|v| v.parse().ok())),
        sha256: m.get(meta::CERT_SHA256).cloned(),
        spki_sha256: m.get(meta::SPKI_SHA256).cloned(),
        format: None,
        extension,
    }
}

/// CycloneDX related-crypto-material type for a key / secret finding.
fn key_material_type(f: &Finding) -> String {
    if let Some(t) = f.metadata.get("key_type") {
        return t.clone();
    }
    let t = f.asset.name.to_lowercase();
    if t.contains("password") {
        "password"
    } else if t.contains("token") || t.contains("api key") {
        "token"
    } else if t.contains("access key") {
        "credential"
    } else if t.contains("private key") {
        "private-key"
    } else if matches!(f.asset.asset_type, CryptoAssetType::EncryptionKey) {
        "secret-key"
    } else {
        "key"
    }
    .to_string()
}

/// Package ecosystem from a manifest file name.
pub fn ecosystem_from_manifest(path: &str) -> Option<String> {
    let file = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let eco = match file {
        "Cargo.toml" | "Cargo.lock" => "cargo",
        "package.json" | "package-lock.json" | "yarn.lock" => "npm",
        "requirements.txt" | "pyproject.toml" | "Pipfile" => "pip",
        "go.mod" | "go.sum" => "go",
        "pom.xml" | "build.gradle" => "maven",
        "Gemfile" | "Gemfile.lock" => "rubygems",
        "composer.json" | "composer.lock" => "composer",
        _ => return None,
    };
    Some(eco.to_string())
}

/// A library finding from the image / binary scanners.
fn is_artifact_library(source_type: &str) -> bool {
    matches!(source_type, "container_image" | "binary" | "firmware")
}

/// (name, version) of a library found in an image or binary: the scanner's
/// `component` / `version` metadata, else parsed from the title
/// (`Crypto library without PQC support: OpenSSL 3.0.13` -> `OpenSSL`,
/// `3.0.13`), which is all a stored record keeps.
fn artifact_library_identity(f: &Finding) -> (String, Option<String>) {
    let version = f
        .metadata
        .get(meta::VERSION)
        .cloned()
        .filter(|v| !v.is_empty());
    if let Some(c) = f.metadata.get("component").filter(|c| !c.is_empty()) {
        return (c.clone(), version);
    }
    let title = f.asset.name.as_str();
    let title = title.rsplit_once(": ").map(|(_, t)| t).unwrap_or(title);
    let title = title.split(" (").next().unwrap_or(title).trim();
    // Lowercase, like the scanner's component ids ("openssl"), so a record
    // and a live finding of one library correlate.
    match title.rsplit_once(' ') {
        Some((name, v)) if v.starts_with(|c: char| c.is_ascii_digit()) => {
            (name.trim().to_lowercase(), version.or(Some(v.to_string())))
        }
        _ => (title.to_lowercase(), version),
    }
}

/// `Weak algorithm: DES` -> `DES`.
fn algorithm_from_title(name: &str) -> String {
    name.rsplit(':').next().unwrap_or(name).trim().to_string()
}

/// Evidence-line keys carried from a scanner's metadata into a stored record.
const RECORD_META_KEYS: &[&str] = &[
    meta::CERT_SHA256,
    meta::SPKI_SHA256,
    meta::SUBJECT,
    meta::ISSUER,
    meta::NOT_AFTER,
    meta::PUBLIC_KEY_ALGORITHM,
    meta::KEY_EXCHANGE_GROUP,
    meta::SOURCE,
    meta::VERSION,
    "component",
    "tls_version",
    "cipher_suite",
    qw_scanner::FIPS_SIGNALS_KEY,
    // JWS / JWT discovery: key identity (RFC 7638 thumbprint) and kind.
    "key_id",
    "key_type",
];

/// The FIPS signals a library finding carries, as
/// [`PROP_FIPS_SIGNAL`](crate::model::PROP_FIPS_SIGNAL) properties.
fn annotate_fips_signals(inv: &mut crate::Inventory, r: &str, f: &Finding) {
    if let Some(j) = f.metadata.get(qw_scanner::FIPS_SIGNALS_KEY) {
        for p in crate::model::fips_signal_properties(j) {
            inv.annotate(r, p);
        }
    }
}

/// Rebuild enough of a [`Finding`] from a stored record to place it in the
/// inventory.
fn finding_from_record(r: &FindingRecord) -> Finding {
    let mut metadata = HashMap::new();
    let mut scanner = String::new();
    let mut protocol_version = None;
    for line in &r.evidence {
        if let Some(p) = line.strip_prefix("Probe: ") {
            scanner = p.trim_end_matches(" scanner").to_string();
        } else if let Some(p) = line.strip_prefix("Protocol: ") {
            protocol_version = Some(p.to_string());
        } else if let Some((k, v)) = line.split_once(": ") {
            if RECORD_META_KEYS.contains(&k) || qw_scanner::AI_EVIDENCE_KEYS.contains(&k) {
                metadata.insert(k.to_string(), v.to_string());
            }
        }
    }
    let source_type = match (&r.asset_type, scanner.as_str()) {
        (CryptoAssetType::CryptoLibrary, "dependency") => "dependency_file",
        (CryptoAssetType::CryptoLibrary, "image") => "container_image",
        (CryptoAssetType::CryptoLibrary, "binary") => "binary",
        (CryptoAssetType::CryptoLibrary, "firmware") => "firmware",
        (_, "code") => "code",
        (_, "jose") if r.location.starts_with("https://") || r.location.starts_with("http://") => {
            "oidc_issuer"
        }
        (_, "jose") => "code",
        (_, "ssh") => "ssh_endpoint",
        (_, "certificate") => "file",
        (CryptoAssetType::DataStore, _) => "data_store",
        (CryptoAssetType::MlModel, _) => "model_file",
        (CryptoAssetType::AiService, _) => "ai_endpoint",
        _ if r.location.contains(':') && !r.location.contains('/') => "endpoint",
        _ => "record",
    };
    if protocol_version.is_none() {
        protocol_version = metadata.get("tls_version").cloned();
    }
    let name = match r.asset_type {
        CryptoAssetType::CryptoLibrary if scanner == "dependency" => r
            .title
            .strip_prefix("Crypto dependency: ")
            .unwrap_or(&r.title)
            .to_string(),
        _ => r.title.clone(),
    };
    let (algorithm, mut asset_name) = (r.algorithm.clone(), name);
    if matches!(r.asset_type, CryptoAssetType::Certificate) {
        if let Some(subj) = metadata.get(meta::SUBJECT) {
            asset_name = format!("Certificate for {subj}");
        }
    }
    Finding {
        id: r.id.clone(),
        category: r.category.clone(),
        severity: r.severity,
        title: r.title.clone(),
        description: r.description.clone(),
        asset: qw_scanner::CryptoAsset {
            id: r.id.clone(),
            asset_type: r.asset_type.clone(),
            name: asset_name,
            algorithm,
            key_length: None,
            protocol_version,
            location: qw_scanner::AssetLocation {
                source_type: source_type.to_string(),
                path: normalize_location(&r.location),
                line: None,
            },
            discovered_by: if scanner.is_empty() {
                "store".into()
            } else {
                scanner
            },
            discovered_at: r.created_at,
        },
        remediation: r.remediation.clone(),
        pqc_status: r.pqc_status,
        metadata,
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
    }
}

/// Worst PQC status across a document's components (for summaries).
pub fn worst_component_status(bom: &CryptoBom) -> PqcStatus {
    crate::catalog::worst_status(bom.components.iter().map(|c| c.pqc_status))
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_scanner::{AssetLocation, CryptoAsset, FindingCategory, FindingSeverity, ScanStatus};

    pub(crate) fn finding(
        asset_type: CryptoAssetType,
        name: &str,
        algorithm: Option<&str>,
        source_type: &str,
        path: &str,
        by: &str,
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
                    line: None,
                },
                discovered_by: by.into(),
                discovered_at: Utc::now(),
            },
            remediation: None,
            pqc_status: PqcStatus::ClassicalSecure,
            metadata: meta
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn test_build_produces_valid_cyclonedx_json() {
        let builder = CbomBuilder::new();
        let bom = builder.build("test-fingerprint-abc123");

        let json = CbomBuilder::export_json(&bom).expect("JSON serialization failed");
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("JSON parsing failed");

        assert_eq!(parsed["bomFormat"], "CycloneDX");
        assert_eq!(parsed["specVersion"], "1.6");
        assert_eq!(parsed["$schema"], CYCLONEDX_SCHEMA);
        assert_eq!(parsed["version"], 1);
        assert!(parsed["serialNumber"]
            .as_str()
            .unwrap()
            .starts_with("urn:uuid:"));
        let tool = &parsed["metadata"]["tools"]["components"][0];
        assert_eq!(tool["manufacturer"]["name"], "Dyber, Inc.");
        assert_eq!(tool["name"], "QuantaWatch");
        assert_eq!(tool["properties"][0]["value"], "test-fingerprint-abc123");
        assert!(parsed["components"].as_array().unwrap().is_empty());
        assert!(parsed.get("x-quantawatch-posture").is_none());
        let props = parsed["properties"].as_array().unwrap();
        assert!(props
            .iter()
            .any(|p| p["name"] == "quantawatch:posture:overallScore"));
        // Round-trips through the typed model.
        let back: CryptoBom = serde_json::from_str(&json).unwrap();
        assert_eq!(back.posture.overall_score, bom.posture.overall_score);
        assert_eq!(
            back.posture.by_category.len(),
            bom.posture.by_category.len()
        );
    }

    #[test]
    fn tls_certificate_and_library_findings_become_linked_assets() {
        let fp = "11".repeat(32);
        let results = vec![ScanResult {
            scanner_id: "tls".into(),
            target_id: "t".into(),
            started_at: Utc::now(),
            completed_at: Utc::now(),
            findings: vec![
                {
                    let mut f = finding(
                        CryptoAssetType::TlsConnection,
                        "TLS connection to a",
                        Some("TLS13_AES_256_GCM_SHA384"),
                        "endpoint",
                        "a.example:443",
                        "tls",
                        &[
                            ("tls_version", "TLS 1.3"),
                            ("cipher_suite", "TLS13_AES_256_GCM_SHA384"),
                            ("key_exchange_group", "X25519MLKEM768"),
                        ],
                    );
                    f.asset.protocol_version = Some("TLS 1.3".into());
                    f
                },
                finding(
                    CryptoAssetType::Certificate,
                    "Certificate for CN=a.example",
                    Some("ECDSA-SHA256"),
                    "endpoint",
                    "a.example:443",
                    "tls",
                    &[
                        ("cert_sha256", fp.as_str()),
                        ("issuer", "CN=CA"),
                        ("public_key_algorithm", "ECDSA P-256"),
                        ("not_after", "2027-01-01T00:00:00Z"),
                    ],
                ),
                finding(
                    CryptoAssetType::Certificate,
                    "Certificate for CN=a.example",
                    Some("ECDSA-SHA256"),
                    "file",
                    "deploy/a.pem",
                    "certificate",
                    &[("cert_sha256", fp.as_str())],
                ),
            ],
            status: ScanStatus::Completed,
            error: None,
        }];
        let mut b = CbomBuilder::new();
        b.ingest_scan_results(&results);
        let bom = b.build("t");
        let cert = bom
            .component(&format!("crypto/certificate/sha256:{fp}"))
            .expect("certificate");
        assert_eq!(cert.occurrences().len(), 2, "endpoint + file sighting");
        let cp = cert
            .crypto_properties
            .as_ref()
            .unwrap()
            .certificate_properties
            .as_ref()
            .unwrap();
        assert_eq!(cp.issuer_name.as_deref(), Some("CN=CA"));
        assert!(cp.not_valid_after.is_some());
        let proto = bom
            .components
            .iter()
            .find(|c| c.asset_type() == "protocol")
            .unwrap();
        let pp = proto
            .crypto_properties
            .as_ref()
            .unwrap()
            .protocol_properties
            .as_ref()
            .unwrap();
        assert_eq!(pp.protocol_type, "tls");
        assert_eq!(pp.version.as_deref(), Some("1.3"));
        assert_eq!(pp.crypto_ref_array, vec!["crypto/algorithm/x25519mlkem768"]);
        let dep = bom
            .dependencies
            .iter()
            .find(|d| d.reference == proto.bom_ref)
            .unwrap();
        assert!(dep
            .depends_on
            .contains(&"crypto/algorithm/aes-256-gcm".to_string()));
    }

    #[test]
    fn provider_services_depend_on_their_protocol() {
        let mut b = CbomBuilder::new();
        b.ingest_provider_info(&[ProviderCryptoInfo {
            provider_name: "openai".into(),
            endpoint: "api.openai.com:443".into(),
            tls_version: "TLS 1.3".into(),
            cipher_suite: "TLS13_AES_128_GCM_SHA256".into(),
            pqc_status: PqcStatus::ClassicalSecure,
            last_seen: Utc::now(),
            key_exchange_group: Some("X25519MLKEM768".into()),
        }]);
        let bom = b.build("t");
        assert_eq!(bom.services[0].bom_ref, "service/openai");
        let d = bom
            .dependencies
            .iter()
            .find(|d| d.reference == "service/openai")
            .unwrap();
        assert!(d.depends_on[0].starts_with("crypto/protocol/tls-1.3/"));
        let json = serde_json::to_value(&bom).unwrap();
        assert!(json["services"][0].get("tlsVersion").is_none());
        let back: CryptoBom = serde_json::from_value(json).unwrap();
        assert_eq!(back.services[0].tls_version.as_deref(), Some("TLS 1.3"));
        assert_eq!(back.services[0].pqc_status, PqcStatus::ClassicalSecure);
    }

    #[test]
    fn image_library_records_become_libraries_that_provide_algorithms() {
        let rec = FindingRecord {
            id: "r2".into(),
            scan_id: "s".into(),
            category: qw_scanner::FindingCategory::PqcReady,
            severity: qw_scanner::FindingSeverity::Info,
            title: "PQC hybrid key exchange by default: OpenSSL 3.5.0".into(),
            description: "d".into(),
            asset_type: CryptoAssetType::CryptoLibrary,
            algorithm: Some("X25519MLKEM768".into()),
            pqc_status: PqcStatus::Hybrid,
            location: "registry/app:1!/usr/lib/libssl.so.3".into(),
            remediation: None,
            created_at: Utc::now(),
            confidence: Confidence::High,
            evidence: vec!["Probe: image scanner".into()],
            status: Default::default(),
            note: None,
        };
        let mut b = CbomBuilder::new();
        b.ingest_finding_records(&[rec]);
        let bom = b.build("t");
        let lib = bom.component("pkg:generic/openssl").expect("library");
        assert_eq!(lib.component_type, "library");
        assert_eq!(lib.version.as_deref(), Some("3.5.0"));
        assert_eq!(lib.sources(), vec!["container-image"]);
        let dep = bom
            .dependencies
            .iter()
            .find(|d| d.reference == "pkg:generic/openssl")
            .unwrap();
        assert!(dep
            .provides
            .contains(&"crypto/algorithm/x25519mlkem768".to_string()));
        assert!(bom.component("crypto/algorithm/openssl-3-5-0").is_none());
    }

    #[test]
    fn stored_records_rebuild_the_same_identities() {
        let fp = "22".repeat(32);
        let f = finding(
            CryptoAssetType::Certificate,
            "Certificate for CN=b",
            Some("RSA-SHA256"),
            "endpoint",
            "b:443",
            "tls",
            &[("cert_sha256", fp.as_str()), ("subject", "CN=b")],
        );
        let rec = FindingRecord {
            id: "r1".into(),
            scan_id: "s".into(),
            category: f.category.clone(),
            severity: f.severity,
            title: "Certificate #1 for b".into(),
            description: "d".into(),
            asset_type: CryptoAssetType::Certificate,
            algorithm: Some("RSA-SHA256".into()),
            pqc_status: PqcStatus::ClassicalSecure,
            location: "b:443".into(),
            remediation: None,
            created_at: Utc::now(),
            confidence: Confidence::High,
            evidence: vec![
                "Probe: tls scanner".into(),
                format!("cert_sha256: {fp}"),
                "subject: CN=b".into(),
            ],
            status: Default::default(),
            note: None,
        };
        let mut b = CbomBuilder::new();
        b.ingest_finding(&f, "tls");
        b.ingest_finding_records(&[rec]);
        let bom = b.build("t");
        let cert = bom
            .component(&format!("crypto/certificate/sha256:{fp}"))
            .unwrap();
        assert_eq!(cert.name, "b");
        assert_eq!(cert.occurrences().len(), 1, "same place, same source");
    }
}
