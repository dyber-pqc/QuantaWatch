use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use qw_cbom::{
    Attestation, CbomBuilder, CertFacts, CryptoBom, KeyFacts, LibraryFacts, Measurement,
    PostureEngine, PostureSummary, Property, ProtocolFacts, Sighting,
};
use qw_crypto::sha3_256_hex;
use qw_scanner::PqcStatus;
use qw_store::{AssetRow, CbomImportRow, CertificateRow, EndpointRow};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

/// Build the default tenant's CBOM with a signed attestation quote.
pub fn build_cbom(state: &AppState) -> CryptoBom {
    build_cbom_for(state, qw_store::DEFAULT_TENANT)
}

/// Build `tenant`'s CBOM, then sign an attestation quote over it with the
/// gateway's attestation key. The quote's `bomDigest` covers the whole
/// document except the `x-quantawatch-attestation` member itself.
pub fn build_cbom_for(state: &AppState, tenant: &str) -> CryptoBom {
    build_cbom_with(state, tenant, false)
}

/// [`build_cbom_for`], optionally facts only (no judgement annotations). The
/// attestation covers exactly the document returned.
pub fn build_cbom_with(state: &AppState, tenant: &str, facts_only: bool) -> CryptoBom {
    let mut bom = build_unattested_with(state, tenant, facts_only);
    bom.attestation = Some(attest(state, &bom));
    bom
}

/// The tenant's CBOM with judgements: see [`build_unattested_with`].
pub fn build_unattested(state: &AppState, tenant: &str) -> CryptoBom {
    build_unattested_with(state, tenant, false)
}

/// What the tenant's sources assessed, for the CBOM's `compositions`: the
/// latest run of every scanner against every target (a failed or partially
/// failed latest run makes its scope `incomplete`), the configured cloud
/// connectors (their API listings enumerate the account: `complete`),
/// enrolled host agents, the built-in PKI (it knows every certificate it
/// issued) and in-path AI-provider traffic (observation only sees the
/// connections that happened: `incomplete`).
fn record_coverage(b: &mut CbomBuilder, state: &AppState, tenant: &str, providers: bool) {
    use qw_cbom::coverage::scope_of_scanner;
    use qw_cbom::Aggregate;
    let cov = b.coverage_mut();
    let mut latest: std::collections::BTreeMap<(String, String), bool> = Default::default();
    // Newest first: the first record per (scanner, target) is the latest.
    for s in state.store.list_scans(tenant, 100_000) {
        latest
            .entry((s.scanner_id.clone(), s.target_id.clone()))
            .or_insert(matches!(s.status, qw_scanner::ScanStatus::Completed));
    }
    for ((scanner, _), ok) in latest {
        cov.record_run(scope_of_scanner(&scanner), ok);
    }
    for c in &state.config.connectors {
        let scopes: &[&str] = match c.connector_type.as_str() {
            "kubernetes" | "k8s" => &["cloud"],
            "aws" | "azure" | "gcp" => &["cloud", "kms"],
            _ => &[],
        };
        for s in scopes {
            cov.assess(s, Aggregate::Complete);
        }
    }
    if !state.store.list_endpoints(tenant).is_empty() {
        cov.assess("host-agent", Aggregate::Complete);
    }
    cov.assess("pki", Aggregate::Complete);
    if providers {
        cov.assess("passive", Aggregate::Incomplete);
    }
}

/// The tenant's full cryptographic inventory, correlated: every stored scan
/// finding (scanners, passive TLS, connectors that record scans), every
/// discovered asset row (Kubernetes secrets, ACM / ACM-PCA, KMS / Key Vault,
/// load-balancer TLS policies), every host-agent component, every certificate
/// issued by the built-in PQC CA, live AI-provider TLS, and imported
/// CBOMs/SBOMs. The same certificate or key reached through several of these
/// is one component (keyed by fingerprint) listing every occurrence.
///
/// Facts carry their context: each asset's owner / application / business
/// service / criticality / environment from the `assets:` config merged with
/// CMDB context, with its provenance (`quantawatch:contextSource`;
/// `unassigned` when nothing claims the asset), one record per cryptographic
/// interface, and the document's coverage. Unless `facts_only`, the tenant's
/// `crypto_policy` (else the built-in default) and its migration program add
/// dated lifecycle judgements as `annotations`, attributed to the tenant.
pub fn build_unattested_with(state: &AppState, tenant: &str, facts_only: bool) -> CryptoBom {
    let mut builder = CbomBuilder::new();
    let providers: Vec<_> = state
        .provider_crypto
        .iter()
        .map(|e| e.value().clone())
        .collect();
    let findings = state.store.all_findings(tenant);
    // Business context: the `assets:` config merged with CMDB context; each
    // asset's `quantawatch:contextSource` names where it came from.
    let declared = crate::connectors::cmdb::effective_assets(state, tenant);
    builder.set_declared_assets(declared.clone());
    // One record per cryptographic interface (TLS / SSH endpoints, keys at
    // rest, HSM links, certificate issuance, Vault PKI), answering the PKIC
    // CBOM WG PQC migration questions; with judgements, a dated next step.
    builder.set_interface_context(crate::admin::interfaces_api::interface_context(
        state, tenant, &declared,
    ));
    record_coverage(&mut builder, state, tenant, !providers.is_empty());
    if !facts_only {
        let policy = state.config.crypto_policy.clone();
        let own_policy = !(policy.forbidden.is_empty()
            && policy.deprecated.is_empty()
            && policy.target.is_empty());
        builder.set_crypto_policy(policy);
        if own_policy {
            // The tenant's own policy is the tenant's judgement.
            builder.set_judgement_annotator(qw_cbom::Annotator::organization(tenant));
        }
        // Scheduled replacements (HNDL exposure only reorders items within a
        // wave, so it is not needed for the dates).
        let program = qw_cbom::build_migration_program(
            &findings,
            |f| {
                qw_cbom::migration_program::hints_for(
                    &declared,
                    &std::collections::HashMap::new(),
                    f,
                )
            },
            &state.store.migration_settings(tenant),
            chrono::Utc::now(),
        );
        builder.set_planned_replacements(qw_cbom::PlannedReplacement::from_program(&program));
    }
    builder.ingest_provider_info(&providers);
    builder.ingest_finding_records(&findings);
    ingest_assets(&mut builder, &state.store.list_assets(tenant));
    ingest_endpoints(&mut builder, &state.store.list_endpoints(tenant));
    ingest_pki_certificates(&mut builder, &state.store.list_certificates(tenant));
    for row in state.store.list_cbom_imports(tenant) {
        match serde_json::from_value::<CryptoBom>(row.bom.clone()) {
            Ok(imported) => {
                builder.ingest_bom(&imported);
                for p in imported
                    .metadata
                    .properties
                    .iter()
                    .filter(|p| p.name == "quantawatch:import")
                {
                    builder.add_metadata_property(&p.name, &format!("id={}; {}", row.id, p.value));
                }
            }
            Err(e) => {
                tracing::warn!(import = %row.id, error = %e, "skipping unreadable CBOM import")
            }
        }
    }
    let mut bom =
        builder.build_with_posture(&state.gateway_identity.fingerprint, PostureSummary::empty());
    // Posture over exactly what the document lists, plus per-provider scores.
    let mut posture = qw_cbom::interop::summarize_components(&bom.components);
    posture.by_provider = PostureEngine::summarize(&[], &providers).by_provider;
    bom.posture = posture;
    if facts_only {
        // Imported documents may carry their producers' judgements too.
        bom = bom.into_facts_only();
    }
    bom
}

/// `key:value` tag on an asset row.
fn tag<'a>(row: &'a AssetRow, key: &str) -> Option<&'a str> {
    row.tags.iter().find_map(|t| {
        t.strip_prefix(key)
            .and_then(|r| r.strip_prefix(':'))
            .filter(|v| !v.is_empty())
    })
}

fn known(v: Option<&str>) -> Option<String> {
    v.filter(|a| !a.eq_ignore_ascii_case("unknown") && *a != "unparsed")
        .map(str::to_string)
}

/// Discovery-source kind for a connector asset row.
fn asset_source(row: &AssetRow) -> String {
    match (row.source.as_str(), row.kind.as_str()) {
        ("kubernetes" | "k8s", "certificate") => "kubernetes-secret".into(),
        ("aws", "certificate") => "aws-acm".into(),
        ("aws", "private_ca") => "aws-acm-pca".into(),
        ("aws", "kms_key") => "aws-kms".into(),
        ("aws", "load_balancer_listener") => "aws-elb".into(),
        ("azure", "certificate" | "app_gateway_listener") => "azure-app-gateway".into(),
        ("azure", _) => "azure-key-vault".into(),
        ("gcp", "kms_key") => "gcp-kms".into(),
        (s, k) => qw_cbom::correlate::slug(&format!("{s}-{k}")),
    }
}

/// Connector asset rows -> sightings. `tls_endpoint` rows are skipped: they
/// are scanned, and their findings carry the negotiated crypto.
fn ingest_assets(b: &mut CbomBuilder, rows: &[AssetRow]) {
    for row in rows {
        let location = match tag(row, "secret") {
            Some(sec) => format!("k8s://{sec}"),
            None => row.address.clone(),
        };
        let mut s = Sighting::new(&asset_source(row), &row.source, &location, "other", 0.9);
        s.pqc_status =
            qw_cbom::parse_pqc_status(&row.pqc_status).filter(|p| *p != PqcStatus::Unknown);
        let algo = known(tag(row, "algo"));
        let inv = b.inventory_mut();
        let r = match row.kind.as_str() {
            "certificate" => {
                // ACM reports the key algorithm; a parsed secret the signature.
                let (sig, pk) = if row.source == "aws" {
                    (None, algo)
                } else {
                    (algo, None)
                };
                // Connectors that parse the certificate (Azure Application
                // Gateway) also tag its key, size, subject and expiry.
                let facts = CertFacts {
                    subject: tag(row, "subject").map(str::to_string).or_else(|| {
                        (!row.address.starts_with("arn:") && !row.address.starts_with('/'))
                            .then(|| row.address.clone())
                    }),
                    signature_algorithm: sig,
                    public_key_algorithm: pk.or_else(|| known(tag(row, "key"))),
                    public_key_bits: tag(row, "key_bits").and_then(|b| b.parse().ok()),
                    not_after: tag(row, "not_after")
                        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                        .map(|t| t.with_timezone(&chrono::Utc)),
                    sha256: tag(row, "cert_sha256").map(str::to_string),
                    spki_sha256: tag(row, "spki_sha256").map(str::to_string),
                    ..Default::default()
                };
                Some(inv.add_certificate(&facts, &s))
            }
            "kms_key" | "private_ca" => {
                let spec = known(tag(row, "spec")).or(algo);
                let upper = spec.as_deref().unwrap_or("").to_uppercase();
                let material = if row.kind == "private_ca" {
                    "private-key"
                } else if upper.contains("SYMMETRIC")
                    || upper.starts_with("AES")
                    || upper.starts_with("HMAC")
                {
                    "secret-key"
                } else if spec.is_some() {
                    "private-key"
                } else {
                    "key"
                };
                let name = if row.kind == "private_ca" {
                    format!("CA key {}", row.id)
                } else {
                    row.id.clone()
                };
                let facts = KeyFacts {
                    name,
                    material_type: material.into(),
                    algorithm: spec,
                    spki_sha256: tag(row, "spki_sha256").map(str::to_string),
                    id: Some(row.address.clone()),
                    ..Default::default()
                };
                Some(inv.add_key(&facts, &s))
            }
            "load_balancer_listener" | "app_gateway_listener" => {
                // A TLS security policy is a protocol configuration: listeners
                // sharing a policy are one asset with many occurrences.
                let policy = tag(row, "policy").unwrap_or(&row.address).to_string();
                let r = inv.add_protocol(
                    &ProtocolFacts {
                        protocol_type: "tls".into(),
                        version: row.tls_version.clone(),
                        instance: Some(format!("policy:{policy}")),
                        ..Default::default()
                    },
                    &s,
                );
                inv.annotate(&r, Property::new("quantawatch:tlsPolicy", policy));
                Some(r)
            }
            _ => None,
        };
        if let Some(r) = r {
            if !row.environment.is_empty() {
                inv.annotate(
                    &r,
                    Property::new("quantawatch:environment", row.environment.clone()),
                );
            }
        }
    }
}

/// A 64-hex-digit SHA-256 fingerprint mentioned in free text.
fn find_sha256(text: &str) -> Option<String> {
    let lower = text.to_lowercase();
    if !(lower.contains("sha256") || lower.contains("sha-256") || lower.contains("fingerprint")) {
        return None;
    }
    let cleaned: String = lower.chars().filter(|c| *c != ':').collect();
    cleaned
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|t| t.len() == 64)
        .map(str::to_string)
}

/// Host-agent components (boot chain, TPM, disk encryption, SSH host keys,
/// libraries, certificates) -> sightings.
fn ingest_endpoints(b: &mut CbomBuilder, rows: &[EndpointRow]) {
    for ep in rows {
        for c in &ep.components {
            let mut s = Sighting::new(
                "host-agent",
                "agent",
                &format!("host://{}/{}", ep.hostname, c.category),
                "instrumentation",
                0.9,
            );
            s.symbol = Some(c.name.clone());
            s.pqc_status =
                qw_cbom::parse_pqc_status(&c.pqc_status).filter(|p| *p != PqcStatus::Unknown);
            let alg = c.algorithm.clone().filter(|a| !a.trim().is_empty());
            let inv = b.inventory_mut();
            match c.category.as_str() {
                "certificate" => {
                    let facts = CertFacts {
                        subject: Some(c.name.clone()),
                        signature_algorithm: alg,
                        sha256: find_sha256(&c.detail),
                        ..Default::default()
                    };
                    inv.add_certificate(&facts, &s);
                }
                "ssh_host_key" => {
                    let facts = KeyFacts {
                        name: format!(
                            "{} SSH host key ({})",
                            alg.as_deref().unwrap_or("unknown"),
                            ep.hostname
                        ),
                        material_type: "private-key".into(),
                        algorithm: alg,
                        id: Some(format!("{}#{}", ep.hostname, c.name)),
                        ..Default::default()
                    };
                    inv.add_key(&facts, &s);
                }
                "disk_encryption" => {
                    let facts = KeyFacts {
                        name: format!("{} key ({})", c.name, ep.hostname),
                        material_type: "secret-key".into(),
                        algorithm: alg,
                        id: Some(format!("{}#{}", ep.hostname, c.name)),
                        ..Default::default()
                    };
                    inv.add_key(&facts, &s);
                }
                "crypto_library" => {
                    let facts = LibraryFacts {
                        name: c.name.clone(),
                        ..Default::default()
                    };
                    inv.add_library(&facts, &s);
                }
                _ => {
                    if let Some(a) = alg {
                        inv.add_algorithm(&a, Some(&s));
                    }
                }
            }
        }
        ingest_endpoint_fips(b, ep);
    }
}

/// The OpenSSL FIPS provider a host agent read (`openssl list -providers`,
/// `openssl.cnf`, the provider file), as a library carrying its FIPS signals
/// (`quantawatch:fips:signal`) so module assurance can weigh them. The OS
/// policy signal rides along as context; on its own it never creates a
/// library (there is no module to assure) and never upgrades one.
fn ingest_endpoint_fips(b: &mut CbomBuilder, ep: &EndpointRow) {
    use qw_scanner::scanners::fips::{self, Scope};
    let Some(section) = ep
        .inventory
        .get("fips")
        .and_then(|v| serde_json::from_value::<super::endpoint_host::FipsSection>(v.clone()).ok())
    else {
        return;
    };
    let signals = super::endpoint_host::fips_signals(&section);
    let openssl: Vec<_> = signals
        .iter()
        .filter(|s| s.scope == Scope::Module && s.module.as_deref() == Some("openssl"))
        .cloned()
        .collect();
    if openssl.is_empty() {
        return;
    }
    // The provider's own version (not libcrypto's): from a measured
    // provider signal first, then any provider signal.
    let version = openssl
        .iter()
        .filter(|s| s.kind == fips::kind::OPENSSL_PROVIDER)
        .max_by_key(|s| s.is_measured())
        .and_then(|s| s.version.clone());
    let mut s = Sighting::new(
        "host-agent",
        "agent",
        &format!("host://{}/fips", ep.hostname),
        "instrumentation",
        0.9,
    );
    s.symbol = Some(qw_scanner::scanners::cryptolib::ids::OPENSSL_FIPS_PROVIDER.into());
    let facts = LibraryFacts {
        name: qw_scanner::scanners::cryptolib::ids::OPENSSL_FIPS_PROVIDER.into(),
        version,
        ..Default::default()
    };
    let inv = b.inventory_mut();
    let r = inv.add_library(&facts, &s);
    let mut carried = openssl;
    carried.extend(signals.into_iter().filter(|s| s.scope == Scope::OsPolicy));
    for p in qw_cbom::model::fips_signal_properties(&fips::to_json(&carried)) {
        inv.annotate(&r, p);
    }
}

/// Active certificates issued by the built-in PQC CA. We hold the PEM, so
/// these carry exact fingerprints and correlate with wherever they are
/// deployed.
fn ingest_pki_certificates(b: &mut CbomBuilder, rows: &[CertificateRow]) {
    use qw_scanner::certinfo::meta;
    for row in rows.iter().filter(|r| r.status == "active") {
        let m = qw_scanner::certinfo::cert_metadata(row.cert_pem.as_bytes());
        let time = |k: &str| {
            m.get(k)
                .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
                .map(|t| t.with_timezone(&chrono::Utc))
        };
        let facts = CertFacts {
            subject: m.get(meta::SUBJECT).cloned().or(Some(row.subject.clone())),
            issuer: m.get(meta::ISSUER).cloned(),
            serial: m.get(meta::SERIAL).cloned().or(Some(row.serial.clone())),
            not_before: time(meta::NOT_BEFORE).or(Some(row.not_before)),
            not_after: time(meta::NOT_AFTER).or(Some(row.not_after)),
            signature_algorithm: qw_scanner::classify_cert(row.cert_pem.as_bytes())
                .map(|c| c.algorithm),
            public_key_algorithm: m.get(meta::PUBLIC_KEY_ALGORITHM).cloned(),
            public_key_bits: m.get(meta::PUBLIC_KEY_BITS).and_then(|v| v.parse().ok()),
            sha256: m.get(meta::CERT_SHA256).cloned(),
            spki_sha256: m.get(meta::SPKI_SHA256).cloned(),
            format: None,
            extension: Some("pem".into()),
        };
        let mut s = Sighting::new(
            "quantawatch-pki",
            "pki",
            &format!("pki://certificates/{}", row.id),
            "other",
            1.0,
        );
        s.pqc_status = Some(if row.key_type == "hybrid" {
            PqcStatus::Hybrid
        } else {
            PqcStatus::ClassicalSecure
        });
        let r = b.inventory_mut().add_certificate(&facts, &s);
        b.inventory_mut().annotate(
            &r,
            Property::new("quantawatch:pki:caFingerprint", row.ca_fingerprint.clone()),
        );
    }
}

/// Produce a signed attestation quote binding the CBOM digest + platform
/// measurements to the configured attestation key. The signing key and trust
/// material (self-signed for `software`, an AK→CA chain for hardware-rooted
/// providers) come from `state.attestor`.
fn attest(state: &AppState, bom: &CryptoBom) -> Attestation {
    let attestor = &state.attestor;

    // Digest the CBOM payload *without* an attestation (it's None here), over a
    // CANONICAL (sorted-key) serialization so an external verifier — which parses
    // the JSON into a value — can reproduce exactly the same bytes.
    let canonical = serde_json::to_value(bom).unwrap_or_default();
    let payload = serde_json::to_vec(&canonical).unwrap_or_default();
    let bom_digest = sha3_256_hex(&payload);
    let nonce = uuid::Uuid::new_v4().to_string();

    let signer_pubkey = attestor.signer_public_key();
    // Base measurements common to every provider, plus any platform-specific
    // ones (PCRs, AK fingerprint) the attestor contributes.
    let mut measurements = vec![
        Measurement {
            name: "gateway-identity".into(),
            value: state.gateway_identity.fingerprint.clone(),
        },
        Measurement {
            name: "signing-key".into(),
            value: sha3_256_hex(&signer_pubkey),
        },
        Measurement {
            name: "tool".into(),
            value: format!("quantawatch-{}", env!("CARGO_PKG_VERSION")),
        },
    ];
    measurements.extend(attestor.platform_measurements());

    // Quote payload = digest | nonce | name=value;... (deterministic ordering)
    let measure_str = measurements
        .iter()
        .map(|m| format!("{}={}", m.name, m.value))
        .collect::<Vec<_>>()
        .join(";");
    let quote_payload = format!("{bom_digest}|{nonce}|{measure_str}");
    let signature = hex::encode(attestor.sign(quote_payload.as_bytes()));
    // Hardware providers bind a TPM quote to this exact payload.
    let tpm_quote = attestor.hardware_quote(&qw_tpm::sha256(quote_payload.as_bytes()));
    // TEE providers (nitro, sev-snp, tdx) bind their evidence the same way.
    let tee_evidence = attestor.tee_evidence(&qw_tpm::sha256(quote_payload.as_bytes()));

    Attestation {
        attestation_type: attestor.kind().into(),
        algorithm: attestor.algorithm().into(),
        signer_fingerprint: attestor.signer_fingerprint(),
        bom_digest,
        nonce,
        measurements,
        signature,
        public_key: hex::encode(&signer_pubkey),
        signed_at: chrono::Utc::now(),
        note: attestor.note(),
        cert_chain: attestor.cert_chain(),
        tpm_quote,
        tee_evidence,
    }
}

const NOT_TPM2: &str = "TPM enrollment needs attestation.provider: tpm2";

/// The TPM's AK, endorsement keys and EK certificates (provider `tpm2`), the
/// first step of `qw tpm-enroll`.
pub async fn get_tpm_endorsement(State(state): State<AppState>) -> axum::response::Response {
    let attestor = state.attestor.clone();
    match tokio::task::spawn_blocking(move || attestor.tpm_endorsement()).await {
        Ok(Some(Ok(info))) => Json(json!(info)).into_response(),
        Ok(Some(Err(e))) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": NOT_TPM2 }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Answer a credential-activation challenge with the TPM: the TPM returns the
/// secret only if the challenge was made for its EK *and* this gateway's AK.
pub async fn activate_tpm_credential(
    State(state): State<AppState>,
    Json(challenge): Json<qw_tpm::ActivationChallenge>,
) -> axum::response::Response {
    let attestor = state.attestor.clone();
    match tokio::task::spawn_blocking(move || attestor.tpm_activate(&challenge)).await {
        Ok(Some(Ok(secret))) => Json(json!(qw_tpm::ActivationResponse {
            secret: hex::encode(secret)
        }))
        .into_response(),
        Ok(Some(Err(e))) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e })),
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": NOT_TPM2 }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

/// Request body of `POST /api/cbom/tpm/quote`.
#[derive(serde::Deserialize)]
pub struct TpmQuoteRequest {
    /// Hex nonce chosen by the verifier (1-64 bytes), the quote's
    /// qualifyingData.
    pub nonce: String,
}

/// A fresh TPM quote of PCRs 0-7 over the verifier's nonce: `qw tpm-enroll`
/// records it as the enrollment's PCR baseline.
pub async fn tpm_quote(
    State(state): State<AppState>,
    Json(req): Json<TpmQuoteRequest>,
) -> axum::response::Response {
    let nonce = match hex::decode(req.nonce.trim()) {
        Ok(n) if !n.is_empty() && n.len() <= 64 => n,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "nonce must be 1-64 bytes of hex" })),
            )
                .into_response()
        }
    };
    let attestor = state.attestor.clone();
    match tokio::task::spawn_blocking(move || attestor.tpm_quote(&nonce)).await {
        Ok(Some(Ok(q))) => Json(json!(q)).into_response(),
        Ok(Some(Err(e))) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
            .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": NOT_TPM2 }))).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct CbomQuery {
    /// `cyclonedx`: strict CycloneDX 1.6 without the attestation envelope.
    pub format: Option<String>,
    /// `1` / `true`: facts only — no policy judgements (lifecycle
    /// annotations), for publishing an inventory others will judge.
    pub facts: Option<String>,
}

fn wants_strict(q: &CbomQuery) -> bool {
    matches!(q.format.as_deref(), Some("cyclonedx" | "strict"))
}

fn wants_facts(q: &CbomQuery) -> bool {
    matches!(q.facts.as_deref(), Some("1" | "true" | "yes"))
}

pub async fn get_cbom(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<CbomQuery>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    if wants_strict(&q) {
        return Json(build_unattested_with(&state, &tenant, wants_facts(&q)).to_cyclonedx_value());
    }
    Json(json!(build_cbom_with(&state, &tenant, wants_facts(&q))))
}

/// Return just the signed attestation quote over the current CBOM.
pub async fn get_attestation(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> impl IntoResponse {
    let bom = build_cbom_for(&state, &tenant_of(&ctx));
    Json(json!(bom.attestation))
}

/// CBOM download with Content-Disposition so browsers save it as a file.
pub async fn download_cbom(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<CbomQuery>,
) -> impl IntoResponse {
    let tenant = tenant_of(&ctx);
    let facts = wants_facts(&q);
    let body = if wants_strict(&q) {
        serde_json::to_string_pretty(
            &build_unattested_with(&state, &tenant, facts).to_cyclonedx_value(),
        )
    } else {
        serde_json::to_string_pretty(&build_cbom_with(&state, &tenant, facts))
    };
    match body {
        Ok(body) => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "application/json".to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"quantawatch-cbom.json\"".to_string(),
                ),
            ],
            body,
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        )
            .into_response(),
    }
}

pub async fn list_components(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> impl IntoResponse {
    let cbom = build_unattested(&state, &tenant_of(&ctx));
    Json(json!({
        "components": cbom.components,
        "dependencies": cbom.dependencies,
        "total": cbom.components.len(),
    }))
}

pub async fn list_services(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> impl IntoResponse {
    let cbom = build_unattested(&state, &tenant_of(&ctx));
    Json(json!({
        "services": cbom.services,
        "total": cbom.services.len(),
    }))
}

#[derive(Debug, Default, Deserialize)]
pub struct ImportQuery {
    /// Provenance label, e.g. `cbomkit` or `vendor-x-sbom`.
    pub label: Option<String>,
}

/// `POST /api/cbom/import?label=cbomkit` with a CycloneDX CBOM/SBOM or SPDX
/// 2.x JSON body: normalize it, store it, and merge it into the tenant's CBOM
/// from now on (each asset tagged `quantawatch:source = import:<label>`).
pub async fn import_cbom(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<ImportQuery>,
    Json(doc): Json<Value>,
) -> axum::response::Response {
    let tenant = tenant_of(&ctx);
    let label = q.label.unwrap_or_else(|| "import".into());
    match qw_cbom::import_document(&doc, &label) {
        Ok(imp) => {
            let id = uuid::Uuid::new_v4().to_string();
            let row = CbomImportRow {
                id: id.clone(),
                label: imp.report.label.clone(),
                imported_at: chrono::Utc::now(),
                imported_by: ctx.as_ref().map(|c| c.principal.clone()),
                report: json!(imp.report),
                bom: json!(imp.bom),
            };
            state.store.put_cbom_import(&tenant, &row);
            tracing::info!(%tenant, import = %id, label = %row.label, "CBOM import stored");
            (
                StatusCode::CREATED,
                Json(json!({ "id": id, "report": imp.report })),
            )
                .into_response()
        }
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

/// `GET /api/cbom/imports`: the tenant's imports (reports, not bodies).
pub async fn list_imports(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> impl IntoResponse {
    let rows: Vec<Value> = state
        .store
        .list_cbom_imports(&tenant_of(&ctx))
        .into_iter()
        .map(|r| {
            json!({
                "id": r.id, "label": r.label, "importedAt": r.imported_at,
                "importedBy": r.imported_by, "report": r.report,
            })
        })
        .collect();
    Json(json!({ "total": rows.len(), "imports": rows }))
}

/// `DELETE /api/cbom/imports/{id}`: stop merging an import.
pub async fn delete_import(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    state.store.delete_cbom_import(&tenant_of(&ctx), &id);
    StatusCode::NO_CONTENT
}

#[derive(Debug, Deserialize)]
pub struct DiffRequest {
    /// The earlier CBOM (any supported format).
    pub base: Value,
    /// The later CBOM; defaults to the tenant's current CBOM.
    #[serde(default)]
    pub head: Option<Value>,
}

/// `POST /api/cbom/diff` `{ "base": <cbom>, "head": <cbom>? }`: added /
/// removed / changed crypto assets and the posture delta.
pub async fn diff_cbom(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Json(req): Json<DiffRequest>,
) -> axum::response::Response {
    let head = match req.head {
        Some(h) => h,
        None => json!(build_unattested(&state, &tenant_of(&ctx))),
    };
    match qw_cbom::diff_documents(&req.base, &head) {
        Ok(d) => Json(json!({
            "diff": d,
            "markdown": qw_cbom::diff::to_markdown(&d),
        }))
        .into_response(),
        Err(e) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(json!({ "error": e })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: &str, source: &str, address: &str, tags: &[&str]) -> AssetRow {
        AssetRow {
            id: format!("{source}-{kind}"),
            kind: kind.into(),
            address: address.into(),
            environment: "prod".into(),
            tags: tags.iter().map(|t| t.to_string()).collect(),
            pqc_status: "classical_secure".into(),
            tls_version: None,
            last_scanned: None,
            source: source.into(),
        }
    }

    #[test]
    fn connector_assets_correlate_with_scanned_certificates_by_fingerprint() {
        let fp = "ab".repeat(32);
        let mut b = CbomBuilder::new();
        // The TLS scanner saw it on an endpoint...
        let mut s = Sighting::new("tls-endpoint", "tls", "api:443", "dynamic-analysis", 0.95);
        s.pqc_status = Some(PqcStatus::ClassicalSecure);
        b.inventory_mut().add_certificate(
            &CertFacts {
                subject: Some("CN=api".into()),
                signature_algorithm: Some("ECDSA-SHA256".into()),
                sha256: Some(fp.clone()),
                ..Default::default()
            },
            &s,
        );
        // ...and the Kubernetes connector found it in a TLS secret.
        let cert_tag = format!("cert_sha256:{fp}");
        ingest_assets(
            &mut b,
            &[
                row(
                    "certificate",
                    "kubernetes",
                    "CN=api",
                    &["secret:prod/api-tls", "algo:ECDSA-SHA256", &cert_tag],
                ),
                row(
                    "kms_key",
                    "aws",
                    "arn:aws:kms:us-east-1::key/1",
                    &["spec:RSA_2048"],
                ),
                row(
                    "load_balancer_listener",
                    "aws",
                    "arn:lb/1",
                    &["policy:ELBSecurityPolicy-TLS13-1-2-2021-06"],
                ),
                row(
                    "load_balancer_listener",
                    "aws",
                    "arn:lb/2",
                    &["policy:ELBSecurityPolicy-TLS13-1-2-2021-06"],
                ),
                row("tls_endpoint", "config", "api:443", &[]),
            ],
        );
        let bom = b.build("gw");
        let cert = bom
            .component(&format!("crypto/certificate/sha256:{fp}"))
            .unwrap();
        assert_eq!(cert.occurrences().len(), 2);
        let mut src = cert.sources();
        src.sort();
        assert_eq!(src, vec!["kubernetes-secret", "tls-endpoint"]);
        assert!(cert
            .occurrences()
            .iter()
            .any(|o| o.location == "k8s://prod/api-tls"));
        let kms = bom
            .components
            .iter()
            .find(|c| c.sources() == vec!["aws-kms"] && c.asset_type() == "related-crypto-material")
            .unwrap();
        let rcm = kms
            .crypto_properties
            .as_ref()
            .unwrap()
            .related_crypto_material_properties
            .as_ref()
            .unwrap();
        assert_eq!(
            rcm.algorithm_ref.as_deref(),
            Some("crypto/algorithm/rsa-2048")
        );
        let lbs: Vec<_> = bom
            .components
            .iter()
            .filter(|c| c.sources() == vec!["aws-elb"] && c.asset_type() == "protocol")
            .collect();
        assert_eq!(lbs.len(), 1, "one TLS policy, two listeners");
        assert_eq!(lbs[0].occurrences().len(), 2);
    }

    #[test]
    fn app_gateway_certificates_carry_key_size_and_expiry() {
        let fp = "cd".repeat(32);
        let mut b = CbomBuilder::new();
        let cert_tag = format!("cert_sha256:{fp}");
        ingest_assets(
            &mut b,
            &[
                row(
                    "certificate",
                    "azure",
                    "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw/sslCertificates/www",
                    &[
                        "subject:CN=www.example.com",
                        "algo:RSA-SHA256",
                        "key:RSA",
                        "key_bits:2048",
                        "not_after:2028-01-09T07:47:05+00:00",
                        &cert_tag,
                    ],
                ),
                row(
                    "app_gateway_listener",
                    "azure",
                    "/subscriptions/s/.../httpListeners/www",
                    &["policy:AppGwSslPolicy20220101S"],
                ),
            ],
        );
        let bom = b.build("gw");
        let cert = bom
            .component(&format!("crypto/certificate/sha256:{fp}"))
            .unwrap();
        assert_eq!(cert.sources(), vec!["azure-app-gateway"]);
        let cp = cert
            .crypto_properties
            .as_ref()
            .unwrap()
            .certificate_properties
            .as_ref()
            .unwrap();
        assert_eq!(cp.subject_name.as_deref(), Some("CN=www.example.com"));
        assert!(cp.not_valid_after.is_some());
        assert!(bom
            .components
            .iter()
            .any(|c| c.sources() == vec!["azure-app-gateway"] && c.asset_type() == "protocol"));
    }

    #[test]
    fn host_agent_components_become_assets() {
        let ep = EndpointRow {
            id: "e1".into(),
            hostname: "web-1".into(),
            os: "linux".into(),
            os_kind: "linux".into(),
            agent_version: None,
            enrolled_at: chrono::Utc::now(),
            last_report: chrono::Utc::now(),
            pqc_status: "classical_secure".into(),
            findings_count: 0,
            components: vec![
                qw_store::EndpointComponent {
                    category: "ssh_host_key".into(),
                    name: "/etc/ssh/ssh_host_ed25519_key".into(),
                    detail: "ED25519".into(),
                    algorithm: Some("Ed25519".into()),
                    pqc_status: "classical_secure".into(),
                    severity: "medium".into(),
                },
                qw_store::EndpointComponent {
                    category: "certificate".into(),
                    name: "CN=web-1".into(),
                    detail: format!("SHA256 fingerprint {}", "CD:".repeat(31) + "CD"),
                    algorithm: Some("RSA-SHA256".into()),
                    pqc_status: "classical_secure".into(),
                    severity: "medium".into(),
                },
            ],
            inventory: Value::Null,
        };
        let mut b = CbomBuilder::new();
        ingest_endpoints(&mut b, &[ep]);
        let bom = b.build("gw");
        assert!(bom
            .component(&format!("crypto/certificate/sha256:{}", "cd".repeat(32)))
            .is_some());
        assert!(bom
            .components
            .iter()
            .any(|c| c.asset_type() == "related-crypto-material"
                && c.sources() == vec!["host-agent"]));
    }

    #[test]
    fn host_agent_fips_section_becomes_a_provider_with_signals() {
        // SYNTHETIC agent report fragment: RHEL-style host in FIPS mode with
        // the FIPS provider active.
        let fips = json!({
            "osPolicy": {
                "platform": "linux",
                "enabled": true,
                "source": "/proc/sys/crypto/fips_enabled",
                "value": "1",
                "cryptoPolicy": "FIPS"
            },
            "opensslProviders": "Providers:\n  default\n    name: OpenSSL Default Provider\n    version: 3.2.2\n    status: active\n  fips\n    name: OpenSSL FIPS Provider\n    version: 3.1.2\n    status: active\n",
            "opensslConfig": [
                { "path": "/etc/ssl/openssl.cnf", "text": "[algorithm_sect]\ndefault_properties = fips=yes\n" }
            ]
        });
        let ep = |inventory: Value| EndpointRow {
            id: "e1".into(),
            hostname: "rhel-1".into(),
            os: "linux".into(),
            os_kind: "linux".into(),
            agent_version: None,
            enrolled_at: chrono::Utc::now(),
            last_report: chrono::Utc::now(),
            pqc_status: "unknown".into(),
            findings_count: 0,
            components: vec![],
            inventory,
        };
        let mut b = CbomBuilder::new();
        ingest_endpoints(&mut b, &[ep(json!({ "fips": fips }))]);
        let doc = b.build("gw").to_cyclonedx_value().to_string();
        assert!(doc.contains("openssl-fips-provider"), "{doc}");
        assert!(doc.contains("quantawatch:fips:signal"), "{doc}");
        assert!(doc.contains("3.1.2"), "{doc}");
        assert!(doc.contains("os-fips-policy"), "{doc}");

        // OS policy alone: no module to assure, so no library.
        let mut b = CbomBuilder::new();
        ingest_endpoints(
            &mut b,
            &[ep(
                json!({ "fips": { "osPolicy": { "enabled": true, "source": "/proc/sys/crypto/fips_enabled" } } }),
            )],
        );
        let doc = b.build("gw").to_cyclonedx_value().to_string();
        assert!(!doc.contains("openssl-fips-provider"), "{doc}");
    }

    #[test]
    fn find_sha256_needs_a_labelled_64_hex_run() {
        assert_eq!(
            find_sha256(&format!("sha256={}", "AB".repeat(32))),
            Some("ab".repeat(32))
        );
        assert_eq!(find_sha256(&"ab".repeat(32)), None, "unlabelled");
        assert_eq!(find_sha256("sha256 abc"), None);
    }
}
