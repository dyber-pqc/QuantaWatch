//! What each crypto asset *means*: who owns it (a fact), and whether it is
//! allowed, deprecated, forbidden or scheduled for replacement (a judgement).
//!
//! A schema-valid CBOM can still be ambiguous: "RSA-2048 is listed" does not
//! say whether it is allowed, banned or already scheduled for replacement, nor
//! whose problem it is. Following the PKI Consortium CBOM guidance that
//! **facts and judgements stay separate**, the two are carried differently:
//!
//! * **Facts** — what was observed, and the context it was observed in — live
//!   on the components: CycloneDX fields where they exist (key `state`,
//!   certificate validity dates, `evidence.occurrences`), `quantawatch:*`
//!   properties otherwise (provenance, `providedBy`, and the business context
//!   below). A supplier can publish a facts-only CBOM.
//! * **Judgements** — verdicts that depend on *someone's* crypto policy and
//!   change over time — are CycloneDX 1.6 `annotations`: dated (`timestamp`),
//!   attributed (`annotator`: the tenant organization, or the "QuantaWatch
//!   policy evaluation" service for the built-in policy), naming their
//!   `subjects` (bom-refs). Each organization can add its own.
//!
//! ## Judgement annotations
//!
//! One annotation per distinct verdict, listing every asset it applies to.
//! Its `text` is a JSON object (convention `"type": "quantawatch:lifecycle/v1"`):
//!
//! | key             | value                                                                |
//! |-----------------|----------------------------------------------------------------------|
//! | `summary`       | the verdict in one human-readable sentence                           |
//! | `lifecycle`     | `active` — permitted, nothing schedules its retirement               |
//! |                 | `deprecated` — permitted today, must be migrated by `replaceBy`      |
//! |                 | `forbidden` — banned by the policy; any use is a violation, replace now |
//! |                 | `replacement-planned` — a migration-program wave schedules its replacement |
//! | `policyStatus`  | `compliant` / `deprecated` / `forbidden` / `unknown` — the policy verdict, kept when a plan exists |
//! | `policy`        | `{ name, version, deadline }`: the policy that produced it; `version` is a digest of the policy's content |
//! | `replaceWith`   | target, e.g. `ML-DSA-65`, `X25519MLKEM768`, `AES-256-GCM` (unless `active`) |
//! | `replaceBy`     | `YYYY-MM-DD`: the migration-wave deadline, else the policy deadline for `deprecated` (absent for `forbidden`: now) |
//! | `migrationWave` | wave id from the migration program (e.g. `w4-servers`)               |
//!
//! Algorithms, certificates, protocols and keys are judged. A certificate,
//! protocol or key takes the worst verdict of the algorithms it depends on
//! (transitively: certificate -> public key -> key algorithm); TLS below 1.2 /
//! SSH 1 are `forbidden` (RFC 8996). `lifecycle` is about the asset's status,
//! not usage evidence: whether an algorithm was seen in use or only inferred
//! from a library is the fact `quantawatch:provenance`.
//!
//! ## Ownership (context facts, every component and service)
//!
//! | property                  | value                                                           |
//! |---------------------------|-----------------------------------------------------------------|
//! | `quantawatch:owner`       | owning team from `assets:` (repeated when shared), else `unassigned` |
//! | `quantawatch:application` | application served (repeated when shared), else `unassigned`   |
//! | `quantawatch:criticality` | highest criticality of those applications, else `unknown`      |
//! | `quantawatch:environment` | environment(s), else `unknown`                                  |
//! | `quantawatch:businessService` | business service (e.g. from a CMDB), only when one is known  |
//! | `quantawatch:contextSource` | where the context came from: `config`, `cmdb:<name>`, `config+cmdb:<name>`; only when a declared asset matched |
//!
//! The declared assets are the `assets:` config merged with CMDB context
//! (the gateway's `connectors::cmdb::effective_assets`).
//!
//! Why properties and not CycloneDX `supplier` / `manufacturer` / `authors`:
//! those describe who *made* a component (the crate authors of `ring`, the CA
//! that issued a certificate). The owner of a *deployed* asset — the team that
//! must rotate the certificate on `checkout:443` — is the operator, a different
//! party for which CycloneDX 1.6 has no component field. Putting the operating
//! team in `supplier` would tell an SBOM consumer that team wrote the library.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use qw_scanner::PqcStatus;
use serde::{Deserialize, Serialize};

use crate::business::Criticality;
use crate::catalog;
use crate::correlate::normalize_location;
use crate::governance::{classify_asset, AssetVerdict, CryptoPolicy};
use crate::migration_program::{match_declared, DeclaredAsset, MigrationProgram};
use crate::model::*;

pub const LIFECYCLE_ACTIVE: &str = "active";
pub const LIFECYCLE_DEPRECATED: &str = "deprecated";
pub const LIFECYCLE_FORBIDDEN: &str = "forbidden";
pub const LIFECYCLE_REPLACEMENT_PLANNED: &str = "replacement-planned";
/// `type` of a lifecycle judgement annotation's JSON text.
pub const JUDGEMENT_TYPE: &str = "quantawatch:lifecycle/v1";
/// Annotator of judgements made under the built-in policy.
pub const POLICY_EVALUATION_SERVICE: &str = "QuantaWatch policy evaluation";
/// Placeholder owner / application of an asset no `assets:` entry claims.
pub const UNASSIGNED: &str = "unassigned";
/// Placeholder criticality / environment.
pub const UNKNOWN: &str = "unknown";
/// Name of the built-in policy used when the tenant declares none.
pub const DEFAULT_POLICY_NAME: &str = "quantawatch-default";

const OWNERSHIP_PROPS: &[&str] = &[
    PROP_OWNER,
    PROP_APPLICATION,
    PROP_CRITICALITY,
    PROP_ENVIRONMENT,
    PROP_BUSINESS_SERVICE,
    PROP_CONTEXT_SOURCE,
];

/// The policy applied when the tenant has not declared one: NIST IR 8547
/// (quantum-vulnerable public-key crypto deprecated, disallowed after 2035)
/// plus the primitives that are broken today.
pub fn default_policy() -> CryptoPolicy {
    let v = |xs: &[&str]| xs.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    CryptoPolicy {
        name: DEFAULT_POLICY_NAME.into(),
        // Substring matches on the canonical catalog name ("SHA1WITH" bans
        // SHA-1 signatures without catching HMAC-SHA1).
        forbidden: v(&["MD5", "SHA-1", "SHA1WITH", "RC4", "DES", "RSA-1024"]),
        deprecated: v(&[
            "RSA", "ECDSA", "ECDH", "DSA", "Ed25519", "Ed448", "X25519", "X448", "FFDH",
        ]),
        target: v(&["ML-KEM", "ML-DSA", "SLH-DSA"]),
        deadline: Utc.with_ymd_and_hms(2035, 1, 1, 0, 0, 0).single(),
    }
}

/// A replacement the migration program has scheduled for the asset at
/// `location` that currently uses `current_algorithm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedReplacement {
    pub location: String,
    pub current_algorithm: String,
    pub target_algorithm: String,
    pub wave: Option<String>,
    pub replace_by: Option<NaiveDate>,
}

impl PlannedReplacement {
    /// Every item of every wave of a migration program.
    pub fn from_program(p: &MigrationProgram) -> Vec<Self> {
        p.waves
            .iter()
            .flat_map(|w| {
                w.items.iter().map(|i| PlannedReplacement {
                    location: normalize_location(&i.asset),
                    current_algorithm: i.current_algorithm.clone(),
                    target_algorithm: i.target_algorithm.clone(),
                    wave: Some(i.wave_id.clone()),
                    replace_by: Some(i.complete_by),
                })
            })
            .collect()
    }
}

/// The policy a judgement was made under.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PolicyRef {
    pub name: String,
    /// First 16 hex digits of the SHA3-256 of the policy's JSON: changes iff
    /// the policy's content does.
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
}

impl PolicyRef {
    pub fn of(p: &CryptoPolicy) -> Self {
        let digest = qw_crypto::sha3_256_hex(&serde_json::to_vec(p).unwrap_or_default());
        PolicyRef {
            name: if p.name.trim().is_empty() {
                "unnamed".into()
            } else {
                p.name.clone()
            },
            version: digest[..16].to_string(),
            deadline: p
                .deadline
                .map(|d| d.date_naive().format("%Y-%m-%d").to_string()),
        }
    }
}

/// A lifecycle judgement: the JSON `text` of a judgement annotation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Judgement {
    /// Always [`JUDGEMENT_TYPE`].
    #[serde(rename = "type")]
    pub kind: String,
    pub summary: String,
    pub lifecycle: String,
    pub policy_status: String,
    pub policy: PolicyRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_with: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replace_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_wave: Option<String>,
}

impl Judgement {
    /// Parse an annotation's text as a lifecycle judgement.
    pub fn parse(text: &str) -> Option<Self> {
        serde_json::from_str::<Judgement>(text)
            .ok()
            .filter(|j| j.kind == JUDGEMENT_TYPE)
    }

    /// A compact one-line form for diffs.
    pub fn brief(&self) -> String {
        let mut s = format!(
            "{} ({}; policy {}@{})",
            self.lifecycle, self.policy_status, self.policy.name, self.policy.version
        );
        if let Some(v) = &self.replace_with {
            s.push_str(&format!("; replaceWith {v}"));
        }
        if let Some(v) = &self.replace_by {
            s.push_str(&format!("; replaceBy {v}"));
        }
        if let Some(v) = &self.migration_wave {
            s.push_str(&format!("; wave {v}"));
        }
        s
    }
}

/// Canonical algorithm names a free-text algorithm / cipher-suite resolves to.
fn canonical_names(raw: &str) -> BTreeSet<String> {
    if let Some(i) = catalog::lookup(raw) {
        return [i.name.to_string()].into();
    }
    if let Some(d) = catalog::decompose_tls_suite(raw) {
        if !d.algorithms.is_empty() {
            return d.algorithms.iter().map(|a| a.to_string()).collect();
        }
    }
    [raw.trim().to_string()].into()
}

/// A remediation target in canonical spelling ("X25519 + ML-KEM-768
/// (hybrid)" -> "X25519MLKEM768").
fn normalize_target(t: &str) -> String {
    let up = t.to_uppercase();
    if up.contains("ML-KEM-768") && up.contains("X25519") {
        return "X25519MLKEM768".into();
    }
    catalog::lookup(t)
        .map(|i| i.name.to_string())
        .unwrap_or_else(|| t.trim().to_string())
}

/// What a deprecated / forbidden algorithm is replaced with, by primitive.
fn algorithm_replacement(c: &CryptoComponent) -> Option<&'static str> {
    let ap = c
        .crypto_properties
        .as_ref()?
        .algorithm_properties
        .as_ref()?;
    Some(match ap.primitive.as_str() {
        "signature" => "ML-DSA-65",
        // RSA is used both to sign and to transport keys.
        "pke" => "ML-DSA-65 / ML-KEM-768",
        "key-agree" | "kem" => "X25519MLKEM768",
        "hash" | "xof" => "SHA-384",
        "mac" => "HMAC-SHA384",
        "block-cipher" | "stream-cipher" | "ae" => "AES-256-GCM",
        _ => return None,
    })
}

fn verdict_rank(v: AssetVerdict) -> u8 {
    match v {
        AssetVerdict::Compliant => 0,
        AssetVerdict::Unknown => 1,
        AssetVerdict::Deprecated => 2,
        AssetVerdict::Forbidden => 3,
    }
}

fn verdict_str(v: AssetVerdict) -> &'static str {
    match v {
        AssetVerdict::Compliant => "compliant",
        AssetVerdict::Unknown => "unknown",
        AssetVerdict::Deprecated => "deprecated",
        AssetVerdict::Forbidden => "forbidden",
    }
}

/// A protocol version that is banned outright (RFC 8996: TLS 1.0 / 1.1; SSL;
/// SSH-1), with what replaces it.
fn version_forbidden(c: &CryptoComponent) -> Option<&'static str> {
    let pp = c.crypto_properties.as_ref()?.protocol_properties.as_ref()?;
    let v = pp.version.as_deref()?;
    match pp.protocol_type.as_str() {
        "tls" if matches!(v, "1.0" | "1.1" | "1" | "2.0" | "3.0") => Some("TLS 1.3"),
        "ssh" if v.starts_with('1') => Some("SSH 2.0"),
        _ => None,
    }
}

fn summary_of(lifecycle: &str, policy: &PolicyRef, with: Option<&str>, by: Option<&str>) -> String {
    let mut s = match lifecycle {
        LIFECYCLE_ACTIVE => format!("Permitted under policy {}", policy.name),
        LIFECYCLE_DEPRECATED => format!("Deprecated under policy {}", policy.name),
        LIFECYCLE_FORBIDDEN => format!(
            "Forbidden under policy {}: replace immediately",
            policy.name
        ),
        _ => format!(
            "Replacement scheduled by the migration program (policy {})",
            policy.name
        ),
    };
    if let Some(w) = with {
        s.push_str(&format!("; replace with {w}"));
    }
    if let Some(b) = by {
        s.push_str(&format!(" by {b}"));
    }
    s
}

/// Judge every algorithm, certificate, protocol and key under `policy` (and
/// any replacements the migration program scheduled). Returns
/// `(bom-ref, judgement)` pairs; the components are not modified.
pub fn evaluate_lifecycle(
    components: &[CryptoComponent],
    deps: &[Dependency],
    policy: &CryptoPolicy,
    planned: &[PlannedReplacement],
) -> Vec<(String, Judgement)> {
    let idx: BTreeMap<&str, usize> = components
        .iter()
        .enumerate()
        .map(|(i, c)| (c.bom_ref.as_str(), i))
        .collect();
    // Outgoing edges: the dependency graph plus the refs carried inside
    // cryptoProperties (an imported document may lack the former).
    let mut edges: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for d in deps {
        edges
            .entry(d.reference.as_str())
            .or_default()
            .extend(d.depends_on.iter().map(String::as_str));
    }
    let mut subject_keys: BTreeSet<&str> = BTreeSet::new();
    for c in components {
        let Some(cp) = &c.crypto_properties else {
            continue;
        };
        let e = edges.entry(c.bom_ref.as_str()).or_default();
        if let Some(x) = &cp.certificate_properties {
            e.extend(x.signature_algorithm_ref.as_deref());
            e.extend(x.subject_public_key_ref.as_deref());
            subject_keys.extend(x.subject_public_key_ref.as_deref());
        }
        if let Some(x) = &cp.related_crypto_material_properties {
            e.extend(x.algorithm_ref.as_deref());
        }
        if let Some(x) = &cp.protocol_properties {
            e.extend(x.crypto_ref_array.iter().map(String::as_str));
            for s in &x.cipher_suites {
                e.extend(s.algorithms.iter().map(String::as_str));
            }
        }
    }
    let verdict_of = |c: &CryptoComponent| classify_asset(policy, &c.name, &c.pqc_status);
    let linked_algorithms = |start: &str| -> Vec<usize> {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        let mut stack = vec![start];
        let mut out = Vec::new();
        while let Some(r) = stack.pop() {
            for n in edges.get(r).into_iter().flatten() {
                if *n == start || !seen.insert(n) {
                    continue;
                }
                if let Some(&i) = idx.get(n) {
                    if components[i].asset_type() == "algorithm" {
                        out.push(i);
                    }
                }
                stack.push(n);
            }
        }
        out
    };
    let policy_ref = PolicyRef::of(policy);

    let mut out = Vec::new();
    for c in components {
        let kind = c.asset_type();
        if !matches!(
            kind,
            "algorithm" | "certificate" | "protocol" | "related-crypto-material"
        ) {
            continue;
        }
        let linked = if kind == "algorithm" {
            Vec::new()
        } else {
            linked_algorithms(&c.bom_ref)
        };
        let mut verdict = if kind == "algorithm" {
            verdict_of(c)
        } else if linked.is_empty() {
            classify_asset(policy, "", &c.pqc_status)
        } else {
            linked
                .iter()
                .map(|&i| verdict_of(&components[i]))
                .max_by_key(|v| verdict_rank(*v))
                .unwrap_or(AssetVerdict::Unknown)
        };
        if c.pqc_status == PqcStatus::ClassicalWeak
            && verdict_rank(verdict) < verdict_rank(AssetVerdict::Deprecated)
        {
            verdict = AssetVerdict::Deprecated;
        }
        let version_target = version_forbidden(c);
        if version_target.is_some() {
            verdict = AssetVerdict::Forbidden;
        }

        // A scheduled replacement: same place, same algorithm.
        let mut names: BTreeSet<String> =
            linked.iter().map(|&i| components[i].name.clone()).collect();
        names.insert(c.name.clone());
        let locations: BTreeSet<&str> = c
            .occurrences()
            .iter()
            .map(|o| o.location.as_str())
            .collect();
        let matching: Vec<&PlannedReplacement> = planned
            .iter()
            .filter(|p| {
                locations.contains(p.location.as_str())
                    && canonical_names(&p.current_algorithm)
                        .iter()
                        .any(|n| names.contains(n))
            })
            .collect();
        let plan = if kind == "algorithm" {
            // An algorithm is shared by many interfaces: it is only planned
            // out once every place it is used has a plan; it is gone when the
            // last of them lands.
            let covered: BTreeSet<&str> = matching.iter().map(|p| p.location.as_str()).collect();
            if !locations.is_empty() && covered == locations {
                matching.iter().copied().max_by_key(|p| p.replace_by)
            } else {
                None
            }
        } else {
            // A certificate / protocol / key is one asset: a plan to replace
            // it anywhere replaces it.
            matching.iter().copied().min_by_key(|p| p.replace_by)
        };

        let lifecycle = match (plan.is_some(), verdict) {
            (true, _) => LIFECYCLE_REPLACEMENT_PLANNED,
            (false, AssetVerdict::Forbidden) => LIFECYCLE_FORBIDDEN,
            (false, AssetVerdict::Deprecated) => LIFECYCLE_DEPRECATED,
            (false, _) => LIFECYCLE_ACTIVE,
        };
        let replace_with = match plan {
            Some(p) => Some(normalize_target(&p.target_algorithm)),
            None if lifecycle == LIFECYCLE_ACTIVE => None,
            None => match kind {
                "algorithm" => algorithm_replacement(c).map(str::to_string),
                "certificate" => Some("ML-DSA-65".into()),
                "related-crypto-material" if subject_keys.contains(c.bom_ref.as_str()) => {
                    Some("ML-DSA-65".into())
                }
                _ => {
                    let mut t: BTreeSet<String> = linked
                        .iter()
                        .filter(|&&i| {
                            verdict_rank(verdict_of(&components[i]))
                                >= verdict_rank(AssetVerdict::Deprecated)
                        })
                        .filter_map(|&i| algorithm_replacement(&components[i]))
                        .map(str::to_string)
                        .collect();
                    t.extend(version_target.map(str::to_string));
                    (!t.is_empty()).then(|| t.into_iter().collect::<Vec<_>>().join(" + "))
                }
            },
        };
        let replace_by = match plan {
            Some(p) => p.replace_by.map(|d| d.format("%Y-%m-%d").to_string()),
            None if lifecycle == LIFECYCLE_DEPRECATED => policy_ref.deadline.clone(),
            None => None,
        };
        out.push((
            c.bom_ref.clone(),
            Judgement {
                kind: JUDGEMENT_TYPE.into(),
                summary: summary_of(
                    lifecycle,
                    &policy_ref,
                    replace_with.as_deref(),
                    replace_by.as_deref(),
                ),
                lifecycle: lifecycle.into(),
                policy_status: verdict_str(verdict).into(),
                policy: policy_ref.clone(),
                replace_with,
                replace_by,
                migration_wave: plan.and_then(|p| p.wave.clone()),
            },
        ));
    }
    out
}

/// The judgements as CycloneDX annotations: one per distinct judgement,
/// listing every subject it applies to, dated `at` and attributed to
/// `annotator`. Deterministically ordered.
pub fn judgement_annotations(
    judgements: Vec<(String, Judgement)>,
    annotator: &Annotator,
    at: DateTime<Utc>,
) -> Vec<Annotation> {
    let mut groups: BTreeMap<Judgement, BTreeSet<String>> = BTreeMap::new();
    for (r, j) in judgements {
        groups.entry(j).or_default().insert(r);
    }
    groups
        .into_iter()
        .map(|(j, subjects)| Annotation {
            bom_ref: None,
            subjects: subjects.into_iter().collect(),
            annotator: annotator.clone(),
            timestamp: at,
            text: serde_json::to_string(&j).unwrap_or_default(),
        })
        .collect()
}

/// The latest lifecycle judgement per (annotator, subject) in a document.
pub fn judgements_by_subject(bom: &CryptoBom) -> BTreeMap<(String, String), Judgement> {
    let mut latest: BTreeMap<(String, String), (DateTime<Utc>, Judgement)> = BTreeMap::new();
    for a in &bom.annotations {
        let Some(j) = Judgement::parse(&a.text) else {
            continue;
        };
        for s in &a.subjects {
            let key = (a.annotator.name().to_string(), s.clone());
            match latest.get(&key) {
                Some((t, _)) if *t > a.timestamp => {}
                _ => {
                    latest.insert(key, (a.timestamp, j.clone()));
                }
            }
        }
    }
    latest.into_iter().map(|(k, (_, j))| (k, j)).collect()
}

/// CycloneDX's own key `state` where it is a fact: a key seen serving a live
/// interface (TLS / SSH endpoint, observed traffic, a host agent) is active.
pub fn mark_live_keys_active(components: &mut [CryptoComponent]) {
    for c in components.iter_mut() {
        let live = c.sources().iter().any(|s| is_live_source(s));
        if let Some(rcm) = c
            .crypto_properties
            .as_mut()
            .and_then(|cp| cp.related_crypto_material_properties.as_mut())
        {
            if rcm.state.is_none() && live {
                rcm.state = Some("active".into());
            }
        }
    }
}

/// A discovery source that observes crypto in live use (as opposed to at rest
/// in a file, manifest or vault).
fn is_live_source(s: &str) -> bool {
    s.ends_with("-endpoint")
        || matches!(
            s,
            "ai-provider-traffic" | "passive-tls" | "host-agent" | "endpoint-agent"
        )
}

fn criticality_rank(s: &str) -> u8 {
    match Criticality::parse(s) {
        Criticality::Critical => 4,
        Criticality::High => 3,
        Criticality::Medium => 2,
        Criticality::Low => 1,
        Criticality::Unknown => 0,
    }
}

/// Ownership properties for an asset seen at `locations`: the business
/// context of every declared asset those locations match, merged with what
/// the asset already carries (connector environment tags, an imported
/// document's owner). Silence is never emitted: no owner reads `unassigned`.
fn ownership_props<'a>(
    existing: &[Property],
    locations: impl Iterator<Item = &'a str>,
    declared: &[DeclaredAsset],
) -> Vec<Property> {
    let real = |name: &str, placeholder: &str| -> BTreeSet<String> {
        existing
            .iter()
            .filter(|p| p.name == name && p.value != placeholder && !p.value.is_empty())
            .map(|p| p.value.clone())
            .collect()
    };
    let mut owners = real(PROP_OWNER, UNASSIGNED);
    let mut apps = real(PROP_APPLICATION, UNASSIGNED);
    let mut envs = real(PROP_ENVIRONMENT, UNKNOWN);
    let mut services = real(PROP_BUSINESS_SERVICE, "");
    let mut sources = real(PROP_CONTEXT_SOURCE, "");
    let mut crit: Option<String> = existing
        .iter()
        .filter(|p| p.name == PROP_CRITICALITY && criticality_rank(&p.value) > 0)
        .map(|p| p.value.clone())
        .max_by_key(|v| criticality_rank(v));
    for loc in locations {
        let Some(a) = match_declared(declared, loc) else {
            continue;
        };
        owners.extend(a.owner.clone().filter(|o| !o.trim().is_empty()));
        services.extend(a.business_service.clone().filter(|o| !o.trim().is_empty()));
        sources.insert(
            a.source
                .clone()
                .filter(|o| !o.trim().is_empty())
                .unwrap_or_else(|| "config".into()),
        );
        apps.extend(a.application.clone().filter(|o| !o.trim().is_empty()));
        if !a.environment.trim().is_empty() {
            envs.insert(a.environment.clone());
        }
        if let Some(c) = a.criticality.as_deref() {
            let label = Criticality::parse(c).label().to_string();
            if criticality_rank(&label) > crit.as_deref().map(criticality_rank).unwrap_or(0) {
                crit = Some(label);
            }
        }
    }
    let or = |set: BTreeSet<String>, placeholder: &str| -> Vec<String> {
        if set.is_empty() {
            vec![placeholder.to_string()]
        } else {
            set.into_iter().collect()
        }
    };
    let mut out = Vec::new();
    for v in or(owners, UNASSIGNED) {
        out.push(Property::new(PROP_OWNER, v));
    }
    for v in or(apps, UNASSIGNED) {
        out.push(Property::new(PROP_APPLICATION, v));
    }
    for v in or(envs, UNKNOWN) {
        out.push(Property::new(PROP_ENVIRONMENT, v));
    }
    out.push(Property::new(
        PROP_CRITICALITY,
        crit.unwrap_or_else(|| UNKNOWN.to_string()),
    ));
    // Business service and provenance only when a declared asset (config
    // `assets:` or a CMDB) actually supplied the context.
    for v in services {
        out.push(Property::new(PROP_BUSINESS_SERVICE, v));
    }
    for v in sources {
        out.push(Property::new(PROP_CONTEXT_SOURCE, v));
    }
    out
}

/// Add owner / application / criticality / environment to every component
/// and service, resolving each occurrence (or service endpoint) against the
/// declared `assets:`. Pass an empty `declared` to only make the absence of an
/// owner explicit.
pub fn annotate_ownership(
    components: &mut [CryptoComponent],
    services: &mut [CryptoService],
    declared: &[DeclaredAsset],
) {
    for c in components.iter_mut() {
        let props = ownership_props(
            &c.properties,
            c.occurrences().iter().map(|o| o.location.as_str()),
            declared,
        );
        c.properties
            .retain(|p| !OWNERSHIP_PROPS.contains(&p.name.as_str()));
        c.properties.extend(props);
        c.properties.sort();
        c.properties.dedup();
    }
    for s in services.iter_mut() {
        // An interface record's `//host:port` network-path endpoint is the
        // location `host:port`.
        let props = ownership_props(
            &s.properties,
            s.endpoints.iter().map(|e| e.trim_start_matches("//")),
            declared,
        );
        s.properties
            .retain(|p| !OWNERSHIP_PROPS.contains(&p.name.as_str()));
        s.properties.extend(props);
        s.properties.sort();
        s.properties.dedup();
    }
}

/// Drop a placeholder value when a real one is present.
fn drop_placeholder(props: &mut Vec<Property>, name: &str, placeholder: &str) {
    if props
        .iter()
        .any(|p| p.name == name && p.value != placeholder)
    {
        props.retain(|p| !(p.name == name && p.value == placeholder));
    }
}

/// Resolve conflicting ownership properties after two sightings or documents
/// of one asset were merged: the highest criticality; a real owner /
/// application / environment replaces the placeholder. `props` must be
/// sorted; it stays so.
pub fn resolve_conflicts(props: &mut Vec<Property>) {
    let crits: Vec<String> = props
        .iter()
        .filter(|p| p.name == PROP_CRITICALITY)
        .map(|p| p.value.clone())
        .collect();
    if crits.len() > 1 {
        let best = crits
            .iter()
            .max_by_key(|x| criticality_rank(x))
            .cloned()
            .unwrap_or_default();
        props.retain(|p| p.name != PROP_CRITICALITY);
        props.push(Property::new(PROP_CRITICALITY, best));
    }
    drop_placeholder(props, PROP_OWNER, UNASSIGNED);
    drop_placeholder(props, PROP_APPLICATION, UNASSIGNED);
    drop_placeholder(props, PROP_ENVIRONMENT, UNKNOWN);
    props.sort();
}

/// The single value of a property, if present.
pub fn prop<'a>(props: &'a [Property], name: &str) -> Option<&'a str> {
    props
        .iter()
        .find(|p| p.name == name)
        .map(|p| p.value.as_str())
}

/// Every value of a (repeated) property, sorted, joined with `, `.
pub fn prop_values(props: &[Property], name: &str) -> Option<String> {
    let mut v: Vec<&str> = props
        .iter()
        .filter(|p| p.name == name)
        .map(|p| p.value.as_str())
        .collect();
    v.sort();
    v.dedup();
    (!v.is_empty()).then(|| v.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlate::{CertFacts, Inventory, LibraryFacts, ProtocolFacts, Sighting};

    fn tls(loc: &str) -> Sighting {
        Sighting::new("tls-endpoint", "tls", loc, "dynamic-analysis", 0.95)
    }

    fn judge(
        inv: Inventory,
        planned: &[PlannedReplacement],
    ) -> (Vec<CryptoComponent>, BTreeMap<String, Judgement>) {
        let (mut cs, deps) = inv.into_parts();
        mark_live_keys_active(&mut cs);
        let j = evaluate_lifecycle(&cs, &deps, &default_policy(), planned)
            .into_iter()
            .collect();
        (cs, j)
    }

    #[test]
    fn default_policy_classifies_algorithms() {
        let mut inv = Inventory::new();
        for a in [
            "MD5",
            "RSA-2048",
            "ML-DSA-65",
            "AES-256-GCM",
            "X25519MLKEM768",
        ] {
            inv.add_algorithm(a, Some(&tls("a:443")));
        }
        let (_, j) = judge(inv, &[]);
        let life = |r: &str| j[r].lifecycle.clone();
        assert_eq!(life("crypto/algorithm/md5"), "forbidden");
        assert_eq!(life("crypto/algorithm/rsa-2048"), "deprecated");
        assert_eq!(life("crypto/algorithm/ml-dsa-65"), "active");
        assert_eq!(life("crypto/algorithm/aes-256-gcm"), "active");
        assert_eq!(life("crypto/algorithm/x25519mlkem768"), "active");
        let rsa = &j["crypto/algorithm/rsa-2048"];
        assert_eq!(rsa.replace_by.as_deref(), Some("2035-01-01"));
        assert_eq!(rsa.policy.name, DEFAULT_POLICY_NAME);
        assert_eq!(rsa.policy.deadline.as_deref(), Some("2035-01-01"));
        assert!(rsa.replace_with.as_deref().unwrap().contains("ML-DSA-65"));
        let md5 = &j["crypto/algorithm/md5"];
        assert_eq!(md5.replace_with.as_deref(), Some("SHA-384"));
        assert_eq!(md5.replace_by, None, "forbidden: replace now");
    }

    #[test]
    fn certificates_and_protocols_inherit_the_worst_linked_algorithm() {
        let mut inv = Inventory::new();
        let cert = inv.add_certificate(
            &CertFacts {
                subject: Some("CN=a".into()),
                signature_algorithm: Some("SHA256withRSA".into()),
                public_key_algorithm: Some("RSA".into()),
                public_key_bits: Some(2048),
                sha256: Some("aa".repeat(32)),
                spki_sha256: Some("bb".repeat(32)),
                ..Default::default()
            },
            &tls("a:443"),
        );
        let proto = inv.add_protocol(
            &ProtocolFacts {
                protocol_type: "tls".into(),
                version: Some("1.3".into()),
                cipher_suites: vec!["TLS_AES_256_GCM_SHA384".into()],
                algorithms: vec!["X25519".into()],
                instance: None,
            },
            &tls("a:443"),
        );
        let old = inv.add_protocol(
            &ProtocolFacts {
                protocol_type: "tls".into(),
                version: Some("1.0".into()),
                cipher_suites: vec!["TLS_AES_256_GCM_SHA384".into()],
                algorithms: vec![],
                instance: Some("legacy".into()),
            },
            &tls("legacy:443"),
        );
        let (cs, j) = judge(inv, &[]);
        assert_eq!(j[&cert].lifecycle, "deprecated");
        assert_eq!(j[&cert].replace_with.as_deref(), Some("ML-DSA-65"));
        let key_ref = format!("crypto/key/sha256:{}", "bb".repeat(32));
        assert_eq!(j[&key_ref].lifecycle, "deprecated");
        let key = cs.iter().find(|c| c.bom_ref == key_ref).unwrap();
        assert_eq!(
            key.crypto_properties
                .as_ref()
                .unwrap()
                .related_crypto_material_properties
                .as_ref()
                .unwrap()
                .state
                .as_deref(),
            Some("active"),
            "a key served on a live TLS endpoint is active (a fact)"
        );
        assert_eq!(j[&proto].lifecycle, "deprecated");
        assert_eq!(j[&proto].replace_with.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(j[&old].lifecycle, "forbidden");
        assert_eq!(j[&old].replace_with.as_deref(), Some("TLS 1.3"));
        // Judgements never touch component properties.
        assert!(cs
            .iter()
            .all(|c| c.properties.iter().all(|p| !p.name.contains("lifecycle"))));
    }

    #[test]
    fn a_migration_wave_marks_the_replacement_planned() {
        let mut inv = Inventory::new();
        let proto = inv.add_protocol(
            &ProtocolFacts {
                protocol_type: "tls".into(),
                version: Some("1.3".into()),
                cipher_suites: vec!["TLS_AES_128_GCM_SHA256".into()],
                algorithms: vec!["X25519".into()],
                instance: None,
            },
            &tls("shop:443"),
        );
        let planned = vec![PlannedReplacement {
            location: "shop:443".into(),
            current_algorithm: "X25519".into(),
            target_algorithm: "X25519 + ML-KEM-768 (hybrid)".into(),
            wave: Some("w4-servers".into()),
            replace_by: NaiveDate::from_ymd_opt(2030, 12, 31),
        }];
        let (_, j) = judge(inv, &planned);
        let p = &j[&proto];
        assert_eq!(p.lifecycle, "replacement-planned");
        assert_eq!(p.policy_status, "deprecated");
        assert_eq!(p.replace_with.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(p.replace_by.as_deref(), Some("2030-12-31"));
        assert_eq!(p.migration_wave.as_deref(), Some("w4-servers"));
        // X25519 is only used on shop:443, which is planned -> planned too.
        assert_eq!(
            j["crypto/algorithm/x25519"].lifecycle,
            "replacement-planned"
        );
        assert_eq!(j["crypto/algorithm/aes-128-gcm"].lifecycle, "active");
    }

    #[test]
    fn judgements_group_into_dated_attributed_annotations() {
        let mut inv = Inventory::new();
        for a in ["RSA-2048", "ECDSA-P256", "AES-256-GCM"] {
            inv.add_algorithm(a, Some(&tls("a:443")));
        }
        let (cs, deps) = inv.into_parts();
        let j = evaluate_lifecycle(&cs, &deps, &default_policy(), &[]);
        let who = Annotator::service(POLICY_EVALUATION_SERVICE);
        let at = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
        let anns = judgement_annotations(j, &who, at);
        // RSA and ECDSA share a verdict but not a replacement target.
        assert_eq!(anns.len(), 3);
        for a in &anns {
            assert_eq!(a.timestamp, at);
            assert_eq!(a.annotator.name(), POLICY_EVALUATION_SERVICE);
            let parsed = Judgement::parse(&a.text).expect("machine-readable text");
            assert_eq!(parsed.kind, JUDGEMENT_TYPE);
        }
    }

    #[test]
    fn ownership_resolves_declared_assets_and_says_unassigned_otherwise() {
        let mut inv = Inventory::new();
        let cert = inv.add_certificate(
            &CertFacts {
                subject: Some("CN=checkout".into()),
                sha256: Some("cc".repeat(32)),
                ..Default::default()
            },
            &tls("checkout.example.com:443"),
        );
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
        let (mut cs, _) = inv.into_parts();
        let declared = vec![DeclaredAsset {
            id: "checkout".into(),
            address: "checkout.example.com:443".into(),
            environment: "production".into(),
            application: Some("checkout-api".into()),
            criticality: Some("critical".into()),
            owner: Some("payments-team".into()),
            ..Default::default()
        }];
        annotate_ownership(&mut cs, &mut [], &declared);
        let get = |r: &str| &cs.iter().find(|c| c.bom_ref == r).unwrap().properties;
        let c = get(&cert);
        assert_eq!(prop(c, PROP_OWNER), Some("payments-team"));
        assert_eq!(prop(c, PROP_APPLICATION), Some("checkout-api"));
        assert_eq!(prop(c, PROP_CRITICALITY), Some("critical"));
        assert_eq!(prop(c, PROP_ENVIRONMENT), Some("production"));
        let l = get(&lib);
        assert_eq!(prop(l, PROP_OWNER), Some(UNASSIGNED));
        assert_eq!(prop(l, PROP_CRITICALITY), Some(UNKNOWN));
    }

    #[test]
    fn conflicts_resolve_to_one_value() {
        let mut p = vec![
            Property::new(PROP_OWNER, "team-a"),
            Property::new(PROP_OWNER, UNASSIGNED),
            Property::new(PROP_CRITICALITY, "low"),
            Property::new(PROP_CRITICALITY, "high"),
        ];
        p.sort();
        resolve_conflicts(&mut p);
        assert_eq!(prop_values(&p, PROP_OWNER).as_deref(), Some("team-a"));
        assert_eq!(prop(&p, PROP_CRITICALITY), Some("high"));
    }
}
