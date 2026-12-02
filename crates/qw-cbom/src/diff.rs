//! CBOM diff: what cryptography was added, removed or changed between two
//! inventories, and how posture moved — built for CI gates (`qw cbom diff
//! --fail-on regression`) and drift review.
//!
//! Assets are matched by `bom-ref`, which for QuantaWatch CBOMs is the asset's
//! cryptographic identity (see [`crate::correlate`]), so a certificate that
//! moved hosts is *changed* (occurrences differ), not removed-and-added.
//! External CBOMs are normalized through [`crate::interop`] first so their
//! identities are comparable.

use std::collections::{BTreeMap, BTreeSet};

use qw_scanner::PqcStatus;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::*;
use crate::PostureEngine;

/// One asset in a diff.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AssetRef {
    pub bom_ref: String,
    pub name: String,
    pub asset_type: String,
    pub pqc_status: PqcStatus,
    pub posture_score: f64,
}

impl AssetRef {
    fn of(c: &CryptoComponent) -> Self {
        AssetRef {
            bom_ref: c.bom_ref.clone(),
            name: c.name.clone(),
            asset_type: c.asset_type().to_string(),
            pqc_status: c.pqc_status,
            posture_score: c.posture_score,
        }
    }
}

/// One field that differs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct FieldChange {
    pub field: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

/// An asset present in both documents with differences.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ChangedAsset {
    pub asset: AssetRef,
    pub changes: Vec<FieldChange>,
    /// Its PQC status got worse.
    pub regression: bool,
}

/// Posture movement.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PostureDelta {
    pub before: f64,
    pub after: f64,
    pub delta: f64,
    /// status -> (before, after) asset counts.
    pub by_status: BTreeMap<String, (u32, u32)>,
    /// category -> (before, after) score.
    pub by_category: BTreeMap<String, (f64, f64)>,
}

/// The diff between a base and a head CBOM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CbomDiff {
    pub added: Vec<AssetRef>,
    pub removed: Vec<AssetRef>,
    pub changed: Vec<ChangedAsset>,
    pub unchanged: usize,
    pub dependencies_added: Vec<String>,
    pub dependencies_removed: Vec<String>,
    pub posture: PostureDelta,
    /// Added quantum-vulnerable / weak assets plus changed assets whose PQC
    /// status worsened. Non-zero fails `--fail-on regression`.
    pub regressions: usize,
}

impl CbomDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
            && self.dependencies_added.is_empty()
            && self.dependencies_removed.is_empty()
    }
}

fn rank(s: PqcStatus) -> f64 {
    PostureEngine::score_pqc_status(&s)
}

/// A newly added asset is a regression when it is weak, or when it is
/// quantum-vulnerable public-key cryptography (a classical certificate,
/// protocol or key; an algorithm at NIST PQC level 0). Symmetric primitives
/// and libraries that are merely classical are not.
fn added_is_regression(c: &CryptoComponent) -> bool {
    match c.pqc_status {
        PqcStatus::ClassicalWeak => true,
        PqcStatus::PqcReady | PqcStatus::Hybrid => false,
        _ => match c.asset_type() {
            "library" => false,
            "algorithm" => {
                c.crypto_properties
                    .as_ref()
                    .and_then(|p| p.algorithm_properties.as_ref())
                    .and_then(|a| a.nist_quantum_security_level)
                    == Some(0)
            }
            _ => true,
        },
    }
}

/// Flatten a JSON value into `path -> scalar` pairs.
fn flatten(prefix: &str, v: &Value, out: &mut BTreeMap<String, String>) {
    match v {
        Value::Object(m) => {
            for (k, x) in m {
                flatten(&format!("{prefix}.{k}"), x, out);
            }
        }
        Value::Array(a) => {
            // Arrays of scalars compare as sets; arrays of objects by index.
            if a.iter().all(|x| !x.is_object() && !x.is_array()) {
                let mut items: Vec<String> = a.iter().map(scalar).collect();
                items.sort();
                out.insert(prefix.to_string(), items.join(", "));
            } else {
                for (i, x) in a.iter().enumerate() {
                    flatten(&format!("{prefix}[{i}]"), x, out);
                }
            }
        }
        Value::Null => {}
        x => {
            out.insert(prefix.to_string(), scalar(x));
        }
    }
}

fn scalar(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        x => x.to_string(),
    }
}

fn component_fields(c: &CryptoComponent) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("name".into(), c.name.clone());
    m.insert("pqcStatus".into(), c.pqc_status.to_string());
    m.insert("postureScore".into(), fmt_num(c.posture_score));
    if let Some(v) = &c.version {
        m.insert("version".into(), v.clone());
    }
    if let Some(v) = &c.purl {
        m.insert("purl".into(), v.clone());
    }
    if let Some(cp) = &c.crypto_properties {
        flatten(
            "cryptoProperties",
            &serde_json::to_value(cp).unwrap_or_default(),
            &mut m,
        );
    }
    let mut sources: Vec<&str> = c.sources();
    sources.sort();
    sources.dedup();
    if !sources.is_empty() {
        m.insert("sources".into(), sources.join(", "));
    }
    m
}

fn locations(c: &CryptoComponent) -> BTreeSet<String> {
    c.occurrences()
        .iter()
        .map(|o| match o.line {
            Some(l) => format!("{}:{l}", o.location),
            None => o.location.clone(),
        })
        .collect()
}

fn dep_edges(b: &CryptoBom) -> BTreeSet<String> {
    let mut s = BTreeSet::new();
    for d in &b.dependencies {
        for t in &d.depends_on {
            s.insert(format!("{} dependsOn {t}", d.reference));
        }
        for t in &d.provides {
            s.insert(format!("{} provides {t}", d.reference));
        }
    }
    s
}

/// Diff two QuantaWatch CBOMs.
pub fn diff(base: &CryptoBom, head: &CryptoBom) -> CbomDiff {
    let a: BTreeMap<&str, &CryptoComponent> = base
        .components
        .iter()
        .map(|c| (c.bom_ref.as_str(), c))
        .collect();
    let b: BTreeMap<&str, &CryptoComponent> = head
        .components
        .iter()
        .map(|c| (c.bom_ref.as_str(), c))
        .collect();

    let mut out = CbomDiff {
        added: Vec::new(),
        removed: Vec::new(),
        changed: Vec::new(),
        unchanged: 0,
        dependencies_added: Vec::new(),
        dependencies_removed: Vec::new(),
        posture: posture_delta(&base.posture, &head.posture),
        regressions: 0,
    };
    for (r, c) in &b {
        if !a.contains_key(r) {
            if added_is_regression(c) {
                out.regressions += 1;
            }
            out.added.push(AssetRef::of(c));
        }
    }
    for (r, c) in &a {
        match b.get(r) {
            None => out.removed.push(AssetRef::of(c)),
            Some(h) => {
                let (fa, fb) = (component_fields(c), component_fields(h));
                let keys: BTreeSet<&String> = fa.keys().chain(fb.keys()).collect();
                let mut changes: Vec<FieldChange> = keys
                    .into_iter()
                    .filter(|k| fa.get(*k) != fb.get(*k))
                    .map(|k| FieldChange {
                        field: k.clone(),
                        before: fa.get(k).cloned(),
                        after: fb.get(k).cloned(),
                    })
                    .collect();
                let (la, lb) = (locations(c), locations(h));
                let gone: Vec<&String> = la.difference(&lb).collect();
                let new: Vec<&String> = lb.difference(&la).collect();
                if !gone.is_empty() || !new.is_empty() {
                    changes.push(FieldChange {
                        field: "occurrences".into(),
                        before: (!gone.is_empty()).then(|| {
                            gone.iter()
                                .map(|s| s.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        }),
                        after: (!new.is_empty()).then(|| {
                            new.iter()
                                .map(|s| s.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        }),
                    });
                }
                if changes.is_empty() {
                    out.unchanged += 1;
                } else {
                    let regression = rank(h.pqc_status) < rank(c.pqc_status);
                    if regression {
                        out.regressions += 1;
                    }
                    out.changed.push(ChangedAsset {
                        asset: AssetRef::of(h),
                        changes,
                        regression,
                    });
                }
            }
        }
    }
    let (da, db) = (dep_edges(base), dep_edges(head));
    out.dependencies_added = db.difference(&da).cloned().collect();
    out.dependencies_removed = da.difference(&db).cloned().collect();
    out
}

/// Diff two documents of any supported kind (QuantaWatch, external CycloneDX
/// CBOM/SBOM, SPDX), normalizing external ones first.
pub fn diff_documents(base: &Value, head: &Value) -> Result<CbomDiff, String> {
    let a = crate::interop::to_cbom(base, "base")?;
    let b = crate::interop::to_cbom(head, "head")?;
    Ok(diff(
        &strip_import_provenance(a),
        &strip_import_provenance(b),
    ))
}

/// Drop the `import:base` / `import:head` sources the normalization added, so
/// they do not show up as a change on every asset.
fn strip_import_provenance(mut b: CryptoBom) -> CryptoBom {
    for c in b.components.iter_mut() {
        c.properties.retain(|p| {
            !(p.name == PROP_SOURCE && (p.value == "import:base" || p.value == "import:head"))
                && !(p.name == "quantawatch:importedRef"
                    && (p.value.starts_with("base:") || p.value.starts_with("head:")))
        });
        if let Some(e) = c.evidence.as_mut() {
            for o in e.occurrences.iter_mut() {
                if let Some(ctx) = &o.additional_context {
                    if ctx.starts_with("source=import:base;")
                        || ctx.starts_with("source=import:head;")
                    {
                        o.additional_context = None;
                    }
                }
            }
            for i in e.identity.iter_mut() {
                for m in i.methods.iter_mut() {
                    if matches!(m.value.as_deref(), Some("import:base" | "import:head")) {
                        m.value = None;
                    }
                }
            }
        }
    }
    b
}

fn posture_delta(a: &PostureSummary, b: &PostureSummary) -> PostureDelta {
    let mut by_status: BTreeMap<String, (u32, u32)> = BTreeMap::new();
    for (k, v) in &a.by_status {
        by_status.entry(k.clone()).or_default().0 = *v;
    }
    for (k, v) in &b.by_status {
        by_status.entry(k.clone()).or_default().1 = *v;
    }
    let mut by_category: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    for c in &a.by_category {
        by_category
            .entry(c.category.clone())
            .or_insert((0.0, 0.0))
            .0 = c.score;
    }
    for c in &b.by_category {
        by_category
            .entry(c.category.clone())
            .or_insert((0.0, 0.0))
            .1 = c.score;
    }
    PostureDelta {
        before: a.overall_score,
        after: b.overall_score,
        delta: ((b.overall_score - a.overall_score) * 10.0).round() / 10.0,
        by_status,
        by_category,
    }
}

/// Human-readable Markdown (for PR comments / CI logs).
pub fn to_markdown(d: &CbomDiff) -> String {
    let mut s = String::new();
    s.push_str("## CBOM diff\n\n");
    s.push_str(&format!(
        "Posture: **{} -> {}** ({:+})  |  added {}, removed {}, changed {}, unchanged {}  |  regressions **{}**\n\n",
        d.posture.before,
        d.posture.after,
        d.posture.delta,
        d.added.len(),
        d.removed.len(),
        d.changed.len(),
        d.unchanged,
        d.regressions
    ));
    let row = |a: &AssetRef| {
        format!(
            "| `{}` | {} | {} | {} |\n",
            a.bom_ref, a.name, a.asset_type, a.pqc_status
        )
    };
    if !d.added.is_empty() {
        s.push_str("### Added\n\n| bom-ref | name | type | PQC |\n|---|---|---|---|\n");
        d.added.iter().for_each(|a| s.push_str(&row(a)));
        s.push('\n');
    }
    if !d.removed.is_empty() {
        s.push_str("### Removed\n\n| bom-ref | name | type | PQC |\n|---|---|---|---|\n");
        d.removed.iter().for_each(|a| s.push_str(&row(a)));
        s.push('\n');
    }
    if !d.changed.is_empty() {
        s.push_str("### Changed\n\n");
        for c in &d.changed {
            s.push_str(&format!(
                "- `{}` ({}){}\n",
                c.asset.bom_ref,
                c.asset.name,
                if c.regression { " **regression**" } else { "" }
            ));
            for f in &c.changes {
                s.push_str(&format!(
                    "  - {}: {} -> {}\n",
                    f.field,
                    f.before.as_deref().unwrap_or("-"),
                    f.after.as_deref().unwrap_or("-")
                ));
            }
        }
        s.push('\n');
    }
    if !d.dependencies_added.is_empty() || !d.dependencies_removed.is_empty() {
        s.push_str("### Dependency graph\n\n");
        for e in &d.dependencies_added {
            s.push_str(&format!("- + {e}\n"));
        }
        for e in &d.dependencies_removed {
            s.push_str(&format!("- - {e}\n"));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::correlate::{CertFacts, Sighting};
    use crate::CbomBuilder;

    fn tls(loc: &str) -> Sighting {
        let mut s = Sighting::new("tls-endpoint", "tls", loc, "dynamic-analysis", 0.95);
        s.pqc_status = Some(PqcStatus::ClassicalSecure);
        s
    }

    fn base() -> CryptoBom {
        let mut b = CbomBuilder::new();
        let inv = b.inventory_mut();
        inv.add_algorithm("AES-256-GCM", Some(&tls("a:443")));
        inv.add_certificate(
            &CertFacts {
                subject: Some("CN=a".into()),
                signature_algorithm: Some("ECDSA-SHA256".into()),
                sha256: Some("aa".repeat(32)),
                ..Default::default()
            },
            &tls("a:443"),
        );
        let mut bom = b.build("t");
        bom.posture = crate::interop::summarize_components(&bom.components);
        bom
    }

    #[test]
    fn identical_documents_have_an_empty_diff() {
        let a = base();
        let d = diff(&a, &a.clone());
        assert!(d.is_empty());
        assert_eq!(d.regressions, 0);
        assert_eq!(d.unchanged, a.components.len());
    }

    #[test]
    fn reports_added_removed_changed_and_regressions() {
        let a = base();
        let mut b = CbomBuilder::new();
        b.ingest_bom(&a);
        let inv = b.inventory_mut();
        // Added: a weak algorithm (regression).
        inv.add_algorithm("MD5", Some(&tls("b:443")));
        // Changed: the certificate also seen on a new host.
        inv.add_certificate(
            &CertFacts {
                sha256: Some("aa".repeat(32)),
                ..Default::default()
            },
            &tls("c:443"),
        );
        let mut head = b.build("t");
        // Removed: AES-256-GCM.
        head.components
            .retain(|c| c.bom_ref != "crypto/algorithm/aes-256-gcm");
        head.posture = crate::interop::summarize_components(&head.components);

        let d = diff(&a, &head);
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.added[0].bom_ref, "crypto/algorithm/md5");
        assert_eq!(d.removed.len(), 1);
        assert_eq!(d.removed[0].bom_ref, "crypto/algorithm/aes-256-gcm");
        let cert = d
            .changed
            .iter()
            .find(|c| c.asset.asset_type == "certificate")
            .unwrap();
        let occ = cert
            .changes
            .iter()
            .find(|f| f.field == "occurrences")
            .unwrap();
        assert_eq!(occ.after.as_deref(), Some("c:443"));
        assert_eq!(d.regressions, 1);
        assert!(d.posture.delta < 0.0);
        let md = to_markdown(&d);
        assert!(md.contains("crypto/algorithm/md5"));
        assert!(md.contains("regressions **1**"));
    }

    #[test]
    fn worsened_status_is_a_regression() {
        let a = base();
        let mut head = a.clone();
        let c = head
            .components
            .iter_mut()
            .find(|c| c.asset_type() == "certificate")
            .unwrap();
        c.pqc_status = PqcStatus::ClassicalWeak;
        let d = diff(&a, &head);
        assert_eq!(d.changed.len(), 1);
        assert!(d.changed[0].regression);
        assert_eq!(d.regressions, 1);
        assert!(d.changed[0]
            .changes
            .iter()
            .any(|f| f.field == "pqcStatus" && f.after.as_deref() == Some("classical_weak")));
    }

    #[test]
    fn diffs_external_documents_after_normalization() {
        let doc = crate::interop::tests::cbomkit_doc();
        let mut head = doc.clone();
        head["components"].as_array_mut().unwrap().remove(1); // drop SHA256withRSA
        let d = diff_documents(&doc, &head).unwrap();
        assert_eq!(d.removed.len(), 1);
        assert_eq!(d.removed[0].bom_ref, "crypto/algorithm/sha256withrsa");
        assert!(d.added.is_empty());
        assert!(d.changed.is_empty(), "{:?}", d.changed);
    }
}
