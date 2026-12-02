//! Vendor-neutral recommendations: findings -> capability requirements, with
//! an optional operator-supplied product catalog.
//!
//! QuantaWatch ships no catalog and names no vendors or products. An operator
//! who wants product suggestions supplies a catalog file (`hardware.catalog_path`)
//! mapping capability ids to the products *they* have qualified:
//!
//! ```yaml
//! entries:
//!   - capability: hsm-pqc            # a capability id from the rules file
//!     name: "<product your team qualified>"
//!     notes: "<why it meets the requirement>"
//!     url: "<datasheet / validation certificate>"
//! ```

use serde::{Deserialize, Serialize};

use crate::rules::{RuleSet, SourceRef, Verdict};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Catalog {
    #[serde(default)]
    pub entries: Vec<CatalogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CatalogEntry {
    pub capability: String,
    pub name: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
}

impl Catalog {
    /// Parse a YAML or JSON catalog (JSON is valid YAML).
    pub fn from_text(text: &str) -> anyhow::Result<Self> {
        serde_yaml::from_str(text).map_err(|e| anyhow::anyhow!("hardware catalog: {e}"))
    }

    pub fn for_capability(&self, id: &str) -> Vec<CatalogEntry> {
        self.entries
            .iter()
            .filter(|e| e.capability == id)
            .cloned()
            .collect()
    }

    /// Entries that name a capability the rules do not define.
    pub fn unknown_capabilities(&self, rules: &RuleSet) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| rules.capability(&e.capability).is_none())
            .map(|e| e.capability.clone())
            .collect()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Recommendation {
    pub capability: String,
    pub title: String,
    /// The vendor-neutral requirement a replacement must meet.
    pub requirement: String,
    pub standards: Vec<String>,
    pub sources: Vec<SourceRef>,
    /// Rule ids that led here.
    pub because: Vec<String>,
    /// replace | evaluate (unknown verdict: requirement to put to the vendor)
    pub kind: String,
    /// Only populated from an operator-supplied catalog.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub catalog_matches: Vec<CatalogEntry>,
}

/// One recommendation per capability named by a non-advisory replace/unknown
/// finding (`findings` is `(rule_id, verdict, capability_id)`).
pub fn recommend(
    rules: &RuleSet,
    findings: &[(String, Verdict, Option<String>)],
    catalog: Option<&Catalog>,
) -> Vec<Recommendation> {
    let mut out: Vec<Recommendation> = Vec::new();
    for (rule_id, verdict, cap) in findings {
        if !matches!(verdict, Verdict::Replace | Verdict::Unknown) {
            continue;
        }
        let Some(cap) = cap.as_deref().and_then(|c| rules.capability(c)) else {
            continue;
        };
        let kind = if *verdict == Verdict::Replace {
            "replace"
        } else {
            "evaluate"
        };
        if let Some(r) = out.iter_mut().find(|r| r.capability == cap.id) {
            if !r.because.contains(rule_id) {
                r.because.push(rule_id.clone());
            }
            if kind == "replace" {
                r.kind = kind.into();
            }
            continue;
        }
        out.push(Recommendation {
            capability: cap.id.clone(),
            title: cap.title.clone(),
            requirement: cap.requirement.clone(),
            standards: cap.standards.clone(),
            sources: rules.sources_for(&cap.sources),
            because: vec![rule_id.clone()],
            kind: kind.into(),
            catalog_matches: catalog
                .map(|c| c.for_capability(&cap.id))
                .unwrap_or_default(),
        });
    }
    out.sort_by_key(|r| if r.kind == "replace" { 0 } else { 1 });
    out
}
