//! The data-driven rules file: schema, loading, validation and evaluation.

use std::collections::{BTreeMap, HashSet};

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::facts::{display, parse_date, Facts};

/// The rules shipped with QuantaWatch (`rules/hardware-rules.yaml`).
pub const BUILTIN_RULES: &str = include_str!("../rules/hardware-rules.yaml");

/// A device-level or finding-level verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Replace,
    SoftwareUpgradable,
    Unknown,
    NoAction,
}

impl Verdict {
    /// Severity order for rolling findings up to a device verdict.
    pub fn rank(self) -> u8 {
        match self {
            Verdict::Replace => 3,
            Verdict::SoftwareUpgradable => 2,
            Verdict::Unknown => 1,
            Verdict::NoAction => 0,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Replace => "replace",
            Verdict::SoftwareUpgradable => "software-upgradable",
            Verdict::Unknown => "unknown",
            Verdict::NoAction => "no-action",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    pub title: String,
    pub url: String,
}

/// A resolved citation (id + title + url) as it appears in output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceRef {
    pub id: String,
    pub title: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CnsaCategory {
    pub id: String,
    pub label: String,
    #[serde(default, alias = "support_prefer_by")]
    pub support_prefer_by: Option<NaiveDate>,
    #[serde(alias = "exclusive_by")]
    pub exclusive_by: NaiveDate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Milestone {
    pub id: String,
    pub date: NaiveDate,
    pub text: String,
    #[serde(default)]
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cnsa2 {
    pub sources: Vec<String>,
    pub categories: Vec<CnsaCategory>,
    #[serde(default)]
    pub milestones: Vec<Milestone>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceClass {
    pub id: String,
    pub label: String,
    #[serde(alias = "cnsa_category")]
    pub cnsa_category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Capability {
    pub id: String,
    pub title: String,
    pub requirement: String,
    #[serde(default)]
    pub standards: Vec<String>,
    pub sources: Vec<String>,
}

/// Which capability requirement a rule points at: one id, or one per device
/// class (`default` for the rest).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CapabilityRef {
    One(String),
    ByClass(BTreeMap<String, String>),
}

impl CapabilityRef {
    pub fn resolve(&self, class: &str) -> Option<&str> {
        match self {
            CapabilityRef::One(s) => Some(s),
            CapabilityRef::ByClass(m) => m
                .get(class)
                .or_else(|| m.get("default"))
                .map(String::as_str),
        }
    }
    fn all(&self) -> Vec<&str> {
        match self {
            CapabilityRef::One(s) => vec![s.as_str()],
            CapabilityRef::ByClass(m) => m.values().map(String::as_str).collect(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllOf {
    pub all: Vec<Condition>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnyOf {
    pub any: Vec<Condition>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotOf {
    pub not: Box<Condition>,
}

/// A test on one fact. Every operator given must hold.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactCondition {
    pub fact: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_equals: Option<Value>,
    #[serde(default, rename = "in", skip_serializing_if = "Option::is_none")]
    pub one_of: Option<Vec<Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matches: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_lt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_gte: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lt: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gte: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_or_after: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Condition {
    All(AllOf),
    Any(AnyOf),
    Not(NotOf),
    Fact(Box<FactCondition>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub component: String,
    pub title: String,
    pub when: Condition,
    pub verdict: Verdict,
    pub confidence: String,
    /// Advisory findings are reported but do not change the device verdict.
    #[serde(default)]
    pub advisory: bool,
    /// Rules about physical hardware are skipped for virtual machines unless
    /// this is true.
    #[serde(default)]
    pub virtual_machines: bool,
    pub reason: String,
    #[serde(default)]
    pub fix: Option<String>,
    #[serde(default)]
    pub capability: Option<CapabilityRef>,
    #[serde(default)]
    pub cnsa_category: Option<String>,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Clause {
    pub id: String,
    /// SHALL | SHOULD
    pub level: String,
    pub text: String,
    #[serde(default)]
    pub rationale: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Procurement {
    pub common: Vec<Clause>,
    #[serde(default)]
    pub classes: BTreeMap<String, Vec<Clause>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleSet {
    pub version: String,
    pub sources: BTreeMap<String, Source>,
    pub cnsa2: Cnsa2,
    pub device_classes: Vec<DeviceClass>,
    pub capabilities: Vec<Capability>,
    pub rules: Vec<Rule>,
    pub procurement: Procurement,
}

impl RuleSet {
    /// Parse and validate a rules file. Any validation error is fatal: a rule
    /// without a reason or a resolvable citation must never be loaded.
    pub fn from_yaml(text: &str) -> anyhow::Result<Self> {
        let rs: RuleSet = serde_yaml::from_str(text)
            .map_err(|e| anyhow::anyhow!("hardware rules: parse error: {e}"))?;
        let errors = rs.validate();
        if !errors.is_empty() {
            anyhow::bail!("hardware rules: {}", errors.join("; "));
        }
        Ok(rs)
    }

    /// The rules shipped in this crate.
    pub fn builtin() -> Self {
        Self::from_yaml(BUILTIN_RULES).expect("built-in hardware rules are valid")
    }

    pub fn source(&self, id: &str) -> Option<SourceRef> {
        self.sources.get(id).map(|s| SourceRef {
            id: id.to_string(),
            title: s.title.clone(),
            url: s.url.clone(),
        })
    }

    pub fn sources_for(&self, ids: &[String]) -> Vec<SourceRef> {
        ids.iter().filter_map(|i| self.source(i)).collect()
    }

    pub fn capability(&self, id: &str) -> Option<&Capability> {
        self.capabilities.iter().find(|c| c.id == id)
    }

    pub fn category(&self, id: &str) -> Option<&CnsaCategory> {
        self.cnsa2.categories.iter().find(|c| c.id == id)
    }

    pub fn class(&self, id: &str) -> Option<&DeviceClass> {
        self.device_classes.iter().find(|c| c.id == id)
    }

    /// Every structural problem in the rule set (empty = valid).
    pub fn validate(&self) -> Vec<String> {
        let mut errs = Vec::new();
        for (id, s) in &self.sources {
            if s.title.trim().is_empty() || !s.url.starts_with("https://") {
                errs.push(format!("source {id}: needs a title and an https:// url"));
            }
        }
        let check_sources = |errs: &mut Vec<String>, what: &str, ids: &[String]| {
            if ids.is_empty() {
                errs.push(format!("{what}: no sources"));
            }
            for s in ids {
                if !self.sources.contains_key(s) {
                    errs.push(format!("{what}: unknown source '{s}'"));
                }
            }
        };
        check_sources(&mut errs, "cnsa2", &self.cnsa2.sources);
        for m in &self.cnsa2.milestones {
            check_sources(&mut errs, &format!("milestone {}", m.id), &m.sources);
        }
        let cats: HashSet<&str> = self
            .cnsa2
            .categories
            .iter()
            .map(|c| c.id.as_str())
            .collect();
        for c in &self.device_classes {
            if !cats.contains(c.cnsa_category.as_str()) {
                errs.push(format!(
                    "class {}: unknown cnsa category {}",
                    c.id, c.cnsa_category
                ));
            }
        }
        let caps: HashSet<&str> = self.capabilities.iter().map(|c| c.id.as_str()).collect();
        for c in &self.capabilities {
            if c.requirement.trim().is_empty() {
                errs.push(format!("capability {}: empty requirement", c.id));
            }
            check_sources(&mut errs, &format!("capability {}", c.id), &c.sources);
        }
        let mut seen = HashSet::new();
        for r in &self.rules {
            if !seen.insert(r.id.as_str()) {
                errs.push(format!("rule {}: duplicate id", r.id));
            }
            if r.reason.trim().is_empty() {
                errs.push(format!("rule {}: empty reason", r.id));
            }
            check_sources(&mut errs, &format!("rule {}", r.id), &r.sources);
            if let Some(c) = &r.capability {
                for id in c.all() {
                    if !caps.contains(id) {
                        errs.push(format!("rule {}: unknown capability {id}", r.id));
                    }
                }
            }
            if let Some(c) = &r.cnsa_category {
                if !cats.contains(c.as_str()) {
                    errs.push(format!("rule {}: unknown cnsa category {c}", r.id));
                }
            }
            if r.verdict == Verdict::SoftwareUpgradable && r.fix.as_deref().unwrap_or("").is_empty()
            {
                errs.push(format!("rule {}: software-upgradable needs a fix", r.id));
            }
            validate_condition(&r.when, &r.id, &mut errs);
        }
        let mut clauses: Vec<&Clause> = self.procurement.common.iter().collect();
        clauses.extend(self.procurement.classes.values().flatten());
        for c in clauses {
            check_sources(&mut errs, &format!("clause {}", c.id), &c.sources);
            if !matches!(c.level.as_str(), "SHALL" | "SHOULD" | "MAY") {
                errs.push(format!("clause {}: level must be SHALL/SHOULD/MAY", c.id));
            }
        }
        errs
    }
}

fn validate_condition(c: &Condition, rule: &str, errs: &mut Vec<String>) {
    match c {
        Condition::All(a) => a.all.iter().for_each(|c| validate_condition(c, rule, errs)),
        Condition::Any(a) => a.any.iter().for_each(|c| validate_condition(c, rule, errs)),
        Condition::Not(n) => validate_condition(&n.not, rule, errs),
        Condition::Fact(f) => {
            if let Some(re) = &f.matches {
                if regex::RegexBuilder::new(re)
                    .case_insensitive(true)
                    .build()
                    .is_err()
                {
                    errs.push(format!("rule {rule}: bad regex {re}"));
                }
            }
            for d in [&f.before, &f.on_or_after].into_iter().flatten() {
                if d != "today" && parse_date(d).is_none() {
                    errs.push(format!("rule {rule}: bad date {d}"));
                }
            }
            let ops = [
                f.equals.is_some(),
                f.not_equals.is_some(),
                f.one_of.is_some(),
                f.matches.is_some(),
                f.present.is_some(),
                f.contains.is_some(),
                f.not_contains.is_some(),
                f.version_lt.is_some(),
                f.version_gte.is_some(),
                f.lt.is_some(),
                f.gte.is_some(),
                f.before.is_some(),
                f.on_or_after.is_some(),
            ];
            if !ops.iter().any(|b| *b) {
                errs.push(format!(
                    "rule {rule}: condition on {} has no operator",
                    f.fact
                ));
            }
        }
    }
}

// ---- evaluation ----

fn as_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => display(other),
    }
}

fn values_equal(fact: &Value, want: &Value) -> bool {
    match (fact, want) {
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::Number(a), Value::Number(b)) => a.as_f64() == b.as_f64(),
        (Value::Array(items), w) => items.iter().any(|i| values_equal(i, w)),
        (a, b) => as_text(a).eq_ignore_ascii_case(&as_text(b)),
    }
}

fn number(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
}

/// Numeric components of a version string ("1.38" -> [1, 38]).
pub fn version_parts(s: &str) -> Vec<u64> {
    s.split(|c: char| !c.is_ascii_digit())
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.parse().ok())
        .collect()
}

fn version_cmp(a: &str, b: &str) -> Option<std::cmp::Ordering> {
    let (a, b) = (version_parts(a), version_parts(b));
    if a.is_empty() || b.is_empty() {
        return None;
    }
    let n = a.len().max(b.len());
    let pad = |v: &Vec<u64>, i: usize| v.get(i).copied().unwrap_or(0);
    for i in 0..n {
        match pad(&a, i).cmp(&pad(&b, i)) {
            std::cmp::Ordering::Equal => continue,
            o => return Some(o),
        }
    }
    Some(std::cmp::Ordering::Equal)
}

fn date_arg(s: &str, today: NaiveDate) -> Option<NaiveDate> {
    if s == "today" {
        Some(today)
    } else {
        parse_date(s)
    }
}

fn contains_text(fact: &Value, needle: &str) -> bool {
    let n = needle.to_ascii_lowercase();
    match fact {
        Value::Array(items) => items
            .iter()
            .any(|i| as_text(i).to_ascii_lowercase().contains(&n)),
        other => as_text(other).to_ascii_lowercase().contains(&n),
    }
}

fn eval_fact(c: &FactCondition, facts: &Facts, today: NaiveDate) -> bool {
    let v = facts.get(&c.fact).filter(|v| !v.is_null());
    if let Some(p) = c.present {
        let is_present = match v {
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::String(s)) => !s.is_empty(),
            Some(_) => true,
            None => false,
        };
        if is_present != p {
            return false;
        }
    }
    let needs_value = c.equals.is_some()
        || c.not_equals.is_some()
        || c.one_of.is_some()
        || c.matches.is_some()
        || c.contains.is_some()
        || c.not_contains.is_some()
        || c.version_lt.is_some()
        || c.version_gte.is_some()
        || c.lt.is_some()
        || c.gte.is_some()
        || c.before.is_some()
        || c.on_or_after.is_some();
    if !needs_value {
        return true;
    }
    let Some(v) = v else {
        return false;
    };
    if let Some(w) = &c.equals {
        if !values_equal(v, w) {
            return false;
        }
    }
    if let Some(w) = &c.not_equals {
        if values_equal(v, w) {
            return false;
        }
    }
    if let Some(list) = &c.one_of {
        if !list.iter().any(|w| values_equal(v, w)) {
            return false;
        }
    }
    if let Some(re) = &c.matches {
        let Ok(re) = regex::RegexBuilder::new(re).case_insensitive(true).build() else {
            return false;
        };
        let hit = match v {
            Value::Array(items) => items.iter().any(|i| re.is_match(&as_text(i))),
            other => re.is_match(&as_text(other)),
        };
        if !hit {
            return false;
        }
    }
    if let Some(n) = &c.contains {
        if !contains_text(v, n) {
            return false;
        }
    }
    if let Some(n) = &c.not_contains {
        if contains_text(v, n) {
            return false;
        }
    }
    if let Some(w) = &c.version_lt {
        if version_cmp(&as_text(v), w) != Some(std::cmp::Ordering::Less) {
            return false;
        }
    }
    if let Some(w) = &c.version_gte {
        if !matches!(
            version_cmp(&as_text(v), w),
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
        ) {
            return false;
        }
    }
    if let Some(w) = c.lt {
        if number(v).is_none_or(|x| x >= w) {
            return false;
        }
    }
    if let Some(w) = c.gte {
        if number(v).is_none_or(|x| x < w) {
            return false;
        }
    }
    if let Some(w) = &c.before {
        let (Some(d), Some(w)) = (parse_date(&as_text(v)), date_arg(w, today)) else {
            return false;
        };
        if d >= w {
            return false;
        }
    }
    if let Some(w) = &c.on_or_after {
        let (Some(d), Some(w)) = (parse_date(&as_text(v)), date_arg(w, today)) else {
            return false;
        };
        if d < w {
            return false;
        }
    }
    true
}

/// Evaluate a condition tree against a fact map.
pub fn eval(c: &Condition, facts: &Facts, today: NaiveDate) -> bool {
    match c {
        Condition::All(a) => a.all.iter().all(|c| eval(c, facts, today)),
        Condition::Any(a) => a.any.iter().any(|c| eval(c, facts, today)),
        Condition::Not(n) => !eval(&n.not, facts, today),
        Condition::Fact(f) => eval_fact(f, facts, today),
    }
}

/// Replace `{fact.key}` placeholders with fact values ("unknown" if absent).
pub fn render(template: &str, facts: &Facts) -> String {
    let re = regex::Regex::new(r"\{([a-z0-9_]+(?:\.[a-z0-9_]+)+)\}").expect("static regex");
    re.replace_all(template, |c: &regex::Captures| {
        facts
            .get(&c[1])
            .map(display)
            .unwrap_or_else(|| "unknown".into())
    })
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, 2).unwrap()
    }

    fn facts(pairs: &[(&str, Value)]) -> Facts {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    fn cond(yaml: &str) -> Condition {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn builtin_rules_validate() {
        let rs = RuleSet::builtin();
        assert!(rs.rules.len() >= 20);
        assert!(rs.validate().is_empty());
    }

    #[test]
    fn invalid_rules_are_rejected() {
        let bad = BUILTIN_RULES.replacen(
            "sources: [tcg-tpm12, tcg-tpm20-pqc, cnsa2-csa]",
            "sources: [nope]",
            1,
        );
        let err = RuleSet::from_yaml(&bad).unwrap_err().to_string();
        assert!(err.contains("unknown source 'nope'"), "{err}");
    }

    #[test]
    fn operators() {
        let f = facts(&[
            ("tpm.spec_revision", json!("1.38")),
            ("os.build_number", json!(19045.0)),
            ("tpm.spec_family", json!("2.0")),
            ("crypto.hw_algorithms", json!(["RSA-2048", "ECDSA-P256"])),
            ("lifecycle.vendor_support_end", json!("2025-06-30")),
            ("measured_boot.pcr_bank", json!("SHA-1")),
        ]);
        let t = today();
        assert!(eval(
            &cond("{fact: tpm.spec_revision, version_lt: '1.85'}"),
            &f,
            t
        ));
        assert!(!eval(
            &cond("{fact: tpm.spec_revision, version_gte: '1.85'}"),
            &f,
            t
        ));
        assert!(eval(&cond("{fact: os.build_number, lt: 22000}"), &f, t));
        assert!(eval(&cond("{fact: tpm.spec_family, equals: '2.0'}"), &f, t));
        assert!(eval(
            &cond("{fact: crypto.hw_algorithms, not_contains: ML-KEM}"),
            &f,
            t
        ));
        assert!(eval(
            &cond("{fact: crypto.hw_algorithms, contains: ecdsa}"),
            &f,
            t
        ));
        assert!(eval(
            &cond("{fact: lifecycle.vendor_support_end, before: today}"),
            &f,
            t
        ));
        assert!(eval(
            &cond("{fact: measured_boot.pcr_bank, matches: '^\\s*SHA-?1\\s*$'}"),
            &f,
            t
        ));
        assert!(eval(&cond("{fact: missing.key, present: false}"), &f, t));
        assert!(!eval(&cond("{fact: missing.key, equals: x}"), &f, t));
        assert!(eval(
            &cond("{all: [{fact: tpm.spec_family, equals: '2.0'}, {not: {fact: tpm.pqc, equals: true}}]}"),
            &f,
            t
        ));
        assert!(eval(
            &cond("{any: [{fact: tpm.pqc, equals: true}, {fact: os.build_number, gte: 19000}]}"),
            &f,
            t
        ));
    }

    #[test]
    fn versions_compare_numerically() {
        assert_eq!(version_cmp("1.38", "1.85"), Some(std::cmp::Ordering::Less));
        assert_eq!(
            version_cmp("1.85", "1.85.0"),
            Some(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            version_cmp("1.159", "1.85"),
            Some(std::cmp::Ordering::Greater)
        );
        assert_eq!(version_cmp("n/a", "1"), None);
    }

    #[test]
    fn templates_render_facts() {
        let f = facts(&[("tpm.spec_revision", json!("1.38"))]);
        assert_eq!(
            render("rev {tpm.spec_revision}, {tpm.nope}", &f),
            "rev 1.38, unknown"
        );
    }
}
