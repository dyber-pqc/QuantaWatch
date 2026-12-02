//! The assessment engine: facts -> findings -> device verdict, lifecycle and
//! recommendations.

use std::collections::BTreeMap;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::facts::{self, Device, DeviceOverride, Facts};
use crate::lifecycle::{self, Lifecycle, LifecycleInput};
use crate::procurement::{self, RequirementsDoc};
use crate::recommend::{self, Catalog, Recommendation};
use crate::rules::{eval, render, RuleSet, SourceRef, Verdict};

/// `hardware:` section of the gateway configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HardwareConfig {
    /// Replace the built-in rules with this YAML file.
    pub rules_path: Option<String>,
    /// Optional operator-supplied product catalog (capability id -> products).
    /// QuantaWatch ships none.
    pub catalog_path: Option<String>,
    /// Planned service life in years per device class (merged over defaults).
    pub service_life_years: BTreeMap<String, f64>,
}

/// Organizational planning defaults (years) - not a standard; override them
/// in `hardware.service_life_years` or per device.
pub const DEFAULT_SERVICE_LIFE: &[(&str, f64)] = &[
    ("server", 5.0),
    ("workstation", 4.0),
    ("laptop", 4.0),
    ("bmc", 5.0),
    ("network_device", 7.0),
    ("vpn_gateway", 7.0),
    ("hsm", 7.0),
    ("storage", 5.0),
    ("embedded", 10.0),
    ("other", 5.0),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub rule: String,
    pub component: String,
    pub title: String,
    pub verdict: Verdict,
    pub confidence: String,
    pub advisory: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capability: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnsa_category: Option<String>,
    pub sources: Vec<SourceRef>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerdictCounts {
    pub replace: usize,
    pub software_upgradable: usize,
    pub unknown: usize,
    pub no_action: usize,
}

impl VerdictCounts {
    fn add(&mut self, v: Verdict) {
        match v {
            Verdict::Replace => self.replace += 1,
            Verdict::SoftwareUpgradable => self.software_upgradable += 1,
            Verdict::Unknown => self.unknown += 1,
            Verdict::NoAction => self.no_action += 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub id: String,
    pub name: String,
    pub class: String,
    pub class_label: String,
    pub source: String,
    pub address: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub verdict: Verdict,
    /// One-line explanation of the verdict.
    pub summary: String,
    pub counts: VerdictCounts,
    pub findings: Vec<Finding>,
    pub lifecycle: Lifecycle,
    pub recommendations: Vec<Recommendation>,
    pub has_override: bool,
    pub facts: Facts,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub total: usize,
    pub verdicts: VerdictCounts,
    pub p0: usize,
    pub p1: usize,
    pub p2: usize,
    /// Earliest replace-before date across devices that must be replaced.
    pub next_replace_before: Option<NaiveDate>,
}

pub struct Engine {
    pub rules: RuleSet,
    pub catalog: Option<Catalog>,
    service_life: BTreeMap<String, f64>,
}

impl Engine {
    /// Built-in rules, default service lives, no catalog.
    pub fn builtin() -> Self {
        Self::with_rules(RuleSet::builtin(), None, &BTreeMap::new())
    }

    pub fn with_rules(
        rules: RuleSet,
        catalog: Option<Catalog>,
        service_life_overrides: &BTreeMap<String, f64>,
    ) -> Self {
        let mut service_life: BTreeMap<String, f64> = DEFAULT_SERVICE_LIFE
            .iter()
            .map(|(k, v)| (k.to_string(), *v))
            .collect();
        service_life.extend(service_life_overrides.iter().map(|(k, v)| (k.clone(), *v)));
        Self {
            rules,
            catalog,
            service_life,
        }
    }

    /// Load from configuration (rules file / catalog paths are optional).
    pub fn from_config(cfg: &HardwareConfig) -> anyhow::Result<Self> {
        let rules = match &cfg.rules_path {
            Some(p) => RuleSet::from_yaml(
                &std::fs::read_to_string(p)
                    .map_err(|e| anyhow::anyhow!("hardware rules {p}: {e}"))?,
            )?,
            None => RuleSet::builtin(),
        };
        let catalog = match &cfg.catalog_path {
            Some(p) => Some(Catalog::from_text(
                &std::fs::read_to_string(p)
                    .map_err(|e| anyhow::anyhow!("hardware catalog {p}: {e}"))?,
            )?),
            None => None,
        };
        Ok(Self::with_rules(rules, catalog, &cfg.service_life_years))
    }

    pub fn service_life(&self) -> &BTreeMap<String, f64> {
        &self.service_life
    }

    /// Assess one device, applying its override (if any) first.
    pub fn assess(
        &self,
        device: &Device,
        over: Option<&DeviceOverride>,
        today: NaiveDate,
    ) -> Assessment {
        let mut d = device.clone();
        if let Some(o) = over {
            facts::apply_override(&mut d, o);
        }
        d.facts
            .entry("device.source".into())
            .or_insert_with(|| serde_json::Value::String(d.source.clone()));
        facts::derive(&mut d.facts, today);
        let is_vm = d.facts.get("device.virtual").and_then(|v| v.as_bool()) == Some(true)
            || d.class == "virtual_machine";

        let mut findings = Vec::new();
        for r in &self.rules.rules {
            if is_vm && !r.virtual_machines {
                continue;
            }
            if !eval(&r.when, &d.facts, today) {
                continue;
            }
            findings.push(Finding {
                rule: r.id.clone(),
                component: r.component.clone(),
                title: r.title.clone(),
                verdict: r.verdict,
                confidence: r.confidence.clone(),
                advisory: r.advisory,
                reason: render(&r.reason, &d.facts),
                fix: r.fix.as_ref().map(|f| render(f, &d.facts)),
                capability: r
                    .capability
                    .as_ref()
                    .and_then(|c| c.resolve(&d.class))
                    .map(str::to_string),
                cnsa_category: r.cnsa_category.clone(),
                sources: self.rules.sources_for(&r.sources),
            });
        }

        let mut counts = VerdictCounts::default();
        for f in findings.iter().filter(|f| !f.advisory) {
            counts.add(f.verdict);
        }
        let binding = findings
            .iter()
            .filter(|f| !f.advisory)
            .map(|f| f.verdict)
            .max_by_key(|v| v.rank());
        let has_hw_facts = d.facts.keys().any(|k| {
            [
                "tpm.",
                "firmware.",
                "crypto.",
                "os.",
                "bmc.",
                "secure_boot.",
                "cpu.",
                "fpga.",
                "silicon.",
            ]
            .iter()
            .any(|p| k.starts_with(p))
        });
        let verdict = binding.unwrap_or(if has_hw_facts {
            Verdict::NoAction
        } else {
            Verdict::Unknown
        });
        findings.sort_by_key(|f| (f.advisory, std::cmp::Reverse(f.verdict.rank())));

        let categories: Vec<String> = findings
            .iter()
            .filter(|f| !f.advisory && f.verdict == verdict)
            .filter_map(|f| f.cnsa_category.clone())
            .collect();
        let in_service_fact = d
            .facts
            .get("lifecycle.in_service_date")
            .and_then(|v| v.as_str())
            .and_then(facts::parse_date);
        let lifecycle = lifecycle::compute(
            &self.rules,
            &LifecycleInput {
                class: &d.class,
                verdict,
                categories,
                default_service_life: self.service_life.get(&d.class).copied(),
                in_service_fact,
                over,
            },
            today,
        );

        let rec_input: Vec<_> = findings
            .iter()
            .filter(|f| !f.advisory)
            .map(|f| (f.rule.clone(), f.verdict, f.capability.clone()))
            .collect();
        let recommendations = recommend::recommend(&self.rules, &rec_input, self.catalog.as_ref());

        let summary = match verdict {
            Verdict::Replace => {
                let first = findings
                    .iter()
                    .find(|f| !f.advisory && f.verdict == Verdict::Replace)
                    .map(|f| f.title.as_str())
                    .unwrap_or("");
                format!("Cannot be fixed in software: {first}.")
            }
            Verdict::SoftwareUpgradable => format!(
                "Fixable in software/firmware ({} item(s)).",
                counts.software_upgradable
            ),
            Verdict::Unknown if binding.is_none() => {
                "Not enough hardware facts reported to assess this device.".into()
            }
            Verdict::Unknown => format!(
                "{} open question(s) for the vendor before a verdict.",
                counts.unknown
            ),
            Verdict::NoAction => "No hardware change needed for PQC.".into(),
        };

        let str_fact = |k: &str| d.facts.get(k).and_then(|v| v.as_str()).map(str::to_string);
        Assessment {
            id: d.id.clone(),
            name: d.name.clone(),
            class_label: self
                .rules
                .class(&d.class)
                .map(|c| c.label.clone())
                .unwrap_or_else(|| d.class.clone()),
            class: d.class.clone(),
            source: d.source.clone(),
            address: d.address.clone(),
            manufacturer: str_fact("device.manufacturer"),
            model: str_fact("device.model"),
            verdict,
            summary,
            counts,
            findings,
            lifecycle,
            recommendations,
            has_override: over.is_some(),
            facts: d.facts,
        }
    }

    pub fn summarize(assessments: &[Assessment]) -> Summary {
        let mut s = Summary {
            total: assessments.len(),
            ..Default::default()
        };
        for a in assessments {
            s.verdicts.add(a.verdict);
            match a.lifecycle.priority.as_str() {
                "P0" => s.p0 += 1,
                "P1" => s.p1 += 1,
                "P2" => s.p2 += 1,
                _ => {}
            }
            if a.verdict == Verdict::Replace {
                if let Some(d) = a.lifecycle.replace_before {
                    s.next_replace_before = Some(s.next_replace_before.map_or(d, |x| x.min(d)));
                }
            }
        }
        s
    }

    pub fn requirements(&self, class: &str, today: NaiveDate) -> anyhow::Result<RequirementsDoc> {
        procurement::requirements(&self.rules, class, today)
    }
}
