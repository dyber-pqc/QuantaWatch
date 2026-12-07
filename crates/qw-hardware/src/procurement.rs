//! Procurement requirements generator: vendor-neutral RFP language for a
//! device class, as Markdown or JSON.

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::rules::{Clause, RuleSet, SourceRef};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequirementClause {
    pub id: String,
    pub level: String,
    pub text: String,
    pub rationale: String,
    pub sources: Vec<SourceRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineRow {
    pub category: String,
    pub label: String,
    pub support_prefer_by: Option<NaiveDate>,
    pub exclusive_by: NaiveDate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MilestoneRow {
    pub date: NaiveDate,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequirementsDoc {
    pub device_class: String,
    pub class_label: String,
    pub cnsa_category: String,
    pub rules_version: String,
    pub generated_on: NaiveDate,
    pub common: Vec<RequirementClause>,
    pub class_specific: Vec<RequirementClause>,
    pub timeline: Vec<TimelineRow>,
    pub milestones: Vec<MilestoneRow>,
    pub sources: Vec<SourceRef>,
}

fn clause(rules: &RuleSet, c: &Clause, label: &str) -> RequirementClause {
    RequirementClause {
        id: c.id.clone(),
        level: c.level.clone(),
        text: c.text.replace("{class_label}", label),
        rationale: c.rationale.clone(),
        sources: rules.sources_for(&c.sources),
    }
}

/// Build the requirements document for a device class id.
pub fn requirements(
    rules: &RuleSet,
    class: &str,
    today: NaiveDate,
) -> anyhow::Result<RequirementsDoc> {
    let dc = rules.class(class).ok_or_else(|| {
        anyhow::anyhow!(
            "unknown device class '{class}' (known: {})",
            rules
                .device_classes
                .iter()
                .map(|c| c.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )
    })?;
    // "Hardware security module" -> "hardware security module", but keep
    // acronyms ("VPN gateway").
    let first = dc.label.split_whitespace().next().unwrap_or("");
    let label = if first.len() > 1 && first.chars().all(|c| c.is_ascii_uppercase()) {
        dc.label.clone()
    } else {
        let mut cs = dc.label.chars();
        cs.next()
            .map(|c| c.to_lowercase().collect::<String>() + cs.as_str())
            .unwrap_or_default()
    };
    let common: Vec<_> = rules
        .procurement
        .common
        .iter()
        .map(|c| clause(rules, c, &label))
        .collect();
    let class_specific: Vec<_> = rules
        .procurement
        .classes
        .get(class)
        .map(|v| v.iter().map(|c| clause(rules, c, &label)).collect())
        .unwrap_or_default();
    let mut sources: Vec<SourceRef> = Vec::new();
    for s in common
        .iter()
        .chain(class_specific.iter())
        .flat_map(|c| c.sources.iter())
        .chain(rules.sources_for(&rules.cnsa2.sources).iter())
    {
        if !sources.iter().any(|x| x.id == s.id) {
            sources.push(s.clone());
        }
    }
    Ok(RequirementsDoc {
        device_class: dc.id.clone(),
        class_label: dc.label.clone(),
        cnsa_category: dc.cnsa_category.clone(),
        rules_version: rules.version.clone(),
        generated_on: today,
        common,
        class_specific,
        timeline: rules
            .cnsa2
            .categories
            .iter()
            .map(|c| TimelineRow {
                category: c.id.clone(),
                label: c.label.clone(),
                support_prefer_by: c.support_prefer_by,
                exclusive_by: c.exclusive_by,
            })
            .collect(),
        milestones: rules
            .cnsa2
            .milestones
            .iter()
            .map(|m| MilestoneRow {
                date: m.date,
                text: m.text.clone(),
            })
            .collect(),
        sources,
    })
}

impl RequirementsDoc {
    pub fn to_markdown(&self) -> String {
        let mut md = String::new();
        md.push_str(&format!(
            "# Procurement requirements: {}\n\n",
            self.class_label
        ));
        md.push_str(&format!(
            "_Generated {} from QuantaWatch hardware rules {}. These are capability requirements only; they do not name or prefer any vendor or product. \"SHALL\" is mandatory, \"SHOULD\" is a strong preference._\n\n",
            self.generated_on, self.rules_version
        ));
        let section = |md: &mut String, title: &str, clauses: &[RequirementClause]| {
            md.push_str(&format!("## {title}\n\n"));
            for c in clauses {
                md.push_str(&format!("**{} ({}).** {}\n\n", c.id, c.level, c.text));
                if !c.rationale.is_empty() {
                    md.push_str(&format!("- _Rationale:_ {}\n", c.rationale));
                }
                let refs: Vec<String> = c
                    .sources
                    .iter()
                    .map(|s| format!("[{}]({})", s.title, s.url))
                    .collect();
                md.push_str(&format!("- _Basis:_ {}\n\n", refs.join("; ")));
            }
        };
        section(
            &mut md,
            "1. Cryptographic requirements (all device classes)",
            &self.common,
        );
        if !self.class_specific.is_empty() {
            section(
                &mut md,
                &format!("2. {} requirements", self.class_label),
                &self.class_specific,
            );
        }
        md.push_str("## 3. Transition timeline (CNSA 2.0)\n\n");
        md.push_str(&format!(
            "This device class falls under the **{}** category.\n\n",
            self.timeline
                .iter()
                .find(|t| t.category == self.cnsa_category)
                .map(|t| t.label.as_str())
                .unwrap_or(&self.cnsa_category)
        ));
        md.push_str("| Category | Support and prefer by | Exclusively use by |\n|---|---|---|\n");
        for t in &self.timeline {
            md.push_str(&format!(
                "| {} | {} | {} |\n",
                t.label,
                t.support_prefer_by
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "-".into()),
                t.exclusive_by
            ));
        }
        md.push('\n');
        for m in &self.milestones {
            md.push_str(&format!("- **{}:** {}\n", m.date, m.text));
        }
        md.push_str("\n_Years in the NSA documents are read as the last day of that year._\n\n");
        md.push_str("## 4. Acceptance evidence the bidder must supply\n\n");
        md.push_str("- FIPS 140-3 (CMVP) and CAVP certificate numbers covering the proposed module and firmware version.\n");
        md.push_str("- For a module not yet validated: its entry on the NIST CMVP Modules In Process or Implementation Under Test list, with the module and vendor name exactly as listed, so its status can be checked against the public register.\n");
        md.push_str("- Measured PQC performance figures and the test method (PERF-1).\n");
        md.push_str("- A list of every immutable cryptographic root (ROM / fuse / OTP) and its algorithm (AGL-1).\n");
        md.push_str(
            "- The firmware support commitment and end-of-support notice period (LIFE-1).\n\n",
        );
        md.push_str("## Sources\n\n");
        for s in &self.sources {
            md.push_str(&format!("- [{}]({})\n", s.title, s.url));
        }
        md
    }
}
