//! Lifecycle timing: combine a device's planned refresh with the CNSA 2.0
//! deadline for the category its findings fall in, giving a "replace before"
//! (or "act by") date and a priority.

use chrono::{Datelike, Months, NaiveDate};
use serde::{Deserialize, Serialize};

use crate::facts::DeviceOverride;
use crate::rules::{RuleSet, Verdict};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lifecycle {
    pub in_service_date: Option<NaiveDate>,
    pub service_life_years: Option<f64>,
    /// Planned refresh (explicit, or in-service date + service life).
    pub refresh_date: Option<NaiveDate>,
    /// override | in-service+life | unknown
    pub refresh_basis: String,
    pub cnsa_category: String,
    pub cnsa_category_label: String,
    pub cnsa_support_prefer_by: Option<NaiveDate>,
    pub cnsa_exclusive_by: Option<NaiveDate>,
    /// Latest date the device should be replaced (replace / unknown verdicts).
    pub replace_before: Option<NaiveDate>,
    /// Date the next action (upgrade, vendor inquiry, replacement) is due.
    pub action_by: Option<NaiveDate>,
    /// Whole months from today to `action_by` (negative = overdue).
    pub months_remaining: Option<i64>,
    /// P0 (act now) .. P3 (no action)
    pub priority: String,
    pub rationale: String,
}

/// Inputs gathered by the engine.
pub struct LifecycleInput<'a> {
    pub class: &'a str,
    pub verdict: Verdict,
    /// CNSA categories named by the findings that set the device verdict.
    pub categories: Vec<String>,
    pub default_service_life: Option<f64>,
    pub in_service_fact: Option<NaiveDate>,
    pub over: Option<&'a DeviceOverride>,
}

fn add_years(d: NaiveDate, years: f64) -> NaiveDate {
    let months = (years * 12.0).round().max(0.0) as u32;
    d.checked_add_months(Months::new(months)).unwrap_or(d)
}

/// Whole months from `from` to `to` (negative when `to` is in the past).
pub fn months_between(from: NaiveDate, to: NaiveDate) -> i64 {
    let m = (to.year() as i64 - from.year() as i64) * 12 + to.month() as i64 - from.month() as i64;
    if to.day() < from.day() {
        m - 1
    } else {
        m
    }
}

pub fn compute(rules: &RuleSet, input: &LifecycleInput, today: NaiveDate) -> Lifecycle {
    let over = input.over;
    let service_life = over
        .and_then(|o| o.service_life_years)
        .or(input.default_service_life);
    let in_service = over
        .and_then(|o| o.in_service_date)
        .or(input.in_service_fact);
    let (refresh, basis) = match (over.and_then(|o| o.refresh_date), in_service, service_life) {
        (Some(r), _, _) => (Some(r), "override"),
        (None, Some(d), Some(y)) => (Some(add_years(d, y)), "in-service+life"),
        _ => (None, "unknown"),
    };

    // The category: the earliest exclusive-use deadline among the findings,
    // else the device class default.
    let class_cat = rules
        .class(input.class)
        .map(|c| c.cnsa_category.clone())
        .unwrap_or_else(|| "custom_legacy".into());
    let cat = input
        .categories
        .iter()
        .filter_map(|c| rules.category(c))
        .min_by_key(|c| c.exclusive_by)
        .or_else(|| rules.category(&class_cat));
    let (cat_id, cat_label, prefer, exclusive) = match cat {
        Some(c) => (
            c.id.clone(),
            c.label.clone(),
            c.support_prefer_by,
            Some(c.exclusive_by),
        ),
        None => (class_cat, String::new(), None, None),
    };
    let fmt = |d: Option<NaiveDate>| d.map(|d| d.to_string()).unwrap_or_else(|| "unknown".into());
    let acquisition = rules
        .cnsa2
        .milestones
        .iter()
        .find(|m| m.id == "new_acquisitions")
        .map(|m| m.date);

    let earliest = |a: Option<NaiveDate>, b: Option<NaiveDate>| match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };

    let (replace_before, action_by, mut rationale) = match input.verdict {
        Verdict::Replace => {
            let rb = earliest(refresh, exclusive);
            let why = match (refresh, exclusive) {
                (Some(r), Some(x)) if r <= x => format!(
                    "Scheduled refresh ({r}) comes before the CNSA 2.0 exclusive-use date for {cat_label} ({x}): replace at refresh with hardware that meets the requirements below - no early replacement needed."
                ),
                (Some(r), Some(x)) => format!(
                    "The CNSA 2.0 exclusive-use date for {cat_label} ({x}) comes before the scheduled refresh ({r}): replace early."
                ),
                (None, Some(x)) => format!(
                    "No refresh date is recorded; the CNSA 2.0 exclusive-use date for {cat_label} ({x}) is the latest replacement date. Record an in-service date to align with refresh."
                ),
                _ => "No deadline could be derived.".to_string(),
            };
            (rb, rb, why)
        }
        Verdict::SoftwareUpgradable => {
            let by = prefer.or(exclusive);
            let why = match by {
                Some(d) if d < today => format!(
                    "CNSA 2.0 'support and prefer' for {cat_label} was due {d}: apply the software/firmware fix now."
                ),
                Some(d) => format!(
                    "Apply the software/firmware fix before the CNSA 2.0 'support and prefer' date for {cat_label} ({d})."
                ),
                None => "Apply the software/firmware fix.".to_string(),
            };
            (None, by, why)
        }
        Verdict::Unknown => {
            let rb = earliest(refresh, exclusive);
            let by = prefer.filter(|p| *p > today).or(rb);
            let why = format!(
                "Resolve the open questions with the vendor{}. If the answer is that the device cannot gain the capability, replace before {}.",
                by.map(|d| format!(" by {d}")).unwrap_or_default(),
                fmt(rb)
            );
            (rb, by, why)
        }
        Verdict::NoAction => (
            refresh,
            None,
            format!(
                "No hardware change needed for PQC; normal refresh {}.",
                fmt(refresh)
            ),
        ),
    };

    if let (Some(acq), Some(rb)) = (acquisition, replace_before) {
        if matches!(input.verdict, Verdict::Replace | Verdict::Unknown) && rb >= acq {
            rationale.push_str(&format!(
                " For National Security Systems, acquisitions from {acq} must support CNSA 2.0."
            ));
        }
    }

    let months = action_by.map(|d| months_between(today, d));
    let priority = match (input.verdict, months) {
        (Verdict::NoAction, _) => "P3",
        (Verdict::Replace | Verdict::SoftwareUpgradable, Some(m)) if m <= 12 => "P0",
        (Verdict::Replace | Verdict::SoftwareUpgradable, Some(m)) if m <= 36 => "P1",
        (Verdict::Unknown, Some(m)) if m <= 36 => "P1",
        _ => "P2",
    };

    Lifecycle {
        in_service_date: in_service,
        service_life_years: service_life,
        refresh_date: refresh,
        refresh_basis: basis.into(),
        cnsa_category: cat_id,
        cnsa_category_label: cat_label,
        cnsa_support_prefer_by: prefer,
        cnsa_exclusive_by: exclusive,
        replace_before,
        action_by,
        months_remaining: months,
        priority: priority.into(),
        rationale,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    #[test]
    fn replace_aligns_with_refresh_or_deadline() {
        let rules = RuleSet::builtin();
        let today = d(2026, 12, 2);
        let ov = DeviceOverride {
            in_service_date: Some(d(2022, 6, 1)),
            ..Default::default()
        };
        // Refresh 2027-06-01 (5y server life) is before 2033: replace at refresh.
        let lc = compute(
            &rules,
            &LifecycleInput {
                class: "server",
                verdict: Verdict::Replace,
                categories: vec!["custom_legacy".into()],
                default_service_life: Some(5.0),
                in_service_fact: None,
                over: Some(&ov),
            },
            today,
        );
        assert_eq!(lc.refresh_date, Some(d(2027, 6, 1)));
        assert_eq!(lc.replace_before, Some(d(2027, 6, 1)));
        assert_eq!(lc.priority, "P0");
        assert!(lc.rationale.contains("replace at refresh"));

        // A 10-year life runs past the firmware-signing deadline: early.
        let ov = DeviceOverride {
            in_service_date: Some(d(2024, 1, 1)),
            service_life_years: Some(10.0),
            ..Default::default()
        };
        let lc = compute(
            &rules,
            &LifecycleInput {
                class: "server",
                verdict: Verdict::Replace,
                categories: vec!["software_firmware_signing".into(), "custom_legacy".into()],
                default_service_life: Some(5.0),
                in_service_fact: None,
                over: Some(&ov),
            },
            today,
        );
        assert_eq!(lc.cnsa_category, "software_firmware_signing");
        assert_eq!(lc.replace_before, Some(d(2030, 12, 31)));
        assert_eq!(lc.priority, "P2");
        assert!(lc.rationale.contains("replace early"));
    }

    #[test]
    fn software_fix_overdue_is_p0() {
        let rules = RuleSet::builtin();
        let lc = compute(
            &rules,
            &LifecycleInput {
                class: "workstation",
                verdict: Verdict::SoftwareUpgradable,
                categories: vec!["software_firmware_signing".into()],
                default_service_life: Some(4.0),
                in_service_fact: None,
                over: None,
            },
            d(2026, 12, 2),
        );
        assert_eq!(lc.action_by, Some(d(2025, 12, 31)));
        assert!(lc.months_remaining.unwrap() < 0);
        assert_eq!(lc.priority, "P0");
    }

    #[test]
    fn month_arithmetic() {
        assert_eq!(months_between(d(2026, 12, 2), d(2027, 12, 2)), 12);
        assert_eq!(months_between(d(2026, 12, 2), d(2027, 12, 1)), 11);
        assert_eq!(months_between(d(2026, 12, 2), d(2025, 12, 31)), -12);
    }
}
