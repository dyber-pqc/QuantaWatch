//! Wave **entry gates**: the hybrid interop canary as an optional hard gate on
//! a migration wave's entry criteria.
//!
//! Every wave can carry an entry rule, set per tenant
//! ([`ProgramSettings::wave_entry`], `PUT /api/migration/settings`) or for the
//! whole gateway (`migration.waves.<id>.entry` in `quantawatch.yaml`). The two
//! are combined with [`WaveEntryRule::stricter`], so a tenant can tighten a
//! configured gate but not loosen it.
//!
//! - `require_canary: advisory` (the default) reports each target's canary but
//!   never blocks, which is how configs written before gates existed behave.
//! - `require_canary: path_tolerant` needs every target's latest canary to show
//!   the path carries the large hybrid ClientHello (verdict
//!   `ready_for_hybrid_required`, `already_hybrid_required` or
//!   `server_not_hybrid`). This is the gate for *entering* the servers wave,
//!   whose job is to make servers support and prefer hybrid.
//! - `require_canary: pass` needs every target's latest canary to say hybrid
//!   can be required (`safe_to_require_hybrid`).
//!
//! With a non-advisory rule a wave cannot be marked started (planned ->
//! in progress or done) while any target's canary is failing, older than
//! `max_canary_age_days` (default 30), or has never run. A wave with no network
//! targets (and no explicit `canary_targets`) is blocked too: a gate with
//! nothing to check fails closed. An admin can record an override with a
//! reason and an expiry; the gateway writes it to the audit log.
//!
//! Pure functions: the gateway and the CLI evaluate the same gate.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use qw_scanner::canary::{parse_target, CanaryReport, CanaryVerdict};

use crate::migration_program::{
    is_file_location, MigrationProgram, ProgramSettings, Wave, WaveStatus,
};

/// Canary age beyond which a passing result counts as stale, when the rule
/// does not set `max_canary_age_days`.
pub const DEFAULT_MAX_CANARY_AGE_DAYS: u32 = 30;
/// Longest an admin override of a blocking gate may last.
pub const MAX_OVERRIDE_DAYS: u32 = 30;
/// Override lifetime when the request does not say.
pub const DEFAULT_OVERRIDE_DAYS: u32 = 7;

/// What a wave's entry needs from the interop canary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryRequirement {
    /// Report only; never blocks (the default).
    #[default]
    Advisory,
    /// The path carries the hybrid ClientHello (the server may still pick a
    /// classical group).
    PathTolerant,
    /// Hybrid can be required: the canary's `safe_to_require_hybrid`.
    Pass,
}

impl CanaryRequirement {
    pub fn label(&self) -> &'static str {
        match self {
            CanaryRequirement::Advisory => "advisory",
            CanaryRequirement::PathTolerant => "path_tolerant",
            CanaryRequirement::Pass => "pass",
        }
    }

    /// Does `report` meet this requirement? Advisory is judged as `pass`, so
    /// the advisory view shows what a `pass` gate would say.
    pub fn accepts(&self, report: &CanaryReport) -> bool {
        match self {
            CanaryRequirement::PathTolerant => matches!(
                report.verdict,
                CanaryVerdict::ReadyForHybridRequired
                    | CanaryVerdict::AlreadyHybridRequired
                    | CanaryVerdict::ServerNotHybrid
            ),
            CanaryRequirement::Advisory | CanaryRequirement::Pass => report.safe_to_require_hybrid,
        }
    }
}

/// A wave's entry rule (`entry:` in config, `waveEntry.<id>` in settings).
/// Field names are camelCase in the API and accepted in snake_case too.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaveEntryRule {
    #[serde(default, alias = "require_canary")]
    pub require_canary: CanaryRequirement,
    /// A canary older than this many days is stale (default 30).
    #[serde(
        default,
        alias = "max_canary_age_days",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_canary_age_days: Option<u32>,
    /// Targets (`host[:port]`) whose canary gates the wave. Default: the
    /// wave's network assets (`host:port` locations of its items).
    #[serde(
        default,
        alias = "canary_targets",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub canary_targets: Vec<String>,
}

impl WaveEntryRule {
    pub fn is_advisory(&self) -> bool {
        self.require_canary == CanaryRequirement::Advisory
    }

    /// Effective staleness limit in days (at least 1).
    pub fn max_age_days(&self) -> u32 {
        self.max_canary_age_days
            .unwrap_or(DEFAULT_MAX_CANARY_AGE_DAYS)
            .max(1)
    }

    /// The stricter combination of two rules: the higher requirement, the
    /// shorter age limit, and the union of explicit targets.
    pub fn stricter(&self, other: &WaveEntryRule) -> WaveEntryRule {
        let max_canary_age_days = match (self.max_canary_age_days, other.max_canary_age_days) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let canary_targets: BTreeSet<String> = self
            .canary_targets
            .iter()
            .chain(other.canary_targets.iter())
            .cloned()
            .collect();
        WaveEntryRule {
            require_canary: self.require_canary.max(other.require_canary),
            max_canary_age_days,
            canary_targets: canary_targets.into_iter().collect(),
        }
    }
}

/// An admin's override of a blocking entry gate (stored per wave).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GateOverride {
    /// Principal who granted it.
    pub by: String,
    pub reason: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// Why the gate was blocking when the override was granted.
    #[serde(default)]
    pub blocked_reasons: Vec<String>,
}

impl GateOverride {
    pub fn active(&self, now: DateTime<Utc>) -> bool {
        now < self.expires_at
    }
}

/// One canary target's standing against the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateTargetState {
    Pass,
    Failing,
    Stale,
    NeverRun,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GateTarget {
    /// `host:port`.
    pub target: String,
    pub state: GateTargetState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verdict: Option<CanaryVerdict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tested_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub age_days: Option<i64>,
}

/// A wave's entry gate, evaluated against the stored canary results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryGate {
    pub wave_id: String,
    pub require_canary: CanaryRequirement,
    pub max_canary_age_days: u32,
    /// Every target has a fresh canary that meets the requirement.
    pub satisfied: bool,
    /// Not advisory, not satisfied and not overridden: the wave cannot be
    /// marked started.
    pub blocking: bool,
    pub targets: Vec<GateTarget>,
    /// Why the gate is not satisfied (one line per problem).
    pub reasons: Vec<String>,
    /// The active admin override, if any.
    #[serde(rename = "override", skip_serializing_if = "Option::is_none")]
    pub override_: Option<GateOverride>,
}

impl EntryGate {
    /// One-line explanation for an API error or CLI output.
    pub fn summary(&self) -> String {
        if self.satisfied {
            return format!(
                "every canary target meets '{}' (fresh within {} days)",
                self.require_canary.label(),
                self.max_canary_age_days
            );
        }
        self.reasons.join("; ")
    }
}

/// A requested status change refused by a wave's entry gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GateBlock {
    pub wave_id: String,
    pub requested_status: WaveStatus,
    pub message: String,
    pub gate: EntryGate,
}

/// `host:port` (lowercase) for a network location, None for files, ARNs and
/// locations without an explicit port (a bare host may not be TLS at all).
pub fn network_target(loc: &str) -> Option<String> {
    let t = loc.trim();
    if t.is_empty() || is_file_location(t) {
        return None;
    }
    let explicit_port = if let Some(rest) = t.strip_prefix("https://") {
        let hostport = rest.split('/').next().unwrap_or(rest);
        hostport
            .rsplit_once(':')
            .map(|(_, p)| p.parse::<u16>().is_ok())
            == Some(true)
            || !hostport.contains(':') // https:// implies 443
    } else if t.contains("://") {
        false
    } else {
        t.rsplit_once(':')
            .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok())
    };
    if !explicit_port {
        return None;
    }
    let (host, port) = parse_target(t)?;
    (!host.is_empty()).then(|| format!("{}:{port}", host.to_lowercase()))
}

/// The targets whose canary gates `wave`: the rule's explicit list, else the
/// wave's network assets.
pub fn canary_targets(wave: Option<&Wave>, rule: &WaveEntryRule) -> Vec<String> {
    let set: BTreeSet<String> = if !rule.canary_targets.is_empty() {
        rule.canary_targets
            .iter()
            .filter_map(|t| parse_target(t))
            .map(|(h, p)| format!("{}:{p}", h.to_lowercase()))
            .collect()
    } else {
        wave.map(|w| {
            w.items
                .iter()
                .filter_map(|i| network_target(&i.asset))
                .collect()
        })
        .unwrap_or_default()
    };
    set.into_iter().collect()
}

/// The latest stored canary report for `target` (`host:port`).
fn latest_canary<'a>(canaries: &'a [CanaryReport], target: &str) -> Option<&'a CanaryReport> {
    canaries
        .iter()
        .filter(|c| {
            format!("{}:{}", c.host, c.port).eq_ignore_ascii_case(target)
                || parse_target(&c.target)
                    .is_some_and(|(h, p)| format!("{h}:{p}").eq_ignore_ascii_case(target))
        })
        .max_by_key(|c| c.tested_at)
}

fn verdict_name(v: CanaryVerdict) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{v:?}"))
}

/// Evaluate one wave's entry gate.
pub fn evaluate_gate(
    wave_id: &str,
    wave: Option<&Wave>,
    rule: &WaveEntryRule,
    override_: Option<&GateOverride>,
    canaries: &[CanaryReport],
    now: DateTime<Utc>,
) -> EntryGate {
    let req = rule.require_canary;
    let max_age = rule.max_age_days();
    let targets = canary_targets(wave, rule);
    let mut rows = Vec::new();
    let mut reasons = Vec::new();
    for t in &targets {
        let row = match latest_canary(canaries, t) {
            None => {
                reasons.push(format!("{t}: canary never run"));
                GateTarget {
                    target: t.clone(),
                    state: GateTargetState::NeverRun,
                    verdict: None,
                    tested_at: None,
                    age_days: None,
                }
            }
            Some(r) => {
                let age = (now - r.tested_at).num_days();
                let state = if !req.accepts(r) {
                    reasons.push(format!(
                        "{t}: canary failing ({} on {})",
                        verdict_name(r.verdict),
                        r.tested_at.date_naive()
                    ));
                    GateTargetState::Failing
                } else if age > max_age as i64 {
                    reasons.push(format!(
                        "{t}: canary stale (last run {}, {age} days ago; limit {max_age})",
                        r.tested_at.date_naive()
                    ));
                    GateTargetState::Stale
                } else {
                    GateTargetState::Pass
                };
                GateTarget {
                    target: t.clone(),
                    state,
                    verdict: Some(r.verdict),
                    tested_at: Some(r.tested_at),
                    age_days: Some(age),
                }
            }
        };
        rows.push(row);
    }
    if targets.is_empty() {
        reasons.push(
            "no canary targets: the wave has no host:port assets; list them in the entry rule's canaryTargets"
                .to_string(),
        );
    }
    let satisfied = !targets.is_empty() && rows.iter().all(|r| r.state == GateTargetState::Pass);
    let active = override_.filter(|o| o.active(now)).cloned();
    EntryGate {
        wave_id: wave_id.to_string(),
        require_canary: req,
        max_canary_age_days: max_age,
        satisfied,
        blocking: req != CanaryRequirement::Advisory && !satisfied && active.is_none(),
        targets: rows,
        reasons,
        override_: active,
    }
}

/// The rule in force for `wave_id`: the tenant's, tightened by the config's.
pub fn effective_rule(
    settings: &ProgramSettings,
    config_rules: &BTreeMap<String, WaveEntryRule>,
    wave_id: &str,
) -> WaveEntryRule {
    let tenant = settings
        .wave_entry
        .get(wave_id)
        .cloned()
        .unwrap_or_default();
    match config_rules.get(wave_id) {
        Some(c) => tenant.stricter(c),
        None => tenant,
    }
}

/// Attach each wave's entry gate to the program (`Wave::entry_gate`). Waves
/// with an advisory rule and no network targets get none.
pub fn apply_entry_gates(
    program: &mut MigrationProgram,
    config_rules: &BTreeMap<String, WaveEntryRule>,
    canaries: &[CanaryReport],
    now: DateTime<Utc>,
) {
    let settings = program.settings.clone();
    for w in program.waves.iter_mut() {
        let rule = effective_rule(&settings, config_rules, &w.id);
        let gate = evaluate_gate(
            &w.id,
            Some(w),
            &rule,
            settings.gate_overrides.get(&w.id),
            canaries,
            now,
        );
        if rule.is_advisory() && gate.targets.is_empty() {
            w.entry_gate = None;
            continue;
        }
        w.entry_gate = Some(gate);
    }
}

fn status_label(s: WaveStatus) -> &'static str {
    match s {
        WaveStatus::Planned => "planned",
        WaveStatus::InProgress => "in_progress",
        WaveStatus::Done => "done",
    }
}

/// The status changes in `next` that a wave's entry gate refuses: a wave
/// moving off `planned` (to in progress or done) while its gate blocks. The
/// rule in force is the stricter of the previous and the requested settings
/// (tightened by config), so a gate cannot be dropped and bypassed in the same
/// request; overrides come from `previous` (the stored ones).
pub fn blocked_entries(
    previous: &ProgramSettings,
    next: &ProgramSettings,
    waves: &[Wave],
    config_rules: &BTreeMap<String, WaveEntryRule>,
    canaries: &[CanaryReport],
    now: DateTime<Utc>,
) -> Vec<GateBlock> {
    let mut out = Vec::new();
    for (id, to) in &next.wave_status {
        if *to == WaveStatus::Planned {
            continue;
        }
        let from = previous.wave_status.get(id).copied().unwrap_or_default();
        if from != WaveStatus::Planned {
            continue; // already entered
        }
        let rule = effective_rule(previous, config_rules, id).stricter(&effective_rule(
            next,
            config_rules,
            id,
        ));
        if rule.is_advisory() {
            continue;
        }
        let wave = waves.iter().find(|w| &w.id == id);
        let gate = evaluate_gate(
            id,
            wave,
            &rule,
            previous.gate_overrides.get(id),
            canaries,
            now,
        );
        if gate.blocking {
            out.push(GateBlock {
                wave_id: id.clone(),
                requested_status: *to,
                message: format!(
                    "wave {id} cannot be marked {}: its entry gate requires a '{}' interop canary, fresh within {} days, for every target ({})",
                    status_label(*to),
                    gate.require_canary.label(),
                    gate.max_canary_age_days,
                    gate.reasons.join("; ")
                ),
                gate,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration_program::{build_program, AssetHints};
    use chrono::Duration;
    use qw_scanner::{
        Confidence, CryptoAssetType, FindingCategory, FindingRecord, FindingSeverity,
        FindingStatus, PqcStatus,
    };

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn server(loc: &str) -> FindingRecord {
        FindingRecord {
            id: loc.into(),
            scan_id: "s".into(),
            category: FindingCategory::MissingPqc,
            severity: FindingSeverity::Medium,
            title: "TLS key exchange is classical".into(),
            description: String::new(),
            asset_type: CryptoAssetType::TlsConnection,
            algorithm: Some("ECDHE-X25519".into()),
            pqc_status: PqcStatus::ClassicalSecure,
            location: loc.into(),
            remediation: None,
            created_at: now(),
            confidence: Confidence::High,
            evidence: vec!["Probe: tls scanner".into()],
            status: FindingStatus::Open,
            note: None,
        }
    }

    fn canary(target: &str, verdict: CanaryVerdict, days_ago: i64) -> CanaryReport {
        let (host, port) = parse_target(target).unwrap();
        CanaryReport {
            target: target.into(),
            host,
            port,
            tested_at: now() - Duration::days(days_ago),
            verdict,
            safe_to_require_hybrid: matches!(
                verdict,
                CanaryVerdict::ReadyForHybridRequired | CanaryVerdict::AlreadyHybridRequired
            ),
            summary: String::new(),
            observations: vec![],
            probes: vec![],
        }
    }

    fn program(settings: &ProgramSettings) -> MigrationProgram {
        build_program(
            &[server("a.example.com:443"), server("b.example.com:8443")],
            |_| AssetHints::default(),
            settings,
            now(),
        )
    }

    fn gated(req: CanaryRequirement) -> ProgramSettings {
        let mut s = ProgramSettings::default();
        s.wave_entry.insert(
            "w4-servers".into(),
            WaveEntryRule {
                require_canary: req,
                ..Default::default()
            },
        );
        s
    }

    fn start_w4(prev: &ProgramSettings) -> ProgramSettings {
        let mut next = prev.clone();
        next.wave_status
            .insert("w4-servers".into(), WaveStatus::InProgress);
        next
    }

    #[test]
    fn default_is_advisory_and_never_blocks() {
        let prev = ProgramSettings::default();
        let p = program(&prev);
        // Nothing has been run: an advisory gate still reports, never blocks.
        let blocks = blocked_entries(
            &prev,
            &start_w4(&prev),
            &p.waves,
            &BTreeMap::new(),
            &[],
            now(),
        );
        assert!(blocks.is_empty());
        let mut p = p;
        apply_entry_gates(&mut p, &BTreeMap::new(), &[], now());
        let g = p.waves[0]
            .entry_gate
            .as_ref()
            .expect("network wave reports its canary");
        assert_eq!(g.require_canary, CanaryRequirement::Advisory);
        assert!(!g.blocking && !g.satisfied);
        assert_eq!(g.targets.len(), 2);
        assert!(g
            .targets
            .iter()
            .all(|t| t.state == GateTargetState::NeverRun));
    }

    #[test]
    fn gate_blocks_when_canary_never_ran_or_fails() {
        let prev = gated(CanaryRequirement::Pass);
        let p = program(&prev);
        let next = start_w4(&prev);
        // Never run.
        let b = blocked_entries(&prev, &next, &p.waves, &BTreeMap::new(), &[], now());
        assert_eq!(b.len(), 1);
        assert!(
            b[0].message.contains("a.example.com:443: canary never run"),
            "{}",
            b[0].message
        );
        assert!(b[0].message.contains("cannot be marked in_progress"));
        // One passes, one is path-intolerant.
        let c = vec![
            canary(
                "a.example.com:443",
                CanaryVerdict::ReadyForHybridRequired,
                1,
            ),
            canary("b.example.com:8443", CanaryVerdict::PathIntolerant, 1),
        ];
        let b = blocked_entries(&prev, &next, &p.waves, &BTreeMap::new(), &c, now());
        assert_eq!(b.len(), 1);
        assert!(b[0]
            .message
            .contains("b.example.com:8443: canary failing (path_intolerant"));
        assert!(!b[0].message.contains("a.example.com:443"));
        // Marking done straight from planned is gated too.
        let mut done = prev.clone();
        done.wave_status
            .insert("w4-servers".into(), WaveStatus::Done);
        assert_eq!(
            blocked_entries(&prev, &done, &p.waves, &BTreeMap::new(), &c, now()).len(),
            1
        );
    }

    #[test]
    fn gate_passes_with_fresh_passing_canaries() {
        let prev = gated(CanaryRequirement::Pass);
        let p = program(&prev);
        let c = vec![
            canary(
                "a.example.com:443",
                CanaryVerdict::ReadyForHybridRequired,
                2,
            ),
            canary(
                "b.example.com:8443",
                CanaryVerdict::AlreadyHybridRequired,
                3,
            ),
        ];
        assert!(blocked_entries(
            &prev,
            &start_w4(&prev),
            &p.waves,
            &BTreeMap::new(),
            &c,
            now()
        )
        .is_empty());
        // Already in progress: moving to done is not re-gated.
        let started = start_w4(&prev);
        let mut done = started.clone();
        done.wave_status
            .insert("w4-servers".into(), WaveStatus::Done);
        assert!(
            blocked_entries(&started, &done, &p.waves, &BTreeMap::new(), &[], now()).is_empty()
        );
    }

    #[test]
    fn stale_canary_blocks() {
        let mut prev = gated(CanaryRequirement::Pass);
        prev.wave_entry
            .get_mut("w4-servers")
            .unwrap()
            .max_canary_age_days = Some(14);
        let p = program(&prev);
        let c = vec![
            canary(
                "a.example.com:443",
                CanaryVerdict::ReadyForHybridRequired,
                20,
            ),
            canary(
                "b.example.com:8443",
                CanaryVerdict::ReadyForHybridRequired,
                1,
            ),
        ];
        let b = blocked_entries(
            &prev,
            &start_w4(&prev),
            &p.waves,
            &BTreeMap::new(),
            &c,
            now(),
        );
        assert_eq!(b.len(), 1);
        assert!(
            b[0].message.contains("a.example.com:443: canary stale"),
            "{}",
            b[0].message
        );
        assert_eq!(b[0].gate.targets[0].state, GateTargetState::Stale);
        // A newer run replaces the stale one.
        let mut c2 = c.clone();
        c2.push(canary(
            "a.example.com:443",
            CanaryVerdict::ReadyForHybridRequired,
            0,
        ));
        assert!(blocked_entries(
            &prev,
            &start_w4(&prev),
            &p.waves,
            &BTreeMap::new(),
            &c2,
            now()
        )
        .is_empty());
    }

    #[test]
    fn path_tolerant_accepts_server_not_hybrid() {
        let prev = gated(CanaryRequirement::PathTolerant);
        let p = program(&prev);
        let c = vec![
            canary("a.example.com:443", CanaryVerdict::ServerNotHybrid, 1),
            canary(
                "b.example.com:8443",
                CanaryVerdict::ReadyForHybridRequired,
                1,
            ),
        ];
        assert!(blocked_entries(
            &prev,
            &start_w4(&prev),
            &p.waves,
            &BTreeMap::new(),
            &c,
            now()
        )
        .is_empty());
        let pass = gated(CanaryRequirement::Pass);
        assert_eq!(
            blocked_entries(
                &pass,
                &start_w4(&pass),
                &p.waves,
                &BTreeMap::new(),
                &c,
                now()
            )
            .len(),
            1
        );
    }

    #[test]
    fn config_rule_cannot_be_loosened_and_override_unblocks() {
        // Tenant says advisory; config says pass: pass wins.
        let prev = ProgramSettings::default();
        let p = program(&prev);
        let config = BTreeMap::from([(
            "w4-servers".to_string(),
            WaveEntryRule {
                require_canary: CanaryRequirement::Pass,
                ..Default::default()
            },
        )]);
        assert_eq!(
            blocked_entries(&prev, &start_w4(&prev), &p.waves, &config, &[], now()).len(),
            1
        );
        // Dropping the tenant rule in the same request as starting does not bypass it.
        let tenant = gated(CanaryRequirement::Pass);
        let mut next = start_w4(&tenant);
        next.wave_entry.clear();
        assert_eq!(
            blocked_entries(&tenant, &next, &p.waves, &BTreeMap::new(), &[], now()).len(),
            1
        );
        // An active override unblocks; an expired one does not.
        let mut with_ov = prev.clone();
        with_ov.gate_overrides.insert(
            "w4-servers".into(),
            GateOverride {
                by: "admin".into(),
                reason: "change window approved".into(),
                granted_at: now() - Duration::days(1),
                expires_at: now() + Duration::days(6),
                blocked_reasons: vec![],
            },
        );
        assert!(
            blocked_entries(&with_ov, &start_w4(&with_ov), &p.waves, &config, &[], now())
                .is_empty()
        );
        let later = now() + Duration::days(7);
        assert_eq!(
            blocked_entries(&with_ov, &start_w4(&with_ov), &p.waves, &config, &[], later).len(),
            1
        );
    }

    #[test]
    fn targets_and_rule_merging() {
        assert_eq!(
            network_target("Shop.Example.com:443").as_deref(),
            Some("shop.example.com:443")
        );
        assert_eq!(
            network_target("https://h.example/x").as_deref(),
            Some("h.example:443")
        );
        assert_eq!(network_target("pki/root-ca.pem"), None);
        assert_eq!(network_target("arn:aws:kms:us-east-1:1:key/abc"), None);
        assert_eq!(network_target("db.internal"), None);
        let a = WaveEntryRule {
            require_canary: CanaryRequirement::PathTolerant,
            max_canary_age_days: Some(30),
            canary_targets: vec!["x:443".into()],
        };
        let b = WaveEntryRule {
            require_canary: CanaryRequirement::Pass,
            max_canary_age_days: Some(7),
            canary_targets: vec!["y:443".into()],
        };
        let m = a.stricter(&b);
        assert_eq!(m.require_canary, CanaryRequirement::Pass);
        assert_eq!(m.max_canary_age_days, Some(7));
        assert_eq!(m.canary_targets.len(), 2);
        // snake_case (YAML) and camelCase (API) both parse.
        let y: WaveEntryRule =
            serde_json::from_str(r#"{"require_canary":"pass","max_canary_age_days":10}"#).unwrap();
        assert_eq!(y.require_canary, CanaryRequirement::Pass);
        let j: WaveEntryRule =
            serde_json::from_str(r#"{"requireCanary":"path_tolerant"}"#).unwrap();
        assert_eq!(j.require_canary, CanaryRequirement::PathTolerant);
        // A gated wave with no network targets fails closed.
        let g = evaluate_gate(
            "w1-foundations",
            None,
            &m.clone_without_targets(),
            None,
            &[],
            now(),
        );
        assert!(g.blocking);
        assert!(g.reasons[0].contains("no canary targets"));
    }

    impl WaveEntryRule {
        fn clone_without_targets(&self) -> WaveEntryRule {
            WaveEntryRule {
                canary_targets: vec![],
                ..self.clone()
            }
        }
    }
}
