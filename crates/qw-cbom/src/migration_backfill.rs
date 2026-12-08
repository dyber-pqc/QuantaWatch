//! Burn-down **backfill**: rebuild burn-down points from the scans the store
//! already holds, for the time before live snapshots began.
//!
//! ## What the store keeps, and what that supports
//! The store keeps every scan record (time, scanner, target address and the
//! number of findings it reported) and one row per finding (location + title),
//! overwritten by each scan that sees it again, so a row holds the finding's
//! *latest* observation. A live snapshot at time `T` counts the rows present at
//! `T` with their contents at `T`. The backfill rebuilds exactly that, and
//! only where the stored data determines it:
//!
//! - A row last observed at or before `T` has the same contents it had at `T`.
//! - A row first observed after `T` did not exist at `T`.
//! - A scan whose findings are not all on record (it reported more findings
//!   than rows still point at it) lost those observations to later scans that
//!   overwrote them. `T` is then supported only if every finding that may have
//!   been lost there (one that the same scanner later reported for the same
//!   target) was observed again by `T`, so its state at `T` is still on record.
//!   When the lost findings cannot be traced at all, no point at or after that
//!   scan is supported.
//!
//! In practice: recurring scans of the same targets overwrite each other, so
//! history before the latest scan of a target is usually *not* recoverable,
//! and the backfill says so instead of guessing. Stores that still hold
//! append-only finding rows (never deduplicated) are fully recoverable.
//!
//! One point per UTC date: the latest supported scan time that day. Points are
//! built with the same [`build_program`] classification as live snapshots
//! (current settings, timeline and asset context), marked `derived: true` and
//! `source: "backfill"`, strictly before the first live snapshot, and skipped
//! when the remaining work is unchanged from the previous point (as live
//! snapshots are). Triage status and in-place re-verification are not
//! timestamped in the store, so a row's current triage applies to its points.
//!
//! CBOM imports are not inputs to the live program, so they are not used here.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use qw_scanner::{FindingRecord, ScanRecord};

use crate::migration_program::{
    build_program, snapshot_of, AssetHints, ProgramSettings, ProgramSnapshot,
};

/// `source` of every point the backfill creates.
pub const BACKFILL_SOURCE: &str = "backfill";

/// A date with scans that the stored data does not support a point for.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedDate {
    pub date: NaiveDate,
    pub reason: String,
}

/// The backfill's result before anything is written.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackfillPlan {
    pub timeline: String,
    /// The first live snapshot: every point is strictly earlier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cutoff: Option<DateTime<Utc>>,
    /// Scans completed before the cutoff.
    pub scans_considered: u32,
    /// Distinct UTC dates with such scans.
    pub dates_considered: u32,
    /// Derived points, oldest first.
    pub points: Vec<ProgramSnapshot>,
    /// Dates the stored data does not support, with the reason.
    pub skipped: Vec<SkippedDate>,
    /// Dates supported but unchanged from the previous point (not repeated).
    pub unchanged: u32,
    pub method: String,
}

impl BackfillPlan {
    /// No scans before snapshots began: nothing to rebuild from.
    pub fn no_older_data(&self) -> bool {
        self.scans_considered == 0
    }

    /// One-line outcome. `written` is `(inserted, already_present)`, or None
    /// for a dry run.
    pub fn summary(&self, written: Option<(u32, u32)>) -> String {
        if self.no_older_data() {
            return "Nothing to backfill: the store holds no scans from before burn-down snapshots began.".to_string();
        }
        if self.points.is_empty() {
            return format!(
                "Nothing to backfill: {} date(s) have older scans, but the stored data does not support a point for any of them (see skipped).",
                self.dates_considered
            );
        }
        let skipped = if self.skipped.is_empty() {
            String::new()
        } else {
            format!(
                "; {} date(s) skipped where the stored data does not support a point",
                self.skipped.len()
            )
        };
        match written {
            None => format!(
                "Dry run: {} derived point(s) from {} date(s) with older scans{skipped}.",
                self.points.len(),
                self.dates_considered
            ),
            Some((inserted, already)) => format!(
                "Backfilled {inserted} derived point(s) ({already} already present) from {} date(s) with older scans{skipped}.",
                self.dates_considered
            ),
        }
    }
}

pub const BACKFILL_METHOD: &str = "One point per UTC date with scans before the first live snapshot, at the latest scan that day whose state is fully on record: a finding row counts at time T when it was last observed by T; a scan that reported more findings than are still on record lost observations to later overwrites, and T is supported only if every finding that may have been lost there (same scanner, same target) was observed again by T. Classification is the live program's (current settings, timeline and asset context). Points are marked derived (source: backfill), never replace live snapshots, and are skipped when unchanged from the previous point.";

/// One stored finding row as an observation.
struct Obs<'a> {
    at: DateTime<Utc>,
    scan_id: &'a str,
    /// (scanner, target address) of the scan, when the scan is on record.
    target: Option<(String, String)>,
    row: &'a FindingRecord,
}

fn target_of(s: &ScanRecord) -> (String, String) {
    (s.scanner_id.clone(), s.target_address.to_lowercase())
}

/// Rebuild burn-down points from stored scans and finding rows.
///
/// `cutoff` is the first live snapshot's time (None when there is none yet:
/// every scan is eligible).
pub fn plan_backfill(
    scans: &[ScanRecord],
    findings: &[FindingRecord],
    hints_for: impl Fn(&FindingRecord) -> AssetHints,
    settings: &ProgramSettings,
    cutoff: Option<DateTime<Utc>>,
) -> BackfillPlan {
    let settings = settings.clone().normalized();
    let by_id: HashMap<&str, &ScanRecord> = scans.iter().map(|s| (s.id.as_str(), s)).collect();

    // Observations, grouped by finding identity (location + title).
    let obs: Vec<Obs> = findings
        .iter()
        .map(|f| {
            let s = by_id.get(f.scan_id.as_str());
            Obs {
                at: s.map(|s| s.completed_at).unwrap_or(f.created_at),
                scan_id: f.scan_id.as_str(),
                target: s.map(|s| target_of(s)),
                row: f,
            }
        })
        .collect();
    let mut by_key: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for (i, o) in obs.iter().enumerate() {
        by_key
            .entry((o.row.location.as_str(), o.row.title.as_str()))
            .or_default()
            .push(i);
    }
    for idxs in by_key.values_mut() {
        idxs.sort_by_key(|i| obs[*i].at);
    }
    let mut rows_at: HashMap<&str, u32> = HashMap::new();
    for o in &obs {
        *rows_at.entry(o.scan_id).or_default() += 1;
    }

    // For each scan with lost observations, the earliest time from which its
    // lost findings are all on record again (None = never: untraceable).
    let mut sorted: Vec<&ScanRecord> = scans.iter().collect();
    sorted.sort_by_key(|s| s.completed_at);
    struct Deficit {
        at: DateTime<Utc>,
        recovered_by: Option<DateTime<Utc>>,
        reason: String,
    }
    let mut deficits: Vec<Deficit> = Vec::new();
    for s in &sorted {
        let on_record = rows_at.get(s.id.as_str()).copied().unwrap_or(0);
        let lost = s.finding_count.saturating_sub(on_record);
        if lost == 0 {
            continue;
        }
        let tgt = target_of(s);
        // Findings that may have been lost here: not on record at this scan,
        // but observed later on the same target (or on an unknown scan).
        let mut candidates = 0u32;
        let mut recovered_by: Option<DateTime<Utc>> = Some(s.completed_at);
        for idxs in by_key.values() {
            if idxs.iter().any(|i| obs[*i].scan_id == s.id) {
                continue;
            }
            let later_here = idxs.iter().any(|i| {
                obs[*i].at > s.completed_at && obs[*i].target.as_ref().is_none_or(|t| *t == tgt)
            });
            if !later_here {
                continue;
            }
            candidates += 1;
            // Its next observation after this scan (any target) restores it.
            let next = idxs
                .iter()
                .map(|i| obs[*i].at)
                .find(|at| *at > s.completed_at);
            recovered_by = match (recovered_by, next) {
                (Some(r), Some(n)) => Some(r.max(n)),
                _ => None,
            };
        }
        let when = s.completed_at.format("%Y-%m-%d %H:%M UTC");
        if candidates < lost {
            deficits.push(Deficit {
                at: s.completed_at,
                recovered_by: None,
                reason: format!(
                    "the {} scan of {} at {when} reported {} finding(s), {} are on record and the rest cannot be traced",
                    s.scanner_id, s.target_address, s.finding_count, on_record
                ),
            });
        } else {
            deficits.push(Deficit {
                at: s.completed_at,
                recovered_by,
                reason: format!(
                    "{lost} finding(s) from the {} scan of {} at {when} were overwritten by later scans, so their state at this time is not on record",
                    s.scanner_id, s.target_address
                ),
            });
        }
    }
    // Why `t` is unsupported (None = supported).
    let unsupported = |t: DateTime<Utc>| -> Option<&str> {
        deficits
            .iter()
            .filter(|d| d.at <= t)
            .find(|d| d.recovered_by.is_none_or(|r| r > t))
            .map(|d| d.reason.as_str())
    };

    // Candidate times: scans before the cutoff, grouped by UTC date.
    let eligible: Vec<&ScanRecord> = sorted
        .iter()
        .copied()
        .filter(|s| cutoff.is_none_or(|c| s.completed_at < c))
        .collect();
    let mut by_date: BTreeMap<NaiveDate, Vec<DateTime<Utc>>> = BTreeMap::new();
    for s in &eligible {
        by_date
            .entry(s.completed_at.date_naive())
            .or_default()
            .push(s.completed_at);
    }

    let mut points: Vec<ProgramSnapshot> = Vec::new();
    let mut skipped = Vec::new();
    let mut unchanged = 0u32;
    for (date, mut times) in by_date.iter().map(|(d, t)| (*d, t.clone())) {
        times.sort();
        times.dedup();
        let Some(t) = times
            .iter()
            .rev()
            .copied()
            .find(|t| unsupported(*t).is_none())
        else {
            let latest = *times.last().expect("a date has scans");
            skipped.push(SkippedDate {
                date,
                reason: unsupported(latest).unwrap_or_default().to_string(),
            });
            continue;
        };
        // The table as it stood at t: each finding's latest observation by t.
        let rows: Vec<FindingRecord> = by_key
            .values()
            .filter_map(|idxs| idxs.iter().rev().find(|i| obs[**i].at <= t))
            .map(|i| obs[*i].row.clone())
            .collect();
        let program = build_program(&rows, &hints_for, &settings, t);
        let mut snap = snapshot_of(&program);
        snap.timestamp = t;
        snap.derived = true;
        snap.source = Some(BACKFILL_SOURCE.to_string());
        if points.last().is_some_and(|p| p.same_counts(&snap)) {
            unchanged += 1;
            continue;
        }
        points.push(snap);
    }

    BackfillPlan {
        timeline: settings.timeline.clone(),
        cutoff,
        scans_considered: eligible.len() as u32,
        dates_considered: by_date.len() as u32,
        points,
        skipped,
        unchanged,
        method: BACKFILL_METHOD.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use qw_scanner::{
        Confidence, CryptoAssetType, FindingCategory, FindingSeverity, FindingStatus, PqcStatus,
        ScanStatus,
    };

    fn day(n: i64) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
            + Duration::days(n)
    }

    fn scan(id: &str, target: &str, at: DateTime<Utc>, count: u32) -> ScanRecord {
        ScanRecord {
            id: id.into(),
            scanner_id: "tls".into(),
            target_id: format!("t-{id}"),
            target_address: target.into(),
            status: ScanStatus::Completed,
            finding_count: count,
            started_at: at,
            completed_at: at,
            content_hash: String::new(),
        }
    }

    fn row(scan_id: &str, loc: &str, pqc: PqcStatus, at: DateTime<Utc>) -> FindingRecord {
        FindingRecord {
            id: format!("{loc}|kx"),
            scan_id: scan_id.into(),
            category: FindingCategory::MissingPqc,
            severity: FindingSeverity::Medium,
            title: "TLS key exchange".into(),
            description: String::new(),
            asset_type: CryptoAssetType::TlsConnection,
            algorithm: Some("ECDHE-X25519".into()),
            pqc_status: pqc,
            location: loc.into(),
            remediation: None,
            created_at: at,
            confidence: Confidence::High,
            evidence: vec!["Probe: tls scanner".into()],
            status: FindingStatus::Open,
            note: None,
        }
    }

    fn plan(
        scans: &[ScanRecord],
        rows: &[FindingRecord],
        cutoff: Option<DateTime<Utc>>,
    ) -> BackfillPlan {
        plan_backfill(
            scans,
            rows,
            |_| AssetHints::default(),
            &ProgramSettings::default(),
            cutoff,
        )
    }

    #[test]
    fn no_scans_means_no_points() {
        let p = plan(&[], &[], None);
        assert!(p.no_older_data());
        assert!(p.points.is_empty() && p.skipped.is_empty());
        // Scans exist, but all after the first live snapshot.
        let s = [scan("s1", "a:443", day(5), 1)];
        let r = [row("s1", "a:443", PqcStatus::ClassicalSecure, day(5))];
        let p = plan(&s, &r, Some(day(1)));
        assert!(p.no_older_data());
        assert!(p.points.is_empty());
    }

    #[test]
    fn rebuilds_growth_from_rows_fully_on_record() {
        // Three hosts onboarded on days 0, 1 and 2, each scanned once.
        let s = [
            scan("s1", "a:443", day(0), 1),
            scan("s2", "b:443", day(1), 1),
            scan("s3", "c:443", day(2), 1),
        ];
        let r = [
            row("s1", "a:443", PqcStatus::ClassicalSecure, day(0)),
            row("s2", "b:443", PqcStatus::ClassicalSecure, day(1)),
            row("s3", "c:443", PqcStatus::ClassicalSecure, day(2)),
        ];
        let p = plan(&s, &r, Some(day(10)));
        let n: Vec<u32> = p.points.iter().map(|p| p.remaining_assets).collect();
        assert_eq!(n, vec![1, 2, 3]);
        assert!(p
            .points
            .iter()
            .all(|p| p.derived && p.source.as_deref() == Some(BACKFILL_SOURCE)));
        assert_eq!(p.points[1].timestamp, day(1));
        assert!(p.points.iter().all(|p| p.timestamp < day(10)));
        assert_eq!(p.timeline, "cnsa2");
    }

    #[test]
    fn append_only_rows_recover_the_burn_down() {
        // A store that still holds one row per scan (never deduplicated): host
        // a goes hybrid on day 2, so the burn-down drops from 2 to 1.
        let s = [
            scan("s1", "a:443", day(0), 1),
            scan("s2", "b:443", day(0) + Duration::hours(1), 1),
            scan("s3", "a:443", day(2), 1),
        ];
        let r = [
            row("s1", "a:443", PqcStatus::ClassicalSecure, day(0)),
            row("s2", "b:443", PqcStatus::ClassicalSecure, day(0)),
            row("s3", "a:443", PqcStatus::Hybrid, day(2)),
        ];
        let p = plan(&s, &r, None);
        let n: Vec<u32> = p.points.iter().map(|p| p.remaining_assets).collect();
        assert_eq!(n, vec![2, 1]);
        assert!(p.skipped.is_empty());
    }

    #[test]
    fn overwritten_history_is_not_guessed() {
        // Host a scanned on days 0 and 3; the day-3 scan overwrote the day-0
        // row, so a's state on days 0-2 is unknown and those dates are skipped.
        // Host b, scanned once on day 1, is fully on record.
        let s = [
            scan("s1", "a:443", day(0), 1),
            scan("s2", "b:443", day(1), 1),
            scan("s3", "a:443", day(3), 1),
        ];
        let r = [
            row("s3", "a:443", PqcStatus::Hybrid, day(3)),
            row("s2", "b:443", PqcStatus::ClassicalSecure, day(1)),
        ];
        let p = plan(&s, &r, Some(day(5)));
        let dates: Vec<NaiveDate> = p.skipped.iter().map(|s| s.date).collect();
        assert_eq!(dates, vec![day(0).date_naive(), day(1).date_naive()]);
        assert!(
            p.skipped[0].reason.contains("overwritten"),
            "{}",
            p.skipped[0].reason
        );
        // Day 3 is supported again: a's lost observation is back on record.
        assert_eq!(p.points.len(), 1);
        assert_eq!(p.points[0].timestamp, day(3));
        assert_eq!(p.points[0].remaining_assets, 1); // b only; a is hybrid
    }

    #[test]
    fn untraceable_losses_stop_the_backfill() {
        // The scan reported 2 findings but only 1 is on record and nothing
        // later explains the other: no point from then on.
        let s = [
            scan("s1", "a:443", day(0), 2),
            scan("s2", "b:443", day(1), 1),
        ];
        let r = [
            row("s1", "a:443", PqcStatus::ClassicalSecure, day(0)),
            row("s2", "b:443", PqcStatus::ClassicalSecure, day(1)),
        ];
        let p = plan(&s, &r, None);
        assert!(p.points.is_empty());
        assert_eq!(p.skipped.len(), 2);
        assert!(p.skipped[0].reason.contains("cannot be traced"));
    }

    #[test]
    fn deterministic_so_reruns_match() {
        let s = [
            scan("s1", "a:443", day(0), 1),
            scan("s2", "b:443", day(1), 1),
        ];
        let r = [
            row("s1", "a:443", PqcStatus::ClassicalSecure, day(0)),
            row("s2", "b:443", PqcStatus::ClassicalSecure, day(1)),
        ];
        let a = plan(&s, &r, None);
        let b = plan(&s, &r, None);
        assert_eq!(a.points, b.points);
        // Same counts on consecutive dates are not repeated.
        let s2 = [
            scan("s1", "a:443", day(0), 1),
            scan("s2", "a:443", day(1), 0),
        ];
        let r2 = [row("s1", "a:443", PqcStatus::ClassicalSecure, day(0))];
        let c = plan(&s2, &r2, None);
        assert_eq!(c.points.len(), 1);
        assert_eq!(c.unchanged, 1);
    }
}
