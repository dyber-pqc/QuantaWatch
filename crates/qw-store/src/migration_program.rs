//! Tenant-scoped persistence for the post-quantum migration program: program
//! settings, burn-down snapshots (one per scan that changed the remaining
//! work), derived burn-down points rebuilt by the backfill, and the latest
//! interop-canary result per target. Same JSON-blob-per-row model as the rest
//! of the store; works on SQLite and Postgres.
//!
//! Derived points live in their own table (`migration_snapshots_derived`,
//! keyed by tenant, timeline and timestamp), so the backfill can never touch a
//! live snapshot row and re-running it inserts nothing new.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use qw_cbom::{ProgramSettings, ProgramSnapshot};
use qw_scanner::canary::CanaryReport;

use crate::Store;

/// SQLite DDL (also run for the in-memory store).
pub(crate) const SQLITE_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS migration_settings (tenant TEXT NOT NULL PRIMARY KEY, data TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS migration_snapshots (tenant TEXT NOT NULL, data TEXT NOT NULL, seq INTEGER PRIMARY KEY AUTOINCREMENT);
    CREATE INDEX IF NOT EXISTS idx_migration_snapshots_tenant ON migration_snapshots(tenant, seq);
    CREATE TABLE IF NOT EXISTS migration_canaries (tenant TEXT NOT NULL, target TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (tenant, target));
    CREATE TABLE IF NOT EXISTS migration_snapshots_derived (tenant TEXT NOT NULL, timeline TEXT NOT NULL, ts TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (tenant, timeline, ts));
";

/// Postgres DDL (BIGSERIAL replaces AUTOINCREMENT).
pub(crate) const PG_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS migration_settings (tenant TEXT NOT NULL PRIMARY KEY, data TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS migration_snapshots (tenant TEXT NOT NULL, data TEXT NOT NULL, seq BIGSERIAL PRIMARY KEY);
    CREATE INDEX IF NOT EXISTS idx_migration_snapshots_tenant ON migration_snapshots(tenant, seq);
    CREATE TABLE IF NOT EXISTS migration_canaries (tenant TEXT NOT NULL, target TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (tenant, target));
    CREATE TABLE IF NOT EXISTS migration_snapshots_derived (tenant TEXT NOT NULL, timeline TEXT NOT NULL, ts TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (tenant, timeline, ts));
";

/// What writing backfilled points did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DerivedWrite {
    /// New derived points written.
    pub inserted: u32,
    /// Already stored by an earlier run (left as they are).
    pub already_present: u32,
    /// Refused: not marked derived, or not strictly before the first live
    /// snapshot (a derived point never shadows a real one).
    pub refused: u32,
}

fn ts_key(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Micros, true)
}

impl Store {
    /// The tenant's migration-program settings (defaults when never saved).
    pub fn migration_settings(&self, tenant: &str) -> ProgramSettings {
        self.one_de::<ProgramSettings>(
            "SELECT data FROM migration_settings WHERE tenant = ?1",
            &[tenant],
        )
        .unwrap_or_default()
    }

    pub fn put_migration_settings(&self, tenant: &str, settings: &ProgramSettings) {
        let json = serde_json::to_string(settings).unwrap_or_default();
        self.exec_pg(
            "INSERT OR REPLACE INTO migration_settings (tenant, data) VALUES (?1, ?2)",
            "INSERT INTO migration_settings (tenant, data) VALUES ($1, $2) ON CONFLICT (tenant) DO UPDATE SET data = EXCLUDED.data",
            &[tenant, json.as_str()],
        );
    }

    /// Append a burn-down snapshot unless the remaining work is unchanged since
    /// the last one. Returns true when a row was written.
    pub fn record_migration_snapshot(&self, tenant: &str, snap: &ProgramSnapshot) -> bool {
        let last: Option<ProgramSnapshot> = self.one_de(
            "SELECT data FROM migration_snapshots WHERE tenant = ?1 ORDER BY seq DESC LIMIT 1",
            &[tenant],
        );
        if last.is_some_and(|l| l.same_counts(snap)) {
            return false;
        }
        let json = serde_json::to_string(snap).unwrap_or_default();
        self.exec(
            "INSERT INTO migration_snapshots (tenant, data) VALUES (?1, ?2)",
            &[tenant, json.as_str()],
        );
        true
    }

    /// Live burn-down snapshots only, oldest first (the most recent `limit`).
    pub fn live_migration_snapshots(&self, tenant: &str, limit: usize) -> Vec<ProgramSnapshot> {
        let mut v: Vec<ProgramSnapshot> = self.list_de(
            &format!(
                "SELECT data FROM migration_snapshots WHERE tenant = ?1 ORDER BY seq DESC LIMIT {limit}"
            ),
            &[tenant],
        );
        v.reverse();
        v
    }

    /// Burn-down points, oldest first (the most recent `limit`): live
    /// snapshots plus derived (backfilled) points, ordered by time.
    pub fn migration_snapshots(&self, tenant: &str, limit: usize) -> Vec<ProgramSnapshot> {
        let mut v = self.live_migration_snapshots(tenant, limit);
        v.extend(self.derived_migration_snapshots(tenant, limit));
        v.sort_by_key(|p| p.timestamp);
        let skip = v.len().saturating_sub(limit);
        v.split_off(skip)
    }

    /// Derived (backfilled) burn-down points, oldest first (the most recent `limit`).
    pub fn derived_migration_snapshots(&self, tenant: &str, limit: usize) -> Vec<ProgramSnapshot> {
        let mut v: Vec<ProgramSnapshot> = self.list_de(
            &format!(
                "SELECT data FROM migration_snapshots_derived WHERE tenant = ?1 ORDER BY ts DESC LIMIT {limit}"
            ),
            &[tenant],
        );
        v.sort_by_key(|p| p.timestamp);
        v
    }

    /// When live snapshots began for `tenant` (the first one recorded).
    pub fn first_live_migration_snapshot(&self, tenant: &str) -> Option<DateTime<Utc>> {
        // Ordered by seq (insertion order); take the earliest timestamp of the
        // first few in case of clock skew between replicas.
        let first: Vec<ProgramSnapshot> = self.list_de(
            "SELECT data FROM migration_snapshots WHERE tenant = ?1 ORDER BY seq ASC LIMIT 16",
            &[tenant],
        );
        first.iter().map(|s| s.timestamp).min()
    }

    /// Store backfilled points. Idempotent: a point already stored (same
    /// timeline and timestamp) is left as it is. Only points marked `derived`
    /// and strictly earlier than the first live snapshot are written; live
    /// snapshot rows are never updated, replaced or deleted.
    pub fn insert_derived_migration_snapshots(
        &self,
        tenant: &str,
        points: &[ProgramSnapshot],
    ) -> DerivedWrite {
        let cutoff = self.first_live_migration_snapshot(tenant);
        let mut out = DerivedWrite::default();
        for p in points {
            if !p.derived || cutoff.is_some_and(|c| p.timestamp >= c) {
                out.refused += 1;
                continue;
            }
            let ts = ts_key(p.timestamp);
            let exists = !self
                .query_col(
                    "SELECT ts FROM migration_snapshots_derived WHERE tenant = ?1 AND timeline = ?2 AND ts = ?3",
                    &[tenant, p.timeline.as_str(), ts.as_str()],
                )
                .is_empty();
            if exists {
                out.already_present += 1;
                continue;
            }
            let json = serde_json::to_string(p).unwrap_or_default();
            self.exec_pg(
                "INSERT OR IGNORE INTO migration_snapshots_derived (tenant, timeline, ts, data) VALUES (?1, ?2, ?3, ?4)",
                "INSERT INTO migration_snapshots_derived (tenant, timeline, ts, data) VALUES ($1, $2, $3, $4) ON CONFLICT (tenant, timeline, ts) DO NOTHING",
                &[tenant, p.timeline.as_str(), ts.as_str(), json.as_str()],
            );
            out.inserted += 1;
        }
        out
    }

    /// Keep the latest interop-canary report per target.
    pub fn record_canary(&self, tenant: &str, report: &CanaryReport) {
        let json = serde_json::to_string(report).unwrap_or_default();
        let target = format!("{}:{}", report.host.to_lowercase(), report.port);
        self.exec_pg(
            "INSERT OR REPLACE INTO migration_canaries (tenant, target, data) VALUES (?1, ?2, ?3)",
            "INSERT INTO migration_canaries (tenant, target, data) VALUES ($1, $2, $3) ON CONFLICT (tenant, target) DO UPDATE SET data = EXCLUDED.data",
            &[tenant, target.as_str(), json.as_str()],
        );
    }

    pub fn list_canaries(&self, tenant: &str) -> Vec<CanaryReport> {
        self.list_de(
            "SELECT data FROM migration_canaries WHERE tenant = ?1 ORDER BY target LIMIT 10000",
            &[tenant],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn snap(n: u32) -> ProgramSnapshot {
        ProgramSnapshot {
            timestamp: Utc::now(),
            timeline: "cnsa2".into(),
            remaining_items: n,
            remaining_assets: n,
            effort_remaining_days: n as f64,
            by_wave: BTreeMap::from([("w4-servers".to_string(), n)]),
            by_category: BTreeMap::from([("web_cloud".to_string(), n)]),
            derived: false,
            source: None,
        }
    }

    fn derived_at(n: u32, days_ago: i64) -> ProgramSnapshot {
        ProgramSnapshot {
            timestamp: Utc::now() - chrono::Duration::days(days_ago),
            derived: true,
            source: Some("backfill".into()),
            ..snap(n)
        }
    }

    #[test]
    fn derived_points_are_idempotent_and_never_shadow_live_snapshots() {
        let s = Store::open_in_memory().unwrap();
        // No live snapshots yet: derived points are accepted.
        let pts = vec![derived_at(5, 30), derived_at(7, 20)];
        let w = s.insert_derived_migration_snapshots("a", &pts);
        assert_eq!(w.inserted, 2);
        // Re-running writes nothing new.
        let w = s.insert_derived_migration_snapshots("a", &pts);
        assert_eq!((w.inserted, w.already_present), (0, 2));
        assert_eq!(s.derived_migration_snapshots("a", 100).len(), 2);

        // A live snapshot begins the real series; it is untouched by the backfill.
        let live = ProgramSnapshot {
            timestamp: Utc::now() - chrono::Duration::days(10),
            ..snap(9)
        };
        assert!(s.record_migration_snapshot("a", &live));
        let w = s.insert_derived_migration_snapshots(
            "a",
            &[
                derived_at(1, 5),  // after the first live snapshot: refused
                derived_at(2, 15), // before it: written
                ProgramSnapshot {
                    timestamp: Utc::now() - chrono::Duration::days(40),
                    ..snap(3) // not marked derived: refused
                },
            ],
        );
        assert_eq!((w.inserted, w.refused), (1, 2));
        let live_rows = s.live_migration_snapshots("a", 100);
        assert_eq!(live_rows, vec![live.clone()]);
        assert!(!live_rows[0].derived);
        // Merged series is ordered by time and keeps the derived marking.
        let all = s.migration_snapshots("a", 100);
        let n: Vec<(u32, bool)> = all
            .iter()
            .map(|p| (p.remaining_assets, p.derived))
            .collect();
        assert_eq!(n, vec![(5, true), (7, true), (2, true), (9, false)]);
        assert!(all
            .iter()
            .filter(|p| p.derived)
            .all(|p| p.source.as_deref() == Some("backfill")));
        // Limit keeps the most recent points.
        assert_eq!(s.migration_snapshots("a", 2).len(), 2);
        assert_eq!(s.migration_snapshots("a", 2)[1].remaining_assets, 9);
        // The live no-op check still compares against the last live snapshot.
        assert!(!s.record_migration_snapshot("a", &snap(9)));
        // Tenant-scoped.
        assert!(s.derived_migration_snapshots("b", 100).is_empty());
    }

    #[test]
    fn settings_snapshots_and_canaries_are_tenant_scoped() {
        let s = Store::open_in_memory().unwrap();
        assert_eq!(s.migration_settings("a").timeline, "cnsa2");
        let settings = ProgramSettings {
            timeline: "nist-ir-8547".into(),
            parallel_teams: 3,
            ..Default::default()
        };
        s.put_migration_settings("a", &settings);
        assert_eq!(s.migration_settings("a").parallel_teams, 3);
        assert_eq!(s.migration_settings("b").parallel_teams, 1);

        assert!(s.record_migration_snapshot("a", &snap(10)));
        assert!(
            !s.record_migration_snapshot("a", &snap(10)),
            "unchanged is skipped"
        );
        assert!(s.record_migration_snapshot("a", &snap(8)));
        assert!(s.record_migration_snapshot("b", &snap(3)));
        let hist = s.migration_snapshots("a", 100);
        assert_eq!(hist.len(), 2);
        assert_eq!(hist[0].remaining_assets, 10);
        assert_eq!(hist[1].remaining_assets, 8);
        assert_eq!(s.migration_snapshots("b", 100).len(), 1);

        let report = CanaryReport {
            target: "example.com".into(),
            host: "Example.com".into(),
            port: 443,
            tested_at: Utc::now(),
            verdict: qw_scanner::canary::CanaryVerdict::ServerNotHybrid,
            safe_to_require_hybrid: false,
            summary: String::new(),
            observations: vec![],
            probes: vec![],
        };
        s.record_canary("a", &report);
        s.record_canary("a", &report); // upsert, not append
        assert_eq!(s.list_canaries("a").len(), 1);
        assert!(s.list_canaries("b").is_empty());
    }
}
