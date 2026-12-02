//! Tenant-scoped persistence for the post-quantum migration program: program
//! settings, burn-down snapshots (one per scan that changed the remaining
//! work), and the latest interop-canary result per target. Same JSON-blob-per-
//! row model as the rest of the store; works on SQLite and Postgres.

use qw_cbom::{ProgramSettings, ProgramSnapshot};
use qw_scanner::canary::CanaryReport;

use crate::Store;

/// SQLite DDL (also run for the in-memory store).
pub(crate) const SQLITE_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS migration_settings (tenant TEXT NOT NULL PRIMARY KEY, data TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS migration_snapshots (tenant TEXT NOT NULL, data TEXT NOT NULL, seq INTEGER PRIMARY KEY AUTOINCREMENT);
    CREATE INDEX IF NOT EXISTS idx_migration_snapshots_tenant ON migration_snapshots(tenant, seq);
    CREATE TABLE IF NOT EXISTS migration_canaries (tenant TEXT NOT NULL, target TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (tenant, target));
";

/// Postgres DDL (BIGSERIAL replaces AUTOINCREMENT).
pub(crate) const PG_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS migration_settings (tenant TEXT NOT NULL PRIMARY KEY, data TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS migration_snapshots (tenant TEXT NOT NULL, data TEXT NOT NULL, seq BIGSERIAL PRIMARY KEY);
    CREATE INDEX IF NOT EXISTS idx_migration_snapshots_tenant ON migration_snapshots(tenant, seq);
    CREATE TABLE IF NOT EXISTS migration_canaries (tenant TEXT NOT NULL, target TEXT NOT NULL, data TEXT NOT NULL, PRIMARY KEY (tenant, target));
";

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

    /// Burn-down snapshots, oldest first (the most recent `limit`).
    pub fn migration_snapshots(&self, tenant: &str, limit: usize) -> Vec<ProgramSnapshot> {
        let mut v: Vec<ProgramSnapshot> = self.list_de(
            &format!(
                "SELECT data FROM migration_snapshots WHERE tenant = ?1 ORDER BY seq DESC LIMIT {limit}"
            ),
            &[tenant],
        );
        v.reverse();
        v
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
        }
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
