pub mod agility;
pub mod builder;
pub mod business;
pub mod catalog;
pub mod compliance;
pub mod correlate;
pub mod coverage;
pub mod deterministic;
pub mod diff;
pub mod federal_inventory;
pub mod frameworks;
pub mod governance;
pub mod history;
pub mod interfaces;
pub mod interop;
pub mod migration_backfill;
pub mod migration_gate;
pub mod migration_program;
pub mod model;
pub mod posture;
pub mod profile;
pub mod remediation;
pub mod semantics;
pub mod soc2;

pub use agility::{
    default_policies, evaluate_all as evaluate_policies, evaluate_policy, AssetContext,
    CryptoAgilityPolicy, PolicyMatch, PolicyResult, PolicySelector, Violation,
};
pub use builder::CbomBuilder;
pub use business::{business_risk_score, BusinessContext, Criticality};
pub use compliance::{
    ComplianceEngine, ComplianceReport, ComplianceStatus, FrameworkSummary, MigrationItem,
};
pub use correlate::{
    CertFacts, Inventory, KeyFacts, LibraryFacts, ModelFacts, ProtocolFacts, Sighting,
};
pub use coverage::{Aggregate, Coverage};
pub use deterministic::{dedupe_scan_results, make_deterministic};
pub use diff::{diff as diff_cboms, diff_documents, CbomDiff};
pub use federal_inventory::{
    build_m2302, m2302_to_csv, FederalSystemInfo, M2302Inventory, M2302Options,
};
pub use governance::{
    classify_asset, evaluate as evaluate_governance, AssetVerdict, CryptoPolicy, GovernanceReport,
    Verdict,
};
pub use history::{PostureHistoryStore, PostureSnapshot};
pub use interop::{import_document, merge as merge_cboms, DocumentKind, ImportReport, Imported};
pub use migration_backfill::{plan_backfill as plan_migration_backfill, BackfillPlan};
pub use migration_gate::{
    apply_entry_gates, blocked_entries, CanaryRequirement, EntryGate, GateBlock, GateOverride,
    WaveEntryRule,
};
pub use migration_program::{
    build_program as build_migration_program, burndown as migration_burndown,
    snapshot_of as migration_snapshot, timeline as migration_timeline,
    timelines as migration_timelines, AssetHints, Burndown, MigrationProgram, ProgramSettings,
    ProgramSnapshot, Wave, WaveStatus,
};
pub use model::*;
pub use posture::PostureEngine;
pub use remediation::{
    plan_all, plan_migration, plan_to_markdown, MigrationPatch, MigrationPlan, MigrationPriority,
    MigrationStrategy,
};
pub use semantics::{default_policy, PlannedReplacement};
