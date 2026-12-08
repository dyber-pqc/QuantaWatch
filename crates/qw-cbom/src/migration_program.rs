//! Post-quantum **migration program**: turns the per-finding migration plans
//! ([`crate::remediation`]) into a managed program — dependency-ordered waves
//! with owners, effort and entry/exit criteria, scheduled against a regulatory
//! timeline (NSA CNSA 2.0 by product category, NIST IR 8547, or the federal
//! OMB M-26-15 schedule), with a
//! burn-down computed from snapshots taken after each scan.
//!
//! Everything here is pure: callers pass the tenant's findings plus a resolver
//! for per-asset hints (business context from `assets:` config, HNDL exposure
//! from the attack-path graph) and get a [`MigrationProgram`] back. The gateway,
//! CLI and desktop app therefore all compute the same program.
//!
//! ## Wave ordering rules
//! Waves are ordered by real dependency constraints, not by severity:
//! 1. **Hygiene first** — actively weak crypto (3DES/RC4, MD5/SHA-1, hardcoded
//!    keys, unencrypted stores) is fixed now; it gates nothing and waits on nothing.
//! 2. **PKI & key management before what they serve** — root/intermediate CAs
//!    and issuance profiles must issue ML-DSA (or composite) certificates before
//!    any leaf can be reissued; KMS/HSM must support the target key-wrap before
//!    data at rest is re-wrapped; signing keys must exist before pipelines sign.
//! 3. **Clients before servers** — shared libraries, platform images and OS
//!    crypto providers are upgraded so clients *offer* hybrid
//!    (X25519MLKEM768) before any server *requires* it.
//! 4. **Shared before specific** — platform images and libraries are upgraded
//!    before the custom applications built on them.
//!
//! Within a wave, items are ranked by crypto urgency × business criticality
//! ([`crate::business_risk_score`]) amplified by harvest-now-decrypt-later
//! exposure from the attack-path graph.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};

use qw_scanner::{CryptoAssetType, FindingRecord};

use crate::business::{business_risk_score, BusinessContext, Criticality};
use crate::remediation::{plan_migration, MigrationPriority, MigrationStrategy};

// ---------------------------------------------------------------------------
// Timelines (data: crates/qw-cbom/data/pqc_timelines.json)
// ---------------------------------------------------------------------------

/// A published source for a timeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineSource {
    pub title: String,
    pub publisher: String,
    pub date: NaiveDate,
    pub url: String,
}

/// One category of a timeline with its two deadlines.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineCategory {
    pub id: String,
    pub name: String,
    /// CNSA 2.0 "support and prefer by" / NIST IR 8547 "deprecated after".
    pub start_by: Option<NaiveDate>,
    /// CNSA 2.0 "exclusively use by" / NIST IR 8547 "disallowed after".
    pub complete_by: NaiveDate,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TimelineMilestone {
    pub date: NaiveDate,
    pub label: String,
    pub source: String,
}

/// A regulatory migration timeline.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Timeline {
    pub id: String,
    pub name: String,
    pub description: String,
    pub sources: Vec<TimelineSource>,
    pub categories: Vec<TimelineCategory>,
    pub milestones: Vec<TimelineMilestone>,
}

impl Timeline {
    pub fn category(&self, id: &str) -> Option<&TimelineCategory> {
        self.categories.iter().find(|c| c.id == id)
    }
}

#[derive(Deserialize)]
struct TimelineFile {
    timelines: Vec<Timeline>,
}

const TIMELINE_DATA: &str = include_str!("../data/pqc_timelines.json");

/// All bundled timelines (parsed once from the data file).
pub fn timelines() -> &'static [Timeline] {
    static PARSED: OnceLock<Vec<Timeline>> = OnceLock::new();
    PARSED.get_or_init(|| {
        serde_json::from_str::<TimelineFile>(TIMELINE_DATA)
            .map(|f| f.timelines)
            .expect("bundled pqc_timelines.json is valid")
    })
}

/// Look a timeline up by id (`cnsa2` | `nist-ir-8547` | `omb-m-26-15`).
pub fn timeline(id: &str) -> Option<&'static Timeline> {
    timelines().iter().find(|t| t.id == id)
}

pub const DEFAULT_TIMELINE: &str = "cnsa2";

// ---------------------------------------------------------------------------
// Roles, categories and waves
// ---------------------------------------------------------------------------

/// What an asset *is* in the migration, which decides its wave.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationRole {
    /// Root / intermediate CA, issuance profile, private CA service.
    PkiAuthority,
    /// KMS / HSM / key vault keys that wrap or sign for others.
    KeyManagement,
    /// Shared crypto libraries, OS crypto providers, platform/base images.
    SharedPlatform,
    /// Software / firmware / artifact signing keys and certificates.
    SigningPipeline,
    /// TLS / SSH / RDP servers and cloud service endpoints.
    Server,
    /// VPNs, routers, firewalls, other traditional network equipment.
    NetworkEquipment,
    /// End-entity certificates issued by the PKI.
    LeafCertificate,
    /// Data stores and their key-wrap.
    DataAtRest,
    /// Custom application code (hardcoded primitives, bespoke crypto).
    Application,
}

impl MigrationRole {
    pub fn label(&self) -> &'static str {
        match self {
            Self::PkiAuthority => "PKI authority",
            Self::KeyManagement => "Key management",
            Self::SharedPlatform => "Shared library / platform",
            Self::SigningPipeline => "Signing pipeline",
            Self::Server => "Server / service",
            Self::NetworkEquipment => "Network equipment",
            Self::LeafCertificate => "Leaf certificate",
            Self::DataAtRest => "Data at rest",
            Self::Application => "Custom application",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_lowercase().replace('-', "_").as_str() {
            "pki" | "pki_authority" | "ca" => Self::PkiAuthority,
            "kms" | "hsm" | "key_management" => Self::KeyManagement,
            "library" | "platform" | "shared_platform" | "image" => Self::SharedPlatform,
            "signing" | "signing_pipeline" | "firmware" => Self::SigningPipeline,
            "server" | "service" => Self::Server,
            "network" | "network_equipment" | "vpn" | "router" => Self::NetworkEquipment,
            "leaf" | "leaf_certificate" | "certificate" => Self::LeafCertificate,
            "data" | "data_at_rest" | "datastore" => Self::DataAtRest,
            "app" | "application" | "custom" => Self::Application,
            _ => return None,
        })
    }
}

/// Static definition of a wave: its scope (roles), dependencies and criteria.
struct WaveDef {
    id: &'static str,
    name: &'static str,
    roles: &'static [MigrationRole],
    depends_on: &'static [&'static str],
    rationale: &'static str,
    entry: &'static [&'static str],
    exit: &'static [&'static str],
}

const HYGIENE: &str = "w0-hygiene";

use MigrationRole as R;

const WAVES: &[WaveDef] = &[
    WaveDef {
        id: HYGIENE,
        name: "Stop the bleeding: broken crypto & exposed keys",
        roles: &[],
        depends_on: &[],
        rationale: "Actively weak crypto (3DES/RC4, MD5/SHA-1, hardcoded keys, unencrypted stores) is exploitable today, independent of quantum. It neither gates nor waits on the PQC waves.",
        entry: &["Findings triaged: false positives suppressed, owners confirmed"],
        exit: &[
            "No broken ciphers/hashes, hardcoded keys or unencrypted stores remain in the latest scan",
            "Exposed keys rotated and moved to a KMS/HSM",
        ],
    },
    WaveDef {
        id: "w1-foundations",
        name: "PKI & key-management foundations",
        roles: &[R::PkiAuthority, R::KeyManagement],
        depends_on: &[],
        rationale: "Root/intermediate CAs and issuance profiles must issue ML-DSA (or composite) certificates before any leaf they sign can move, and the KMS/HSM must support the target key types before signing keys or data-at-rest key-wrap can migrate.",
        entry: &[
            "Inventory of CAs, issuance profiles and KMS/HSM keys complete",
            "Vendor support for ML-DSA / ML-KEM confirmed for CA software and KMS/HSM",
        ],
        exit: &[
            "Root and intermediate CAs can issue ML-DSA (or composite) certificates; issuance profiles published",
            "KMS/HSM supports ML-KEM (or hybrid) key-wrap and ML-DSA signing keys",
            "No PKI/KMS assets remain quantum-vulnerable in the latest scan",
        ],
    },
    WaveDef {
        id: "w2-platform",
        name: "Shared libraries, platform images & clients",
        roles: &[R::SharedPlatform],
        depends_on: &[],
        rationale: "Clients must be able to negotiate hybrid key exchange before any server requires it, and shared libraries/base images must be upgraded before the applications built on them can move.",
        entry: &["PQC-capable versions identified (e.g. OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls on aws-lc-rs)"],
        exit: &[
            "Shared libraries, OS crypto providers and base images upgraded",
            "Clients offer X25519MLKEM768 by default",
            "Dependent applications rebuilt on the upgraded images",
        ],
    },
    WaveDef {
        id: "w3-signing",
        name: "Software & firmware signing",
        roles: &[R::SigningPipeline],
        depends_on: &["w1-foundations"],
        rationale: "CNSA 2.0's top priority (exclusive use by 2030), but signing keys must first exist in a PQC-capable KMS/HSM under a PQC code-signing CA (wave 1).",
        entry: &["Wave 1 exit met: PQC signing keys available in KMS/HSM"],
        exit: &[
            "Release and firmware artifacts dual-signed (classical + ML-DSA, or LMS/XMSS for firmware)",
            "Verifiers in the field accept the PQC signature",
        ],
    },
    WaveDef {
        id: "w4-servers",
        name: "Servers, services & network: hybrid key exchange",
        roles: &[R::Server, R::NetworkEquipment],
        depends_on: &["w2-platform"],
        rationale: "Servers first *support and prefer* X25519MLKEM768; they only *require* it after clients (wave 2) offer it and the interop canary shows the path (middleboxes, load balancers) tolerates the larger ClientHello.",
        entry: &[
            "Wave 2 exit met: clients negotiate hybrid",
            "Interop canary passes for each target (hybrid handshake completes; no resets, timeouts or HRR loops)",
        ],
        exit: &[
            "Every server negotiates X25519MLKEM768 (support & prefer)",
            "Hybrid-required enabled only where the canary passed and classical-only clients are retired",
        ],
    },
    WaveDef {
        id: "w5-leaf-certs",
        name: "Leaf certificates",
        roles: &[R::LeafCertificate],
        depends_on: &["w1-foundations", "w2-platform"],
        rationale: "Leaf certificates can only be reissued once the CA issues PQC/composite certificates (wave 1) and relying parties can verify them (wave 2).",
        entry: &[
            "Wave 1 exit met: CA issues ML-DSA / composite certificates",
            "Wave 2 exit met: relying parties verify ML-DSA",
        ],
        exit: &[
            "Leaf certificates reissued under the PQC/composite chain",
            "Classical-only chains retired",
        ],
    },
    WaveDef {
        id: "w6-data-at-rest",
        name: "Data at rest: key-wrap",
        roles: &[R::DataAtRest],
        depends_on: &["w1-foundations"],
        rationale: "Data keys can only be re-wrapped once the KMS supports the target key-wrap (wave 1). Stored data is the purest harvest-now-decrypt-later target.",
        entry: &["Wave 1 exit met: KMS supports the target key-wrap"],
        exit: &[
            "Data keys re-wrapped under ML-KEM / AES-256 envelopes; old wrapped keys destroyed",
            "Backups and snapshots re-wrapped or aged out",
        ],
    },
    WaveDef {
        id: "w7-applications",
        name: "Custom & legacy applications",
        roles: &[R::Application],
        depends_on: &["w2-platform"],
        rationale: "Custom code moves after the shared libraries it links (wave 2); CNSA 2.0 requires custom applications and legacy equipment to be updated or replaced by 2033.",
        entry: &["Wave 2 exit met: PQC-capable libraries available to applications"],
        exit: &[
            "Application code uses PQC-capable APIs; no classical-only primitives remain",
            "Legacy applications replaced, or isolated under a documented exception",
        ],
    },
];

fn wave_for_role(role: MigrationRole) -> &'static WaveDef {
    WAVES
        .iter()
        .find(|w| w.roles.contains(&role))
        .expect("every role belongs to a wave")
}

fn wave_def(id: &str) -> Option<&'static WaveDef> {
    WAVES.iter().find(|w| w.id == id)
}

/// The wave ids, in dependency order.
pub fn wave_ids() -> Vec<&'static str> {
    WAVES.iter().map(|w| w.id).collect()
}

// ---------------------------------------------------------------------------
// Inputs and settings
// ---------------------------------------------------------------------------

/// Per-asset hints the caller resolves for each finding.
#[derive(Debug, Clone, Default)]
pub struct AssetHints {
    pub context: BusinessContext,
    /// Declared asset kind (from `assets:` config), e.g. "load_balancer", "ca".
    pub kind: Option<String>,
    /// Declared tags. `role:<role>` and `cnsa:<category>` override inference.
    pub tags: Vec<String>,
    /// 0..=1 harvest-now-decrypt-later exposure from the attack-path graph.
    pub hndl_exposure: f64,
    /// OMB M-26-15 prioritized system: FIPS 199 high, an HVA, or flagged as
    /// particularly vulnerable in the asset's federal metadata.
    pub federal_priority: bool,
}

/// An asset declared in config (`assets:`), in the same YAML shape the
/// gateway reads, so the CLI can resolve owners/criticality offline too.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeclaredAsset {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub address: String,
    #[serde(default)]
    pub environment: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub application: Option<String>,
    #[serde(default)]
    pub criticality: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub data_classification: Option<String>,
    /// OMB M-23-02 system metadata (FISMA id, FIPS 199, HVA, hosting…).
    #[serde(default)]
    pub federal: Option<crate::federal_inventory::FederalSystemInfo>,
    /// Business service the asset supports (e.g. from a CMDB).
    #[serde(default)]
    pub business_service: Option<String>,
    /// Provenance of the business context (`config`, `cmdb:<name>`, …).
    #[serde(default)]
    pub source: Option<String>,
}

/// Reduce an address/location to its lowercase host (strip scheme, path, port).
pub fn host_of(s: &str) -> String {
    let s = s.rsplit("://").next().unwrap_or(s);
    let s = s.split('/').next().unwrap_or(s);
    s.split(':').next().unwrap_or(s).to_lowercase()
}

impl DeclaredAsset {
    pub fn business_context(&self) -> BusinessContext {
        BusinessContext {
            application: self.application.clone(),
            criticality: self
                .criticality
                .as_deref()
                .map(Criticality::parse)
                .unwrap_or_default(),
            owner: self.owner.clone(),
            environment: (!self.environment.is_empty()).then(|| self.environment.clone()),
            data_classification: self.data_classification.clone(),
            business_service: self.business_service.clone(),
            source: self.source.clone(),
        }
    }
}

/// The declared asset a finding belongs to: exact address, or the same host.
pub fn match_declared<'a>(
    assets: &'a [DeclaredAsset],
    location: &str,
) -> Option<&'a DeclaredAsset> {
    let loc_host = host_of(location);
    assets.iter().find(|a| a.address == location).or_else(|| {
        assets.iter().find(|a| {
            let h = host_of(&a.address);
            !h.is_empty() && h == loc_host
        })
    })
}

/// Resolve [`AssetHints`] for a finding from declared assets plus a per-host
/// HNDL exposure map (from the attack-path graph).
pub fn hints_for(
    assets: &[DeclaredAsset],
    hndl_by_host: &HashMap<String, f64>,
    f: &FindingRecord,
) -> AssetHints {
    let hndl = hndl_by_host
        .get(&host_of(&f.location))
        .copied()
        .unwrap_or(0.0);
    match match_declared(assets, &f.location) {
        Some(a) => AssetHints {
            context: a.business_context(),
            kind: (!a.kind.is_empty()).then(|| a.kind.clone()),
            tags: a.tags.clone(),
            hndl_exposure: hndl,
            federal_priority: a.federal.as_ref().is_some_and(|x| {
                x.fips199
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("high"))
                    || x.hva_id.as_deref().is_some_and(|s| !s.trim().is_empty())
                    || x.particularly_vulnerable
            }),
        },
        None => AssetHints {
            hndl_exposure: hndl,
            ..Default::default()
        },
    }
}

/// M-23-02 system context for a finding (declared asset, else its host).
pub fn system_context_for(
    assets: &[DeclaredAsset],
    f: &FindingRecord,
) -> crate::federal_inventory::SystemContext {
    let declared = match_declared(assets, &f.location);
    let hints = hints_for(assets, &HashMap::new(), f);
    let is_pki = role_of(f, &hints) == MigrationRole::PkiAuthority;
    match declared {
        Some(a) => crate::federal_inventory::SystemContext {
            system_key: a
                .federal
                .as_ref()
                .and_then(|x| x.fisma_id.clone())
                .unwrap_or_else(|| {
                    if a.id.is_empty() {
                        host_of(&a.address)
                    } else {
                        a.id.clone()
                    }
                }),
            federal: a.federal.clone().unwrap_or_default(),
            is_pki,
        },
        None => crate::federal_inventory::SystemContext {
            // A network location groups by host; a file (manifest, cert,
            // source) by its path, since the host of "./app/Cargo.toml" is ".".
            system_key: if is_file_location(&f.location) {
                f.location.clone()
            } else {
                host_of(&f.location)
            },
            federal: Default::default(),
            is_pki,
        },
    }
}

/// Locations whose identity is the whole string (files, cloud ARNs), not a host.
pub(crate) fn is_file_location(loc: &str) -> bool {
    loc.starts_with("arn:")
        || !loc.contains("://")
            && (loc.starts_with('.')
                || loc.starts_with('/')
                || loc.starts_with('\\')
                || loc.contains('\\')
                || loc.get(1..3) == Some(":\\")
                || loc.get(1..3) == Some(":/")
                || (loc.contains('/') && !loc.split('/').next().unwrap_or("").contains(':')))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaveStatus {
    #[default]
    Planned,
    InProgress,
    Done,
}

/// Per-tenant program settings (persisted by the store).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramSettings {
    /// `cnsa2` | `nist-ir-8547` | `omb-m-26-15`.
    #[serde(default = "default_timeline")]
    pub timeline: String,
    /// Program start; defaults to "now" when unset.
    #[serde(default)]
    pub start_date: Option<NaiveDate>,
    /// Person-days of migration work one team completes per week.
    #[serde(default = "default_capacity")]
    pub team_capacity_days_per_week: f64,
    /// Teams that can work independent waves concurrently.
    #[serde(default = "default_teams")]
    pub parallel_teams: u32,
    /// Operator-set wave status, keyed by wave id.
    #[serde(default)]
    pub wave_status: BTreeMap<String, WaveStatus>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    /// Per-wave entry rules, keyed by wave id: the interop canary as an
    /// optional hard gate (see [`crate::migration_gate`]). Empty = advisory.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub wave_entry: BTreeMap<String, crate::migration_gate::WaveEntryRule>,
    /// Admin overrides of a blocking entry gate, keyed by wave id. Written
    /// only through the audited override endpoint; a settings PUT keeps the
    /// stored ones.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub gate_overrides: BTreeMap<String, crate::migration_gate::GateOverride>,
}

fn default_timeline() -> String {
    DEFAULT_TIMELINE.to_string()
}
fn default_capacity() -> f64 {
    10.0
}
fn default_teams() -> u32 {
    1
}

impl Default for ProgramSettings {
    fn default() -> Self {
        Self {
            timeline: default_timeline(),
            start_date: None,
            team_capacity_days_per_week: default_capacity(),
            parallel_teams: default_teams(),
            wave_status: BTreeMap::new(),
            notes: None,
            updated_at: None,
            wave_entry: BTreeMap::new(),
            gate_overrides: BTreeMap::new(),
        }
    }
}

impl ProgramSettings {
    /// Clamp nonsense values (zero capacity, zero teams, unknown timeline).
    pub fn normalized(mut self) -> Self {
        if timeline(&self.timeline).is_none() {
            self.timeline = default_timeline();
        }
        if !self.team_capacity_days_per_week.is_finite() || self.team_capacity_days_per_week <= 0.0
        {
            self.team_capacity_days_per_week = default_capacity();
        }
        self.parallel_teams = self.parallel_teams.clamp(1, 50);
        self
    }
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

/// One finding's place in the program.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramItem {
    pub finding_id: String,
    pub title: String,
    /// The asset this work touches (host:port, file path, key id…).
    pub asset: String,
    pub role: MigrationRole,
    pub wave_id: String,
    pub category: String,
    pub category_name: String,
    pub current_algorithm: String,
    pub target_algorithm: String,
    pub strategy: MigrationStrategy,
    pub priority: MigrationPriority,
    pub criticality: Criticality,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    pub owner: String,
    pub hndl_exposure: f64,
    /// business_risk_score(priority, criticality) × (1 + HNDL exposure).
    pub priority_score: f64,
    pub effort_days: f64,
    pub complete_by: NaiveDate,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_by: Option<NaiveDate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OwnerLoad {
    pub owner: String,
    pub items: u32,
    pub assets: u32,
    pub effort_days: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Wave {
    pub id: String,
    pub order: u32,
    pub name: String,
    pub rationale: String,
    pub depends_on: Vec<String>,
    pub roles: Vec<MigrationRole>,
    pub status: WaveStatus,
    pub item_count: u32,
    pub asset_count: u32,
    pub owners: Vec<OwnerLoad>,
    pub applications: Vec<String>,
    pub categories: Vec<String>,
    pub effort_days: f64,
    pub duration_weeks: f64,
    pub scheduled_start: NaiveDate,
    pub scheduled_end: NaiveDate,
    /// Earliest "complete by" among the wave's items (the binding deadline).
    pub deadline: NaiveDate,
    pub deadline_category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_by: Option<NaiveDate>,
    /// Scheduled to end after the binding "complete by" deadline.
    pub at_risk: bool,
    /// Planned to start after the interim "support and prefer" / deprecation date.
    pub milestone_overdue: bool,
    pub risk_reasons: Vec<String>,
    pub entry_criteria: Vec<String>,
    pub exit_criteria: Vec<String>,
    /// The interop-canary entry gate, when evaluated
    /// ([`crate::migration_gate::apply_entry_gates`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_gate: Option<crate::migration_gate::EntryGate>,
    pub items: Vec<ProgramItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CategorySummary {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_by: Option<NaiveDate>,
    pub complete_by: NaiveDate,
    pub items: u32,
    pub assets: u32,
    /// When the last wave holding this category's work is scheduled to end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projected_end: Option<NaiveDate>,
    pub at_risk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationProgram {
    pub generated_at: DateTime<Utc>,
    pub timeline: Timeline,
    pub settings: ProgramSettings,
    pub ordering_rules: Vec<String>,
    pub effort_model: String,
    pub waves: Vec<Wave>,
    pub categories: Vec<CategorySummary>,
    pub total_items: u32,
    pub total_assets: u32,
    pub total_effort_days: f64,
    pub unowned_items: u32,
    pub at_risk_waves: u32,
    pub program_start: NaiveDate,
    pub projected_completion: NaiveDate,
}

pub const ORDERING_RULES: &[&str] = &[
    "Hygiene first: broken ciphers/hashes, hardcoded keys and unencrypted stores are fixed now (wave 0).",
    "PKI before leaves: root/intermediate CAs and issuance profiles issue PQC/composite certificates before the leaf certificates they sign are reissued.",
    "KMS before data: the KMS/HSM supports the target key-wrap before data at rest is re-wrapped, and holds PQC signing keys before pipelines sign.",
    "Clients before servers: shared libraries, platform images and OS crypto providers offer hybrid key exchange before any server requires it.",
    "Shared before specific: platform images and libraries are upgraded before the custom applications that use them.",
    "Within a wave: business risk (crypto urgency x business criticality) x (1 + HNDL exposure from the attack-path graph), highest first.",
];

pub const EFFORT_MODEL: &str = "effort (person-days) = base(strategy) x role multiplier x criticality multiplier. \
Base: hash/symmetric change 0.5, key rotation 1, library upgrade / at-rest encryption / hybrid key exchange 2, signature migration 3. \
Role: PKI authority x5 (CA ceremony, profiles, relying parties), signing pipeline x3, key management x2, network equipment x2 (firmware-gated), custom application x1.5, others x1. \
Criticality: critical x1.5, high x1.25 (change windows, extra testing). \
Wave duration = wave effort / team capacity; waves are list-scheduled on the configured number of teams, never before their dependencies finish.";

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

fn haystack(f: &FindingRecord, hints: &AssetHints) -> String {
    let mut s = format!(
        "{} | {} | {} | {}",
        f.title,
        f.description,
        f.location,
        f.algorithm.clone().unwrap_or_default()
    );
    if let Some(k) = &hints.kind {
        s.push_str(" | kind:");
        s.push_str(k);
    }
    for t in &hints.tags {
        s.push_str(" | ");
        s.push_str(t);
    }
    if let Some(app) = &hints.context.application {
        s.push_str(" | ");
        s.push_str(app);
    }
    s.to_lowercase()
}

fn has_any(h: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| h.contains(n))
}

/// Which scanner produced the finding ("code", "dependency", "tls", …).
fn probe_of(f: &FindingRecord) -> String {
    f.evidence
        .iter()
        .find_map(|e| e.strip_prefix("Probe: "))
        .map(|p| p.trim_end_matches(" scanner").to_lowercase())
        .unwrap_or_default()
}

fn tag_value<'a>(tags: &'a [String], key: &str) -> Option<&'a str> {
    tags.iter().find_map(|t| {
        t.split_once(':')
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    })
}

const CA_WORDS: &[&str] = &[
    "root ca",
    "intermediate",
    "issuing ca",
    "subordinate ca",
    "certificate authority",
    "acm-pca",
    "acm pca",
    "private ca",
    "ad cs",
    "adcs",
    "issuance profile",
    "kind:ca",
    "kind:pki",
    "ca certificate",
    " ca cert",
];
const SIGNING_WORDS: &[&str] = &[
    "code sign",
    "codesign",
    "code-sign",
    "firmware",
    "secure boot",
    "authenticode",
    "cosign",
    "sigstore",
    "release sign",
    "artifact sign",
    "package sign",
    "gpg",
    "pgp",
    "kind:signing",
];
const KMS_WORDS: &[&str] = &[
    "kms",
    "key vault",
    "keyvault",
    "hsm",
    "cloud_key",
    "kind:kms",
    "key management",
];
const NETWORK_WORDS: &[&str] = &[
    "vpn",
    "ipsec",
    "ike",
    "router",
    "firewall",
    "switch",
    "wireguard",
    "kind:network",
];
const OS_WORDS: &[&str] = &[
    "schannel",
    "operating system",
    "windows",
    "linux",
    "macos",
    "kernel",
    "base image",
    "container image",
    "os crypto",
    "ssh",
    "rdp",
    "sshd",
    "kerberos",
    "ldap",
    "smb",
];
const CLOUD_WORDS: &[&str] = &[
    "aws",
    "azure",
    "gcp",
    "s3://",
    "rds",
    "kms",
    "key vault",
    "cloud",
    "arn:",
    "bucket",
];
const NICHE_WORDS: &[&str] = &[
    "iot",
    "ot",
    "embedded",
    "constrained",
    "scada",
    "plc",
    "smart card",
    "smartcard",
];

/// Infer the migration role of a finding.
pub fn role_of(f: &FindingRecord, hints: &AssetHints) -> MigrationRole {
    if let Some(r) = tag_value(&hints.tags, "role").and_then(MigrationRole::parse) {
        return r;
    }
    let h = haystack(f, hints);
    let probe = probe_of(f);
    if probe == "code" {
        return R::Application;
    }
    if has_any(&h, CA_WORDS) {
        return R::PkiAuthority;
    }
    match f.asset_type {
        CryptoAssetType::Certificate => {
            if has_any(&h, SIGNING_WORDS) {
                R::SigningPipeline
            } else {
                R::LeafCertificate
            }
        }
        CryptoAssetType::SigningKey => {
            if has_any(&h, SIGNING_WORDS) {
                R::SigningPipeline
            } else if has_any(&h, KMS_WORDS) {
                R::KeyManagement
            } else {
                R::SigningPipeline
            }
        }
        CryptoAssetType::EncryptionKey => {
            if has_any(&h, KMS_WORDS) {
                R::KeyManagement
            } else {
                R::DataAtRest
            }
        }
        CryptoAssetType::DataStore => R::DataAtRest,
        // A signed model is an artifact of a signing pipeline.
        CryptoAssetType::MlModel => R::SigningPipeline,
        CryptoAssetType::AiService => R::Application,
        CryptoAssetType::CryptoLibrary | CryptoAssetType::HashFunction => R::SharedPlatform,
        CryptoAssetType::TlsConnection | CryptoAssetType::ProtocolEndpoint => {
            if has_any(&h, NETWORK_WORDS) {
                R::NetworkEquipment
            } else {
                R::Server
            }
        }
    }
}

/// Map a finding to a timeline category id.
pub fn category_of(
    timeline: &Timeline,
    f: &FindingRecord,
    role: MigrationRole,
    hints: &AssetHints,
) -> String {
    // NIST IR 8547 and OMB M-26-15 split by cryptographic function.
    let signature = is_signature_work(f, role);
    if timeline.id == "nist-ir-8547" {
        return if signature {
            "digital_signatures".into()
        } else {
            "key_establishment".into()
        };
    }
    if timeline.id == "omb-m-26-15" {
        let prioritized =
            hints.federal_priority || hints.context.criticality == Criticality::Critical;
        return match (prioritized, signature) {
            (false, _) => "remaining_systems".into(),
            (true, true) => "prioritized_signatures".into(),
            (true, false) => "prioritized_key_establishment".into(),
        };
    }
    if let Some(c) = tag_value(&hints.tags, "cnsa") {
        if timeline.category(c).is_some() {
            return c.to_string();
        }
    }
    let h = haystack(f, hints);
    let words: BTreeSet<&str> = h
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .collect();
    // Whole-word match for the short niche markers ("ot" would match "root").
    if NICHE_WORDS.iter().any(|w| words.contains(w)) || has_any(&h, &["smart card", "constrained"])
    {
        return "niche_equipment".into();
    }
    let id = match role {
        R::SigningPipeline => "software_firmware_signing",
        R::NetworkEquipment => "traditional_networking",
        // NSA lists "large public-key infrastructure systems" under niche equipment.
        R::PkiAuthority => "niche_equipment",
        R::KeyManagement => {
            if h.contains("hsm") && !has_any(&h, CLOUD_WORDS) {
                "niche_equipment"
            } else {
                "web_cloud"
            }
        }
        R::SharedPlatform => {
            if has_any(&h, OS_WORDS) {
                "operating_systems"
            } else {
                "custom_legacy"
            }
        }
        R::Server => {
            if has_any(&h, OS_WORDS) {
                "operating_systems"
            } else {
                "web_cloud"
            }
        }
        R::LeafCertificate => "web_cloud",
        R::DataAtRest => {
            if has_any(&h, CLOUD_WORDS) {
                "web_cloud"
            } else {
                "custom_legacy"
            }
        }
        R::Application => "custom_legacy",
    };
    id.to_string()
}

/// Key size in bits, from the evidence trail ("Key length: N bits") or the
/// algorithm name (RSA-2048, P-384, secp256r1, prime256v1…).
pub fn key_bits(f: &FindingRecord) -> Option<u32> {
    for e in &f.evidence {
        if let Some(rest) = e.strip_prefix("Key length: ") {
            if let Some(n) = rest.split_whitespace().next().and_then(|n| n.parse().ok()) {
                return Some(n);
            }
        }
    }
    let a = f.algorithm.clone().unwrap_or_default().to_lowercase();
    for (pat, bits) in [
        ("25519", 256),
        ("448", 448),
        ("p-521", 521),
        ("p521", 521),
        ("secp521", 521),
        ("p-384", 384),
        ("p384", 384),
        ("secp384", 384),
        ("p-256", 256),
        ("p256", 256),
        ("secp256", 256),
        ("prime256", 256),
        ("p-224", 224),
        ("secp224", 224),
    ] {
        if a.contains(pat) {
            return Some(bits);
        }
    }
    if a.contains("rsa") || a.contains("dsa") || a.contains("dh") {
        // The first number >= 1024 is the modulus size (skip SHA256 etc.).
        let mut num = String::new();
        for c in a.chars().chain(std::iter::once(' ')) {
            if c.is_ascii_digit() {
                num.push(c);
            } else {
                if let Ok(n) = num.parse::<u32>() {
                    if n >= 1024 {
                        return Some(n);
                    }
                }
                num.clear();
            }
        }
    }
    None
}

/// Signature work (certificates, signing keys, PKI, signing pipelines) as
/// opposed to key establishment (TLS/SSH key exchange, key-wrap, libraries).
fn is_signature_work(f: &FindingRecord, role: MigrationRole) -> bool {
    matches!(
        role,
        R::PkiAuthority | R::SigningPipeline | R::LeafCertificate
    ) || matches!(
        f.asset_type,
        CryptoAssetType::Certificate | CryptoAssetType::SigningKey
    )
}

fn strategy_base_days(s: MigrationStrategy) -> f64 {
    match s {
        MigrationStrategy::ReplaceHash
        | MigrationStrategy::ReplaceSymmetric
        | MigrationStrategy::StrengthenSymmetric => 0.5,
        MigrationStrategy::RotateKey => 1.0,
        MigrationStrategy::UpgradeLibrary
        | MigrationStrategy::EncryptAtRest
        | MigrationStrategy::HybridKeyExchange => 2.0,
        MigrationStrategy::ReplaceSignature => 3.0,
    }
}

fn role_multiplier(r: MigrationRole) -> f64 {
    match r {
        R::PkiAuthority => 5.0,
        R::SigningPipeline => 3.0,
        R::KeyManagement | R::NetworkEquipment => 2.0,
        R::Application => 1.5,
        _ => 1.0,
    }
}

fn criticality_multiplier(c: Criticality) -> f64 {
    match c {
        Criticality::Critical => 1.5,
        Criticality::High => 1.25,
        _ => 1.0,
    }
}

/// Simple, explainable effort estimate in person-days (see [`EFFORT_MODEL`]).
pub fn effort_days(s: MigrationStrategy, r: MigrationRole, c: Criticality) -> f64 {
    let d = strategy_base_days(s) * role_multiplier(r) * criticality_multiplier(c);
    (d * 100.0).round() / 100.0
}

/// Non-quantum, actively-weak work that belongs in the hygiene wave.
fn is_hygiene(strategy: MigrationStrategy, priority: MigrationPriority) -> bool {
    priority == MigrationPriority::P0
        && matches!(
            strategy,
            MigrationStrategy::ReplaceSymmetric
                | MigrationStrategy::ReplaceHash
                | MigrationStrategy::RotateKey
                | MigrationStrategy::EncryptAtRest
        )
}

// ---------------------------------------------------------------------------
// Program construction
// ---------------------------------------------------------------------------

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn add_weeks(d: NaiveDate, weeks: f64) -> NaiveDate {
    d + Duration::days((weeks * 7.0).ceil() as i64)
}

/// Build the migration program for a tenant's findings.
pub fn build_program(
    findings: &[FindingRecord],
    hints_for: impl Fn(&FindingRecord) -> AssetHints,
    settings: &ProgramSettings,
    now: DateTime<Utc>,
) -> MigrationProgram {
    let settings = settings.clone().normalized();
    let tl = timeline(&settings.timeline)
        .or_else(|| timeline(DEFAULT_TIMELINE))
        .expect("default timeline is bundled");

    let mut items: Vec<ProgramItem> = Vec::new();
    for f in findings {
        let Some(plan) = plan_migration(f) else {
            continue;
        };
        let hints = hints_for(f);
        let role = role_of(f, &hints);
        let wave_id = if is_hygiene(plan.strategy, plan.priority) {
            HYGIENE
        } else {
            wave_for_role(role).id
        };
        let category = category_of(tl, f, role, &hints);
        let cat = tl
            .category(&category)
            .or_else(|| tl.categories.last())
            .expect("timeline has categories");
        let crit = hints.context.criticality;
        let hndl = hints.hndl_exposure.clamp(0.0, 1.0);
        items.push(ProgramItem {
            finding_id: f.id.clone(),
            title: plan.title.clone(),
            asset: f.location.clone(),
            role,
            wave_id: wave_id.to_string(),
            category: cat.id.clone(),
            category_name: cat.name.clone(),
            current_algorithm: plan.current_algorithm.clone(),
            target_algorithm: plan.target_algorithm.clone(),
            strategy: plan.strategy,
            priority: plan.priority,
            criticality: crit,
            application: hints.context.application.clone(),
            owner: hints
                .context
                .owner
                .clone()
                .filter(|o| !o.trim().is_empty())
                .unwrap_or_else(|| "unassigned".to_string()),
            hndl_exposure: round2(hndl),
            priority_score: round2(business_risk_score(plan.priority, crit) as f64 * (1.0 + hndl)),
            effort_days: effort_days(plan.strategy, role, crit),
            complete_by: cat.complete_by,
            start_by: cat.start_by,
        });
    }

    let program_start = settings.start_date.unwrap_or_else(|| now.date_naive());
    let capacity = settings.team_capacity_days_per_week;

    // Group into waves in definition order (which is already a topological order).
    let mut waves: Vec<Wave> = Vec::new();
    for (order, def) in WAVES.iter().enumerate() {
        let mut wi: Vec<ProgramItem> = items
            .iter()
            .filter(|i| i.wave_id == def.id)
            .cloned()
            .collect();
        if wi.is_empty() {
            continue;
        }
        wi.sort_by(|a, b| {
            b.priority_score
                .partial_cmp(&a.priority_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.priority.cmp(&b.priority))
                .then(a.asset.cmp(&b.asset))
        });
        let assets: BTreeSet<&str> = wi.iter().map(|i| i.asset.as_str()).collect();
        let mut owners: BTreeMap<String, (u32, BTreeSet<String>, f64)> = BTreeMap::new();
        for i in &wi {
            let e = owners
                .entry(i.owner.clone())
                .or_insert((0, BTreeSet::new(), 0.0));
            e.0 += 1;
            e.1.insert(i.asset.clone());
            e.2 += i.effort_days;
        }
        let mut owners: Vec<OwnerLoad> = owners
            .into_iter()
            .map(|(owner, (n, a, d))| OwnerLoad {
                owner,
                items: n,
                assets: a.len() as u32,
                effort_days: round2(d),
            })
            .collect();
        owners.sort_by(|a, b| {
            b.effort_days
                .partial_cmp(&a.effort_days)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let applications: Vec<String> = wi
            .iter()
            .filter_map(|i| i.application.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let categories: Vec<String> = wi
            .iter()
            .map(|i| i.category.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let binding = wi
            .iter()
            .min_by_key(|i| i.complete_by)
            .expect("non-empty wave");
        let start_by = wi.iter().filter_map(|i| i.start_by).min();
        let effort: f64 = wi.iter().map(|i| i.effort_days).sum();
        let status = settings
            .wave_status
            .get(def.id)
            .copied()
            .unwrap_or_default();
        waves.push(Wave {
            id: def.id.to_string(),
            order: order as u32,
            name: def.name.to_string(),
            rationale: def.rationale.to_string(),
            depends_on: Vec::new(), // filled below (only waves present)
            roles: def.roles.to_vec(),
            status,
            item_count: wi.len() as u32,
            asset_count: assets.len() as u32,
            owners,
            applications,
            categories,
            effort_days: round2(effort),
            duration_weeks: round2(effort / capacity),
            scheduled_start: program_start,
            scheduled_end: program_start,
            deadline: binding.complete_by,
            deadline_category: binding.category_name.clone(),
            start_by,
            at_risk: false,
            milestone_overdue: false,
            risk_reasons: Vec::new(),
            entry_criteria: def.entry.iter().map(|s| s.to_string()).collect(),
            exit_criteria: def.exit.iter().map(|s| s.to_string()).collect(),
            entry_gate: None,
            items: wi,
        });
    }

    let present: BTreeSet<String> = waves.iter().map(|w| w.id.clone()).collect();
    for w in &mut waves {
        if let Some(def) = wave_def(&w.id) {
            w.depends_on = def
                .depends_on
                .iter()
                .filter(|d| present.contains(**d))
                .map(|d| d.to_string())
                .collect();
        }
    }

    schedule(&mut waves, program_start, settings.parallel_teams);

    // Deadline checks.
    for w in &mut waves {
        if w.status == WaveStatus::Done {
            w.risk_reasons.push(format!(
                "Marked done, but {} asset(s) are still quantum-vulnerable in the latest scan",
                w.asset_count
            ));
            continue;
        }
        if w.scheduled_end > w.deadline {
            w.at_risk = true;
            w.risk_reasons.push(format!(
                "Scheduled to finish {} but '{}' must complete by {} ({} days late)",
                w.scheduled_end,
                w.deadline_category,
                w.deadline,
                (w.scheduled_end - w.deadline).num_days()
            ));
        }
        // Past the interim milestone is a compliance gap worth surfacing, but
        // only missing the completion deadline makes the wave "at risk".
        if let Some(sb) = w.start_by {
            if w.scheduled_start > sb && w.status == WaveStatus::Planned {
                w.milestone_overdue = true;
                w.risk_reasons.push(format!(
                    "Starts {} — after the {} 'support and prefer' / deprecation milestone",
                    w.scheduled_start, sb
                ));
            }
        }
        if w.items.iter().any(|i| w.scheduled_end > i.complete_by) {
            w.at_risk = true;
        }
    }

    // Category roll-up.
    let mut categories: Vec<CategorySummary> = Vec::new();
    for c in &tl.categories {
        let ci: Vec<&ProgramItem> = waves
            .iter()
            .flat_map(|w| w.items.iter())
            .filter(|i| i.category == c.id)
            .collect();
        let projected_end = waves
            .iter()
            .filter(|w| w.items.iter().any(|i| i.category == c.id))
            .map(|w| w.scheduled_end)
            .max();
        categories.push(CategorySummary {
            id: c.id.clone(),
            name: c.name.clone(),
            start_by: c.start_by,
            complete_by: c.complete_by,
            items: ci.len() as u32,
            assets: ci
                .iter()
                .map(|i| i.asset.as_str())
                .collect::<BTreeSet<_>>()
                .len() as u32,
            projected_end,
            at_risk: projected_end.is_some_and(|e| e > c.complete_by),
        });
    }

    let total_assets = items
        .iter()
        .map(|i| i.asset.as_str())
        .collect::<BTreeSet<_>>()
        .len() as u32;
    let projected_completion = waves
        .iter()
        .map(|w| w.scheduled_end)
        .max()
        .unwrap_or(program_start);
    MigrationProgram {
        generated_at: now,
        timeline: tl.clone(),
        ordering_rules: ORDERING_RULES.iter().map(|s| s.to_string()).collect(),
        effort_model: EFFORT_MODEL.to_string(),
        total_items: items.len() as u32,
        total_assets,
        total_effort_days: round2(items.iter().map(|i| i.effort_days).sum()),
        unowned_items: items.iter().filter(|i| i.owner == "unassigned").count() as u32,
        at_risk_waves: waves.iter().filter(|w| w.at_risk).count() as u32,
        waves,
        categories,
        settings,
        program_start,
        projected_completion,
    }
}

/// List-schedule waves onto `teams` teams: each wave (in topological order)
/// starts when a team is free AND all its dependencies have finished. Waves
/// marked done take no time.
fn schedule(waves: &mut [Wave], start: NaiveDate, teams: u32) {
    let mut team_free: Vec<NaiveDate> = vec![start; teams.max(1) as usize];
    let mut ends: HashMap<String, NaiveDate> = HashMap::new();
    for w in waves.iter_mut() {
        let deps_done = w
            .depends_on
            .iter()
            .filter_map(|d| ends.get(d))
            .max()
            .copied()
            .unwrap_or(start);
        if w.status == WaveStatus::Done {
            w.scheduled_start = deps_done;
            w.scheduled_end = deps_done;
            ends.insert(w.id.clone(), deps_done);
            continue;
        }
        // Earliest-free team.
        let (ti, free) = team_free
            .iter()
            .enumerate()
            .min_by_key(|(_, d)| **d)
            .map(|(i, d)| (i, *d))
            .expect("at least one team");
        let begin = free.max(deps_done);
        let end = add_weeks(begin, w.duration_weeks);
        w.scheduled_start = begin;
        w.scheduled_end = end;
        team_free[ti] = end;
        ends.insert(w.id.clone(), end);
    }
}

// ---------------------------------------------------------------------------
// Burn-down
// ---------------------------------------------------------------------------

/// A point-in-time count of remaining work (persisted per tenant after scans).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProgramSnapshot {
    pub timestamp: DateTime<Utc>,
    pub timeline: String,
    pub remaining_items: u32,
    pub remaining_assets: u32,
    pub effort_remaining_days: f64,
    /// Remaining assets per wave id.
    pub by_wave: BTreeMap<String, u32>,
    /// Remaining assets per timeline category id.
    pub by_category: BTreeMap<String, u32>,
    /// True for a point rebuilt from older scans by the backfill
    /// ([`crate::migration_backfill`]) rather than recorded after a scan.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub derived: bool,
    /// Where a derived point came from (`backfill`); absent for live snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

impl ProgramSnapshot {
    /// Same remaining work as `other` (used to skip no-op snapshots).
    pub fn same_counts(&self, other: &ProgramSnapshot) -> bool {
        self.timeline == other.timeline
            && self.remaining_items == other.remaining_items
            && self.remaining_assets == other.remaining_assets
            && self.by_wave == other.by_wave
            && self.by_category == other.by_category
    }
}

pub fn snapshot_of(p: &MigrationProgram) -> ProgramSnapshot {
    let mut by_wave = BTreeMap::new();
    for w in &p.waves {
        by_wave.insert(w.id.clone(), w.asset_count);
    }
    let mut by_category = BTreeMap::new();
    for c in &p.categories {
        by_category.insert(c.id.clone(), c.assets);
    }
    ProgramSnapshot {
        timestamp: p.generated_at,
        timeline: p.timeline.id.clone(),
        remaining_items: p.total_items,
        remaining_assets: p.total_assets,
        effort_remaining_days: p.total_effort_days,
        by_wave,
        by_category,
        derived: false,
        source: None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SeriesBurndown {
    pub id: String,
    pub name: String,
    pub remaining: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline: Option<NaiveDate>,
    /// Observed burn rate (assets/week; positive = shrinking).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub velocity_per_week: Option<f64>,
    /// Burn rate needed to reach zero by the deadline.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_per_week: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projected_completion: Option<NaiveDate>,
    /// None when there is not enough history to tell.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_track: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Burndown {
    pub points: Vec<ProgramSnapshot>,
    /// How many of `points` were rebuilt by the backfill (`derived: true`).
    pub derived_points: u32,
    pub remaining_assets: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub velocity_per_week: Option<f64>,
    /// Trend projection from observed velocity (None = not burning down yet).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub projected_completion: Option<NaiveDate>,
    /// Capacity projection from the wave schedule.
    pub scheduled_completion: NaiveDate,
    pub final_deadline: NaiveDate,
    pub method: String,
    pub waves: Vec<SeriesBurndown>,
    pub categories: Vec<SeriesBurndown>,
}

const TREND_WINDOW_DAYS: i64 = 180;

/// Least-squares slope (units per week) of `series` over time; positive
/// means the remaining count is shrinking. Needs >= 2 points spanning >= 1 day.
fn burn_rate(series: &[(DateTime<Utc>, f64)]) -> Option<f64> {
    if series.len() < 2 {
        return None;
    }
    let t0 = series[0].0;
    let xs: Vec<f64> = series
        .iter()
        .map(|(t, _)| (*t - t0).num_seconds() as f64 / (7.0 * 86_400.0))
        .collect();
    let span = xs.iter().cloned().fold(f64::MIN, f64::max) - xs[0];
    if span < 1.0 / 7.0 {
        return None;
    }
    let n = xs.len() as f64;
    let mx = xs.iter().sum::<f64>() / n;
    let my = series.iter().map(|(_, y)| y).sum::<f64>() / n;
    let mut num = 0.0;
    let mut den = 0.0;
    for (x, (_, y)) in xs.iter().zip(series) {
        num += (x - mx) * (y - my);
        den += (x - mx) * (x - mx);
    }
    if den == 0.0 {
        return None;
    }
    Some(round2(-num / den))
}

fn project(remaining: u32, velocity: Option<f64>, today: NaiveDate) -> Option<NaiveDate> {
    if remaining == 0 {
        return Some(today);
    }
    match velocity {
        Some(v) if v > 0.0 => Some(add_weeks(today, remaining as f64 / v)),
        _ => None,
    }
}

fn series_burndown(
    id: &str,
    name: &str,
    points: &[ProgramSnapshot],
    remaining: u32,
    deadline: Option<NaiveDate>,
    pick: impl Fn(&ProgramSnapshot) -> u32,
    now: DateTime<Utc>,
) -> SeriesBurndown {
    let s: Vec<(DateTime<Utc>, f64)> = points
        .iter()
        .map(|p| (p.timestamp, pick(p) as f64))
        .collect();
    let velocity = burn_rate(&s);
    let today = now.date_naive();
    let projected = project(remaining, velocity, today);
    let required = deadline.map(|d| {
        let weeks = ((d - today).num_days() as f64 / 7.0).max(1.0 / 7.0);
        round2(remaining as f64 / weeks)
    });
    let on_track = match (projected, deadline) {
        _ if remaining == 0 => Some(true),
        (Some(p), Some(d)) => Some(p <= d),
        (None, Some(_)) if velocity.is_some() => Some(false), // flat or growing
        _ => None,
    };
    SeriesBurndown {
        id: id.to_string(),
        name: name.to_string(),
        remaining,
        deadline,
        velocity_per_week: velocity,
        required_per_week: required,
        projected_completion: projected,
        on_track,
    }
}

/// Burn-down over the recorded snapshots (oldest first) for the current program.
pub fn burndown(
    snapshots: &[ProgramSnapshot],
    program: &MigrationProgram,
    now: DateTime<Utc>,
) -> Burndown {
    let mut points: Vec<ProgramSnapshot> = snapshots
        .iter()
        .filter(|s| s.timeline == program.timeline.id)
        .cloned()
        .collect();
    points.sort_by_key(|p| p.timestamp);
    // Always end on "now" so the chart reflects the current inventory (and
    // on a live point, even when the last derived point has the same counts).
    let current = snapshot_of(program);
    if points
        .last()
        .is_none_or(|l| l.derived || !l.same_counts(&current))
    {
        points.push(current);
    }
    let window_start = now - Duration::days(TREND_WINDOW_DAYS);
    let recent: Vec<ProgramSnapshot> = points
        .iter()
        .filter(|p| p.timestamp >= window_start)
        .cloned()
        .collect();

    let final_deadline = program
        .timeline
        .categories
        .iter()
        .map(|c| c.complete_by)
        .max()
        .expect("timeline has categories");
    let total = series_burndown(
        "total",
        "All assets",
        &recent,
        program.total_assets,
        Some(final_deadline),
        |p| p.remaining_assets,
        now,
    );
    let waves = program
        .waves
        .iter()
        .map(|w| {
            series_burndown(
                &w.id,
                &w.name,
                &recent,
                w.asset_count,
                Some(w.deadline),
                |p| p.by_wave.get(&w.id).copied().unwrap_or(0),
                now,
            )
        })
        .collect();
    let categories = program
        .categories
        .iter()
        .map(|c| {
            series_burndown(
                &c.id,
                &c.name,
                &recent,
                c.assets,
                Some(c.complete_by),
                |p| p.by_category.get(&c.id).copied().unwrap_or(0),
                now,
            )
        })
        .collect();
    Burndown {
        derived_points: points.iter().filter(|p| p.derived).count() as u32,
        remaining_assets: program.total_assets,
        velocity_per_week: total.velocity_per_week,
        projected_completion: total.projected_completion,
        scheduled_completion: program.projected_completion,
        final_deadline,
        method: format!(
            "Velocity is the least-squares slope of remaining assets over the last {TREND_WINDOW_DAYS} days of snapshots (one is recorded after each scan; points marked derived were rebuilt from older scans by the backfill); projected completion = remaining / velocity. The scheduled completion comes from the wave schedule and team capacity instead."
        ),
        points,
        waves,
        categories,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_scanner::{Confidence, FindingCategory, FindingSeverity, FindingStatus, PqcStatus};

    fn finding(
        id: &str,
        at: CryptoAssetType,
        algo: &str,
        loc: &str,
        title: &str,
        pqc: PqcStatus,
        probe: &str,
    ) -> FindingRecord {
        FindingRecord {
            id: id.into(),
            scan_id: "s".into(),
            category: FindingCategory::MissingPqc,
            severity: FindingSeverity::Medium,
            title: title.into(),
            description: String::new(),
            asset_type: at,
            algorithm: Some(algo.into()),
            pqc_status: pqc,
            location: loc.into(),
            remediation: None,
            created_at: Utc::now(),
            confidence: Confidence::High,
            evidence: vec![format!("Probe: {probe} scanner")],
            status: FindingStatus::Open,
            note: None,
        }
    }

    fn fixture() -> Vec<FindingRecord> {
        use CryptoAssetType::*;
        use PqcStatus::*;
        vec![
            finding(
                "leaf",
                Certificate,
                "RSA-2048",
                "shop.example.com:443",
                "Leaf certificate uses RSA",
                ClassicalSecure,
                "tls",
            ),
            finding(
                "root",
                Certificate,
                "RSA-4096",
                "pki/root-ca.pem",
                "Root CA certificate uses RSA",
                ClassicalSecure,
                "certificate",
            ),
            finding(
                "srv",
                TlsConnection,
                "ECDHE-X25519",
                "shop.example.com:443",
                "TLS key exchange is classical",
                ClassicalSecure,
                "tls",
            ),
            finding(
                "lib",
                CryptoLibrary,
                "openssl 1.1.1",
                "services/api/package.json",
                "Quantum-vulnerable crypto library",
                ClassicalSecure,
                "dependency",
            ),
            finding(
                "kms",
                EncryptionKey,
                "RSA-2048",
                "arn:aws:kms:us-east-1:1:key/abc",
                "KMS key uses RSA",
                ClassicalSecure,
                "aws",
            ),
            finding(
                "rc4",
                TlsConnection,
                "RC4-SHA",
                "legacy.example.com:443",
                "Weak cipher",
                ClassicalWeak,
                "tls",
            ),
            finding(
                "vpn",
                TlsConnection,
                "ECDHE-P256",
                "vpn.example.com:443",
                "VPN gateway key exchange is classical",
                ClassicalSecure,
                "tls",
            ),
            finding(
                "ok",
                TlsConnection,
                "X25519MLKEM768",
                "pq.example.com:443",
                "Hybrid",
                Hybrid,
                "tls",
            ),
        ]
    }

    fn hints(f: &FindingRecord) -> AssetHints {
        let mut h = AssetHints::default();
        if f.location.starts_with("shop.") {
            h.context.application = Some("checkout".into());
            h.context.criticality = Criticality::Critical;
            h.context.owner = Some("payments-team".into());
            h.hndl_exposure = 0.9;
        }
        h
    }

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn timelines_load_with_sources() {
        let c = timeline("cnsa2").unwrap();
        assert_eq!(c.categories.len(), 6);
        let sig = c.category("software_firmware_signing").unwrap();
        assert_eq!(
            sig.complete_by,
            NaiveDate::from_ymd_opt(2030, 12, 31).unwrap()
        );
        assert_eq!(sig.start_by, NaiveDate::from_ymd_opt(2025, 12, 31));
        assert_eq!(
            c.category("traditional_networking")
                .unwrap()
                .complete_by
                .to_string(),
            "2030-12-31"
        );
        assert_eq!(
            c.category("operating_systems")
                .unwrap()
                .start_by
                .unwrap()
                .to_string(),
            "2027-12-31"
        );
        assert!(c.category("custom_legacy").unwrap().start_by.is_none());
        assert!(c.sources.iter().all(|s| s.url.starts_with("https://")));
        let n = timeline("nist-ir-8547").unwrap();
        for id in ["digital_signatures", "key_establishment"] {
            let cat = n.category(id).unwrap();
            assert_eq!(cat.start_by.unwrap().to_string(), "2030-12-31");
            assert_eq!(cat.complete_by.to_string(), "2035-12-31");
        }
        let m = timeline("omb-m-26-15").unwrap();
        assert_eq!(
            m.category("prioritized_key_establishment")
                .unwrap()
                .complete_by
                .to_string(),
            "2030-12-31"
        );
        assert_eq!(
            m.category("prioritized_signatures")
                .unwrap()
                .complete_by
                .to_string(),
            "2031-12-31"
        );
        assert_eq!(
            m.category("remaining_systems")
                .unwrap()
                .complete_by
                .to_string(),
            "2035-12-31"
        );
    }

    #[test]
    fn roles_follow_asset_semantics() {
        let f = fixture();
        let r = |id: &str| {
            let x = f.iter().find(|x| x.id == id).unwrap();
            role_of(x, &AssetHints::default())
        };
        assert_eq!(r("leaf"), R::LeafCertificate);
        assert_eq!(r("root"), R::PkiAuthority);
        assert_eq!(r("srv"), R::Server);
        assert_eq!(r("lib"), R::SharedPlatform);
        assert_eq!(r("kms"), R::KeyManagement);
        assert_eq!(r("vpn"), R::NetworkEquipment);
        // Tag override wins.
        let h = AssetHints {
            tags: vec!["role:signing".into()],
            ..Default::default()
        };
        assert_eq!(role_of(&f[0], &h), R::SigningPipeline);
    }

    #[test]
    fn waves_respect_dependency_order() {
        let p = build_program(&fixture(), hints, &ProgramSettings::default(), now());
        let ids: Vec<&str> = p.waves.iter().map(|w| w.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                "w0-hygiene",
                "w1-foundations",
                "w2-platform",
                "w4-servers",
                "w5-leaf-certs"
            ]
        );
        let pos = |id: &str| ids.iter().position(|x| *x == id).unwrap();
        // PKI before leaves, clients before servers.
        assert!(pos("w1-foundations") < pos("w5-leaf-certs"));
        assert!(pos("w2-platform") < pos("w4-servers"));
        let leaf = &p.waves[pos("w5-leaf-certs")];
        assert_eq!(leaf.depends_on, vec!["w1-foundations", "w2-platform"]);
        let w1 = &p.waves[pos("w1-foundations")];
        assert!(leaf.scheduled_start >= w1.scheduled_end);
        let servers = &p.waves[pos("w4-servers")];
        assert!(servers.scheduled_start >= p.waves[pos("w2-platform")].scheduled_end);
        // The hybrid item is not in the program; RC4 is hygiene.
        assert_eq!(p.total_items, 7);
        assert!(p.waves[0].items.iter().any(|i| i.finding_id == "rc4"));
        // Owners and applications flow from the asset context.
        assert!(servers.owners.iter().any(|o| o.owner == "payments-team"));
        assert!(servers.applications.contains(&"checkout".to_string()));
        assert!(!servers.entry_criteria.is_empty() && !servers.exit_criteria.is_empty());
        // Dec 2026 is past CNSA 2.0 "support and prefer" (2025) for web/cloud,
        // but a 2033 completion is still reachable: overdue milestone, not at risk.
        assert!(servers.milestone_overdue && !servers.at_risk);
    }

    #[test]
    fn hndl_and_criticality_rank_within_wave() {
        let p = build_program(&fixture(), hints, &ProgramSettings::default(), now());
        let servers = p.waves.iter().find(|w| w.id == "w4-servers").unwrap();
        // checkout (critical, HNDL 0.9) outranks the VPN.
        assert_eq!(servers.items[0].finding_id, "srv");
        assert!(servers.items[0].priority_score > servers.items[1].priority_score);
    }

    #[test]
    fn effort_heuristic_is_explainable() {
        assert_eq!(
            effort_days(
                MigrationStrategy::ReplaceSignature,
                R::PkiAuthority,
                Criticality::Unknown
            ),
            15.0
        );
        assert_eq!(
            effort_days(
                MigrationStrategy::HybridKeyExchange,
                R::Server,
                Criticality::Critical
            ),
            3.0
        );
    }

    #[test]
    fn cnsa_categories_and_nist_strength() {
        let f = fixture();
        let tl = timeline("cnsa2").unwrap();
        let c = |id: &str| {
            let x = f.iter().find(|x| x.id == id).unwrap();
            let h = AssetHints::default();
            category_of(tl, x, role_of(x, &h), &h)
        };
        assert_eq!(c("vpn"), "traditional_networking");
        assert_eq!(c("srv"), "web_cloud");
        assert_eq!(c("root"), "niche_equipment");
        assert_eq!(c("lib"), "custom_legacy");
        let nist = timeline("nist-ir-8547").unwrap();
        let h = AssetHints::default();
        assert_eq!(
            category_of(nist, &f[0], R::LeafCertificate, &h),
            "digital_signatures"
        );
        assert_eq!(category_of(nist, &f[2], R::Server, &h), "key_establishment");
        // M-26-15: prioritized (HVA / high impact / critical) vs the rest.
        let omb = timeline("omb-m-26-15").unwrap();
        assert_eq!(category_of(omb, &f[2], R::Server, &h), "remaining_systems");
        let hva = AssetHints {
            federal_priority: true,
            ..Default::default()
        };
        assert_eq!(
            category_of(omb, &f[2], R::Server, &hva),
            "prioritized_key_establishment"
        );
        assert_eq!(
            category_of(omb, &f[0], R::LeafCertificate, &hva),
            "prioritized_signatures"
        );
        assert_eq!(key_bits(&f[0]), Some(2048));
        assert_eq!(key_bits(&f[6]), Some(256));
    }

    #[test]
    fn flags_waves_that_cannot_finish_in_time() {
        // A tiny team starting late cannot finish signing-category work by 2030.
        let mut many = Vec::new();
        for i in 0..40 {
            many.push(finding(
                &format!("cs{i}"),
                CryptoAssetType::SigningKey,
                "RSA-3072",
                &format!("release/codesign-{i}.key"),
                "Code signing key uses RSA",
                PqcStatus::ClassicalSecure,
                "certificate",
            ));
        }
        let settings = ProgramSettings {
            team_capacity_days_per_week: 0.5,
            start_date: NaiveDate::from_ymd_opt(2029, 1, 1),
            ..Default::default()
        };
        let p = build_program(&many, |_| AssetHints::default(), &settings, now());
        let w = p.waves.iter().find(|w| w.id == "w3-signing").unwrap();
        assert_eq!(w.deadline.to_string(), "2030-12-31");
        assert!(w.at_risk, "{:?}", w.risk_reasons);
        assert!(p.at_risk_waves >= 1);
        assert!(p
            .categories
            .iter()
            .any(|c| c.id == "software_firmware_signing" && c.at_risk));
    }

    #[test]
    fn parallel_teams_shorten_schedule() {
        let one = build_program(&fixture(), hints, &ProgramSettings::default(), now());
        let three = build_program(
            &fixture(),
            hints,
            &ProgramSettings {
                parallel_teams: 3,
                ..Default::default()
            },
            now(),
        );
        assert!(three.projected_completion <= one.projected_completion);
    }

    #[test]
    fn burndown_projects_from_velocity() {
        let p = build_program(&fixture(), hints, &ProgramSettings::default(), now());
        let base = snapshot_of(&p);
        let mut pts = Vec::new();
        // 4 weeks ago 13 assets, then 11, 9, 7 -> 2/week.
        for (weeks_ago, n) in [(4, 13u32), (3, 11), (2, 9)] {
            let mut s = base.clone();
            s.timestamp = now() - Duration::weeks(weeks_ago);
            s.remaining_assets = n;
            pts.push(s);
        }
        let b = burndown(&pts, &p, now());
        let v = b.velocity_per_week.unwrap();
        assert!(v > 1.0, "velocity {v}");
        assert!(b.projected_completion.unwrap() > now().date_naive());
        assert_eq!(b.points.last().unwrap().remaining_assets, p.total_assets);
        // No history -> no trend, but still a schedule.
        let b0 = burndown(&[], &p, now());
        assert!(b0.velocity_per_week.is_none());
        assert_eq!(b0.points.len(), 1);
    }

    #[test]
    fn system_keys_group_by_host_or_path() {
        let f = fixture();
        let key = |id: &str| {
            let x = f.iter().find(|x| x.id == id).unwrap();
            system_context_for(&[], x).system_key
        };
        assert_eq!(key("srv"), "shop.example.com");
        assert_eq!(key("lib"), "services/api/package.json");
        assert_eq!(key("kms"), "arn:aws:kms:us-east-1:1:key/abc");
        assert!(is_file_location("./app/Cargo.toml"));
        assert!(is_file_location("C:\\certs\\root.pem"));
        assert!(!is_file_location("https://h.example/x"));
        assert!(!is_file_location("h.example:443"));
    }

    #[test]
    fn settings_normalize() {
        let s = ProgramSettings {
            timeline: "bogus".into(),
            team_capacity_days_per_week: 0.0,
            parallel_teams: 0,
            ..Default::default()
        }
        .normalized();
        assert_eq!(s.timeline, "cnsa2");
        assert_eq!(s.team_capacity_days_per_week, 10.0);
        assert_eq!(s.parallel_teams, 1);
    }
}
