//! Cryptographic module assurance lookup — "is this crypto validated?"
//!
//! The PQC migration profile asks, per interface, what *assurance* the
//! cryptography carries: is the module behind it FIPS 140-3 / 140-2
//! validated (and is that certificate still active), which CAVP algorithm
//! certificates back it, is a device Common Criteria / EUCC certified. This
//! crate answers that for the crypto libraries and HSMs the scanners and the
//! hardware engine identify.
//!
//! * **Data** — a versioned, offline snapshot ([`Snapshot::embedded`],
//!   `data/assurance-snapshot.json`) built by `tools/assurance/build_snapshot.py`
//!   from the authoritative public sources: NIST CMVP certificate pages (with
//!   the CAVP certificates they cite), the Common Criteria portal's
//!   certified-products CSV and the ENISA EUCC register. Every certificate
//!   records its source URL and retrieval date; the snapshot lists each
//!   source's terms. It is curated, not exhaustive.
//! * **Refresh** — [`nist::parse_certificate_page`] + [`Snapshot::apply_live`]
//!   update a certificate's status / sunset date from the live CMVP page, and
//!   [`Snapshot::from_json`] loads a newer snapshot file. Fetching is the
//!   caller's job (and is disabled in air-gapped deployments).
//! * **Matching** — [`Snapshot::assess`] maps a scanner finding (library
//!   name or component id, version, vendor, platform, FIPS markers) to
//!   certificates with a confidence. Only a **high**-confidence match — known
//!   module family, exact validated version, the FIPS build/provider
//!   confirmed where the family needs one, platform confirmed where the
//!   module is platform-specific — is reported as validated. Anything weaker
//!   is a *candidate* with the reasons it was not claimed.

pub mod nist;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

/// The snapshot compiled into the binary.
pub const SNAPSHOT_JSON: &str = include_str!("../data/assurance-snapshot.json");

/// Snapshot schema this crate reads.
pub const SCHEMA: u32 = 1;

// ---------------------------------------------------------------------------
// Snapshot model
// ---------------------------------------------------------------------------

/// A public data source the snapshot was built from.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub url: String,
    pub terms: String,
    pub terms_url: String,
    pub retrieved: String,
}

/// A name that relates to a family only through vendor documentation (e.g.
/// a cloud service built on a validated HSM). Matches through it are capped
/// at medium confidence.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Related {
    pub name: String,
    pub note: String,
}

/// A module family: what a scanner might call it, and what it takes for a
/// deployment to actually be running the validated module.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Family {
    pub id: String,
    pub display: String,
    /// Scanner component ids (`openssl`, `boringssl`, `bouncycastle`, …).
    pub components: Vec<String>,
    /// Names of the family (any build).
    pub aliases: Vec<String>,
    /// Names that themselves denote the FIPS build / provider.
    pub fips_aliases: Vec<String>,
    pub related: Vec<Related>,
    /// Non-empty: the module is specific to these platforms (OS builds).
    pub platforms: Vec<String>,
    /// The validated module is a distinct build/provider/mode; a plain
    /// version match is not enough to claim validation.
    pub requires_marker: bool,
    /// Signals that the FIPS build/provider/mode is in use.
    pub markers: Vec<String>,
    /// `exact`: versions are dates / hashes, no release-line matching.
    pub version_scheme: Option<String>,
    /// Leading numeric components that define a release line (default 2).
    pub branch_depth: Option<usize>,
    pub note: Option<String>,
}

/// One CAVP algorithm certificate cited by a CMVP certificate.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CavpRef {
    pub id: String,
    pub url: String,
}

/// A CC maintenance (assurance continuity) entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Maintenance {
    pub date: Option<String>,
    pub title: String,
}

/// One certificate.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Module {
    pub id: String,
    /// `fips140` | `cc` | `eucc`
    pub program: String,
    pub certificate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub portal_id: Option<String>,
    pub family: String,
    pub standard: Option<String>,
    /// `active` | `historical` | `revoked` | `unknown`
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sunset_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub historical_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_update_date: Option<String>,
    pub vendor: Option<String>,
    pub module_name: Option<String>,
    /// Version text as published (certificate page, Security Policy, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub versions_stated: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub versions_source: Option<String>,
    /// Normalized versions the matcher compares against.
    pub versions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embodiment: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub caveat: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lab: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cavp: Vec<CavpRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protection_profiles: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub maintenance: Vec<Maintenance>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub certification_report_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_target_url: Option<String>,
    pub source_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_policy_url: Option<String>,
    pub retrieved: String,
    /// Set by an online refresh: when the live page was last read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_checked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_source: Option<String>,
}

/// The whole dataset.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Snapshot {
    pub schema: u32,
    /// `YYYY.MM.DD[.n]` — compared to pick the newer of two snapshots.
    pub version: String,
    pub generated: String,
    pub generator: String,
    pub notes: Vec<String>,
    pub sources: Vec<Source>,
    pub families: Vec<Family>,
    pub modules: Vec<Module>,
}

impl Snapshot {
    /// The snapshot compiled into this build.
    pub fn embedded() -> Self {
        Self::from_json(SNAPSHOT_JSON).expect("embedded assurance snapshot is valid")
    }

    /// Parse and validate a snapshot (schema, family references, ids).
    pub fn from_json(text: &str) -> Result<Self, String> {
        let s: Snapshot =
            serde_json::from_str(text).map_err(|e| format!("invalid snapshot JSON: {e}"))?;
        if s.schema != SCHEMA {
            return Err(format!(
                "unsupported snapshot schema {} (this build reads {SCHEMA})",
                s.schema
            ));
        }
        if s.version.is_empty() || s.modules.is_empty() || s.families.is_empty() {
            return Err("snapshot has no version, families or modules".into());
        }
        let mut ids = std::collections::HashSet::new();
        for m in &s.modules {
            if !s.families.iter().any(|f| f.id == m.family) {
                return Err(format!("module {} names unknown family {}", m.id, m.family));
            }
            if !ids.insert(m.id.as_str()) {
                return Err(format!("duplicate module id {}", m.id));
            }
            if !matches!(m.program.as_str(), "fips140" | "cc" | "eucc") {
                return Err(format!("module {} has unknown program {}", m.id, m.program));
            }
        }
        Ok(s)
    }

    /// Is `self` a newer build than `other`? (Versions are dotted dates.)
    pub fn is_newer_than(&self, other: &Snapshot) -> bool {
        let key = |v: &str| -> Vec<u64> { v.split('.').filter_map(|p| p.parse().ok()).collect() };
        key(&self.version) > key(&other.version)
    }

    pub fn family(&self, id: &str) -> Option<&Family> {
        self.families.iter().find(|f| f.id == id)
    }

    /// CMVP certificate numbers in the snapshot (what an online refresh reads).
    pub fn fips_certificates(&self) -> Vec<String> {
        self.modules
            .iter()
            .filter(|m| m.program == "fips140")
            .filter_map(|m| m.certificate.clone())
            .collect()
    }

    /// Apply a live CMVP page reading to certificate `cert`. Returns whether
    /// anything changed. A page for a different module name is ignored.
    pub fn apply_live(&mut self, cert: &str, live: &nist::LiveStatus, checked: &str) -> bool {
        let Some(m) = self
            .modules
            .iter_mut()
            .find(|m| m.program == "fips140" && m.certificate.as_deref() == Some(cert))
        else {
            return false;
        };
        if let (Some(a), Some(b)) = (&live.module_name, &m.module_name) {
            if norm(a) != norm(b) {
                return false;
            }
        }
        let before = (
            m.status.clone(),
            m.sunset_date.clone(),
            m.historical_reason.clone(),
        );
        m.status = live.status.clone();
        m.sunset_date = live.sunset_date.clone();
        m.historical_reason = live.historical_reason.clone();
        m.status_checked = Some(checked.to_string());
        m.status_source = Some("nist-cmvp-live".into());
        before
            != (
                m.status.clone(),
                m.sunset_date.clone(),
                m.historical_reason.clone(),
            )
    }

    /// Summary for API / CLI output.
    pub fn info(&self) -> SnapshotInfo {
        SnapshotInfo {
            version: self.version.clone(),
            generated: self.generated.clone(),
            modules: self.modules.len(),
            families: self.families.len(),
            sources: self.sources.clone(),
            notes: self.notes.clone(),
        }
    }
}

/// Snapshot identity and provenance, attached to every assessment.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotInfo {
    pub version: String,
    pub generated: String,
    pub modules: usize,
    pub families: usize,
    pub sources: Vec<Source>,
    pub notes: Vec<String>,
}

// ---------------------------------------------------------------------------
// Configuration / loading
// ---------------------------------------------------------------------------

/// Gateway `assurance:` section.
///
/// ```yaml
/// assurance:
///   snapshot_path: /etc/quantawatch/assurance-snapshot.json  # newer snapshot (works air-gapped)
///   refresh_url: https://raw.githubusercontent.com/dyber-pqc/QuantaWatch/main/crates/qw-assurance/data/assurance-snapshot.json
///   request_delay_ms: 1000   # spacing between NIST page requests on refresh
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AssuranceConfig {
    /// A snapshot file to use instead of the embedded one when it is newer.
    pub snapshot_path: Option<String>,
    /// Where `POST /api/assurance/refresh {"mode":"snapshot"}` downloads a
    /// newer snapshot from. Unset: that mode is unavailable.
    pub refresh_url: Option<String>,
    /// Delay between NIST certificate-page requests during a live refresh.
    pub request_delay_ms: u64,
}

impl Default for AssuranceConfig {
    fn default() -> Self {
        Self {
            snapshot_path: None,
            refresh_url: None,
            request_delay_ms: 1000,
        }
    }
}

/// The embedded snapshot, or `snapshot_path` when it is valid and at least
/// as new. The second value explains why a configured file was not used.
pub fn load(cfg: &AssuranceConfig) -> (Snapshot, Option<String>) {
    let embedded = Snapshot::embedded();
    let Some(path) = cfg
        .snapshot_path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    else {
        return (embedded, None);
    };
    match std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|t| Snapshot::from_json(&t))
    {
        Ok(s) if !embedded.is_newer_than(&s) => (s, None),
        Ok(s) => {
            let msg = format!(
                "{path}: snapshot {} is older than the embedded {}; using the embedded one",
                s.version, embedded.version
            );
            (embedded, Some(msg))
        }
        Err(e) => (
            embedded,
            Some(format!("{path}: {e}; using the embedded snapshot")),
        ),
    }
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

/// What a scanner (or a person) knows about a crypto module in use.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Query {
    /// Library / module / device name, or a scanner component id.
    pub library: String,
    pub version: Option<String>,
    pub vendor: Option<String>,
    /// OS / distribution (e.g. `rhel9`, `ubuntu 22.04`).
    pub platform: Option<String>,
    /// FIPS build / provider / mode signals (e.g. `fips`, `bc-fips`,
    /// `GOFIPS140=v1.0.0`, `fips provider loaded`).
    pub markers: Vec<String>,
}

impl Query {
    pub fn new(library: &str, version: Option<&str>) -> Self {
        Self {
            library: library.to_string(),
            version: version.map(str::to_string),
            ..Default::default()
        }
    }
}

/// Match confidence. Only `High` ever claims validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    fn cap(self, max: Confidence) -> Confidence {
        self.min(max)
    }
    fn down(self) -> Confidence {
        match self {
            Self::High => Self::Medium,
            _ => Self::Low,
        }
    }
}

/// How the queried version relates to a certificate's versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VersionMatch {
    /// No version supplied.
    NotGiven,
    /// The certificate's data states no version.
    NotListed,
    Different,
    /// Same release line (e.g. 3.1.5 vs validated 3.1.2).
    Branch,
    /// Same numeric release, different build / packaging (3.0.7-27.el9 vs
    /// 3.0.7-cda111…), or a more specific build of a listed one.
    SameRelease,
    Exact,
}

/// How the family was recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchedBy {
    /// Through vendor documentation only (capped at medium).
    Related,
    Alias,
    /// A name that denotes the FIPS build itself.
    FipsAlias,
}

/// A family the query was recognised as.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyHit {
    pub id: String,
    pub display: String,
    pub matched_by: MatchedBy,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One certificate considered for the query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModuleMatch {
    pub confidence: Confidence,
    pub version_match: VersionMatch,
    /// True only for a high-confidence match to an active or historical
    /// certificate.
    pub claims_validation: bool,
    /// Why this match does not claim validation (empty when it does).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_claimed_because: Vec<String>,
    /// What supports the match.
    pub reasons: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    pub module: Module,
}

/// Outcome for one assurance program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// High-confidence match to an active certificate.
    Validated,
    /// High-confidence match, but the certificate is historical (sunset /
    /// moved to the historical list — not for new acquisitions).
    ValidatedHistorical,
    /// High-confidence match to a revoked certificate.
    Revoked,
    /// Plausible but unconfirmed (version line, missing FIPS marker,
    /// platform, related product) — not claimed.
    Candidate,
    /// Known family, no validated version in the snapshot matches.
    NoMatchingVersion,
    /// Known family; supply a version to decide.
    VersionRequired,
    /// Not in this (curated) snapshot — *not* evidence it is unvalidated.
    NotInSnapshot,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramResult {
    pub verdict: Verdict,
    pub summary: String,
    pub matches: Vec<ModuleMatch>,
}

/// The answer to "what assurance does this module carry?".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Assessment {
    pub query: Query,
    pub families: Vec<FamilyHit>,
    /// FIPS 140-2 / 140-3 (CMVP), with CAVP references on each module.
    pub fips140: ProgramResult,
    /// Common Criteria and EUCC.
    pub common_criteria: ProgramResult,
    pub snapshot_version: String,
}

/// Lowercase; any run of non-alphanumerics becomes one space.
pub fn norm(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut sp = true;
    for c in s.chars() {
        if c.is_alphanumeric() {
            out.extend(c.to_lowercase());
            sp = false;
        } else if !sp {
            out.push(' ');
            sp = true;
        }
    }
    out.trim_end().to_string()
}

fn has_phrase(hay: &str, needle: &str) -> bool {
    !needle.is_empty() && format!(" {hay} ").contains(&format!(" {needle} "))
}

/// Does `lib` name the alias? Short single-word aliases (`go`, `cng`) must
/// be the whole name; longer ones may appear inside it ("Thales Luna K7
/// Cryptographic Module" names `luna k7`).
fn names(lib: &str, alias: &str) -> bool {
    let a = norm(alias);
    if a.is_empty() {
        return false;
    }
    if lib == a {
        return true;
    }
    let substantial = a.contains(' ') || a.len() >= 6;
    substantial && has_phrase(lib, &a)
}

/// Lowercase, trim, drop a leading `v` before a digit.
pub fn norm_version(v: &str) -> String {
    let v = v.trim().to_lowercase();
    match v.strip_prefix('v') {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => rest.to_string(),
        _ => v,
    }
}

fn numeric(v: &str) -> Vec<u64> {
    let head: String = v
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    head.split('.')
        .map_while(|p| if p.is_empty() { None } else { p.parse().ok() })
        .collect()
}

/// Compare a queried version with one listed version.
pub fn compare_versions(query: &str, listed: &str, family: &Family) -> VersionMatch {
    let q = norm_version(query);
    let l = norm_version(listed);
    if q == l {
        return VersionMatch::Exact;
    }
    if family.version_scheme.as_deref() == Some("exact") {
        return VersionMatch::Different;
    }
    let (qn, ln) = (numeric(&q), numeric(&l));
    if qn.is_empty() || ln.is_empty() {
        return VersionMatch::Different;
    }
    if qn == ln || (ln.len() >= 3 && qn.len() > ln.len() && qn.starts_with(&ln)) {
        return VersionMatch::SameRelease;
    }
    let depth = family.branch_depth.unwrap_or(2);
    if depth > 0 && ln.len() > depth && qn.len() > depth && qn[..depth] == ln[..depth] {
        return VersionMatch::Branch;
    }
    VersionMatch::Different
}

const VENDOR_STOP: &[&str] = &[
    "inc",
    "llc",
    "ltd",
    "corp",
    "corporation",
    "the",
    "gmbh",
    "sa",
    "co",
    "company",
    "plc",
    "ag",
    "s",
    "a",
    "r",
    "of",
    "and",
];

fn vendor_matches(q: &str, m: &str) -> bool {
    let toks = |s: &str| -> Vec<String> {
        norm(s)
            .split(' ')
            .filter(|t| !t.is_empty() && !VENDOR_STOP.contains(t))
            .map(String::from)
            .collect()
    };
    let (a, b) = (toks(q), toks(m));
    a.iter().any(|t| b.contains(t))
}

fn status_rank(s: &str) -> u8 {
    match s {
        "active" => 3,
        "historical" => 2,
        "unknown" => 1,
        _ => 0,
    }
}

fn cert_label(m: &Module) -> String {
    let id = m
        .certificate
        .clone()
        .or_else(|| m.portal_id.clone())
        .unwrap_or_else(|| m.id.clone());
    match m.program.as_str() {
        "fips140" => format!("CMVP #{id}"),
        "cc" => format!("CC {id}"),
        _ => format!("EUCC {id}"),
    }
}

impl Snapshot {
    /// Families a query names (with platform filtering).
    fn family_hits(&self, q: &Query) -> Vec<(&Family, MatchedBy, bool)> {
        let lib = norm(&q.library);
        let plat = q.platform.as_deref().map(norm);
        let mut out = Vec::new();
        for f in &self.families {
            let by = if f.fips_aliases.iter().any(|a| names(&lib, a)) {
                Some(MatchedBy::FipsAlias)
            } else if f.components.iter().any(|c| norm(c) == lib)
                || f.aliases.iter().any(|a| names(&lib, a))
                || names(&lib, &f.display)
            {
                Some(MatchedBy::Alias)
            } else if f.related.iter().any(|r| names(&lib, &r.name)) {
                Some(MatchedBy::Related)
            } else {
                None
            };
            let Some(by) = by else { continue };
            let mut platform_unconfirmed = false;
            if !f.platforms.is_empty() {
                let hay = format!("{} {lib}", plat.clone().unwrap_or_default());
                let hit = f.platforms.iter().any(|p| has_phrase(hay.trim(), &norm(p)));
                if !hit {
                    if plat.is_some() {
                        continue; // a different platform was named
                    }
                    platform_unconfirmed = true;
                }
            }
            out.push((f, by, platform_unconfirmed));
        }
        out
    }

    /// Assess a query against the snapshot as of `today`.
    pub fn assess(&self, q: &Query, today: NaiveDate) -> Assessment {
        let hits = self.family_hits(q);
        let lib = norm(&q.library);
        let marker_hay = {
            let mut parts: Vec<String> = q.markers.iter().map(|m| norm(m)).collect();
            parts.push(lib.clone());
            if let Some(v) = &q.version {
                parts.push(norm(v));
            }
            format!(" {} ", parts.join(" "))
        };
        let today_s = today.format("%Y-%m-%d").to_string();

        let mut all: Vec<ModuleMatch> = Vec::new();
        for (f, by, platform_unconfirmed) in &hits {
            let marker_ok = *by == MatchedBy::FipsAlias
                || f.markers
                    .iter()
                    .map(|m| norm(m))
                    .any(|m| !m.is_empty() && marker_hay.contains(&m));
            for m in self.modules.iter().filter(|m| m.family == f.id) {
                let mut reasons = Vec::new();
                let mut warnings = Vec::new();
                let vm = match &q.version {
                    None => VersionMatch::NotGiven,
                    Some(_) if m.versions.is_empty() => VersionMatch::NotListed,
                    Some(v) => m
                        .versions
                        .iter()
                        .map(|l| compare_versions(v, l, f))
                        .max()
                        .unwrap_or(VersionMatch::Different),
                };
                let listed = m.versions.join(", ");
                // Everything that keeps this match from claiming validation.
                let mut limits: Vec<String> = Vec::new();
                let mut c = match vm {
                    VersionMatch::Exact => {
                        reasons.push(format!("version {} is validated", listed_one(q, m)));
                        Confidence::High
                    }
                    other => {
                        let (why, conf) = match other {
                            VersionMatch::SameRelease => (
                                format!("same release as validated {listed}, but a different build/packaging"),
                                Confidence::Medium,
                            ),
                            VersionMatch::Branch => (
                                format!("same release line as validated {listed}, not the validated version"),
                                Confidence::Medium,
                            ),
                            VersionMatch::NotListed => (
                                "the source data states no version for this certificate; check the certification report".to_string(),
                                Confidence::Medium,
                            ),
                            VersionMatch::NotGiven => (
                                format!("no version given; validated versions are {listed}"),
                                Confidence::Low,
                            ),
                            _ => (format!("validated versions are {listed}"), Confidence::Low),
                        };
                        limits.push(why);
                        conf
                    }
                };
                match by {
                    MatchedBy::FipsAlias => reasons.push("name denotes the FIPS module".into()),
                    MatchedBy::Alias => {
                        reasons.push(format!("library recognised as {}", f.display))
                    }
                    MatchedBy::Related => {
                        let note = f
                            .related
                            .iter()
                            .find(|r| names(&lib, &r.name))
                            .map(|r| r.note.clone())
                            .unwrap_or_default();
                        limits.push(format!("related product only: {note}"));
                        c = c.cap(Confidence::Medium);
                    }
                }
                if f.requires_marker && !marker_ok {
                    limits.push(
                        "the FIPS build/provider/mode is not confirmed (no FIPS marker); a plain build of this library is not the validated module"
                            .into(),
                    );
                    c = c.cap(Confidence::Medium);
                } else if f.requires_marker {
                    reasons.push("FIPS build/provider/mode marker present".into());
                }
                if *platform_unconfirmed {
                    limits.push(format!(
                        "module is specific to {}; platform not confirmed",
                        f.platforms.first().cloned().unwrap_or_default()
                    ));
                    c = c.cap(Confidence::Medium);
                }
                if let (Some(qv), Some(mv)) = (&q.vendor, &m.vendor) {
                    if vendor_matches(qv, mv) {
                        reasons.push(format!("vendor matches ({mv})"));
                    } else {
                        limits.push(format!("vendor '{qv}' does not match '{mv}'"));
                        c = c.down();
                    }
                }
                if m.status == "revoked" {
                    limits.push("certificate is revoked".into());
                }
                match m.status.as_str() {
                    "historical" => warnings.push(format!(
                        "certificate is historical{}; not for new acquisitions",
                        m.historical_reason
                            .as_deref()
                            .map(|r| format!(" ({r})"))
                            .unwrap_or_default()
                    )),
                    "revoked" => warnings.push("certificate is revoked".into()),
                    "active" => {
                        if let Some(s) = m.sunset_date.as_deref().filter(|s| *s < today_s.as_str())
                        {
                            warnings.push(format!(
                                "sunset date {s} has passed; the snapshot status may be stale — refresh"
                            ));
                        }
                    }
                    _ => {}
                }
                let claims =
                    c == Confidence::High && matches!(m.status.as_str(), "active" | "historical");
                if !claims && limits.is_empty() {
                    limits.push(format!("certificate status is {}", m.status));
                }
                all.push(ModuleMatch {
                    confidence: c,
                    version_match: vm,
                    claims_validation: claims,
                    not_claimed_because: if claims { Vec::new() } else { limits },
                    reasons,
                    warnings,
                    module: m.clone(),
                });
            }
        }

        let families = hits
            .iter()
            .map(|(f, by, _)| FamilyHit {
                id: f.id.clone(),
                display: f.display.clone(),
                matched_by: *by,
                note: f.note.clone(),
            })
            .collect::<Vec<_>>();
        let known = !hits.is_empty();
        let (fips, cc): (Vec<ModuleMatch>, Vec<ModuleMatch>) =
            all.into_iter().partition(|m| m.module.program == "fips140");
        Assessment {
            fips140: program_result(fips, known, q, "FIPS 140"),
            common_criteria: program_result(cc, known, q, "Common Criteria / EUCC"),
            query: q.clone(),
            families,
            snapshot_version: self.version.clone(),
        }
    }
}

fn listed_one(q: &Query, m: &Module) -> String {
    let qv = q.version.as_deref().map(norm_version).unwrap_or_default();
    m.versions
        .iter()
        .find(|v| norm_version(v) == qv)
        .cloned()
        .unwrap_or(qv)
}

fn program_result(
    mut v: Vec<ModuleMatch>,
    family_known: bool,
    q: &Query,
    program: &str,
) -> ProgramResult {
    v.sort_by(|a, b| {
        b.confidence
            .cmp(&a.confidence)
            .then(b.version_match.cmp(&a.version_match))
            .then(status_rank(&b.module.status).cmp(&status_rank(&a.module.status)))
            .then(b.module.validation_date.cmp(&a.module.validation_date))
    });
    let best = v.first().map(|m| m.confidence);
    // Low matches are context only ("validated versions are …"): keep a few
    // when nothing better exists.
    if best == Some(Confidence::Low) {
        v.truncate(5);
    } else {
        v.retain(|m| m.confidence > Confidence::Low);
    }
    let (verdict, summary) = match v.first() {
        Some(m) if m.confidence == Confidence::High => {
            let label = cert_label(&m.module);
            let name = m.module.module_name.clone().unwrap_or_default();
            let std = m.module.standard.clone().unwrap_or_default();
            match m.module.status.as_str() {
                "active" => (
                    Verdict::Validated,
                    format!(
                        "{std} {label} ({name}) — active{}",
                        m.module
                            .sunset_date
                            .as_deref()
                            .map(|s| format!(", sunset {s}"))
                            .unwrap_or_default()
                    ),
                ),
                "historical" => (
                    Verdict::ValidatedHistorical,
                    format!("{std} {label} ({name}) — historical; not for new acquisitions"),
                ),
                "revoked" => (Verdict::Revoked, format!("{label} ({name}) — revoked")),
                _ => (
                    Verdict::Candidate,
                    format!("{label} ({name}) — status unknown; refresh to confirm"),
                ),
            }
        }
        Some(m) if m.confidence == Confidence::Medium => (
            Verdict::Candidate,
            format!(
                "possible match {} ({}) — not claimed: {}",
                cert_label(&m.module),
                m.module.module_name.clone().unwrap_or_default(),
                m.not_claimed_because
                    .first()
                    .cloned()
                    .unwrap_or_default()
            ),
        ),
        _ if !family_known => (
            Verdict::NotInSnapshot,
            format!(
                "'{}' is not in the assurance snapshot; that is not evidence it lacks {program} validation",
                q.library
            ),
        ),
        _ if v.is_empty() => (
            Verdict::NoMatchingVersion,
            format!("no {program} certificate for this module family in the snapshot"),
        ),
        _ if q.version.is_none() => (
            Verdict::VersionRequired,
            format!("module family known; give a version to match {program} certificates"),
        ),
        _ => (
            Verdict::NoMatchingVersion,
            format!(
                "no {program}-validated version in the snapshot matches {}",
                q.version.clone().unwrap_or_default()
            ),
        ),
    };
    ProgramResult {
        verdict,
        summary,
        matches: v,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, 2).unwrap()
    }

    fn snap() -> Snapshot {
        Snapshot::embedded()
    }

    fn q(lib: &str, ver: Option<&str>, markers: &[&str]) -> Query {
        Query {
            library: lib.into(),
            version: ver.map(String::from),
            markers: markers.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn best(a: &ProgramResult) -> Option<&ModuleMatch> {
        a.matches.first()
    }

    #[test]
    fn embedded_snapshot_is_valid_and_attributed() {
        let s = snap();
        assert_eq!(s.schema, SCHEMA);
        assert!(s.modules.len() >= 70, "{}", s.modules.len());
        for m in &s.modules {
            assert!(
                m.source_url.starts_with("https://"),
                "{} has no source URL",
                m.id
            );
            assert!(!m.retrieved.is_empty(), "{} has no retrieval date", m.id);
            assert!(
                matches!(
                    m.status.as_str(),
                    "active" | "historical" | "revoked" | "unknown"
                ),
                "{}: {}",
                m.id,
                m.status
            );
        }
        for src in ["nist-cmvp", "cc-portal", "enisa-eucc"] {
            let s = s.sources.iter().find(|x| x.id == src).unwrap();
            assert!(s.terms_url.starts_with("https://"));
        }
    }

    #[test]
    fn openssl_fips_provider_exact_with_marker_is_validated() {
        let a = snap().assess(&q("openssl", Some("3.1.2"), &["fips provider"]), today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::Validated,
            "{}",
            a.fips140.summary
        );
        let m = best(&a.fips140).unwrap();
        assert_eq!(m.module.certificate.as_deref(), Some("4985"));
        assert!(m.claims_validation);
        assert_eq!(m.module.standard.as_deref(), Some("FIPS 140-3"));
        assert!(m.module.cavp.iter().any(|c| c.id.starts_with('A')));
        assert!(a.fips140.summary.contains("CMVP #4985"));
    }

    #[test]
    fn plain_openssl_version_is_only_a_candidate() {
        // libssl 3.1.2 without any FIPS signal: not claimed.
        let a = snap().assess(&q("openssl", Some("3.1.2"), &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::Candidate);
        assert!(a.fips140.matches.iter().all(|m| !m.claims_validation));
        assert!(a.fips140.summary.contains("not claimed"));
    }

    #[test]
    fn release_line_match_is_never_claimed() {
        let a = snap().assess(&q("OpenSSL FIPS Provider", Some("3.1.5"), &[]), today());
        let m = best(&a.fips140).unwrap();
        assert_eq!(m.version_match, VersionMatch::Branch);
        assert_eq!(m.confidence, Confidence::Medium);
        assert_eq!(a.fips140.verdict, Verdict::Candidate);
    }

    #[test]
    fn historical_certificate_is_reported_as_such() {
        let a = snap().assess(&q("openssl", Some("3.0.9"), &["fips"]), today());
        assert_eq!(a.fips140.verdict, Verdict::ValidatedHistorical);
        let m = best(&a.fips140).unwrap();
        assert!(m.warnings.iter().any(|w| w.contains("historical")));
    }

    #[test]
    fn unrelated_versions_and_unknown_libraries() {
        let a = snap().assess(&q("openssl", Some("1.1.1w"), &["fips"]), today());
        assert_eq!(a.fips140.verdict, Verdict::NoMatchingVersion);
        assert!(a
            .fips140
            .matches
            .iter()
            .all(|m| m.confidence == Confidence::Low));
        let a = snap().assess(&q("libsodium", Some("1.0.20"), &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::NotInSnapshot);
        assert!(a.fips140.summary.contains("not evidence"));
        let a = snap().assess(&q("bc-fips", None, &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::VersionRequired);
    }

    #[test]
    fn bouncy_castle_needs_the_fips_jar() {
        let a = snap().assess(&q("bc-fips", Some("2.1.1"), &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::Validated);
        assert_eq!(
            best(&a.fips140).unwrap().module.certificate.as_deref(),
            Some("4943")
        );
        // The scanner's "bouncycastle" component without the bc-fips marker.
        let a = snap().assess(&q("bouncycastle", Some("2.1.1"), &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::Candidate);
    }

    #[test]
    fn platform_specific_modules() {
        let mut query = q("openssl", Some("3.0.5-0ubuntu0.1+Fips2.1"), &[]);
        // The +Fips package version is itself the FIPS marker; the platform
        // is not confirmed, so it stays a candidate…
        let a = snap().assess(&query, today());
        assert_eq!(a.fips140.verdict, Verdict::Candidate);
        assert_eq!(
            best(&a.fips140).unwrap().module.certificate.as_deref(),
            Some("4794")
        );
        // …until the platform is given.
        query.platform = Some("Ubuntu 22.04".into());
        let a = snap().assess(&query, today());
        assert_eq!(a.fips140.verdict, Verdict::Validated);
        // A RHEL RPM release of the validated upstream version is a candidate.
        let rhel = Query {
            platform: Some("rhel9".into()),
            ..q("openssl", Some("3.0.7-27.el9"), &["fips mode"])
        };
        let a = snap().assess(&rhel, today());
        let m = best(&a.fips140).unwrap();
        assert_eq!(m.module.certificate.as_deref(), Some("5573"));
        assert_eq!(m.version_match, VersionMatch::SameRelease);
        assert!(!m.claims_validation);
        // A different platform excludes the platform module entirely.
        let other = Query {
            platform: Some("debian 12".into()),
            ..q("openssl", Some("3.0.7-cda111b5812c30d4"), &["fips"])
        };
        let a = snap().assess(&other, today());
        assert!(a
            .fips140
            .matches
            .iter()
            .all(|m| m.module.family != "rhel9-openssl-fips"));
    }

    #[test]
    fn windows_builds_use_three_component_release_lines() {
        let a = snap().assess(
            &q("bcryptprimitives.dll", Some("10.0.22621.30001"), &[]),
            today(),
        );
        assert_eq!(a.fips140.verdict, Verdict::Validated);
        assert_eq!(
            best(&a.fips140).unwrap().module.certificate.as_deref(),
            Some("5410")
        );
        // A newer servicing build of 22H2: candidate, not claimed.
        let a = snap().assess(&q("windows cng", Some("10.0.22621.4317"), &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::Candidate);
        // A more specific build of a listed 140-2 build: same release.
        let a = snap().assess(&q("windows cng", Some("10.0.19042.1234"), &[]), today());
        let m = best(&a.fips140).unwrap();
        assert_eq!(m.version_match, VersionMatch::SameRelease);
        // But not every Windows 10 build (no 10.0 release-line match).
        let a = snap().assess(&q("windows cng", Some("10.0.10240.1"), &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::NoMatchingVersion);
    }

    #[test]
    fn hsms_and_related_products() {
        let a = snap().assess(
            &q("Thales Luna K7 Cryptographic Module", Some("7.8.4"), &[]),
            today(),
        );
        assert_eq!(a.fips140.verdict, Verdict::Validated);
        assert_eq!(
            best(&a.fips140).unwrap().module.certificate.as_deref(),
            Some("4684")
        );
        // CC certificates for the K7 state no firmware version: candidates.
        assert_eq!(a.common_criteria.verdict, Verdict::Candidate);
        // AWS CloudHSM is only related to Marvell LS2 by vendor documentation.
        let a = snap().assess(&q("AWS CloudHSM", Some("10.23-1107"), &[]), today());
        let m = best(&a.fips140).unwrap();
        assert_eq!(m.module.family, "marvell-ls2");
        assert_eq!(m.confidence, Confidence::Medium);
        assert_eq!(a.fips140.verdict, Verdict::Candidate);
        // A CC-certified HSM version.
        let a = snap().assess(&q("Utimaco u.trust Anchor", Some("4.49.1"), &[]), today());
        assert_eq!(a.common_criteria.verdict, Verdict::Validated);
        assert!(a.common_criteria.summary.contains("NSCIB-CC-2400107-01"));
    }

    #[test]
    fn vendor_mismatch_downgrades() {
        let mut query = q("bc-fips", Some("2.1.1"), &[]);
        query.vendor = Some("Legion of the Bouncy Castle".into());
        assert_eq!(
            snap().assess(&query, today()).fips140.verdict,
            Verdict::Validated
        );
        query.vendor = Some("Acme Crypto".into());
        assert_eq!(
            snap().assess(&query, today()).fips140.verdict,
            Verdict::Candidate
        );
    }

    #[test]
    fn short_aliases_need_the_whole_name() {
        // "go" inside an unrelated module path is not the Go module.
        let a = snap().assess(
            &q("cloud.google.com/go/kms", Some("1.0.0"), &["fips140"]),
            today(),
        );
        assert!(a.families.iter().all(|f| f.id != "go-crypto-module"));
        let a = snap().assess(&q("Go Cryptographic Module", Some("v1.0.0"), &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::Validated);
        let a = snap().assess(&q("go", Some("1.0.0"), &[]), today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::Candidate,
            "GOFIPS140 not confirmed"
        );
    }

    #[test]
    fn version_comparison() {
        let f = Family::default();
        assert_eq!(compare_versions("v1.0.0", "1.0.0", &f), VersionMatch::Exact);
        assert_eq!(
            compare_versions("3.0.7-27.el9", "3.0.7-cda1", &f),
            VersionMatch::SameRelease
        );
        assert_eq!(compare_versions("3.1.5", "3.1.2", &f), VersionMatch::Branch);
        assert_eq!(
            compare_versions("3.2.0", "3.1.2", &f),
            VersionMatch::Different
        );
        assert_eq!(
            compare_versions("3.0.13", "3.0.1", &f),
            VersionMatch::Branch
        );
        let exact = Family {
            version_scheme: Some("exact".into()),
            ..Default::default()
        };
        assert_eq!(
            compare_versions("20240806", "20240805", &exact),
            VersionMatch::Different
        );
    }

    #[test]
    fn live_refresh_updates_status() {
        let mut s = snap();
        let live = nist::LiveStatus {
            module_name: Some("OpenSSL FIPS Provider".into()),
            status: "revoked".into(),
            historical_reason: Some("test".into()),
            ..Default::default()
        };
        assert!(s.apply_live("4985", &live, "2027-01-01"));
        let a = s.assess(&q("openssl", Some("3.1.2"), &["fips"]), today());
        assert_eq!(a.fips140.verdict, Verdict::Revoked);
        assert!(!best(&a.fips140).unwrap().claims_validation);
        assert_eq!(
            best(&a.fips140).unwrap().module.status_source.as_deref(),
            Some("nist-cmvp-live")
        );
        // A page for some other module is ignored.
        let wrong = nist::LiveStatus {
            module_name: Some("Something Else".into()),
            status: "revoked".into(),
            ..Default::default()
        };
        assert!(!s.apply_live("5586", &wrong, "2027-01-01"));
        assert!(!s.apply_live("999999", &live, "2027-01-01"));
    }

    #[test]
    fn sunset_in_the_past_warns() {
        let later = NaiveDate::from_ymd_opt(2031, 1, 1).unwrap();
        let a = snap().assess(&q("openssl", Some("3.1.2"), &["fips"]), later);
        assert!(best(&a.fips140)
            .unwrap()
            .warnings
            .iter()
            .any(|w| w.contains("sunset")));
    }

    #[test]
    fn load_prefers_a_newer_snapshot_file() {
        let dir = std::env::temp_dir().join(format!("qw-assurance-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("snap.json");
        let mut newer = snap();
        newer.version = "2999.01.01".into();
        std::fs::write(&path, serde_json::to_string(&newer).unwrap()).unwrap();
        let cfg = AssuranceConfig {
            snapshot_path: Some(path.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let (s, warn) = load(&cfg);
        assert_eq!(s.version, "2999.01.01");
        assert!(warn.is_none());
        let mut older = snap();
        older.version = "2000.01.01".into();
        std::fs::write(&path, serde_json::to_string(&older).unwrap()).unwrap();
        let (s, warn) = load(&cfg);
        assert_eq!(s.version, snap().version);
        assert!(warn.unwrap().contains("older"));
        std::fs::write(&path, "nope").unwrap();
        let (_, warn) = load(&cfg);
        assert!(warn.unwrap().contains("invalid"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(load(&AssuranceConfig::default()).0.version, snap().version);
    }

    #[test]
    fn snapshot_validation_and_ordering() {
        assert!(Snapshot::from_json("{}").is_err());
        let mut s = snap();
        s.modules[0].family = "nope".into();
        assert!(Snapshot::from_json(&serde_json::to_string(&s).unwrap()).is_err());
        let mut newer = snap();
        newer.version = "2027.01.15".into();
        assert!(newer.is_newer_than(&snap()));
        assert!(!snap().is_newer_than(&newer));
    }
}
