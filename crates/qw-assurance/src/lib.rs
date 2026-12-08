//! Cryptographic module assurance lookup — "is this crypto validated?"
//!
//! The PQC migration profile asks, per interface, what *assurance* the
//! cryptography carries: is the module behind it FIPS 140-3 / 140-2
//! validated (and is that certificate still active), which CAVP algorithm
//! certificates back it, is a device Common Criteria / EUCC certified. This
//! crate answers that for the crypto libraries and HSMs the scanners and the
//! hardware engine identify.
//!
//! Two layers of offline data, both compiled in:
//!
//! * **Curated snapshot** ([`Snapshot::embedded`],
//!   `data/assurance-snapshot.json`) — module *families* (what scanners call
//!   a library, which FIPS build/provider/mode it takes, which platforms) and
//!   their certificates with the validated *versions*, built by
//!   `tools/assurance/build_snapshot.py` from NIST CMVP certificate pages
//!   (with the CAVP certificates they cite), the Common Criteria portal's
//!   certified-products CSV and the ENISA EUCC register. This is the
//!   high-confidence layer: the only one that can claim validation.
//! * **Full register index** ([`register::Register::embedded`],
//!   `data/register-index.json.gz`) — every NIST CMVP certificate (active,
//!   historical, revoked), the CMVP Modules In Process and Implementation
//!   Under Test lists, every Common Criteria portal product (certified and
//!   archived) and the ENISA EUCC register, as of one retrieval date, built
//!   by the same tool with `--register-out`. Registers carry no versions, so
//!   a name match here is reported as *listed* (with the certificate and its
//!   status), never as a validation claim — but because the index is
//!   complete, "no match" means *not listed as of that date*.
//!
//! * **Refresh** — [`nist::parse_certificate_page`] + [`Snapshot::apply_live`]
//!   update a certificate's status / sunset date from the live CMVP page, and
//!   [`Snapshot::from_json`] / [`register::Register::from_bytes`] load newer
//!   data files. Fetching is the caller's job (and is disabled in air-gapped
//!   deployments).
//! * **Matching** — [`Snapshot::assess`] maps a scanner finding (library
//!   name or component id, version, vendor, platform, FIPS markers) to
//!   certificates with a confidence. The curated layer is consulted first:
//!   only a **high**-confidence match — known module family, exact validated
//!   version, the FIPS build/provider confirmed where the family needs one,
//!   platform confirmed where the module is platform-specific — is reported
//!   as validated; anything weaker is a *candidate* with the reasons it was
//!   not claimed. When the curated layer has no certificate for the module,
//!   the register index decides: `listed` / `listed_historical` /
//!   `listed_revoked` (a certificate for a module of that name exists; the
//!   version is not verified), `in_process` (MIP / IUT only), `candidate`
//!   (similar names only) or `not_listed` (as of the index date).
//!
//! **Rebuilding the data** (standard-library Python; requests are spaced by
//! `--delay` and cached in `--cache`, so a rerun resumes without refetching):
//!
//! ```text
//! python3 tools/assurance/build_snapshot.py \
//!     --out crates/qw-assurance/data/assurance-snapshot.json \
//!     --register-out crates/qw-assurance/data/register-index.json.gz \
//!     --cache /tmp/qw-assurance-cache --retrieved YYYY-MM-DD --delay 1.5
//! ```
//!
//! The register index comes from about 30 list / search requests (NIST CMVP
//! advanced search per status x standard and status x level, the MIP and IUT
//! lists, the CC portal's active and archived CSVs, the EUCC list pages) plus
//! one EUCC detail page per certificate. Deployments can use a newer index
//! without a rebuild via `assurance.register_path` (gateway) or
//! `qw assurance --register <file>`.

pub mod nist;
pub mod register;

use std::sync::Arc;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

pub use register::{Register, RegisterInfo, RegisterLookup, RegisterMatch, RegisterOutcome};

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
    /// The full register index consulted when the curated layer has no
    /// certificate for a module. Not part of the snapshot file: attached
    /// from the embedded index (or a configured index file).
    #[serde(skip)]
    pub register: Option<Arc<Register>>,
}

impl Snapshot {
    /// The snapshot compiled into this build, with the embedded register
    /// index.
    pub fn embedded() -> Self {
        Self::from_json(SNAPSHOT_JSON).expect("embedded assurance snapshot is valid")
    }

    /// Use `register` as the full register index (`None`: curated layer
    /// only, as before the index existed).
    pub fn with_register(mut self, register: Option<Arc<Register>>) -> Self {
        self.register = register;
        self
    }

    /// Parse and validate a snapshot (schema, family references, ids). The
    /// embedded register index is attached.
    pub fn from_json(text: &str) -> Result<Self, String> {
        Self::from_json_curated(text).map(|s| s.with_register(Some(Register::embedded())))
    }

    /// [`Self::from_json`] without a register index.
    pub fn from_json_curated(text: &str) -> Result<Self, String> {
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
            register: self.register.as_ref().map(|r| r.info()),
        }
    }
}

/// Snapshot identity and provenance, attached to every assessment.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SnapshotInfo {
    pub version: String,
    pub generated: String,
    /// Curated certificates.
    pub modules: usize,
    pub families: usize,
    pub sources: Vec<Source>,
    pub notes: Vec<String>,
    /// The full register index, when one is attached.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub register: Option<RegisterInfo>,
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
///   register_path: /etc/quantawatch/register-index.json.gz   # newer full register index
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AssuranceConfig {
    /// A snapshot file to use instead of the embedded one when it is newer.
    pub snapshot_path: Option<String>,
    /// A register index file (`.json.gz` or `.json`, from
    /// `build_snapshot.py --register-out`) to use instead of the embedded
    /// one when it was retrieved at least as recently.
    pub register_path: Option<String>,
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
            register_path: None,
            refresh_url: None,
            request_delay_ms: 1000,
        }
    }
}

/// The embedded register index, or `path` when it is valid and retrieved at
/// least as recently. The second value explains why a file was not used.
pub fn load_register(path: Option<&str>) -> (Arc<Register>, Option<String>) {
    let embedded = Register::embedded();
    let Some(path) = path.filter(|p| !p.trim().is_empty()) else {
        return (embedded, None);
    };
    match std::fs::read(path)
        .map_err(|e| e.to_string())
        .and_then(|b| Register::from_bytes(&b))
    {
        Ok(r) if r.index.retrieved >= embedded.index.retrieved => (Arc::new(r), None),
        Ok(r) => {
            let msg = format!(
                "{path}: register index retrieved {} is older than the embedded {}; using the embedded one",
                r.index.retrieved, embedded.index.retrieved
            );
            (embedded, Some(msg))
        }
        Err(e) => (
            embedded,
            Some(format!("{path}: {e}; using the embedded register index")),
        ),
    }
}

/// The embedded snapshot, or `snapshot_path` when it is valid and at least
/// as new, with the register index from [`load_register`]. The second value
/// explains why a configured file was not used.
pub fn load(cfg: &AssuranceConfig) -> (Snapshot, Option<String>) {
    let (register, reg_warn) = load_register(cfg.register_path.as_deref());
    let embedded = Snapshot::embedded();
    let (snap, warn) = match cfg
        .snapshot_path
        .as_deref()
        .filter(|p| !p.trim().is_empty())
    {
        None => (embedded, None),
        Some(path) => match std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|t| Snapshot::from_json_curated(&t))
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
        },
    };
    let warn = match (warn, reg_warn) {
        (Some(a), Some(b)) => Some(format!("{a}; {b}")),
        (a, b) => a.or(b),
    };
    (snap.with_register(Some(register)), warn)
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
    /// `GOFIPS140=v1.0.0`, `fips provider loaded`), as free text the caller
    /// vouches for. Prefer [`Query::signals`], which say what was measured.
    pub markers: Vec<String>,
    /// Structured FIPS signals from the scanners and host agents (see
    /// [`FipsSignal`]). Only a *measured*, module-scoped signal for the
    /// matched family (and, when it states one, for the queried version)
    /// confirms the FIPS build / provider / mode; an OS policy flag never
    /// does.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<FipsSignal>,
}

impl Query {
    pub fn new(library: &str, version: Option<&str>) -> Self {
        Self {
            library: library.to_string(),
            version: version.map(str::to_string),
            ..Default::default()
        }
    }

    /// The name to match: the module's own name from a measured,
    /// module-scoped signal for the queried version (e.g. the FIPS provider
    /// binary's "Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider", or "Go
    /// Cryptographic Module" from a Go binary's `GOFIPS140` setting), else
    /// [`Query::library`].
    pub fn module_name(&self) -> &str {
        self.signals
            .iter()
            .filter(|s| s.is_module() && s.is_measured())
            .filter(|s| match (&s.version, &self.version) {
                (Some(a), Some(b)) => norm_version(a) == norm_version(b),
                _ => true,
            })
            .find_map(|s| s.name.as_deref().filter(|n| !n.trim().is_empty()))
            .unwrap_or(&self.library)
    }
}

// ---------------------------------------------------------------------------
// FIPS signals
// ---------------------------------------------------------------------------

/// Whether a signal was read directly from the artifact or host, or deduced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignalBasis {
    /// Read directly: a marker string or symbol inside the module binary, a
    /// build setting, a config line, a registry value, command output.
    Measured,
    /// Deduced: a file name, a declared dependency, a setting that applies
    /// only under a condition the scanner could not see.
    #[default]
    Inferred,
}

/// What a signal is about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignalScope {
    /// One crypto module: its FIPS build, provider or mode.
    #[default]
    Module,
    /// The operating system's FIPS policy (Linux `fips_enabled`, RHEL
    /// crypto-policies, Windows `FipsAlgorithmPolicy`). Context only: it
    /// never confirms that a particular module is the validated build.
    OsPolicy,
}

/// One FIPS-build / FIPS-mode signal. The scanners
/// (`qw_scanner::scanners::fips`) and the host agents produce the same JSON
/// shape.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(default)]
pub struct FipsSignal {
    /// e.g. `openssl-fips-provider`, `openssl-fips-config`,
    /// `openssl-fips-object-module`, `boringcrypto`, `go-boringcrypto`,
    /// `go-fips140`, `aws-lc-fips`, `wolfssl-fips`, `nss-fips-mode`,
    /// `bc-fips`, `sunpkcs11-nss-fips`, `os-fips-policy`.
    pub kind: String,
    pub scope: SignalScope,
    /// The scanner component id the signal is about (`openssl`, `go`,
    /// `boringssl`, `aws-lc`, `wolfssl`, `nss`, `bouncycastle`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// The module's own name, when the artifact states it (measured).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The module version the signal states (the FIPS provider's version,
    /// the `GOFIPS140` snapshot), which can differ from the library's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub basis: SignalBasis,
    /// What was seen, in words.
    pub evidence: String,
    /// Where (file path, command, registry value).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// For an OS policy: whether it is on (`None`: could not be read or the
    /// OS has no such switch).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl FipsSignal {
    pub fn is_measured(&self) -> bool {
        self.basis == SignalBasis::Measured
    }
    pub fn is_module(&self) -> bool {
        self.scope == SignalScope::Module
    }
    fn label(&self) -> String {
        let mut s = self.kind.clone();
        if let Some(v) = &self.version {
            s.push_str(&format!(" {v}"));
        }
        if !self.evidence.is_empty() {
            s.push_str(&format!(": {}", self.evidence));
        }
        s
    }
}

/// How a query's signals bear on one family.
#[derive(Default)]
struct SignalVerdict {
    /// A measured module signal confirmed the FIPS build / provider / mode.
    confirmed: Option<String>,
    /// Why signals for this family did not confirm it.
    rejected: Vec<String>,
    /// An enabled OS FIPS policy (context only).
    os_policy: Option<String>,
}

/// Does signal `s` name family `f` (by component id or the module's name)?
fn signal_names_family(s: &FipsSignal, f: &Family) -> bool {
    [s.module.as_deref(), s.name.as_deref()]
        .into_iter()
        .flatten()
        .map(norm)
        .filter(|n| !n.is_empty())
        .any(|n| {
            f.components.iter().any(|c| norm(c) == n)
                || f.aliases.iter().any(|a| names(&n, a))
                || f.fips_aliases.iter().any(|a| names(&n, a))
                || names(&n, &f.display)
        })
}

fn weigh_signals(q: &Query, f: &Family) -> SignalVerdict {
    let mut v = SignalVerdict::default();
    for s in &q.signals {
        if !s.is_module() {
            if s.enabled == Some(true) && v.os_policy.is_none() {
                v.os_policy = Some(s.label());
            }
            continue;
        }
        if !signal_names_family(s, f) {
            continue;
        }
        if !s.is_measured() {
            v.rejected.push(format!(
                "FIPS signal {} is inferred, not measured",
                s.label()
            ));
            continue;
        }
        if let (Some(sv), Some(qv)) = (&s.version, &q.version) {
            if !matches!(
                compare_versions(qv, sv, f),
                VersionMatch::Exact | VersionMatch::SameRelease
            ) {
                v.rejected.push(format!(
                    "the measured FIPS signal is for version {sv}, not {qv} ({})",
                    s.label()
                ));
                continue;
            }
        }
        if v.confirmed.is_none() {
            v.confirmed = Some(s.label());
        }
    }
    v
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
    /// Not in the curated snapshot and no register index was consulted —
    /// *not* evidence it is unvalidated.
    NotInSnapshot,
    /// Register index: a module of this name holds an active certificate.
    /// The registers list no versions, so the version is not verified and
    /// validation is not claimed.
    Listed,
    /// Register index: certificates for a module of this name exist, none
    /// active (CMVP historical, CC archived, EUCC expired).
    ListedHistorical,
    /// Register index: only revoked certificates match.
    ListedRevoked,
    /// Register index: no certificate; the module is on the CMVP Modules In
    /// Process or Implementation Under Test list.
    InProcess,
    /// Register index consulted: nothing matches on the searched registers
    /// as of the index's retrieval date.
    NotListed,
}

/// Which layer decided a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictBasis {
    /// The curated snapshot (module families, validated versions).
    Curated,
    /// The full register index (names and statuses, no versions).
    Register,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProgramResult {
    pub verdict: Verdict,
    pub summary: String,
    pub basis: VerdictBasis,
    /// Curated certificate matches.
    pub matches: Vec<ModuleMatch>,
    /// The full register search (present whenever an index is attached,
    /// also when the curated layer decided).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub register: Option<RegisterLookup>,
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
    /// Retrieval date of the full register index consulted (`None`: no
    /// index; absence from the curated snapshot then proves nothing).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub register_as_of: Option<String>,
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
        let lib = norm(q.module_name());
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
        let lib = norm(q.module_name());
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
            let named_ok = *by == MatchedBy::FipsAlias
                || f.markers
                    .iter()
                    .map(|m| norm(m))
                    .any(|m| !m.is_empty() && marker_hay.contains(&m));
            // Structured signals: only a measured, module-scoped one for this
            // family (and version) counts; an OS policy flag never does.
            let sig = weigh_signals(q, f);
            let marker_ok = named_ok || sig.confirmed.is_some();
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
                    limits.extend(sig.rejected.iter().cloned());
                    if let Some(p) = &sig.os_policy {
                        limits.push(format!(
                            "the OS FIPS policy is on ({p}), but an OS policy flag alone does not show this module is the validated build"
                        ));
                    }
                    limits.push(
                        "the FIPS build/provider/mode is not confirmed (no FIPS marker); a plain build of this library is not the validated module"
                            .into(),
                    );
                    c = c.cap(Confidence::Medium);
                } else if f.requires_marker {
                    reasons.push(match &sig.confirmed {
                        Some(c) => format!("measured FIPS signal: {c}"),
                        None => "FIPS build/provider/mode marker present".into(),
                    });
                    if let Some(p) = &sig.os_policy {
                        reasons.push(format!("OS FIPS policy on ({p}); context only"));
                    }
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
        let reg = |registers: &[&str]| {
            self.register.as_ref().map(|r| {
                r.lookup(
                    q.module_name(),
                    q.vendor.as_deref(),
                    q.version.as_deref(),
                    registers,
                )
            })
        };
        Assessment {
            fips140: program_result(fips, known, q, "FIPS 140", reg(register::FIPS_REGISTERS)),
            common_criteria: program_result(
                cc,
                known,
                q,
                "Common Criteria / EUCC",
                reg(register::CC_REGISTERS),
            ),
            query: q.clone(),
            families,
            snapshot_version: self.version.clone(),
            register_as_of: self.register.as_ref().map(|r| r.index.retrieved.clone()),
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

fn entry_text(m: &RegisterMatch) -> String {
    let e = &m.entry;
    let mut s = format!("{} {} ({})", e.label(), e.name, e.vendor);
    if let Some(std) = e.standard.as_deref().filter(|s| *s != "Common Criteria") {
        s.push_str(&format!(", {std}"));
    }
    s
}

/// Verdict and summary from the register search (the curated layer had no
/// certificate for this program).
fn register_verdict(r: &RegisterLookup, q: &Query, program: &str) -> (Verdict, String) {
    let first = |statuses: &[&str]| {
        r.listed()
            .find(|m| statuses.contains(&m.entry.status.as_str()))
    };
    let others = |shown: &RegisterMatch| {
        let n = r.listed().filter(|m| m.entry != shown.entry).count();
        if n == 0 {
            String::new()
        } else {
            format!(
                " (+{n} more listed entr{})",
                if n == 1 { "y" } else { "ies" }
            )
        }
    };
    let version = q
        .version
        .as_deref()
        .map(|v| format!("version {v}"))
        .unwrap_or_else(|| "the version".into());
    let unverified =
        format!("registers list no versions, so {version} is not verified — not claimed");
    match r.outcome {
        RegisterOutcome::ListedActive => {
            let m = first(&["active"]).expect("active match");
            (
                Verdict::Listed,
                format!(
                    "listed: {} — active as of {}{}; {unverified}",
                    entry_text(m),
                    r.as_of,
                    others(m)
                ),
            )
        }
        RegisterOutcome::ListedHistorical => {
            let m = first(&["historical", "archived", "expired"]).expect("historical match");
            let inp = first(&["in_process"])
                .map(|p| format!("; also on the {} list", p.entry.label()))
                .unwrap_or_default();
            (
                Verdict::ListedHistorical,
                format!(
                    "listed: {} — {} as of {} (no active certificate found){inp}{}; not for new acquisitions",
                    entry_text(m),
                    m.entry.status,
                    r.as_of,
                    others(m)
                ),
            )
        }
        RegisterOutcome::ListedRevoked => {
            let m = first(&["revoked"]).expect("revoked match");
            (
                Verdict::ListedRevoked,
                format!(
                    "listed: {} — revoked as of {}{}",
                    entry_text(m),
                    r.as_of,
                    others(m)
                ),
            )
        }
        RegisterOutcome::InProcess => {
            let m = first(&["in_process"]).expect("in-process match");
            (
                Verdict::InProcess,
                format!(
                    "not validated as of {}: '{}' ({}) is on the {} list{}{}",
                    r.as_of,
                    m.entry.name,
                    m.entry.vendor,
                    m.entry.label(),
                    m.entry
                        .detail
                        .as_deref()
                        .and_then(|d| d.split_once(": "))
                        .map(|(_, phase)| format!(" ({phase})"))
                        .unwrap_or_default(),
                    m.entry
                        .date
                        .as_deref()
                        .map(|d| format!(", since {d}"))
                        .unwrap_or_default()
                ),
            )
        }
        RegisterOutcome::SimilarOnly
            if r.matches.iter().all(|m| {
                m.reasons
                    .iter()
                    .any(|w| w.starts_with("the query names the vendor"))
            }) =>
        {
            (
                Verdict::Candidate,
                format!(
                    "'{}' names a vendor on {} as of {}, not a module; give the module name (nothing claimed)",
                    q.module_name(),
                    register::registers_text(&r.registers),
                    r.as_of
                ),
            )
        }
        RegisterOutcome::SimilarOnly => (
            Verdict::Candidate,
            format!(
                "no {program} register entry matches '{}' as of {}; similar names only, not claimed: {}",
                q.module_name(),
                r.as_of,
                r.matches
                    .iter()
                    .take(3)
                    .map(entry_text)
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        ),
        RegisterOutcome::NotListed => (
            Verdict::NotListed,
            format!(
                "'{}' is not listed on {} as of {} (searched by module and vendor name)",
                q.module_name(),
                register::registers_text(&r.registers),
                r.as_of
            ),
        ),
    }
}

fn program_result(
    mut v: Vec<ModuleMatch>,
    family_known: bool,
    q: &Query,
    program: &str,
    register: Option<RegisterLookup>,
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
        // The curated layer has no certificate for this program: the full
        // register index decides, when one is attached.
        _ if v.is_empty() && register.is_some() => {
            let (verdict, summary) =
                register_verdict(register.as_ref().expect("checked"), q, program);
            return ProgramResult {
                verdict,
                summary,
                basis: VerdictBasis::Register,
                matches: v,
                register,
            };
        }
        _ if !family_known => (
            Verdict::NotInSnapshot,
            format!(
                "'{}' is not in the assurance snapshot; that is not evidence it lacks {program} validation",
                q.module_name()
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
        basis: VerdictBasis::Curated,
        matches: v,
        register,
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
        // Without a register index, absence from the curated layer proves
        // nothing.
        let curated = snap().with_register(None);
        let a = curated.assess(&q("libsodium", Some("1.0.20"), &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::NotInSnapshot);
        assert!(a.fips140.summary.contains("not evidence"));
        assert!(a.register_as_of.is_none() && a.fips140.register.is_none());
        let a = snap().assess(&q("bc-fips", None, &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::VersionRequired);
    }

    // --- Full register index (embedded data as of its retrieval date) ---

    fn reg() -> Arc<Register> {
        snap().register.clone().expect("embedded register index")
    }

    #[test]
    fn embedded_register_index_is_complete_and_attributed() {
        let r = reg();
        let c = &r.index.counts;
        let n = |k: &str| c.get(k).copied().unwrap_or(0);
        // NIST CMVP: every certificate, all three statuses and standards.
        assert!(n("cmvp-active") > 500, "{c:?}");
        assert!(n("cmvp-historical") > 4000, "{c:?}");
        assert!(n("cmvp-revoked") > 10, "{c:?}");
        assert!(n("cmvp-mip") > 50 && n("cmvp-iut") > 50, "{c:?}");
        assert!(n("cc-active") > 1000 && n("cc-archived") > 4000, "{c:?}");
        assert!(n("eucc-active") > 0, "{c:?}");
        assert_eq!(c.values().sum::<usize>(), r.index.entries.len());
        for std in ["FIPS 140-1", "FIPS 140-2", "FIPS 140-3"] {
            assert!(r
                .index
                .entries
                .iter()
                .any(|e| e.standard.as_deref() == Some(std)));
        }
        for e in &r.index.entries {
            assert!(
                e.url.as_deref().is_some_and(|u| u.starts_with("http")),
                "{e:?}"
            );
            if e.register == register::CMVP {
                assert!(e.id.is_some() && e.level.is_some(), "{e:?}");
            }
        }
        for src in [
            "nist-cmvp-search",
            "nist-cmvp-mip",
            "nist-cmvp-iut",
            "cc-portal",
            "enisa-eucc",
        ] {
            let s = r.index.sources.iter().find(|s| s.id == src).unwrap();
            assert_eq!(s.retrieved, r.index.retrieved);
            assert!(s.terms_url.starts_with("https://"));
        }
        let info = snap().info();
        assert_eq!(
            info.register.unwrap().retrieved,
            r.index.retrieved,
            "snapshot info carries the index date"
        );
    }

    #[test]
    fn not_listed_is_a_dated_answer() {
        let a = snap().assess(&q("libsodium", Some("1.0.20"), &[]), today());
        let as_of = reg().index.retrieved.clone();
        assert_eq!(a.register_as_of.as_deref(), Some(as_of.as_str()));
        for p in [&a.fips140, &a.common_criteria] {
            assert_eq!(p.verdict, Verdict::NotListed, "{}", p.summary);
            assert_eq!(p.basis, VerdictBasis::Register);
            assert!(p.summary.contains(&format!("as of {as_of}")));
            assert!(p.register.as_ref().unwrap().matches.is_empty());
        }
        assert!(a.fips140.summary.contains("NIST CMVP register"));
        assert!(a.fips140.summary.contains("Modules In Process"));
        assert!(a.common_criteria.summary.contains("EUCC"));
    }

    #[test]
    fn listed_active_is_not_a_validation_claim() {
        let a = snap().assess(
            &q(
                "Look-aside Cryptography and Compression Engine",
                Some("1.0"),
                &[],
            ),
            today(),
        );
        assert_eq!(a.fips140.verdict, Verdict::Listed, "{}", a.fips140.summary);
        assert!(a.fips140.matches.is_empty());
        let r = a.fips140.register.as_ref().unwrap();
        assert_eq!(r.outcome, RegisterOutcome::ListedActive);
        let m = r.listed().next().unwrap();
        assert_eq!(m.entry.register, register::CMVP);
        assert_eq!(m.entry.status, "active");
        assert!(a
            .fips140
            .summary
            .contains(&format!("CMVP #{}", m.entry.id.as_deref().unwrap())));
        assert!(a.fips140.summary.contains("version 1.0 is not verified"));
        assert!(a.fips140.summary.contains("not claimed"));
    }

    #[test]
    fn historical_and_revoked_listings() {
        let a = snap().assess(&q("Tintri Cryptographic Module", None, &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::ListedHistorical);
        assert!(a.fips140.summary.contains("not for new acquisitions"));
        // The exact name is revoked (#1381); a strong-but-not-exact other
        // module of the vendor does not override it.
        let a = snap().assess(&q("Accellion Secure File Transfer", None, &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::ListedRevoked);
        assert!(a.fips140.summary.contains("CMVP #1381"));
        // Model numbers must match: YubiKey 4 is historical / revoked, the
        // active YubiKey 5 is only a similar name.
        let a = snap().assess(&q("YubiKey 4", None, &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::ListedHistorical);
        let r = a.fips140.register.as_ref().unwrap();
        assert!(r.listed().all(|m| m.entry.name.contains("YubiKey 4")));
        assert!(r
            .matches
            .iter()
            .filter(|m| m.entry.name.contains("YubiKey 5"))
            .all(|m| m.strength == register::MatchStrength::Similar));
    }

    #[test]
    fn in_process_and_similar_names() {
        let a = snap().assess(&q("Alibaba Cloud Crypto", None, &[]), today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::InProcess,
            "{}",
            a.fips140.summary
        );
        assert!(a.fips140.summary.contains("Modules In Process"));
        // One extra word: only a similar name, never claimed, and not
        // reported as "not listed" either.
        let a = snap().assess(&q("Alibaba Cloud Crypto Engine", None, &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::Candidate);
        assert!(a.fips140.summary.contains("similar names only"));
        // A vendor name alone is not a module.
        let a = snap().assess(&q("Infineon", None, &[]), today());
        assert_eq!(a.fips140.verdict, Verdict::Candidate);
        assert!(a.fips140.summary.contains("names a vendor"));
        // A vendor that contradicts the listing caps it at similar.
        let mut query = q("Tintri Cryptographic Module", None, &[]);
        query.vendor = Some("Acme Crypto".into());
        assert_eq!(
            snap().assess(&query, today()).fips140.verdict,
            Verdict::Candidate
        );
    }

    #[test]
    fn common_criteria_and_eucc_listings() {
        let a = snap().assess(&q("Rathon-SSO", Some("4.0"), &[]), today());
        assert_eq!(a.common_criteria.verdict, Verdict::Listed);
        assert_eq!(a.fips140.verdict, Verdict::NotListed);
        let m = a
            .common_criteria
            .register
            .as_ref()
            .unwrap()
            .listed()
            .next()
            .unwrap();
        assert!(m
            .entry
            .url
            .as_deref()
            .unwrap()
            .starts_with("https://www.commoncriteriaportal.org/files/epfiles/"));
        assert!(m.reasons.iter().any(|r| r.contains("version 4.0")));
        let a = snap().assess(&q("Smarty IQ-LTE", None, &[]), today());
        assert!(
            a.common_criteria
                .register
                .as_ref()
                .unwrap()
                .listed()
                .any(|m| m.entry.register == register::EUCC),
            "{}",
            a.common_criteria.summary
        );
    }

    #[test]
    fn curated_layer_decides_first() {
        // A curated high-confidence match keeps its verdict; the register
        // search is attached for context only.
        let a = snap().assess(&q("openssl", Some("3.1.2"), &["fips provider"]), today());
        assert_eq!(a.fips140.verdict, Verdict::Validated);
        assert_eq!(a.fips140.basis, VerdictBasis::Curated);
        assert!(a.fips140.register.is_some());
        // A known family with no curated CC certificate: the register
        // decides the CC side.
        assert_eq!(a.common_criteria.basis, VerdictBasis::Register);
        assert_eq!(a.common_criteria.verdict, Verdict::NotListed);
    }

    #[test]
    fn register_file_override() {
        let dir = std::env::temp_dir().join(format!("qw-register-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("register.json");
        let mut newer = reg().index.clone();
        newer.retrieved = "2999-01-01".into();
        newer.entries.truncate(10);
        std::fs::write(&path, serde_json::to_vec(&newer).unwrap()).unwrap();
        let (r, warn) = load_register(Some(path.to_str().unwrap()));
        assert_eq!(r.index.retrieved, "2999-01-01");
        assert!(warn.is_none());
        let mut older = newer.clone();
        older.retrieved = "2000-01-01".into();
        std::fs::write(&path, serde_json::to_vec(&older).unwrap()).unwrap();
        let (r, warn) = load_register(Some(path.to_str().unwrap()));
        assert_eq!(r.index.retrieved, reg().index.retrieved);
        assert!(warn.unwrap().contains("older"));
        let cfg = AssuranceConfig {
            register_path: Some(dir.join("missing.gz").to_string_lossy().into_owned()),
            ..Default::default()
        };
        let (s, warn) = load(&cfg);
        assert!(s.register.is_some());
        assert!(warn.unwrap().contains("register index"));
        let _ = std::fs::remove_dir_all(&dir);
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

    // --- Structured FIPS signals (scanners / host agents) ---

    fn sig(kind: &str, module: &str, version: Option<&str>, measured: bool) -> FipsSignal {
        FipsSignal {
            kind: kind.into(),
            scope: SignalScope::Module,
            module: Some(module.into()),
            version: version.map(String::from),
            basis: if measured {
                SignalBasis::Measured
            } else {
                SignalBasis::Inferred
            },
            evidence: "test".into(),
            ..Default::default()
        }
    }

    fn os_policy_on() -> FipsSignal {
        FipsSignal {
            kind: "os-fips-policy".into(),
            scope: SignalScope::OsPolicy,
            basis: SignalBasis::Measured,
            evidence: "/proc/sys/crypto/fips_enabled = 1".into(),
            enabled: Some(true),
            ..Default::default()
        }
    }

    fn with_signals(lib: &str, ver: &str, signals: Vec<FipsSignal>) -> Query {
        Query {
            signals,
            ..q(lib, Some(ver), &[])
        }
    }

    #[test]
    fn measured_provider_signal_upgrades_an_exact_version() {
        let query = with_signals(
            "openssl",
            "3.1.2",
            vec![sig("openssl-fips-provider", "openssl", Some("3.1.2"), true)],
        );
        let a = snap().assess(&query, today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::Validated,
            "{}",
            a.fips140.summary
        );
        let m = best(&a.fips140).unwrap();
        assert_eq!(m.module.certificate.as_deref(), Some("4985"));
        assert!(m.reasons.iter().any(|r| r.contains("measured FIPS signal")));
    }

    #[test]
    fn os_policy_alone_never_upgrades() {
        let query = with_signals("openssl", "3.1.2", vec![os_policy_on()]);
        let a = snap().assess(&query, today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::Candidate,
            "{}",
            a.fips140.summary
        );
        let m = best(&a.fips140).unwrap();
        assert!(!m.claims_validation);
        assert!(m
            .not_claimed_because
            .iter()
            .any(|r| r.contains("OS policy flag alone")));
        // Also for the RHEL module, whose markers include "fips mode": the
        // policy flag is not a module signal.
        let rhel = Query {
            platform: Some("rhel9".into()),
            ..with_signals("openssl", "3.0.7-cda111b5812c30d4", vec![os_policy_on()])
        };
        let a = snap().assess(&rhel, today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::Candidate,
            "{}",
            a.fips140.summary
        );
        // With a measured provider signal next to it, the policy is context.
        let mut both = rhel.clone();
        both.signals.push(sig(
            "openssl-fips-provider",
            "openssl",
            Some("3.0.7-cda111b5812c30d4"),
            true,
        ));
        let a = snap().assess(&both, today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::Validated,
            "{}",
            a.fips140.summary
        );
        assert!(best(&a.fips140)
            .unwrap()
            .reasons
            .iter()
            .any(|r| r.contains("context only")));
    }

    #[test]
    fn signal_for_another_version_does_not_upgrade() {
        // libcrypto 3.1.2 next to a FIPS provider built from 3.0.9.
        let query = with_signals(
            "openssl",
            "3.1.2",
            vec![sig("openssl-fips-provider", "openssl", Some("3.0.9"), true)],
        );
        let a = snap().assess(&query, today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::Candidate,
            "{}",
            a.fips140.summary
        );
        assert!(best(&a.fips140)
            .unwrap()
            .not_claimed_because
            .iter()
            .any(|r| r.contains("is for version 3.0.9")));
        // A measured signal does not rescue a version with no certificate.
        let query = with_signals(
            "openssl",
            "3.2.1",
            vec![sig("openssl-fips-provider", "openssl", Some("3.2.1"), true)],
        );
        let a = snap().assess(&query, today());
        assert_ne!(a.fips140.verdict, Verdict::Validated);
        assert!(a.fips140.matches.iter().all(|m| !m.claims_validation));
    }

    #[test]
    fn inferred_or_foreign_signals_do_not_upgrade() {
        let query = with_signals(
            "openssl",
            "3.1.2",
            vec![sig(
                "openssl-fips-provider",
                "openssl",
                Some("3.1.2"),
                false,
            )],
        );
        let a = snap().assess(&query, today());
        assert_eq!(a.fips140.verdict, Verdict::Candidate);
        assert!(best(&a.fips140)
            .unwrap()
            .not_claimed_because
            .iter()
            .any(|r| r.contains("inferred, not measured")));
        // A measured signal about another module (BoringCrypto) says nothing
        // about OpenSSL.
        let query = with_signals(
            "openssl",
            "3.1.2",
            vec![sig("boringcrypto", "boringssl", None, true)],
        );
        assert_eq!(
            snap().assess(&query, today()).fips140.verdict,
            Verdict::Candidate
        );
    }

    #[test]
    fn measured_module_name_identifies_the_module() {
        // The RHEL provider names itself; that confirms the platform too.
        let mut s = sig(
            "openssl-fips-provider",
            "openssl",
            Some("3.0.7-cda111b5812c30d4"),
            true,
        );
        s.name = Some("Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider".into());
        let query = with_signals("openssl-fips-provider", "3.0.7-cda111b5812c30d4", vec![s]);
        assert_eq!(
            query.module_name(),
            "Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider"
        );
        let a = snap().assess(&query, today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::Validated,
            "{}",
            a.fips140.summary
        );
        assert_eq!(
            best(&a.fips140).unwrap().module.certificate.as_deref(),
            Some("5573")
        );
        // Go: the GOFIPS140 snapshot names the Go Cryptographic Module.
        let mut g = sig("go-fips140", "go", Some("1.0.0"), true);
        g.name = Some("Go Cryptographic Module".into());
        let a = snap().assess(&with_signals("go-fips140", "1.0.0", vec![g]), today());
        assert_eq!(
            a.fips140.verdict,
            Verdict::Validated,
            "{}",
            a.fips140.summary
        );
        assert_eq!(
            best(&a.fips140).unwrap().module.certificate.as_deref(),
            Some("5247")
        );
    }

    #[test]
    fn register_listing_never_becomes_a_validation() {
        let name = "Look-aside Cryptography and Compression Engine";
        let mut s = sig("fips-mode", name, Some("1.0"), true);
        s.name = Some(name.into());
        let a = snap().assess(&with_signals(name, "1.0", vec![s, os_policy_on()]), today());
        assert_eq!(a.fips140.verdict, Verdict::Listed, "{}", a.fips140.summary);
        assert!(a.fips140.matches.is_empty());
        assert!(a.fips140.summary.contains("not claimed"));
    }

    #[test]
    fn signals_round_trip_as_json() {
        let mut s = sig("go-fips140", "go", Some("1.0.0"), true);
        s.source = Some("buildinfo".into());
        let j = serde_json::to_string(&s).unwrap();
        assert!(j.contains(r#""basis":"measured""#) && j.contains(r#""scope":"module""#));
        assert_eq!(serde_json::from_str::<FipsSignal>(&j).unwrap(), s);
        let p = serde_json::to_string(&os_policy_on()).unwrap();
        assert!(p.contains(r#""scope":"os-policy""#), "{p}");
        // Older queries without signals still parse.
        let q: Query = serde_json::from_str(r#"{"library":"openssl"}"#).unwrap();
        assert!(q.signals.is_empty());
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
