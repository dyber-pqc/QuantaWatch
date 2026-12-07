//! The full public-register index: every NIST CMVP certificate (active,
//! historical, revoked; FIPS 140-1 / 140-2 / 140-3), the CMVP "Modules In
//! Process" and "Implementation Under Test" lists, every Common Criteria
//! portal product (certified and archived) and the ENISA EUCC register, as of
//! one retrieval date.
//!
//! The curated snapshot (`assurance-snapshot.json`) knows module *families*
//! and validated *versions*; the registers know neither — they list a
//! certificate number, vendor, module name, standard, status and dates. So
//! this index answers a narrower but exhaustive question: "is a module of
//! this name on the register, and with what status?" A name match never
//! claims validation (the version is not checked); the absence of any match
//! *is* meaningful — "not listed as of `<retrieved>`" — because every entry
//! of those registers is here.
//!
//! Data: `data/register-index.json.gz`, built by
//! `tools/assurance/build_snapshot.py --register-out` from the registers'
//! list / search pages and CSV exports. Rows are arrays in the order of
//! [`FIELDS`]; trailing empty columns are dropped.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};

use crate::{norm, Source};

/// The index compiled into the binary (gzip-compressed JSON).
pub const REGISTER_GZ: &[u8] = include_bytes!("../data/register-index.json.gz");

/// Index schema this crate reads.
pub const REGISTER_SCHEMA: u32 = 1;

/// Column order of an index row.
pub const FIELDS: [&str; 13] = [
    "register", "id", "vendor", "name", "standard", "status", "type", "level", "date", "updated",
    "sunset", "detail", "url",
];

/// NIST CMVP certificates (`status`: `active` | `historical` | `revoked`).
pub const CMVP: &str = "cmvp";
/// NIST CMVP Modules In Process list (`status`: `in_process`).
pub const CMVP_MIP: &str = "cmvp-mip";
/// NIST CMVP Implementation Under Test list (`status`: `in_process`).
pub const CMVP_IUT: &str = "cmvp-iut";
/// Common Criteria portal (`status`: `active` | `archived`).
pub const CC: &str = "cc";
/// ENISA EUCC register (`status`: `active` | `expired`).
pub const EUCC: &str = "eucc";

/// Registers searched for the FIPS 140 program.
pub const FIPS_REGISTERS: &[&str] = &[CMVP, CMVP_MIP, CMVP_IUT];
/// Registers searched for Common Criteria / EUCC.
pub const CC_REGISTERS: &[&str] = &[CC, EUCC];

const CMVP_BASE: &str = "https://csrc.nist.gov/projects/cryptographic-module-validation-program";
const CC_FILES: &str = "https://www.commoncriteriaportal.org/files/epfiles/";

/// One register entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegisterEntry {
    /// [`CMVP`] | [`CMVP_MIP`] | [`CMVP_IUT`] | [`CC`] | [`EUCC`]
    pub register: String,
    /// Certificate number / identifier (none for MIP / IUT / CC entries).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub vendor: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standard: Option<String>,
    /// `active` | `historical` | `revoked` | `in_process` | `archived` | `expired`
    pub status: String,
    /// CMVP module type / CC category / EUCC product type.
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    pub module_type: Option<String>,
    /// CMVP overall level / CC assurance level / EUCC assurance level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<String>,
    /// Validation / certification / issuance / MIP-status / IUT date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub date: Option<String>,
    /// Latest validation update / CC maintenance date.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated: Option<String>,
    /// CC archive date / EUCC validity end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sunset: Option<String>,
    /// MIP phase, CC scheme, EUCC product version.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Where the entry can be checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl RegisterEntry {
    /// `CMVP #4985`, `EUCC EUCC-…`, `CMVP MIP`, `CC (NSCIB, 2024-05-01)`.
    pub fn label(&self) -> String {
        match self.register.as_str() {
            CMVP => format!("CMVP #{}", self.id.as_deref().unwrap_or("?")),
            CMVP_MIP => "CMVP Modules In Process".into(),
            CMVP_IUT => "CMVP Implementation Under Test".into(),
            EUCC => format!("EUCC {}", self.id.as_deref().unwrap_or("?")),
            _ => format!(
                "CC ({}{})",
                self.detail.as_deref().unwrap_or("scheme ?"),
                self.date
                    .as_deref()
                    .map(|d| format!(", certified {d}"))
                    .unwrap_or_default()
            ),
        }
    }
}

/// The index file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RegisterIndex {
    pub schema: u32,
    pub kind: String,
    /// The date every register was read (`YYYY-MM-DD`).
    pub retrieved: String,
    pub generator: String,
    pub notes: Vec<String>,
    pub sources: Vec<Source>,
    pub counts: BTreeMap<String, usize>,
    pub fields: Vec<String>,
    pub entries: Vec<RegisterEntry>,
}

/// Index summary for API / CLI output.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterInfo {
    pub retrieved: String,
    pub entries: usize,
    pub counts: BTreeMap<String, usize>,
    pub sources: Vec<Source>,
    pub notes: Vec<String>,
}

/// How closely a register entry's name matches the query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchStrength {
    /// Shares words with the query but is not a match; shown, never used
    /// for an outcome.
    Similar,
    /// Every query word found and the listed name is (nearly) the query.
    Strong,
    /// Same significant words.
    Exact,
}

/// One register entry considered for a query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterMatch {
    pub strength: MatchStrength,
    /// Weighted word overlap, 0–1 (two decimals).
    pub score: f64,
    pub reasons: Vec<String>,
    pub entry: RegisterEntry,
}

/// What the register search concluded for one program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegisterOutcome {
    /// A matching module holds an active certificate.
    ListedActive,
    /// Matching certificates exist, none active (CMVP historical, CC
    /// archived, EUCC expired).
    ListedHistorical,
    /// Only revoked certificates match.
    ListedRevoked,
    /// No certificate; the module is on the CMVP Modules In Process or
    /// Implementation Under Test list.
    InProcess,
    /// Nothing matches, but some entries have similar names (not claimed).
    SimilarOnly,
    /// Nothing on the searched registers matches, as of the retrieval date.
    NotListed,
}

/// The register search for one program.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterLookup {
    pub outcome: RegisterOutcome,
    /// Retrieval date of the index.
    pub as_of: String,
    /// The registers searched.
    pub registers: Vec<String>,
    /// Exact / strong matches first, then a few similar names.
    pub matches: Vec<RegisterMatch>,
}

impl RegisterLookup {
    /// The matches the outcome rests on (exact / strong).
    pub fn listed(&self) -> impl Iterator<Item = &RegisterMatch> {
        self.matches
            .iter()
            .filter(|m| m.strength >= MatchStrength::Strong)
    }
}

/// Words that say what kind of thing a module is, not which one.
const GENERIC: &[&str] = &[
    "a",
    "an",
    "and",
    "build",
    "by",
    "crypto",
    "cryptographic",
    "cryptography",
    "edition",
    "firmware",
    "fips",
    "for",
    "hardware",
    "implementation",
    "in",
    "lib",
    "library",
    "module",
    "modules",
    "of",
    "on",
    "provider",
    "release",
    "series",
    "software",
    "the",
    "ver",
    "version",
    "versions",
    "with",
];

/// Corporate suffixes ignored when comparing vendors.
const VENDOR_STOP: &[&str] = &[
    "a",
    "ab",
    "ag",
    "and",
    "as",
    "bhd",
    "bv",
    "co",
    "company",
    "corp",
    "corporation",
    "gmbh",
    "inc",
    "incorporated",
    "kg",
    "limited",
    "llc",
    "ltd",
    "nv",
    "of",
    "oy",
    "plc",
    "pte",
    "pty",
    "r",
    "s",
    "sa",
    "sas",
    "sdn",
    "spa",
    "srl",
    "the",
];

/// Significant words of a name, in order.
fn words(s: &str) -> Vec<String> {
    norm(s)
        .split(' ')
        .filter(|t| !t.is_empty() && !GENERIC.contains(t))
        .map(String::from)
        .collect()
}

fn vendor_words(s: &str) -> Vec<String> {
    norm(s)
        .split(' ')
        .filter(|t| !t.is_empty() && !VENDOR_STOP.contains(t))
        .map(String::from)
        .collect()
}

/// A word's weight in a name: plain numbers and `v<digits>` are version
/// noise (0), model numbers like `k7` / `ls2` count half, words count fully.
fn weight(t: &str) -> f64 {
    let digits = t.chars().filter(char::is_ascii_digit).count();
    let rest = t.strip_prefix('v').unwrap_or(t);
    if digits == t.len() || (!rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())) {
        0.0
    } else if digits > 0 {
        0.5
    } else {
        1.0
    }
}

/// Do two vendor names share a significant word?
pub fn vendor_matches(a: &str, b: &str) -> bool {
    let b = vendor_words(b);
    vendor_words(a).iter().any(|t| b.contains(t))
}

/// Precomputed search data for one entry.
#[derive(Debug, Clone, Default)]
struct Tokens {
    /// Significant words of the module name.
    name: Vec<String>,
    /// The name without the vendor's words ("Thales Luna K7" by Thales ->
    /// luna, k7) — unless that leaves nothing ("OpenSSL FIPS Provider" by
    /// the OpenSSL Corporation keeps openssl).
    own: Vec<String>,
    vendor: Vec<String>,
}

/// The index, ready to search.
#[derive(Debug, Clone, Default)]
pub struct Register {
    pub index: RegisterIndex,
    tokens: Vec<Tokens>,
    postings: HashMap<String, Vec<u32>>,
}

impl PartialEq for Register {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index
    }
}

fn cc_url(file: &str) -> String {
    let mut out = String::from(CC_FILES);
    for c in file.chars() {
        match c {
            ' ' => out.push_str("%20"),
            '#' => out.push_str("%23"),
            '?' => out.push_str("%3F"),
            '%' => out.push_str("%25"),
            c => out.push(c),
        }
    }
    out
}

impl Register {
    /// The index compiled into this build (decompressed once per process).
    pub fn embedded() -> Arc<Register> {
        static R: OnceLock<Arc<Register>> = OnceLock::new();
        R.get_or_init(|| {
            Arc::new(Register::from_bytes(REGISTER_GZ).expect("embedded register index is valid"))
        })
        .clone()
    }

    /// Parse an index file: gzip-compressed (as shipped) or plain JSON.
    pub fn from_bytes(bytes: &[u8]) -> Result<Register, String> {
        let text = if bytes.starts_with(&[0x1f, 0x8b]) {
            let mut s = String::new();
            flate2::read::GzDecoder::new(bytes)
                .read_to_string(&mut s)
                .map_err(|e| format!("invalid register index (gzip): {e}"))?;
            s
        } else {
            String::from_utf8(bytes.to_vec()).map_err(|e| format!("invalid register index: {e}"))?
        };
        let index: RegisterIndex =
            serde_json::from_str(&text).map_err(|e| format!("invalid register index JSON: {e}"))?;
        Register::new(index)
    }

    /// Validate an index and build its search tables.
    pub fn new(mut index: RegisterIndex) -> Result<Register, String> {
        if index.schema != REGISTER_SCHEMA {
            return Err(format!(
                "unsupported register index schema {} (this build reads {REGISTER_SCHEMA})",
                index.schema
            ));
        }
        if index.fields != FIELDS {
            return Err(format!(
                "register index columns {:?} are not the expected {FIELDS:?}",
                index.fields
            ));
        }
        if index.retrieved.is_empty() || index.entries.is_empty() {
            return Err("register index has no retrieval date or entries".into());
        }
        let mut tokens = Vec::with_capacity(index.entries.len());
        let mut postings: HashMap<String, Vec<u32>> = HashMap::new();
        for (i, e) in index.entries.iter_mut().enumerate() {
            if ![CMVP, CMVP_MIP, CMVP_IUT, CC, EUCC].contains(&e.register.as_str()) {
                return Err(format!(
                    "register index entry {i}: unknown register {}",
                    e.register
                ));
            }
            if e.url.is_none() {
                e.url = match e.register.as_str() {
                    CMVP => e.id.as_deref().map(crate::nist::certificate_url),
                    CMVP_MIP => Some(format!(
                        "{CMVP_BASE}/modules-in-process/modules-in-process-list"
                    )),
                    CMVP_IUT => Some(format!("{CMVP_BASE}/modules-in-process/iut-list")),
                    _ => None,
                };
            } else if let Some(u) = e.url.as_deref().filter(|u| !u.starts_with("http")) {
                e.url = Some(cc_url(u));
            }
            let name = dedup(words(&e.name));
            let vendor = dedup(vendor_words(&e.vendor));
            let own: Vec<String> = name
                .iter()
                .filter(|w| !vendor.contains(w))
                .cloned()
                .collect();
            let own = if own.iter().any(|w| weight(w) > 0.0) {
                own
            } else {
                name.clone()
            };
            let t = Tokens { name, own, vendor };
            for w in t.name.iter().chain(t.vendor.iter()) {
                let p = postings.entry(w.clone()).or_default();
                if p.last() != Some(&(i as u32)) {
                    p.push(i as u32);
                }
            }
            tokens.push(t);
        }
        Ok(Register {
            index,
            tokens,
            postings,
        })
    }

    pub fn info(&self) -> RegisterInfo {
        RegisterInfo {
            retrieved: self.index.retrieved.clone(),
            entries: self.index.entries.len(),
            counts: self.index.counts.clone(),
            sources: self.index.sources.clone(),
            notes: self.index.notes.clone(),
        }
    }

    /// Search `registers` for a module name (optionally vendor / version).
    /// Conservative: an entry is `Strong` / `Exact` only when every
    /// significant query word is in its name or vendor and its name is
    /// (nearly) the query; partial overlaps are at most `Similar`.
    pub fn search(
        &self,
        library: &str,
        vendor: Option<&str>,
        version: Option<&str>,
        registers: &[&str],
    ) -> Vec<RegisterMatch> {
        let q_seq = words(library);
        let q = dedup(q_seq.clone());
        if q.iter().all(|t| weight(t) == 0.0) {
            return Vec::new();
        }
        let mut cand: Vec<u32> = q
            .iter()
            .filter_map(|t| self.postings.get(t))
            .flatten()
            .copied()
            .collect();
        cand.sort_unstable();
        cand.dedup();
        let qv = version.map(crate::norm_version).filter(|v| !v.is_empty());
        let mut out = Vec::new();
        let mut vendor_only: Vec<u32> = Vec::new();
        for i in cand {
            let e = &self.index.entries[i as usize];
            if !registers.contains(&e.register.as_str()) {
                continue;
            }
            let t = &self.tokens[i as usize];
            // Query words in the module's own name (vendor words in the
            // name only identify the vendor) — the evidence for a match.
            let in_name: Vec<&String> = q.iter().filter(|w| t.own.contains(w)).collect();
            let unmatched: Vec<&String> = q
                .iter()
                .filter(|w| !t.name.contains(w) && !t.vendor.contains(w))
                .collect();
            if in_name.iter().all(|w| weight(w) == 0.0) {
                if unmatched.is_empty() && q.iter().any(|w| t.vendor.contains(w)) {
                    // The query names this vendor, not a module: never a
                    // match, but "not listed" would be wrong.
                    vendor_only.push(i);
                }
                continue; // only the vendor or a number in common
            }
            let name_w: f64 = t.own.iter().map(|w| weight(w)).sum();
            let matched_w: f64 = in_name.iter().map(|w| weight(w)).sum();
            let unmatched_w: f64 = unmatched.iter().map(|w| weight(w).max(0.5)).sum();
            let score = matched_w / (name_w + unmatched_w);
            // The listed name starts with the query (after optional leading
            // vendor words): "Marvell LS2 HSM, Hardware version …". Only for
            // queries of more than one word.
            let name_seq = words(&e.name);
            let skip = name_seq
                .iter()
                .take_while(|w| t.vendor.contains(w) && q_seq.first().is_none_or(|f| f != *w))
                .count();
            let q_w: f64 = q.iter().map(|w| weight(w)).sum();
            let starts = name_seq[skip..].starts_with(&q_seq);
            let prefix = q_w >= 1.5 && starts;
            // A model number (`pm9d3a`, `ls2`) found in the name is worth
            // showing even in a long listing; a long word only in a short one.
            let model = in_name
                .iter()
                .any(|w| w.len() >= 3 && w.chars().any(|c| c.is_ascii_digit()) && weight(w) > 0.0);
            let long_word = in_name.iter().any(|w| w.len() >= 6 && weight(w) == 1.0);
            let mut strength = if unmatched.is_empty() && score >= 0.999 {
                MatchStrength::Exact
            } else if unmatched.is_empty() && (score >= 0.75 || prefix) {
                MatchStrength::Strong
            } else if score >= 0.5
                || (unmatched.is_empty() && (model || (long_word && score >= 0.25)))
            {
                MatchStrength::Similar
            } else {
                continue;
            };
            let mut reasons = vec![match strength {
                MatchStrength::Exact => "listed name has the same significant words".to_string(),
                MatchStrength::Strong if prefix => "listed name begins with the query".to_string(),
                MatchStrength::Strong => "every query word is in the listed name".to_string(),
                MatchStrength::Similar if !unmatched.is_empty() => format!(
                    "similar name only: {} not in the listing",
                    unmatched
                        .iter()
                        .map(|w| format!("'{w}'"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                MatchStrength::Similar => {
                    "similar name only: the listed name has other significant words".to_string()
                }
            }];
            if let Some(qv) = vendor.filter(|v| !v.trim().is_empty()) {
                if vendor_matches(qv, &e.vendor) {
                    reasons.push(format!("vendor matches ({})", e.vendor));
                } else {
                    reasons.push(format!("vendor '{qv}' does not match '{}'", e.vendor));
                    strength = strength.min(MatchStrength::Similar);
                }
            }
            if let Some(v) = &qv {
                let hay = format!(
                    " {} ",
                    norm(&format!("{} {}", e.name, e.detail.as_deref().unwrap_or("")))
                );
                let nv = norm(v);
                if hay.contains(&format!(" {nv} ")) || hay.contains(&format!(" v{nv} ")) {
                    reasons.push(format!("version {v} appears in the listing"));
                }
            }
            out.push((
                starts,
                RegisterMatch {
                    strength,
                    score: (score * 100.0).round() / 100.0,
                    reasons,
                    entry: e.clone(),
                },
            ));
        }
        // Vendor-only hits are shown (a few, newest first) only when nothing
        // else resembles the query.
        if out.is_empty() && !vendor_only.is_empty() {
            vendor_only.sort_by(|a, b| {
                let (a, b) = (
                    &self.index.entries[*a as usize],
                    &self.index.entries[*b as usize],
                );
                status_rank(&b.status)
                    .cmp(&status_rank(&a.status))
                    .then(b.date.cmp(&a.date))
            });
            let n = vendor_only.len();
            out.extend(vendor_only.iter().take(5).map(|&i| {
                (
                    false,
                    RegisterMatch {
                        strength: MatchStrength::Similar,
                        score: 0.0,
                        reasons: vec![format!(
                            "the query names the vendor ({n} listing{}), not a module; give the module name",
                            if n == 1 { "" } else { "s" }
                        )],
                        entry: self.index.entries[i as usize].clone(),
                    },
                )
            }));
        }
        // Equal matches: a listed name that begins with the query ("OpenSSL
        // FIPS Provider") before one that merely contains it ("… Provider
        // for OpenSSL"), then active before inactive, newest first.
        out.sort_by(|(sa, a), (sb, b)| {
            b.strength
                .cmp(&a.strength)
                .then(b.score.total_cmp(&a.score))
                .then(sb.cmp(sa))
                .then(status_rank(&b.entry.status).cmp(&status_rank(&a.entry.status)))
                .then(b.entry.date.cmp(&a.entry.date))
        });
        out.into_iter().map(|(_, m)| m).collect()
    }

    /// The register outcome for one program.
    pub fn lookup(
        &self,
        library: &str,
        vendor: Option<&str>,
        version: Option<&str>,
        registers: &[&str],
    ) -> RegisterLookup {
        let all = self.search(library, vendor, version, registers);
        let (listed, similar): (Vec<_>, Vec<_>) = all
            .into_iter()
            .partition(|m| m.strength >= MatchStrength::Strong);
        // The outcome rests on the closest matches only: an exact name that
        // is revoked is not outweighed by a merely strong one that is active.
        let top = listed.first().map(|m| m.strength);
        let has = |s: &[&str]| {
            listed
                .iter()
                .filter(|m| Some(m.strength) == top)
                .any(|m| s.contains(&m.entry.status.as_str()))
        };
        let outcome = if has(&["active"]) {
            RegisterOutcome::ListedActive
        } else if has(&["historical", "archived", "expired"]) {
            RegisterOutcome::ListedHistorical
        } else if has(&["revoked"]) {
            RegisterOutcome::ListedRevoked
        } else if has(&["in_process"]) {
            RegisterOutcome::InProcess
        } else if !similar.is_empty() {
            RegisterOutcome::SimilarOnly
        } else {
            RegisterOutcome::NotListed
        };
        let mut matches: Vec<RegisterMatch> = listed.into_iter().take(12).collect();
        matches.extend(similar.into_iter().take(5));
        RegisterLookup {
            outcome,
            as_of: self.index.retrieved.clone(),
            registers: registers.iter().map(|s| s.to_string()).collect(),
            matches,
        }
    }
}

fn status_rank(s: &str) -> u8 {
    match s {
        "active" => 5,
        "in_process" => 4,
        "historical" | "archived" | "expired" => 3,
        "revoked" => 1,
        _ => 0,
    }
}

fn dedup(v: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    v.into_iter().filter(|w| seen.insert(w.clone())).collect()
}

/// Human name of a set of registers, for summaries.
pub fn registers_text(registers: &[String]) -> String {
    let mut parts = Vec::new();
    if registers.iter().any(|r| r == CMVP) {
        parts.push("the NIST CMVP register (active, historical and revoked certificates)");
    }
    match (
        registers.iter().any(|r| r == CMVP_MIP),
        registers.iter().any(|r| r == CMVP_IUT),
    ) {
        (true, true) => parts.push("the Modules In Process and Implementation Under Test lists"),
        (true, false) => parts.push("the Modules In Process list"),
        (false, true) => parts.push("the Implementation Under Test list"),
        _ => {}
    }
    if registers.iter().any(|r| r == CC) {
        parts.push("the Common Criteria portal (certified and archived products)");
    }
    if registers.iter().any(|r| r == EUCC) {
        parts.push("the ENISA EUCC register");
    }
    match parts.len() {
        0 => String::new(),
        1 => parts[0].to_string(),
        n => format!("{} or {}", parts[..n - 1].join(", "), parts[n - 1]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn index(rows: serde_json::Value) -> Register {
        let v = serde_json::json!({
            "schema": 1,
            "kind": "qw-assurance-register-index",
            "retrieved": "2026-12-07",
            "fields": FIELDS,
            "entries": rows,
        });
        Register::from_bytes(v.to_string().as_bytes()).unwrap()
    }

    fn sample() -> Register {
        index(serde_json::json!([
            [
                "cmvp",
                "100",
                "Acme Inc.",
                "Acme Widget Cryptographic Module",
                "FIPS 140-3",
                "active",
                "Software",
                "1",
                "2025-01-02"
            ],
            [
                "cmvp",
                "90",
                "Acme Inc.",
                "Acme Widget Cryptographic Module",
                "FIPS 140-2",
                "historical",
                "Software",
                "1",
                "2019-01-02",
                "2020-02-03"
            ],
            [
                "cmvp",
                "80",
                "Acme Inc.",
                "Acme Gadget 4",
                "FIPS 140-2",
                "revoked"
            ],
            [
                "cmvp",
                "81",
                "Acme Inc.",
                "Acme Gadget 5",
                "FIPS 140-3",
                "active"
            ],
            [
                "cmvp",
                "70",
                "Other Corp",
                "Widget Provider for Acme",
                "FIPS 140-3",
                "active"
            ],
            [
                "cmvp-mip",
                null,
                "Zeta GmbH",
                "Zeta Secure Core",
                "FIPS 140-3",
                "in_process",
                null,
                null,
                "2026-11-01",
                null,
                null,
                "Modules In Process: Review"
            ],
            [
                "cc",
                null,
                "Acme Inc.",
                "Acme Gateway v2.1",
                "Common Criteria",
                "archived",
                "Network Devices",
                "EAL2",
                "2018-01-01",
                null,
                "2023-01-01",
                "US",
                "Acme Gateway CR.pdf"
            ],
            [
                "eucc",
                "EUCC-1-2026-000001-I-00",
                "Beta AG",
                "Beta HSM 3.0",
                "EUCC",
                "active",
                "HSM",
                "High",
                "2026-01-01",
                null,
                "2031-01-01",
                "3.0",
                "https://certification.enisa.europa.eu/certificates/x_en"
            ]
        ]))
    }

    #[test]
    fn rows_are_arrays_with_trailing_columns_optional() {
        let r = sample();
        let e = &r.index.entries[0];
        assert_eq!(e.id.as_deref(), Some("100"));
        assert_eq!(e.module_type.as_deref(), Some("Software"));
        assert_eq!(e.updated, None);
        assert_eq!(
            e.url.as_deref(),
            Some("https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/100")
        );
        assert!(r.index.entries[5]
            .url
            .as_deref()
            .unwrap()
            .ends_with("modules-in-process-list"));
        assert_eq!(
            r.index.entries[6].url.as_deref(),
            Some("https://www.commoncriteriaportal.org/files/epfiles/Acme%20Gateway%20CR.pdf")
        );
        assert_eq!(r.index.entries[2].label(), "CMVP #80");
        assert!(r.index.entries[6]
            .label()
            .starts_with("CC (US, certified 2018-01-01"));
        // Serialised for the API as an object, with `type`.
        let v = serde_json::to_value(e).unwrap();
        assert_eq!(v["type"], "Software");
    }

    #[test]
    fn gzip_and_validation() {
        let plain = serde_json::to_vec(&sample().index).unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&plain).unwrap();
        let r = Register::from_bytes(&gz.finish().unwrap()).unwrap();
        assert_eq!(r.index.entries.len(), 8);
        let mut bad = sample().index;
        bad.schema = 9;
        assert!(Register::new(bad).unwrap_err().contains("schema"));
        let mut bad = sample().index;
        bad.fields.swap(0, 1);
        assert!(Register::new(bad).unwrap_err().contains("columns"));
        let mut bad = sample().index;
        bad.entries[0].register = "nope".into();
        assert!(Register::new(bad).is_err());
        assert!(Register::from_bytes(b"\x1f\x8bnot gzip").is_err());
    }

    #[test]
    fn word_weights_and_vendors() {
        assert_eq!(weight("openssl"), 1.0);
        assert_eq!(weight("k7"), 0.5);
        assert_eq!(weight("v4"), 0.0);
        assert_eq!(weight("2026"), 0.0);
        assert_eq!(
            words("The Acme FIPS Cryptographic Module v2.1"),
            ["acme", "v2", "1"]
        );
        assert!(vendor_matches("Acme", "Acme Inc."));
        assert!(!vendor_matches("Acme Ltd", "Other Corp"));
    }

    #[test]
    fn outcomes() {
        let r = sample();
        let l = r.lookup("Acme Widget", None, None, FIPS_REGISTERS);
        assert_eq!(l.outcome, RegisterOutcome::ListedActive);
        assert_eq!(l.matches[0].entry.id.as_deref(), Some("100"));
        assert_eq!(l.matches[0].strength, MatchStrength::Exact);
        // With the vendor named, another vendor's "Widget Provider for
        // Acme" is not listed.
        let l = r.lookup("Acme Widget", Some("Acme"), None, FIPS_REGISTERS);
        assert!(l.listed().all(|m| m.entry.vendor == "Acme Inc."));
        // Numbers in a name must match: Gadget 4 is revoked, Gadget 5 (active)
        // is only similar.
        let l = r.lookup("Acme Gadget 4", None, None, FIPS_REGISTERS);
        assert_eq!(l.outcome, RegisterOutcome::ListedRevoked);
        assert!(l.listed().all(|m| m.entry.id.as_deref() == Some("80")));
        let l = r.lookup("Zeta Secure Core", None, None, FIPS_REGISTERS);
        assert_eq!(l.outcome, RegisterOutcome::InProcess);
        let l = r.lookup("Zeta Secure Core Turbo", None, None, FIPS_REGISTERS);
        assert_eq!(l.outcome, RegisterOutcome::SimilarOnly);
        assert!(l
            .matches
            .iter()
            .all(|m| m.strength == MatchStrength::Similar));
        let l = r.lookup("Acme Gateway", None, Some("2.1"), CC_REGISTERS);
        assert_eq!(l.outcome, RegisterOutcome::ListedHistorical);
        assert!(l.matches[0]
            .reasons
            .iter()
            .any(|w| w.contains("version 2.1")));
        let l = r.lookup("Beta HSM", None, None, CC_REGISTERS);
        assert_eq!(l.outcome, RegisterOutcome::ListedActive);
        assert_eq!(l.matches[0].entry.register, EUCC);
        // Registers are kept apart.
        assert_eq!(
            r.lookup("Beta HSM", None, None, FIPS_REGISTERS).outcome,
            RegisterOutcome::NotListed
        );
        let l = r.lookup("libfoo", None, None, FIPS_REGISTERS);
        assert_eq!(l.outcome, RegisterOutcome::NotListed);
        assert!(l.matches.is_empty());
        assert_eq!(l.as_of, "2026-12-07");
        // Only generic words: nothing to search for.
        assert!(r
            .search("cryptographic module", None, None, FIPS_REGISTERS)
            .is_empty());
    }

    #[test]
    fn vendor_alone_is_never_a_match() {
        let l = sample().lookup("Acme", None, None, &[CC]);
        assert_eq!(l.outcome, RegisterOutcome::SimilarOnly);
        assert!(l.matches[0].reasons[0].contains("names the vendor"));
        // A vendor mismatch caps a match at similar.
        let l = sample().lookup("Zeta Secure Core", Some("Omega"), None, FIPS_REGISTERS);
        assert_eq!(l.outcome, RegisterOutcome::SimilarOnly);
    }

    #[test]
    fn registers_text_names_what_was_searched() {
        let all: Vec<String> = FIPS_REGISTERS.iter().map(|s| s.to_string()).collect();
        let t = registers_text(&all);
        assert!(t.contains("NIST CMVP register") && t.contains("Modules In Process"));
        let cc: Vec<String> = CC_REGISTERS.iter().map(|s| s.to_string()).collect();
        assert!(registers_text(&cc).contains("EUCC"));
    }
}
