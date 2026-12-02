//! PCR reference values.
//!
//! A verified quote proves which PCR values the TPM held; on its own it says
//! nothing about whether those values are *acceptable*. Two references:
//!
//! * [`PcrBaseline`] - the PCR values the enrolled AK quoted at enrollment
//!   (`qw tpm-enroll` stores it in the [`TpmEnrollment`](crate::TpmEnrollment)).
//!   A later quote that differs has *drifted*: firmware, boot loader or
//!   Secure Boot configuration changed since enrollment.
//! * [`PcrPolicy`] - an operator-written list of acceptable digests per PCR,
//!   several per PCR allowed (e.g. before and after a firmware update).
//!
//! [`PcrReport`] compares a quote's PCRs against either or both.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::PcrValue;

/// PCR values recorded at enrollment from a fresh quote by the enrolled AK.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PcrBaseline {
    /// PCR bank of the values ("sha256").
    pub pcr_bank: String,
    pub pcrs: Vec<PcrValue>,
    /// RFC 3339 time the baseline quote was taken.
    #[serde(default)]
    pub captured_at: String,
    /// The TPM's reset / restart counters at that time (informational).
    #[serde(default)]
    pub reset_count: u32,
    #[serde(default)]
    pub restart_count: u32,
}

/// Acceptable digests per PCR. JSON form:
///
/// ```json
/// {
///   "description": "fleet firmware 1.2 and 1.3",
///   "pcrBank": "sha256",
///   "pcrs": {
///     "0": ["<64 hex>", "<64 hex>"],
///     "7": "<64 hex>"
///   }
/// }
/// ```
///
/// `pcrBank` defaults to `sha256` (the only bank QuantaWatch quotes); each PCR
/// maps to one digest or a list of digests, any of which is accepted. PCRs not
/// listed are not constrained.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PcrPolicy {
    pub description: Option<String>,
    pub pcr_bank: String,
    /// PCR index -> accepted digests (lowercase hex).
    pub pcrs: BTreeMap<u8, Vec<String>>,
}

fn normalize_digest(s: &str, bytes: usize) -> Result<String, String> {
    let t = s.trim();
    let t = t
        .strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t);
    let raw = hex::decode(t).map_err(|_| format!("'{s}' is not hex"))?;
    if raw.len() != bytes {
        return Err(format!(
            "'{s}' is {} bytes, expected a {bytes}-byte digest",
            raw.len()
        ));
    }
    Ok(hex::encode(raw))
}

fn digest_size(bank: &str) -> Option<usize> {
    match bank {
        "sha1" => Some(20),
        "sha256" => Some(32),
        "sha384" => Some(48),
        "sha512" => Some(64),
        _ => None,
    }
}

impl PcrPolicy {
    /// Parse and validate the JSON form.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let v: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("not valid JSON: {e}"))?;
        let obj = v
            .as_object()
            .ok_or("a PCR policy is a JSON object with a \"pcrs\" map")?;
        for key in obj.keys() {
            if !matches!(key.as_str(), "description" | "pcrBank" | "pcrs") {
                return Err(format!(
                    "unknown field \"{key}\" (expected description, pcrBank, pcrs)"
                ));
            }
        }
        let pcr_bank = match obj.get("pcrBank") {
            None => "sha256".to_string(),
            Some(b) => b
                .as_str()
                .ok_or("pcrBank must be a string")?
                .to_ascii_lowercase(),
        };
        let size = digest_size(&pcr_bank).ok_or(format!("unknown PCR bank '{pcr_bank}'"))?;
        let description = match obj.get("description") {
            None | Some(serde_json::Value::Null) => None,
            Some(d) => Some(
                d.as_str()
                    .ok_or("description must be a string")?
                    .to_string(),
            ),
        };
        let map = obj
            .get("pcrs")
            .and_then(|p| p.as_object())
            .ok_or("missing \"pcrs\": an object mapping PCR index to digest(s)")?;
        let mut pcrs = BTreeMap::new();
        for (key, val) in map {
            let k = key.trim();
            let k = k
                .strip_prefix("pcr")
                .or_else(|| k.strip_prefix("PCR"))
                .unwrap_or(k);
            let index: u8 = k
                .parse()
                .ok()
                .filter(|i| *i < 24)
                .ok_or(format!("\"{key}\" is not a PCR index 0-23"))?;
            let raw: Vec<&str> = match val {
                serde_json::Value::String(s) => vec![s.as_str()],
                serde_json::Value::Array(a) => a
                    .iter()
                    .map(|d| {
                        d.as_str()
                            .ok_or(format!("PCR {index}: digests must be strings"))
                    })
                    .collect::<Result<_, _>>()?,
                _ => {
                    return Err(format!(
                        "PCR {index}: expected a digest or a list of digests"
                    ))
                }
            };
            if raw.is_empty() {
                return Err(format!(
                    "PCR {index}: empty list (no value would be accepted)"
                ));
            }
            let mut digests = Vec::new();
            for d in raw {
                let d = normalize_digest(d, size).map_err(|e| format!("PCR {index}: {e}"))?;
                if !digests.contains(&d) {
                    digests.push(d);
                }
            }
            if pcrs.insert(index, digests).is_some() {
                return Err(format!("PCR {index} is listed twice"));
            }
        }
        if pcrs.is_empty() {
            return Err("\"pcrs\" lists no PCRs".into());
        }
        Ok(Self {
            description,
            pcr_bank,
            pcrs,
        })
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::from_json(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// The JSON form, e.g. to seed a policy from an enrollment baseline.
    pub fn to_json(&self) -> serde_json::Value {
        let pcrs: serde_json::Map<String, serde_json::Value> = self
            .pcrs
            .iter()
            .map(|(i, d)| (i.to_string(), serde_json::json!(d)))
            .collect();
        let mut v = serde_json::json!({ "pcrBank": self.pcr_bank, "pcrs": pcrs });
        if let Some(d) = &self.description {
            v["description"] = serde_json::json!(d);
        }
        v
    }
}

/// Outcome of comparing one PCR against one reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compare {
    Match,
    Differs,
    /// The reference names this PCR but the quote does not cover it.
    NotQuoted,
}

/// One PCR across the quote and the references.
#[derive(Debug, Clone, PartialEq)]
pub struct PcrRow {
    pub index: u8,
    /// The quoted value (None: the quote does not cover this PCR).
    pub value: Option<String>,
    /// The enrollment baseline's value, if the baseline has this PCR.
    pub baseline: Option<String>,
    /// The digests the policy accepts, if the policy constrains this PCR.
    pub allowed: Option<Vec<String>>,
}

impl PcrRow {
    pub fn baseline_result(&self) -> Option<Compare> {
        let b = self.baseline.as_ref()?;
        Some(match &self.value {
            None => Compare::NotQuoted,
            Some(v) if v.eq_ignore_ascii_case(b) => Compare::Match,
            Some(_) => Compare::Differs,
        })
    }
    pub fn policy_result(&self) -> Option<Compare> {
        let allowed = self.allowed.as_ref()?;
        Some(match &self.value {
            None => Compare::NotQuoted,
            Some(v) if allowed.iter().any(|a| a.eq_ignore_ascii_case(v)) => Compare::Match,
            Some(_) => Compare::Differs,
        })
    }
}

/// A quote's PCRs compared against a baseline and/or a policy.
#[derive(Debug, Clone, PartialEq)]
pub struct PcrReport {
    /// Every PCR the quote, the baseline or the policy mentions, ascending.
    pub rows: Vec<PcrRow>,
    pub has_baseline: bool,
    pub has_policy: bool,
}

impl PcrReport {
    /// Compare `quoted` (bank `bank`) against the references. Fails if a
    /// reference is for a different PCR bank.
    pub fn new(
        bank: &str,
        quoted: &[PcrValue],
        baseline: Option<&PcrBaseline>,
        policy: Option<&PcrPolicy>,
    ) -> Result<Self, String> {
        if let Some(b) = baseline {
            if !b.pcr_bank.eq_ignore_ascii_case(bank) {
                return Err(format!(
                    "the enrollment baseline is for the {} bank but the quote covers {bank}",
                    b.pcr_bank
                ));
            }
        }
        if let Some(p) = policy {
            if !p.pcr_bank.eq_ignore_ascii_case(bank) {
                return Err(format!(
                    "the PCR policy is for the {} bank but the quote covers {bank}",
                    p.pcr_bank
                ));
            }
        }
        let mut rows: BTreeMap<u8, PcrRow> = BTreeMap::new();
        for p in quoted {
            rows.entry(p.index)
                .or_insert_with(|| empty_row(p.index))
                .value = Some(p.value.to_ascii_lowercase());
        }
        if let Some(b) = baseline {
            for p in &b.pcrs {
                rows.entry(p.index)
                    .or_insert_with(|| empty_row(p.index))
                    .baseline = Some(p.value.to_ascii_lowercase());
            }
        }
        if let Some(pol) = policy {
            for (i, d) in &pol.pcrs {
                rows.entry(*i).or_insert_with(|| empty_row(*i)).allowed = Some(d.clone());
            }
        }
        Ok(Self {
            rows: rows.into_values().collect(),
            has_baseline: baseline.is_some(),
            has_policy: policy.is_some(),
        })
    }

    fn indices(&self, f: impl Fn(&PcrRow) -> bool) -> Vec<u8> {
        self.rows.iter().filter(|r| f(r)).map(|r| r.index).collect()
    }

    /// PCRs the baseline covers.
    pub fn baseline_compared(&self) -> Vec<u8> {
        self.indices(|r| r.baseline.is_some())
    }
    /// PCRs whose quoted value differs from (or is missing against) the
    /// baseline.
    pub fn drifted(&self) -> Vec<u8> {
        self.indices(|r| matches!(r.baseline_result(), Some(c) if c != Compare::Match))
    }
    /// Drifted PCRs the policy does not explicitly accept.
    pub fn unexplained_drift(&self) -> Vec<u8> {
        self.indices(|r| {
            matches!(r.baseline_result(), Some(c) if c != Compare::Match)
                && r.policy_result() != Some(Compare::Match)
        })
    }
    /// PCRs the policy constrains.
    pub fn policy_compared(&self) -> Vec<u8> {
        self.indices(|r| r.allowed.is_some())
    }
    /// PCRs whose quoted value the policy does not accept (or that the policy
    /// names but the quote does not cover).
    pub fn policy_violations(&self) -> Vec<u8> {
        self.indices(|r| matches!(r.policy_result(), Some(c) if c != Compare::Match))
    }
    /// Quoted PCRs that neither reference covers.
    pub fn unchecked(&self) -> Vec<u8> {
        self.indices(|r| r.value.is_some() && r.baseline.is_none() && r.allowed.is_none())
    }

    /// The verdict: every policy constraint holds, and there is no baseline
    /// drift the policy does not accept (unless `allow_drift`).
    pub fn passes(&self, allow_drift: bool) -> bool {
        self.policy_violations().is_empty() && (allow_drift || self.unexplained_drift().is_empty())
    }
}

fn empty_row(index: u8) -> PcrRow {
    PcrRow {
        index,
        value: None,
        baseline: None,
        allowed: None,
    }
}

/// Compact rendering of a PCR index list: "0-7", "0, 2, 4-6".
pub fn format_indices(v: &[u8]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < v.len() {
        let start = v[i];
        let mut end = start;
        while i + 1 < v.len() && v[i + 1] == end + 1 {
            i += 1;
            end = v[i];
        }
        out.push(if start == end {
            start.to_string()
        } else {
            format!("{start}-{end}")
        });
        i += 1;
    }
    out.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(b: u8) -> String {
        hex::encode([b; 32])
    }

    fn quoted() -> Vec<PcrValue> {
        (0u8..8)
            .map(|i| PcrValue {
                index: i,
                value: d(i),
            })
            .collect()
    }

    fn baseline(values: Vec<PcrValue>) -> PcrBaseline {
        PcrBaseline {
            pcr_bank: "sha256".into(),
            pcrs: values,
            captured_at: "2026-01-01T00:00:00Z".into(),
            reset_count: 1,
            restart_count: 0,
        }
    }

    #[test]
    fn policy_json_parses_and_validates() {
        let p = PcrPolicy::from_json(&format!(
            r#"{{"description":"fw","pcrs":{{"0":["{}","0x{}"],"pcr7":"{}"}}}}"#,
            d(0),
            d(0xAA).to_uppercase(),
            d(7)
        ))
        .unwrap();
        assert_eq!(p.pcr_bank, "sha256");
        assert_eq!(p.pcrs[&0], vec![d(0), d(0xaa)]);
        assert_eq!(p.pcrs[&7], vec![d(7)]);
        assert_eq!(PcrPolicy::from_json(&p.to_json().to_string()).unwrap(), p);

        for bad in [
            r#"[]"#.to_string(),
            r#"{"pcrs":{}}"#.to_string(),
            r#"{"pcr":{"0":"00"}}"#.to_string(),
            format!(r#"{{"pcrs":{{"24":"{}"}}}}"#, d(0)),
            r#"{"pcrs":{"0":"abcd"}}"#.to_string(),
            r#"{"pcrs":{"0":[]}}"#.to_string(),
            format!(r#"{{"pcrBank":"md5","pcrs":{{"0":"{}"}}}}"#, d(0)),
        ] {
            assert!(PcrPolicy::from_json(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unchanged_pcrs_match_the_baseline() {
        let q = quoted();
        let r = PcrReport::new("sha256", &q, Some(&baseline(q.clone())), None).unwrap();
        assert_eq!(r.baseline_compared(), (0..8).collect::<Vec<u8>>());
        assert!(r.drifted().is_empty());
        assert!(r.passes(false));
        assert!(r.unchecked().is_empty());
    }

    #[test]
    fn drift_fails_unless_allowed_or_accepted_by_policy() {
        let mut q = quoted();
        let base = baseline(q.clone());
        q[7].value = d(0x77); // Secure Boot policy changed
        let r = PcrReport::new("sha256", &q, Some(&base), None).unwrap();
        assert_eq!(r.drifted(), vec![7]);
        assert!(!r.passes(false));
        assert!(r.passes(true));

        // The policy explicitly accepts the new PCR 7 value (and the old one).
        let pol =
            PcrPolicy::from_json(&format!(r#"{{"pcrs":{{"7":["{}","{}"]}}}}"#, d(7), d(0x77)))
                .unwrap();
        let r = PcrReport::new("sha256", &q, Some(&base), Some(&pol)).unwrap();
        assert_eq!(r.drifted(), vec![7]);
        assert!(r.unexplained_drift().is_empty());
        assert!(r.passes(false));
    }

    #[test]
    fn policy_mismatch_fails_even_with_allow_drift() {
        let q = quoted();
        let pol = PcrPolicy::from_json(&format!(
            r#"{{"pcrs":{{"0":"{}","4":["{}","{}"],"12":"{}"}}}}"#,
            d(0),
            d(1),
            d(2),
            d(12)
        ))
        .unwrap();
        let r = PcrReport::new("sha256", &q, None, Some(&pol)).unwrap();
        assert_eq!(r.policy_compared(), vec![0, 4, 12]);
        // PCR 4 holds neither accepted value; PCR 12 is not in the quote.
        assert_eq!(r.policy_violations(), vec![4, 12]);
        assert_eq!(
            r.rows
                .iter()
                .find(|x| x.index == 12)
                .unwrap()
                .policy_result(),
            Some(Compare::NotQuoted)
        );
        assert!(!r.passes(true));
        assert_eq!(r.unchecked(), vec![1, 2, 3, 5, 6, 7]);
    }

    #[test]
    fn bank_mismatch_is_an_error() {
        let mut b = baseline(quoted());
        b.pcr_bank = "sha1".into();
        assert!(PcrReport::new("sha256", &quoted(), Some(&b), None).is_err());
    }

    #[test]
    fn indices_format_compactly() {
        assert_eq!(format_indices(&[0, 1, 2, 3, 4, 5, 6, 7]), "0-7");
        assert_eq!(format_indices(&[0, 2, 4, 5, 6]), "0, 2, 4-6");
        assert_eq!(format_indices(&[]), "");
    }
}
