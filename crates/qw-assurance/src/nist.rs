//! NIST CMVP certificate page parsing, for the online status refresh.
//!
//! CMVP publishes no JSON/CSV export; each certificate page
//! (`https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/<N>`)
//! renders its facts as `label / value` rows in a "Details" panel. Only the
//! fields that change after validation are read here — status, sunset date,
//! historical / revoked reason — plus the identity fields used to sanity-check
//! that the page is the expected certificate.
//!
//! The fetch itself is left to the caller (the gateway and CLI already carry
//! an HTTP client, and air-gapped deployments must not fetch at all).

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

/// User-Agent for certificate page requests (CSRC sheds anonymous bursts).
pub const USER_AGENT: &str = concat!("quantawatch-assurance/", env!("CARGO_PKG_VERSION"));

/// Attempts per certificate page, and the back-off base between them (the
/// CSRC front end answers bursts with HTTP 503).
pub const FETCH_ATTEMPTS: u32 = 3;
pub const RETRY_BACKOFF_SECS: u64 = 5;

/// Certificate page URL for a CMVP certificate number.
pub fn certificate_url(cert: &str) -> String {
    format!(
        "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/{}",
        cert.trim()
    )
}

/// What a certificate page says right now.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveStatus {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standard: Option<String>,
    /// `active` | `historical` | `revoked` | `unknown`
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sunset_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub historical_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overall_level: Option<String>,
}

fn row_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?s)<div class="col-md-3">(.*?)</div>\s*<div class="col-md-9"[^>]*>(.*?)</div>"#,
        )
        .expect("static regex")
    })
}

fn tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)<[^>]*>").expect("static regex"))
}

/// Strip tags, decode the handful of entities CSRC uses, collapse whitespace.
pub fn text_of(fragment: &str) -> String {
    let t = tag_re().replace_all(fragment, " ");
    let t = t
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#x27;", "'");
    t.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `M/D/YYYY` (CSRC's format) -> `YYYY-MM-DD`; anything else unchanged.
pub fn iso_date(s: &str) -> String {
    let parts: Vec<&str> = s.trim().split('/').collect();
    if let [m, d, y] = parts.as_slice() {
        if let (Ok(m), Ok(d), Ok(y)) = (m.parse::<u32>(), d.parse::<u32>(), y.parse::<i32>()) {
            if let Some(date) = chrono::NaiveDate::from_ymd_opt(y, m, d) {
                return date.format("%Y-%m-%d").to_string();
            }
        }
    }
    s.trim().to_string()
}

/// Parse a CMVP certificate page. `None` when the page has no Details rows
/// or no Status (not a certificate page, an error page, a bot challenge).
pub fn parse_certificate_page(html: &str) -> Option<LiveStatus> {
    let start = html.find(">Details<").unwrap_or(0);
    let body = &html[start..];
    let end = body.find(">Vendor<").unwrap_or(body.len());
    let body = &body[..end];
    let mut out = LiveStatus::default();
    let mut seen_status = false;
    for cap in row_re().captures_iter(body) {
        let label = text_of(&cap[1]);
        let value = text_of(&cap[2]);
        if value.is_empty() {
            continue;
        }
        match label.as_str() {
            "Module Name" => out.module_name = Some(value),
            "Standard" => out.standard = Some(value),
            "Status" => {
                seen_status = true;
                let s = value.to_lowercase();
                out.status = match s.as_str() {
                    "active" | "historical" | "revoked" => s,
                    _ => "unknown".into(),
                };
            }
            "Sunset Date" => out.sunset_date = Some(iso_date(&value)),
            "Historical Reason" | "Revoked Reason" => out.historical_reason = Some(value),
            "Overall Level" => out.overall_level = Some(value),
            _ => {}
        }
    }
    seen_status.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIVE: &str = include_str!("../testdata/cmvp-certificate-4985.html");
    const HISTORICAL: &str = include_str!("../testdata/cmvp-certificate-4282.html");

    #[test]
    fn parses_an_active_certificate() {
        let s = parse_certificate_page(ACTIVE).unwrap();
        assert_eq!(s.status, "active");
        assert_eq!(s.sunset_date.as_deref(), Some("2030-03-10"));
        assert_eq!(s.module_name.as_deref(), Some("OpenSSL FIPS Provider"));
        assert_eq!(s.standard.as_deref(), Some("FIPS 140-3"));
        assert_eq!(s.overall_level.as_deref(), Some("1"));
        assert_eq!(s.historical_reason, None);
    }

    #[test]
    fn parses_a_historical_certificate() {
        let s = parse_certificate_page(HISTORICAL).unwrap();
        assert_eq!(s.status, "historical");
        assert_eq!(s.sunset_date, None);
        assert_eq!(
            s.historical_reason.as_deref(),
            Some("Moved to historical list due to sunsetting")
        );
        assert_eq!(s.standard.as_deref(), Some("FIPS 140-2"));
    }

    #[test]
    fn rejects_non_certificate_pages() {
        assert!(parse_certificate_page("<html>Just a moment...</html>").is_none());
        assert_eq!(iso_date("3/10/2030"), "2030-03-10");
        assert_eq!(iso_date("soon"), "soon");
        assert_eq!(
            certificate_url("4985"),
            "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4985"
        );
    }
}
