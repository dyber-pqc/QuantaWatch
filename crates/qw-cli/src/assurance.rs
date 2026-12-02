//! `qw assurance <library> [version]` — FIPS 140 / Common Criteria / EUCC
//! validation status for a crypto library, module or HSM, from the offline
//! snapshot bundled in `qw-assurance` (optionally re-checking the matched
//! CMVP certificates' live status with `--online`).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Args;

use qw_assurance::{nist, Assessment, Confidence, ProgramResult, Query, Snapshot, Verdict};

#[derive(Args)]
pub struct AssuranceArgs {
    /// Library / module / device name or scanner component id
    /// (e.g. openssl, "OpenSSL FIPS Provider", bc-fips, boringssl, aws-lc,
    /// "windows cng", "Thales Luna K7")
    pub library: String,
    /// Version (library, module or firmware version)
    pub version: Option<String>,
    /// Vendor, checked against the certificate's vendor
    #[arg(long)]
    pub vendor: Option<String>,
    /// Platform for OS-specific modules (e.g. rhel9, "ubuntu 22.04")
    #[arg(long)]
    pub platform: Option<String>,
    /// FIPS build / provider / mode signal (repeatable), e.g. --marker fips
    /// --marker bc-fips --marker GOFIPS140
    #[arg(long = "marker")]
    pub markers: Vec<String>,
    /// Use this snapshot file instead of the bundled one
    #[arg(long)]
    pub snapshot: Option<PathBuf>,
    /// Re-read the matched CMVP certificates' status from csrc.nist.gov
    #[arg(long)]
    pub online: bool,
    /// Print the full JSON assessment
    #[arg(long)]
    pub json: bool,
    /// Exit 1 unless a FIPS 140 validation is claimed (CI gate)
    #[arg(long)]
    pub require_validated: bool,
}

/// Run the command; returns the process exit code.
pub async fn run(a: AssuranceArgs) -> Result<i32> {
    let mut snap = match &a.snapshot {
        Some(p) => Snapshot::from_json(
            &std::fs::read_to_string(p).with_context(|| format!("reading {}", p.display()))?,
        )
        .map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?,
        None => Snapshot::embedded(),
    };
    let query = Query {
        library: a.library.clone(),
        version: a.version.clone(),
        vendor: a.vendor.clone(),
        platform: a.platform.clone(),
        markers: a.markers.clone(),
    };
    let today = chrono::Utc::now().date_naive();
    let mut assessment = snap.assess(&query, today);

    if a.online {
        let certs: Vec<String> = assessment
            .fips140
            .matches
            .iter()
            .filter(|m| m.confidence >= Confidence::Medium)
            .filter_map(|m| m.module.certificate.clone())
            .collect();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent(nist::USER_AGENT)
            .build()?;
        let checked = today.format("%Y-%m-%d").to_string();
        for (i, cert) in certs.iter().enumerate() {
            if i > 0 {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            let url = nist::certificate_url(cert);
            let mut page = None;
            for attempt in 0..nist::FETCH_ATTEMPTS {
                if attempt > 0 {
                    let wait = nist::RETRY_BACKOFF_SECS * u64::from(attempt);
                    tokio::time::sleep(Duration::from_secs(wait)).await;
                }
                if let Ok(r) = http.get(&url).send().await {
                    if r.status().is_success() {
                        page = r.text().await.ok();
                        break;
                    }
                }
            }
            match page.as_deref().and_then(nist::parse_certificate_page) {
                Some(live) => {
                    snap.apply_live(cert, &live, &checked);
                }
                None => eprintln!("warning: could not read {url}; keeping the snapshot status"),
            }
        }
        assessment = snap.assess(&query, today);
    }

    if a.json {
        let mut v = serde_json::to_value(&assessment)?;
        v["snapshot"] = serde_json::to_value(snap.info())?;
        println!("{}", serde_json::to_string_pretty(&v)?);
    } else {
        print!("{}", render(&assessment, &snap));
    }
    let claimed = assessment
        .fips140
        .matches
        .first()
        .is_some_and(|m| m.claims_validation);
    Ok(if a.require_validated && !claimed {
        1
    } else {
        0
    })
}

fn verdict_label(v: Verdict) -> &'static str {
    match v {
        Verdict::Validated => "VALIDATED",
        Verdict::ValidatedHistorical => "VALIDATED (HISTORICAL)",
        Verdict::Revoked => "REVOKED",
        Verdict::Candidate => "CANDIDATE (not claimed)",
        Verdict::NoMatchingVersion => "NO MATCHING VERSION",
        Verdict::VersionRequired => "VERSION REQUIRED",
        Verdict::NotInSnapshot => "NOT IN SNAPSHOT",
    }
}

fn program(out: &mut String, title: &str, p: &ProgramResult) {
    out.push_str(&format!(
        "\n{title}: {}\n  {}\n",
        verdict_label(p.verdict),
        p.summary
    ));
    for m in p.matches.iter().take(6) {
        let md = &m.module;
        let id = md
            .certificate
            .clone()
            .or_else(|| md.portal_id.clone())
            .unwrap_or_else(|| md.id.clone());
        out.push_str(&format!(
            "\n  [{}] {} {} — {} ({})\n",
            format!("{:?}", m.confidence).to_lowercase(),
            match md.program.as_str() {
                "fips140" => "CMVP",
                "cc" => "CC",
                _ => "EUCC",
            },
            id,
            md.module_name.clone().unwrap_or_default(),
            md.vendor.clone().unwrap_or_default(),
        ));
        let mut facts = vec![md.status.clone()];
        if let Some(s) = &md.standard {
            facts.push(s.clone());
        }
        if let Some(l) = &md.level {
            facts.push(format!("level {l}"));
        }
        if let Some(s) = &md.sunset_date {
            facts.push(format!("sunset {s}"));
        }
        if let Some(c) = &md.status_checked {
            facts.push(format!("status checked {c}"));
        }
        out.push_str(&format!("      {}\n", facts.join(" · ")));
        if let Some(v) = &md.versions_stated {
            out.push_str(&format!(
                "      versions: {v}{}\n",
                md.versions_source
                    .as_deref()
                    .map(|s| format!(" (from {})", s.replace('_', " ")))
                    .unwrap_or_default()
            ));
        }
        if !md.cavp.is_empty() {
            let ids: Vec<&str> = md.cavp.iter().take(8).map(|c| c.id.as_str()).collect();
            out.push_str(&format!(
                "      CAVP: {}{}\n",
                ids.join(", "),
                if md.cavp.len() > 8 {
                    format!(" (+{} more)", md.cavp.len() - 8)
                } else {
                    String::new()
                }
            ));
        }
        for r in &m.reasons {
            out.push_str(&format!("      + {r}\n"));
        }
        for r in &m.not_claimed_because {
            out.push_str(&format!("      - not claimed: {r}\n"));
        }
        for w in &m.warnings {
            out.push_str(&format!("      ! {w}\n"));
        }
        out.push_str(&format!("      {}\n", md.source_url));
    }
}

/// Human-readable report.
pub fn render(a: &Assessment, snap: &Snapshot) -> String {
    let mut out = format!(
        "{}{}",
        a.query.library,
        a.query
            .version
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default()
    );
    if !a.query.markers.is_empty() {
        out.push_str(&format!("  [markers: {}]", a.query.markers.join(", ")));
    }
    out.push('\n');
    // Notes only for the family behind the best match (others are noise).
    let top = a
        .fips140
        .matches
        .first()
        .or(a.common_criteria.matches.first())
        .map(|m| m.module.family.clone());
    for f in &a.families {
        out.push_str(&format!(
            "  recognised as {} ({:?})\n",
            f.display, f.matched_by
        ));
        if let Some(n) = f
            .note
            .as_ref()
            .filter(|_| top.as_deref() == Some(f.id.as_str()))
        {
            out.push_str(&format!("    note: {n}\n"));
        }
    }
    program(&mut out, "FIPS 140", &a.fips140);
    program(&mut out, "Common Criteria / EUCC", &a.common_criteria);
    let names: Vec<&str> = snap.sources.iter().map(|s| s.id.as_str()).collect();
    out.push_str(&format!(
        "\nSnapshot {} (generated {}; sources: {}). Curated, not exhaustive: absence is not evidence of non-validation.\n",
        snap.version,
        snap.generated,
        names.join(", ")
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_a_validated_module() {
        let snap = Snapshot::embedded();
        let q = Query {
            library: "bc-fips".into(),
            version: Some("2.1.1".into()),
            ..Default::default()
        };
        let a = snap.assess(&q, chrono::NaiveDate::from_ymd_opt(2026, 12, 2).unwrap());
        let text = render(&a, &snap);
        assert!(text.contains("FIPS 140: VALIDATED"), "{text}");
        assert!(text.contains("CMVP 4943"), "{text}");
        assert!(text.contains("csrc.nist.gov"), "{text}");
        assert!(text.contains("not evidence of non-validation"));
    }
}
