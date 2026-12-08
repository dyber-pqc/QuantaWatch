//! Cryptographic module assurance (PQC migration profile Q5: "what assurance
//! does the crypto behind this interface carry?"). RBAC resource `assurance`.
//!
//! - `GET  /api/assurance?library=&version=&vendor=&platform=&markers=a,b`
//!   — FIPS 140 / CC / EUCC verdict for one module (no `library`: snapshot
//!   info, the register index it consults and the module families it covers).
//!   The curated snapshot decides first; when it has no certificate for the
//!   module the full register index does (`listed`, `listed_historical`,
//!   `listed_revoked`, `in_process`, `not_listed` as of `registerAsOf`).
//! - `GET  /api/assurance/findings` — the tenant's crypto-library findings
//!   and declared HSMs, each with its assurance verdict
//! - `POST /api/assurance/refresh` — online refresh, refused when
//!   `air_gapped`: `{"mode":"nist"}` (default) re-reads the CMVP certificate
//!   pages for the snapshot's certificates (status, sunset date) in the
//!   background; `{"mode":"snapshot"}` downloads a newer snapshot from
//!   `assurance.refresh_url`
//! - `GET  /api/assurance/refresh` — progress / result of the last refresh
//!
//! The snapshot is public reference data, so it is shared by all tenants;
//! live status readings and a downloaded snapshot are persisted in the
//! settings table (`_global::assurance`) and survive restarts. The register
//! index is the embedded one or `assurance.register_path`; a downloaded
//! snapshot keeps it.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock, Mutex, RwLock};

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use qw_assurance::{nist, Snapshot};
use qw_scanner::{CryptoAssetType, FindingRecord};

use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

const STORE_KEY: &str = "_global::assurance";

/// What a refresh left behind (persisted).
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Persisted {
    /// A downloaded snapshot newer than the embedded / configured one.
    snapshot: Option<String>,
    /// Live CMVP readings: certificate -> (status, date checked).
    live: BTreeMap<String, (nist::LiveStatus, String)>,
}

static CURRENT: LazyLock<RwLock<Option<Arc<Snapshot>>>> = LazyLock::new(|| RwLock::new(None));

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefreshStatus {
    pub running: bool,
    pub mode: Option<String>,
    pub started_at: Option<chrono::DateTime<chrono::Utc>>,
    pub finished_at: Option<chrono::DateTime<chrono::Utc>>,
    pub checked: usize,
    pub changed: Vec<String>,
    pub failed: Vec<String>,
    pub message: Option<String>,
}

static REFRESH: LazyLock<Mutex<RefreshStatus>> = LazyLock::new(|| Mutex::new(Default::default()));

fn load_persisted(state: &AppState) -> Persisted {
    state
        .store
        .get_settings(STORE_KEY)
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default()
}

fn save_persisted(state: &AppState, p: &Persisted) {
    if let Ok(j) = serde_json::to_string(p) {
        state.store.put_settings(STORE_KEY, &j);
    }
}

/// Build the effective snapshot: configured / embedded, a persisted newer
/// download, then persisted live readings on top.
fn build(state: &AppState) -> Snapshot {
    let (mut snap, warn) = qw_assurance::load(&state.config.assurance);
    if let Some(w) = warn {
        tracing::warn!("assurance: {w}");
    }
    let p = load_persisted(state);
    if let Some(s) = p
        .snapshot
        .as_deref()
        .and_then(|t| Snapshot::from_json_curated(t).ok())
    {
        if s.is_newer_than(&snap) {
            snap = s.with_register(snap.register.clone());
        }
    }
    for (cert, (live, checked)) in &p.live {
        snap.apply_live(cert, live, checked);
    }
    snap
}

/// The snapshot in use (built once per process, replaced by a refresh).
pub fn current(state: &AppState) -> Arc<Snapshot> {
    if let Some(s) = CURRENT.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
        return s.clone();
    }
    let s = Arc::new(build(state));
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(s.clone());
    s
}

fn today() -> chrono::NaiveDate {
    chrono::Utc::now().date_naive()
}

fn split_list(s: Option<&str>) -> Vec<String> {
    s.unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(String::from)
        .collect()
}

#[derive(Debug, Default, Deserialize)]
pub struct LookupParams {
    #[serde(default)]
    library: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    vendor: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    /// Comma-separated FIPS markers.
    #[serde(default)]
    markers: Option<String>,
}

pub async fn lookup(State(state): State<AppState>, Query(q): Query<LookupParams>) -> Response {
    let snap = current(&state);
    let Some(library) = q.library.filter(|l| !l.trim().is_empty()) else {
        let families: Vec<_> = snap
            .families
            .iter()
            .map(|f| {
                json!({
                    "id": f.id,
                    "display": f.display,
                    "requiresFipsMarker": f.requires_marker,
                    "certificates": snap.modules.iter().filter(|m| m.family == f.id).count(),
                })
            })
            .collect();
        return Json(json!({
            "snapshot": snap.info(),
            "registerAsOf": snap.register.as_ref().map(|r| r.index.retrieved.clone()),
            "families": families,
        }))
        .into_response();
    };
    let query = qw_assurance::Query {
        library,
        version: q.version.filter(|v| !v.trim().is_empty()),
        vendor: q.vendor.filter(|v| !v.trim().is_empty()),
        platform: q.platform.filter(|v| !v.trim().is_empty()),
        markers: split_list(q.markers.as_deref()),
        signals: Vec::new(),
    };
    let a = snap.assess(&query, today());
    let mut body = serde_json::to_value(&a).unwrap_or_else(|_| json!({}));
    body["snapshot"] = json!(snap.info());
    Json(body).into_response()
}

/// A scanner library finding as an assurance query. Library findings carry
/// the version as `Protocol: <v>` evidence and the name in the title
/// (`<kind>: <Display> <version>[ (support ended …)]`). A path naming a FIPS
/// artifact (`fips.so`, `bc-fips-2.1.1.jar`, …) counts as a FIPS marker.
pub fn query_from_finding(f: &FindingRecord) -> Option<qw_assurance::Query> {
    if !matches!(f.asset_type, CryptoAssetType::CryptoLibrary) {
        return None;
    }
    let version = f
        .evidence
        .iter()
        .find_map(|e| e.strip_prefix("Protocol: "))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let mut name = f
        .title
        .rsplit_once(": ")
        .map(|(_, n)| n)
        .unwrap_or(&f.title)
        .to_string();
    if let Some(i) = name.find(" (support ended") {
        name.truncate(i);
    }
    if let Some(v) = &version {
        if let Some(stripped) = name.strip_suffix(v.as_str()) {
            name = stripped.trim_end().to_string();
        }
    }
    let name = name.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let loc = f.location.to_lowercase();
    let markers = loc
        .split(['/', '\\', '!', ' '])
        .filter(|seg| seg.contains("fips"))
        .map(String::from)
        .collect();
    // The scanners' structured FIPS signals (`fips_signals: [...]` evidence):
    // only a measured module signal confirms the FIPS build.
    let signals = qw_scanner::fips_signals_from_evidence(&f.evidence)
        .iter()
        .filter_map(|s| serde_json::to_value(s).ok())
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect();
    Some(qw_assurance::Query {
        library: name,
        version,
        markers,
        signals,
        ..Default::default()
    })
}

fn verdict_json(p: &qw_assurance::ProgramResult) -> serde_json::Value {
    if p.basis == qw_assurance::VerdictBasis::Register {
        // Register-decided: a name listing, never a validation claim.
        let r = p.register.as_ref();
        let best = r.and_then(|r| r.listed().next());
        return json!({
            "verdict": p.verdict,
            "summary": p.summary,
            "basis": p.basis,
            "certificate": best.and_then(|m| m.entry.id.clone()),
            "status": best.map(|m| m.entry.status.clone()),
            "confidence": best.map(|_| "medium"),
            "claimsValidation": false,
            "sourceUrl": best.and_then(|m| m.entry.url.clone()),
            "registerOutcome": r.map(|r| r.outcome),
            "registerAsOf": r.map(|r| r.as_of.clone()),
        });
    }
    let best = p.matches.first();
    json!({
        "verdict": p.verdict,
        "summary": p.summary,
        "basis": p.basis,
        "certificate": best.and_then(|m| m.module.certificate.clone().or(m.module.portal_id.clone())),
        "confidence": best.map(|m| m.confidence),
        "claimsValidation": best.is_some_and(|m| m.claims_validation),
        "sourceUrl": best.map(|m| m.module.source_url.clone()),
        "registerOutcome": p.register.as_ref().map(|r| r.outcome),
        "registerAsOf": p.register.as_ref().map(|r| r.as_of.clone()),
    })
}

/// Assurance for every crypto-library finding and declared HSM of the tenant.
pub async fn for_findings(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let snap = current(&state);
    let day = today();
    let mut items = Vec::new();
    for f in state.store.all_findings(&tenant) {
        let Some(q) = query_from_finding(&f) else {
            continue;
        };
        let a = snap.assess(&q, day);
        items.push(json!({
            "kind": "library",
            "findingId": f.id,
            "location": f.location,
            "query": q,
            "fips140": verdict_json(&a.fips140),
            "commonCriteria": verdict_json(&a.common_criteria),
        }));
    }
    // HSMs declared to the hardware engine (manual devices of class `hsm`).
    let hw = crate::admin::hardware_api::load_tenant(&state, &tenant);
    for d in hw.manual_devices.iter().filter(|d| d.class == "hsm") {
        let fact = |k: &str| d.facts.get(k).and_then(|v| v.as_str()).map(String::from);
        let q = qw_assurance::Query {
            library: fact("device.model").unwrap_or_else(|| d.name.clone()),
            version: fact("firmware.version")
                .or_else(|| fact("device.firmware_version"))
                .or_else(|| fact("firmware_version")),
            vendor: fact("device.manufacturer"),
            ..Default::default()
        };
        let a = snap.assess(&q, day);
        items.push(json!({
            "kind": "hsm",
            "deviceId": d.id,
            "name": d.name,
            "query": q,
            "fips140": verdict_json(&a.fips140),
            "commonCriteria": verdict_json(&a.common_criteria),
        }));
    }
    let validated = items
        .iter()
        .filter(|i| i["fips140"]["claimsValidation"] == true)
        .count();
    let not_listed = items
        .iter()
        .filter(|i| i["fips140"]["verdict"] == "not_listed")
        .count();
    Json(json!({
        "items": items,
        "total": items.len(),
        "fipsValidated": validated,
        "fipsNotListed": not_listed,
        "snapshotVersion": snap.version,
        "registerAsOf": snap.register.as_ref().map(|r| r.index.retrieved.clone()),
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct RefreshRequest {
    #[serde(default)]
    mode: Option<String>,
    /// Only these CMVP certificates (default: all in the snapshot).
    #[serde(default)]
    certificates: Option<Vec<String>>,
}

pub async fn refresh_status() -> Response {
    let s = REFRESH.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Json(s).into_response()
}

pub async fn refresh(
    State(state): State<AppState>,
    body: Option<Json<RefreshRequest>>,
) -> Response {
    if state.config.air_gapped {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": "air-gapped: online assurance refresh is disabled; install a newer snapshot file via assurance.snapshot_path",
            })),
        )
            .into_response();
    }
    let req = body.map(|b| b.0).unwrap_or_default();
    let mode = req.mode.unwrap_or_else(|| "nist".into());
    {
        let mut st = REFRESH.lock().unwrap_or_else(|e| e.into_inner());
        if st.running {
            return (
                StatusCode::CONFLICT,
                Json(json!({ "error": "a refresh is already running" })),
            )
                .into_response();
        }
        *st = RefreshStatus {
            running: true,
            mode: Some(mode.clone()),
            started_at: Some(chrono::Utc::now()),
            ..Default::default()
        };
    }
    match mode.as_str() {
        "snapshot" => {
            let r = refresh_snapshot(&state).await;
            let mut st = REFRESH.lock().unwrap_or_else(|e| e.into_inner());
            st.running = false;
            st.finished_at = Some(chrono::Utc::now());
            match r {
                Ok(msg) => {
                    st.message = Some(msg.clone());
                    Json(json!({ "ok": true, "message": msg })).into_response()
                }
                Err(e) => {
                    st.message = Some(e.clone());
                    (StatusCode::BAD_GATEWAY, Json(json!({ "error": e }))).into_response()
                }
            }
        }
        "nist" => {
            let snap = current(&state);
            let certs = req
                .certificates
                .filter(|c| !c.is_empty())
                .unwrap_or_else(|| snap.fips_certificates());
            let n = certs.len();
            let st2 = state.clone();
            tokio::spawn(async move { refresh_nist(st2, certs).await });
            (
                StatusCode::ACCEPTED,
                Json(json!({ "started": true, "certificates": n, "status": "/api/assurance/refresh" })),
            )
                .into_response()
        }
        other => {
            let mut st = REFRESH.lock().unwrap_or_else(|e| e.into_inner());
            st.running = false;
            (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("unknown mode '{other}' (nist | snapshot)") })),
            )
                .into_response()
        }
    }
}

async fn refresh_snapshot(state: &AppState) -> Result<String, String> {
    let url = state
        .config
        .assurance
        .refresh_url
        .clone()
        .ok_or("assurance.refresh_url is not configured")?;
    let resp = state
        .http_client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("{url}: HTTP {}", resp.status().as_u16()));
    }
    let text = resp.text().await.map_err(|e| e.to_string())?;
    let new = Snapshot::from_json(&text)?;
    let cur = current(state);
    if !new.is_newer_than(&cur) {
        return Ok(format!(
            "downloaded snapshot {} is not newer than {}; kept",
            new.version, cur.version
        ));
    }
    let mut p = load_persisted(state);
    p.snapshot = Some(text);
    save_persisted(state, &p);
    let rebuilt = Arc::new(build(state));
    let v = rebuilt.version.clone();
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(rebuilt);
    Ok(format!("snapshot updated to {v}"))
}

async fn refresh_nist(state: AppState, certs: Vec<String>) {
    let delay = std::time::Duration::from_millis(state.config.assurance.request_delay_ms);
    let checked_on = today().format("%Y-%m-%d").to_string();
    let mut snap = (*current(&state)).clone();
    let mut p = load_persisted(&state);
    for (i, cert) in certs.iter().enumerate() {
        if i > 0 {
            tokio::time::sleep(delay).await;
        }
        let url = nist::certificate_url(cert);
        let mut page = None;
        for attempt in 0..nist::FETCH_ATTEMPTS {
            if attempt > 0 {
                let wait = nist::RETRY_BACKOFF_SECS * u64::from(attempt);
                tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            }
            let req = state
                .http_client
                .get(&url)
                .header(reqwest::header::USER_AGENT, nist::USER_AGENT);
            if let Ok(r) = req.send().await {
                if r.status().is_success() {
                    page = r.text().await.ok();
                    break;
                }
            }
        }
        let live = page.as_deref().and_then(nist::parse_certificate_page);
        let mut st = REFRESH.lock().unwrap_or_else(|e| e.into_inner());
        st.checked += 1;
        match live {
            Some(l) => {
                if snap.apply_live(cert, &l, &checked_on) {
                    st.changed.push(cert.clone());
                }
                p.live.insert(cert.clone(), (l, checked_on.clone()));
            }
            None => st.failed.push(cert.clone()),
        }
    }
    save_persisted(&state, &p);
    *CURRENT.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(snap));
    let mut st = REFRESH.lock().unwrap_or_else(|e| e.into_inner());
    st.running = false;
    st.finished_at = Some(chrono::Utc::now());
    st.message = Some(format!(
        "checked {} certificate(s): {} changed, {} unreadable",
        st.checked,
        st.changed.len(),
        st.failed.len()
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_scanner::{Confidence, FindingCategory, FindingSeverity, FindingStatus, PqcStatus};

    fn rec(title: &str, version: Option<&str>, location: &str) -> FindingRecord {
        let mut evidence = vec!["Probe: binary scanner".to_string()];
        if let Some(v) = version {
            evidence.push(format!("Protocol: {v}"));
        }
        FindingRecord {
            id: "f".into(),
            scan_id: "s".into(),
            category: FindingCategory::ClassicalCrypto,
            severity: FindingSeverity::Low,
            title: title.into(),
            description: String::new(),
            asset_type: CryptoAssetType::CryptoLibrary,
            algorithm: None,
            pqc_status: PqcStatus::ClassicalSecure,
            location: location.into(),
            remediation: None,
            created_at: chrono::Utc::now(),
            confidence: Confidence::default(),
            evidence,
            status: FindingStatus::default(),
            note: None,
        }
    }

    #[test]
    fn library_findings_become_queries() {
        let q = query_from_finding(&rec(
            "PQC-capable crypto library (not enabled by default): OpenSSL 3.1.2",
            Some("3.1.2"),
            "image.tar!/usr/lib64/ossl-modules/fips.so",
        ))
        .unwrap();
        assert_eq!(q.library, "OpenSSL");
        assert_eq!(q.version.as_deref(), Some("3.1.2"));
        assert_eq!(q.markers, vec!["fips.so".to_string()]);
        let a =
            Snapshot::embedded().assess(&q, chrono::NaiveDate::from_ymd_opt(2026, 12, 2).unwrap());
        assert_eq!(a.fips140.verdict, qw_assurance::Verdict::Validated);

        let q = query_from_finding(&rec(
            "End-of-life crypto library: OpenSSL 1.1.1w (support ended 2023-09-11)",
            Some("1.1.1w"),
            "app.tar!/usr/lib/libssl.so.1.1",
        ))
        .unwrap();
        assert_eq!(q.library, "OpenSSL");
        assert!(q.markers.is_empty());

        let mut other = rec("TLS 1.2 on x", None, "x:443");
        other.asset_type = CryptoAssetType::TlsConnection;
        assert!(query_from_finding(&other).is_none());
    }

    #[test]
    fn stored_fips_signals_reach_the_query() {
        let day = chrono::NaiveDate::from_ymd_opt(2026, 12, 2).unwrap();
        let with = |signals: &str| {
            let mut r = rec(
                "PQC-capable crypto library (not enabled by default): OpenSSL 3.1.2",
                Some("3.1.2"),
                "img!/usr/lib64/libcrypto.so.3",
            );
            r.evidence.push(format!("fips_signals: {signals}"));
            query_from_finding(&r).unwrap()
        };
        // A measured provider signal for the same version: validated.
        let q = with(
            r#"[{"kind":"openssl-fips-provider","scope":"module","module":"openssl","version":"3.1.2","basis":"measured","evidence":"x"}]"#,
        );
        assert_eq!(q.signals.len(), 1);
        assert!(q.markers.is_empty());
        let a = Snapshot::embedded().assess(&q, day);
        assert_eq!(a.fips140.verdict, qw_assurance::Verdict::Validated);
        // The OS policy alone: a candidate.
        let q = with(
            r#"[{"kind":"os-fips-policy","scope":"os-policy","basis":"measured","evidence":"fips_enabled = 1","enabled":true}]"#,
        );
        let a = Snapshot::embedded().assess(&q, day);
        assert_eq!(a.fips140.verdict, qw_assurance::Verdict::Candidate);
    }
}
