//! `passive_tls` file/directory-watch connector: tails Zeek / Suricata logs on
//! local disk and folds new TLS observations into the inventory.
//!
//! Zeek is the preferred source: its `ssl.log` `curve` column records the
//! negotiated key-exchange group (including X25519MLKEM768 and the other
//! hybrids), so those sessions are classified as *measured*. Suricata does
//! not log the group; its sessions are *inferred* from the version, cipher
//! suite and the client's offered groups (JA3), or left unknown.
//!
//! ```yaml
//! connectors:
//!   - name: dmz-zeek
//!     connector_type: passive_tls
//!     environment: production
//!     endpoints:                 # files and/or directories
//!       - /opt/zeek/logs/current # dirs: ssl*, x509*, eve*, tls* files
//!       - /var/log/suricata/eve.json
//!     tags:
//!       - "watch_secs:60"        # optional: poll on its own timer too
//!       - "max_bytes:268435456"  # per-poll read budget (default 256 MiB)
//!       - "max_servers:20000"    # distinct servers per poll (default)
//!       - "tenant:acme"          # optional: only ingest for this tenant
//! ```
//!
//! Each poll reads only bytes appended since the last poll (per tenant,
//! connector and file), up to the last complete line; a file that shrank is
//! treated as rotated and re-read from the start. Compressed (`.gz`) archives
//! are skipped. Reading is local, so it runs when `air_gapped` is set.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use qw_store::AssetRow;

use super::passive_tls::{self, CertCache, Limits, ParseStats, PassiveTlsIngest, TsvHeader};
use super::{tag_num, tag_value, ConnectorOutput};
use crate::config::ConnectorConfig;
use crate::state::AppState;

/// Files per directory considered per poll.
const MAX_FILES: usize = 256;
const CHUNK: usize = 256 * 1024;

#[derive(Default)]
struct Cursor {
    offset: u64,
    header: Option<TsvHeader>,
}

#[derive(Default)]
struct WatchState {
    cursors: HashMap<PathBuf, Cursor>,
    certs: Option<CertCache>,
}

static STATE: LazyLock<Mutex<HashMap<String, WatchState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Is this a file the watcher should read from a directory listing?
fn wanted(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    if n.ends_with(".gz") || n.ends_with(".bz2") || n.ends_with(".zst") || n.ends_with(".xz") {
        return false;
    }
    n.starts_with("ssl") || n.starts_with("x509") || n.starts_with("eve") || n.starts_with("tls")
}

/// Expand configured endpoints into the files to read this poll.
fn files_for(endpoints: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for ep in endpoints {
        let p = Path::new(ep);
        if p.is_dir() {
            let mut entries: Vec<PathBuf> = match std::fs::read_dir(p) {
                Ok(rd) => rd
                    .filter_map(Result::ok)
                    .map(|e| e.path())
                    .filter(|f| {
                        f.is_file()
                            && f.file_name()
                                .and_then(|n| n.to_str())
                                .map(wanted)
                                .unwrap_or(false)
                    })
                    .collect(),
                Err(e) => {
                    tracing::warn!(dir = %ep, error = %e, "passive_tls: cannot list directory");
                    continue;
                }
            };
            entries.sort();
            entries.truncate(MAX_FILES);
            out.extend(entries);
        } else if p.is_file() {
            out.push(p.to_path_buf());
        } else {
            tracing::debug!(path = %ep, "passive_tls: path not present (yet)");
        }
    }
    out
}

/// Read new bytes from one file into the ingest. Returns bytes consumed.
fn read_new(
    ing: &mut PassiveTlsIngest,
    path: &Path,
    cursor: &mut Cursor,
    budget: u64,
) -> std::io::Result<u64> {
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    if len < cursor.offset {
        // Truncated or rotated in place: start over.
        cursor.offset = 0;
        cursor.header = None;
    }
    if len == cursor.offset || budget == 0 {
        return Ok(0);
    }
    f.seek(SeekFrom::Start(cursor.offset))?;
    let want = (len - cursor.offset).min(budget);
    ing.begin_stream(cursor.header.take());
    let mut read = 0u64;
    let mut last_nl: Option<u64> = None;
    let mut buf = vec![0u8; CHUNK];
    while read < want {
        let n = ((want - read) as usize).min(CHUNK);
        let got = f.read(&mut buf[..n])?;
        if got == 0 {
            break;
        }
        let chunk = &buf[..got];
        if let Some(i) = chunk.iter().rposition(|&b| b == b'\n') {
            // Feed only through the last complete line; the tail stays
            // pending inside the ingest and is fed with the next chunk.
            last_nl = Some(read + i as u64);
        }
        ing.feed_bytes(chunk);
        read += got as u64;
    }
    // Anything after the last newline is an incomplete line: re-read next poll.
    let consumed = last_nl.map(|i| i + 1).unwrap_or(0);
    cursor.offset += consumed;
    cursor.header = Some(ing.begin_stream(None));
    Ok(consumed)
}

/// Poll the connector's files for one tenant (blocking I/O; run off-runtime).
fn poll_files(
    key: &str,
    endpoints: &[String],
    limits: Limits,
) -> (Vec<passive_tls::ServerSummary>, ParseStats) {
    let mut all = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let st = all.entry(key.to_string()).or_default();
    let certs = st
        .certs
        .take()
        .unwrap_or_else(|| CertCache::new(limits.max_certs));
    // The ingest's own byte cap is a backstop; the per-file budget below keeps
    // reads within it so no partial line is ever lost to truncation.
    let mut ing = PassiveTlsIngest::with_cert_cache(
        Limits {
            max_total_bytes: limits.max_total_bytes.saturating_add(1),
            ..limits
        },
        certs,
    );
    let mut budget = limits.max_total_bytes;
    for path in files_for(endpoints) {
        let cursor = st.cursors.entry(path.clone()).or_default();
        match read_new(&mut ing, &path, cursor, budget) {
            Ok(n) => budget = budget.saturating_sub(n),
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "passive_tls: read failed")
            }
        }
        if budget == 0 {
            tracing::info!("passive_tls: per-poll byte budget reached; continuing next poll");
            break;
        }
    }
    let (summaries, certs, mut stats) = ing.finish();
    stats.truncated = budget == 0;
    st.certs = Some(certs);
    (summaries, stats)
}

fn limits_for(c: &ConnectorConfig) -> Limits {
    let d = Limits::default();
    Limits {
        max_servers: tag_num(c, "max_servers", d.max_servers),
        max_certs: tag_num(c, "max_certs", d.max_certs),
        max_clients_per_server: tag_num(c, "max_clients", d.max_clients_per_server),
        max_line_bytes: tag_num(c, "max_line_bytes", d.max_line_bytes),
        max_total_bytes: tag_num(c, "max_bytes", d.max_total_bytes),
    }
}

/// Existing passive-TLS rows for a tenant, by id (for merging counters).
pub fn existing_rows(state: &AppState, tenant: &str) -> HashMap<String, AssetRow> {
    state
        .store
        .list_assets(tenant)
        .into_iter()
        .filter(|a| a.source == passive_tls::SOURCE)
        .map(|a| (a.id.clone(), a))
        .collect()
}

/// One poll of a `passive_tls` connector for `tenant`.
pub async fn poll(state: &AppState, tenant: &str, c: &ConnectorConfig) -> ConnectorOutput {
    let started = chrono::Utc::now();
    let key = format!("{tenant}\u{1f}{}", c.name);
    let endpoints = c.endpoints.clone();
    let limits = limits_for(c);
    let (summaries, stats) =
        match tokio::task::spawn_blocking(move || poll_files(&key, &endpoints, limits)).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(connector = %c.name, error = %e, "passive_tls: poll task failed");
                return ConnectorOutput::default();
            }
        };
    if summaries.is_empty() {
        tracing::debug!(connector = %c.name, ?stats, "passive_tls: nothing new");
        return ConnectorOutput::default();
    }
    let merged = passive_tls::merge_with_existing(summaries, &existing_rows(state, tenant));
    let (assets, result) =
        passive_tls::materialize(&merged, &c.environment, &super::carry_tags(c), started);
    tracing::info!(
        connector = %c.name,
        tenant,
        servers = assets.len(),
        bytes = stats.bytes,
        zeek_ssl = stats.zeek_ssl,
        suricata_tls = stats.suricata_tls,
        "passive_tls connector"
    );
    ConnectorOutput {
        assets,
        results: result.into_iter().collect(),
    }
}

/// Tenants a connector ingests for on its own timer.
fn watch_tenants(c: &ConnectorConfig) -> Vec<String> {
    match tag_value(c, "tenant") {
        Some(t) => vec![t.to_string()],
        None => vec![qw_store::DEFAULT_TENANT.to_string()],
    }
}

/// Spawn a poll loop for every `passive_tls` connector with a `watch_secs:N`
/// tag, so logs are ingested promptly independent of the asset-sync schedule.
pub fn spawn_watchers(state: AppState) {
    for c in state.config.connectors.clone() {
        if c.connector_type != "passive_tls" {
            continue;
        }
        let secs: u64 = tag_num(&c, "watch_secs", 0);
        if secs == 0 {
            continue;
        }
        tracing::info!(connector = %c.name, interval_secs = secs, "passive_tls watcher started");
        let s = state.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(std::time::Duration::from_secs(secs.max(5)));
            loop {
                ticker.tick().await;
                for tenant in watch_tenants(&c) {
                    let out = poll(&s, &tenant, &c).await;
                    persist(&s, &tenant, &c, out).await;
                }
            }
        });
    }
}

/// Upsert rows, record findings and refresh posture for one poll's output.
pub async fn persist(state: &AppState, tenant: &str, c: &ConnectorConfig, out: ConnectorOutput) {
    if out.assets.is_empty() {
        return;
    }
    for a in &out.assets {
        state.store.upsert_asset(tenant, a);
    }
    for r in &out.results {
        let target = qw_scanner::ScanTarget {
            id: r.target_id.clone(),
            target_type: qw_scanner::TargetType::TlsEndpoint,
            address: format!("passive_tls:{}", c.name),
            metadata: Default::default(),
        };
        state.store.record_scan(tenant, r, &target);
    }
    let _ =
        crate::background::recompute_and_snapshot(state, tenant, &out.results, "passive-tls").await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const SSL1: &str = r#"{"ts":1733140800.0,"id.orig_h":"10.0.0.1","id.orig_p":1,"id.resp_h":"10.0.0.9","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"X25519MLKEM768","server_name":"a.example","established":true}"#;
    const SSL2: &str = r#"{"ts":1733140900.0,"id.orig_h":"10.0.0.2","id.orig_p":2,"id.resp_h":"10.0.0.9","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"x25519","server_name":"a.example","established":true}"#;

    fn lim() -> Limits {
        Limits::default()
    }

    #[test]
    fn directory_filter() {
        assert!(wanted("ssl.log"));
        assert!(wanted("ssl.2024-12-02-10-00-00.log"));
        assert!(wanted("x509.log"));
        assert!(wanted("eve.json"));
        assert!(!wanted("conn.log"));
        assert!(!wanted("ssl.2024-12-02.log.gz"));
    }

    #[test]
    fn tails_appended_lines_and_handles_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssl.log");
        let eps = vec![dir.path().display().to_string()];
        // Unrelated log in the same directory is ignored.
        std::fs::write(dir.path().join("conn.log"), "garbage\n").unwrap();

        // First poll: one full line + a partial (still being written) line.
        let mut f = std::fs::File::create(&path).unwrap();
        write!(f, "{SSL1}\n{}", &SSL2[..40]).unwrap();
        f.flush().unwrap();
        let (s, st) = poll_files("t1", &eps, lim());
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].connections, 1);
        assert_eq!(st.zeek_ssl, 1);

        // Second poll: the rest of the line arrives; only it is read.
        writeln!(f, "{}", &SSL2[40..]).unwrap();
        f.flush().unwrap();
        let (s, _) = poll_files("t1", &eps, lim());
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].connections, 1, "only the new session");
        assert_eq!(s[0].groups.get("x25519"), Some(&1));

        // Nothing new -> nothing.
        let (s, _) = poll_files("t1", &eps, lim());
        assert!(s.is_empty());

        // Rotation (file replaced by a shorter one) re-reads from the start.
        drop(f);
        std::fs::write(&path, format!("{SSL1}\n")).unwrap();
        let (s, _) = poll_files("t1", &eps, lim());
        assert_eq!(s[0].connections, 1);

        // A different tenant key has its own cursor (sees everything).
        let (s, _) = poll_files("t2", &eps, lim());
        assert_eq!(s[0].connections, 1);
    }

    #[test]
    fn tsv_header_survives_a_resumed_poll() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssl.log");
        let header = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tssl\n#fields\tts\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\testablished\n#types\ttime\taddr\tport\taddr\tport\tstring\tstring\tstring\tstring\tbool\n";
        let row = "1733140800.0\t10.0.0.1\t1\t10.0.0.7\t443\tTLSv13\tTLS_AES_128_GCM_SHA256\tSecP256r1MLKEM768\tb.example\tT\n";
        std::fs::write(&path, format!("{header}{row}")).unwrap();
        let eps = vec![path.display().to_string()];
        let (s, _) = poll_files("tsv", &eps, lim());
        assert_eq!(s.len(), 1);
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(row.as_bytes()).unwrap();
        let (s, st) = poll_files("tsv", &eps, lim());
        assert_eq!(st.zeek_ssl, 1, "columns remembered from the first poll");
        assert_eq!(s[0].groups.get("SecP256r1MLKEM768"), Some(&1));
    }

    #[test]
    fn per_poll_budget_resumes_without_losing_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ssl.log");
        std::fs::write(&path, format!("{SSL1}\n{SSL2}\n")).unwrap();
        let eps = vec![path.display().to_string()];
        let small = Limits {
            max_total_bytes: (SSL1.len() + 10) as u64,
            ..lim()
        };
        let (s, st) = poll_files("budget", &eps, small);
        assert_eq!(s[0].connections, 1);
        assert!(!st.truncated || st.bytes > 0);
        let (s, _) = poll_files("budget", &eps, small);
        assert_eq!(s[0].connections, 1, "second line picked up next poll");
        assert_eq!(s[0].groups.get("x25519"), Some(&1));
    }
}
