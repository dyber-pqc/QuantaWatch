//! Passive TLS observation: parse Zeek `ssl.log` + `x509.log` (JSON or TSV)
//! and Suricata `eve.json` TLS events, aggregate per server (ip:port + SNI),
//! classify on the PQC status scale, and turn the result into inventory rows
//! and findings — no packets sent.
//!
//! Key-exchange evidence is kept per server: a group Zeek logged in `curve`
//! is *measured*; one derived from the protocol version, cipher suite or a
//! client offer is *inferred* (`kx_measured` / `kx_inferred`, surfaced as the
//! `kex_evidence` finding metadata).
//!
//! Memory is bounded: input is consumed as a byte stream split into lines
//! (overlong lines are dropped, never buffered whole), the per-ingest byte
//! budget, server table, certificate cache, per-server client set and
//! per-server distinct-value maps are all capped, and only aggregates are
//! retained.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

use base64::Engine;
use chrono::{DateTime, NaiveDateTime, Utc};
use qw_scanner::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus, ScanResult, ScanStatus,
};
use qw_store::AssetRow;
use serde::Serialize;
use serde_json::{Map, Value};

use super::certs::{self, CertFacts};
use super::tls_params::{self as tp, KX_CLASSICAL_INFERRED};

pub use super::tls_params::KX_PRE13;

/// Asset `source` / `kind` for passively observed servers.
pub const SOURCE: &str = "passive_tls";
pub const KIND: &str = "passive_tls";

/// Resource caps for one ingest.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Distinct servers (ip:port+SNI) tracked; further servers are counted
    /// in `servers_dropped` and ignored.
    pub max_servers: usize,
    /// Certificates remembered from x509.log for joining with ssl.log.
    pub max_certs: usize,
    /// Distinct client IPs counted per server (beyond: count saturates).
    pub max_clients_per_server: usize,
    /// Longest accepted line; longer lines are skipped without buffering.
    pub max_line_bytes: usize,
    /// Total bytes accepted per ingest; the rest is ignored (`truncated`).
    pub max_total_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_servers: 20_000,
            max_certs: 50_000,
            max_clients_per_server: 4_096,
            max_line_bytes: 1 << 20,
            max_total_bytes: 256 << 20,
        }
    }
}

/// Distinct values kept per server per dimension (versions / ciphers / groups).
const MAX_DISTINCT: usize = 24;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParseStats {
    pub bytes: u64,
    pub lines: u64,
    pub zeek_ssl: u64,
    pub zeek_x509: u64,
    pub suricata_tls: u64,
    pub skipped: u64,
    pub oversized_lines: u64,
    pub servers_dropped: u64,
    pub truncated: bool,
}

/// FIFO-bounded certificate cache keyed by Zeek fingerprint / file id.
/// Zeek logs each distinct certificate to x509.log only once per caching
/// interval, so callers keep this across polls of a growing log.
#[derive(Debug, Default)]
pub struct CertCache {
    map: HashMap<String, CertFacts>,
    order: VecDeque<String>,
    cap: usize,
}

impl CertCache {
    pub fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }
    pub fn insert(&mut self, key: String, facts: CertFacts) {
        if !self.map.contains_key(&key) {
            while self.map.len() >= self.cap {
                match self.order.pop_front() {
                    Some(old) => {
                        self.map.remove(&old);
                    }
                    None => break,
                }
            }
            self.order.push_back(key.clone());
        }
        self.map.insert(key, facts);
    }
    pub fn get(&self, key: &str) -> Option<&CertFacts> {
        self.map.get(key)
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// One TLS session as a sensor logged it, normalised.
#[derive(Debug, Clone, Default)]
struct Observation {
    ts: Option<DateTime<Utc>>,
    client: Option<String>,
    server_ip: String,
    server_port: u16,
    sni: Option<String>,
    version: Option<String>,
    cipher: Option<String>,
    group: Option<String>,
    /// Some(true/false) when the client's offered groups are known (JA3).
    client_offered_pq: Option<bool>,
    cert_ref: Option<String>,
    cert: Option<CertFacts>,
    sensor: &'static str,
}

/// Per-server aggregate, also the unit persisted (as tags) and merged
/// across polls.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ServerSummary {
    pub ip: String,
    pub port: u16,
    pub sni: Option<String>,
    pub versions: BTreeMap<String, u64>,
    pub ciphers: BTreeMap<String, u64>,
    pub groups: BTreeMap<String, u64>,
    /// Sessions whose key-exchange group could not be determined.
    pub kx_unknown: u64,
    /// Sessions whose group the sensor logged itself (Zeek `ssl.log` `curve`):
    /// measured on the wire.
    pub kx_measured: u64,
    /// Sessions whose key exchange was inferred rather than logged (TLS <= 1.2
    /// by protocol, RSA/DHE from the cipher suite, or a client offer with no
    /// PQ group).
    pub kx_inferred: u64,
    /// Sessions whose client offered a PQ group / sessions with a known offer.
    pub client_pq_offers: u64,
    pub client_offers_seen: u64,
    pub cert: Option<CertFacts>,
    pub first_seen: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    pub connections: u64,
    pub clients: u64,
    pub sensors: BTreeSet<String>,
}

struct ServerAgg {
    summary: ServerSummary,
    clients: HashSet<String>,
    cert_ref: Option<String>,
}

/// Zeek TSV header state (separator, column names…). Persisted per file by
/// the watch connector so a poll that resumes mid-file still knows the columns.
#[derive(Debug, Clone)]
pub struct TsvHeader {
    sep: String,
    set_sep: String,
    empty: String,
    unset: String,
    path: String,
    fields: Vec<String>,
    vector: Vec<bool>,
}

impl Default for TsvHeader {
    fn default() -> Self {
        Self {
            sep: "\t".into(),
            set_sep: ",".into(),
            empty: "(empty)".into(),
            unset: "-".into(),
            path: String::new(),
            fields: Vec::new(),
            vector: Vec::new(),
        }
    }
}

/// Streaming ingest of mixed Zeek/Suricata log text.
pub struct PassiveTlsIngest {
    limits: Limits,
    pub stats: ParseStats,
    servers: HashMap<(String, u16, String), ServerAgg>,
    certs: CertCache,
    tsv: TsvHeader,
    pending: Vec<u8>,
    discarding: bool,
}

impl PassiveTlsIngest {
    pub fn new(limits: Limits) -> Self {
        Self::with_cert_cache(limits, CertCache::new(limits.max_certs))
    }

    /// Start from a certificate cache carried over from earlier ingests.
    pub fn with_cert_cache(limits: Limits, certs: CertCache) -> Self {
        Self {
            limits,
            stats: ParseStats::default(),
            servers: HashMap::new(),
            certs,
            tsv: TsvHeader::default(),
            pending: Vec::new(),
            discarding: false,
        }
    }

    /// Start a new input stream (e.g. the next file): drop any partial line
    /// and restore that stream's TSV header state. Returns the previous
    /// stream's header state.
    pub fn begin_stream(&mut self, header: Option<TsvHeader>) -> TsvHeader {
        self.pending.clear();
        self.discarding = false;
        std::mem::replace(&mut self.tsv, header.unwrap_or_default())
    }

    /// The current stream's TSV header state.
    pub fn tsv_header(&self) -> TsvHeader {
        self.tsv.clone()
    }

    /// Has the byte budget been exhausted?
    pub fn is_full(&self) -> bool {
        self.stats.truncated
    }

    /// Feed a chunk of raw log bytes (any chunking; lines may span chunks).
    pub fn feed_bytes(&mut self, chunk: &[u8]) {
        if self.stats.truncated {
            return;
        }
        let room = self.limits.max_total_bytes.saturating_sub(self.stats.bytes);
        let chunk = if (chunk.len() as u64) > room {
            self.stats.truncated = true;
            &chunk[..room as usize]
        } else {
            chunk
        };
        self.stats.bytes += chunk.len() as u64;
        let mut rest = chunk;
        while let Some(nl) = rest.iter().position(|&b| b == b'\n') {
            let (head, tail) = rest.split_at(nl);
            rest = &tail[1..];
            if self.discarding {
                self.discarding = false;
                continue;
            }
            if self.pending.is_empty() {
                self.line_bytes(head);
            } else {
                self.pending.extend_from_slice(head);
                let line = std::mem::take(&mut self.pending);
                self.line_bytes(&line);
            }
        }
        if !rest.is_empty() && !self.discarding {
            if self.pending.len() + rest.len() > self.limits.max_line_bytes {
                self.pending.clear();
                self.discarding = true;
                self.stats.oversized_lines += 1;
            } else {
                self.pending.extend_from_slice(rest);
            }
        }
    }

    /// Flush a trailing line without a newline.
    pub fn flush(&mut self) {
        if !self.discarding && !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            self.line_bytes(&line);
        }
        self.pending.clear();
        self.discarding = false;
    }

    fn line_bytes(&mut self, raw: &[u8]) {
        if raw.len() > self.limits.max_line_bytes {
            self.stats.oversized_lines += 1;
            return;
        }
        let line = String::from_utf8_lossy(raw);
        self.feed_line(&line);
    }

    /// Feed one complete line.
    pub fn feed_line(&mut self, line: &str) {
        let line = line.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            return;
        }
        self.stats.lines += 1;
        if line.starts_with('#') {
            self.tsv_directive(line);
            return;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('{') {
            match serde_json::from_str::<Value>(trimmed) {
                Ok(v) => self.json_record(&v),
                Err(_) => self.stats.skipped += 1,
            }
            return;
        }
        if self.tsv.fields.is_empty() {
            self.stats.skipped += 1;
            return;
        }
        let rec = self.tsv_record(line);
        let path = self.tsv.path.clone();
        match path.as_str() {
            "ssl" => self.zeek_ssl(&rec),
            "x509" => self.zeek_x509(&rec),
            _ => {
                // Unnamed stream: infer from columns.
                if rec.contains_key("certificate.subject")
                    || rec.contains_key("certificate.sig_alg")
                {
                    self.zeek_x509(&rec)
                } else if rec.contains_key("id.resp_h") {
                    self.zeek_ssl(&rec)
                } else {
                    self.stats.skipped += 1
                }
            }
        }
    }

    fn tsv_directive(&mut self, line: &str) {
        if let Some(rest) = line.strip_prefix("#separator") {
            self.tsv.sep = unescape_zeek(rest.trim());
            if self.tsv.sep.is_empty() {
                self.tsv.sep = "\t".into();
            }
            return;
        }
        let mut parts = line.splitn(2, self.tsv.sep.as_str());
        let key = parts.next().unwrap_or_default();
        let val = parts.next().unwrap_or_default();
        match key {
            "#set_separator" => self.tsv.set_sep = unescape_zeek(val),
            "#empty_field" => self.tsv.empty = val.to_string(),
            "#unset_field" => self.tsv.unset = val.to_string(),
            "#path" => {
                self.tsv.path = val.to_string();
                self.tsv.fields.clear();
                self.tsv.vector.clear();
            }
            "#fields" => {
                self.tsv.fields = val.split(self.tsv.sep.as_str()).map(String::from).collect();
                self.tsv.vector = vec![false; self.tsv.fields.len()];
            }
            "#types" => {
                self.tsv.vector = val
                    .split(self.tsv.sep.as_str())
                    .map(|t| t.starts_with("vector") || t.starts_with("set"))
                    .collect();
            }
            _ => {} // #open, #close, comments
        }
    }

    fn tsv_record(&self, line: &str) -> Map<String, Value> {
        let mut m = Map::new();
        for (i, val) in line.split(self.tsv.sep.as_str()).enumerate() {
            let Some(name) = self.tsv.fields.get(i) else {
                break;
            };
            if val == self.tsv.unset {
                continue;
            }
            let is_vec = self.tsv.vector.get(i).copied().unwrap_or(false);
            let v = if val == self.tsv.empty {
                if is_vec {
                    Value::Array(vec![])
                } else {
                    Value::String(String::new())
                }
            } else if is_vec {
                // Split first: a set separator inside an element is escaped.
                Value::Array(
                    val.split(self.tsv.set_sep.as_str())
                        .map(|s| Value::String(unescape_zeek(s)))
                        .collect(),
                )
            } else {
                Value::String(unescape_zeek(val))
            };
            m.insert(name.clone(), v);
        }
        m
    }

    fn json_record(&mut self, v: &Value) {
        let Some(obj) = v.as_object() else {
            self.stats.skipped += 1;
            return;
        };
        if obj.get("event_type").and_then(Value::as_str) == Some("tls") {
            self.suricata_tls(obj);
        } else if jget(obj, "certificate.subject").is_some()
            || jget(obj, "certificate.sig_alg").is_some()
        {
            self.zeek_x509(obj);
        } else if jget(obj, "id.resp_h").is_some()
            && (obj.contains_key("version")
                || obj.contains_key("cipher")
                || obj.contains_key("server_name"))
        {
            self.zeek_ssl(obj);
        } else {
            self.stats.skipped += 1;
        }
    }

    fn zeek_ssl(&mut self, r: &Map<String, Value>) {
        let (Some(ip), Some(port)) = (jstr(r, "id.resp_h"), jport(r, "id.resp_p")) else {
            self.stats.skipped += 1;
            return;
        };
        let version = jstr(r, "version").map(|v| tp::normalize_version(&v));
        let cipher = jstr(r, "cipher").filter(|c| !c.is_empty());
        if version.is_none() && cipher.is_none() {
            // Handshake never got far enough to tell us anything.
            self.stats.skipped += 1;
            return;
        }
        self.stats.zeek_ssl += 1;
        let cert_ref = jlist(r, "cert_chain_fps")
            .into_iter()
            .next()
            .or_else(|| jlist(r, "cert_chain_fuids").into_iter().next())
            .filter(|s| !s.is_empty());
        // Optional subject/issuer columns (log_include_server_certificate_subject_issuer).
        let cert = jstr(r, "subject").map(|subject| CertFacts {
            subject,
            issuer: jstr(r, "issuer").unwrap_or_default(),
            ..Default::default()
        });
        self.observe(Observation {
            ts: jtime(r, "ts"),
            client: jstr(r, "id.orig_h"),
            server_ip: ip,
            server_port: port,
            sni: jstr(r, "server_name").filter(|s| !s.is_empty()),
            version,
            cipher,
            group: jstr(r, "curve")
                .map(|c| tp::normalize_group(&c))
                .filter(|g| !g.is_empty()),
            client_offered_pq: None,
            cert_ref,
            cert,
            sensor: "zeek",
        });
    }

    fn zeek_x509(&mut self, r: &Map<String, Value>) {
        // Client certificates don't describe the server.
        if jbool(r, "client_cert") == Some(true) {
            self.stats.skipped += 1;
            return;
        }
        self.stats.zeek_x509 += 1;
        let key_type = jstr(r, "certificate.key_type").unwrap_or_default();
        let key_alg_raw = jstr(r, "certificate.key_alg").unwrap_or_default();
        let key_alg = match key_type.to_ascii_lowercase().as_str() {
            "rsa" => "RSA".to_string(),
            "ecdsa" | "ec" => "ECDSA".to_string(),
            "dsa" => "DSA".to_string(),
            _ => qw_scanner::resolve_algorithm(&key_alg_raw),
        };
        let facts = CertFacts {
            subject: jstr(r, "certificate.subject").unwrap_or_default(),
            issuer: jstr(r, "certificate.issuer").unwrap_or_default(),
            sig_alg: qw_scanner::resolve_algorithm(
                &jstr(r, "certificate.sig_alg").unwrap_or_default(),
            ),
            key_alg,
            key_bits: jstr(r, "certificate.key_length").and_then(|s| s.parse().ok()),
            curve: jstr(r, "certificate.curve").filter(|c| !c.is_empty()),
            not_after: jtime(r, "certificate.not_valid_after"),
            serial: jstr(r, "certificate.serial"),
            is_ca: jbool(r, "basic_constraints.ca").unwrap_or(false),
        };
        // Zeek >= 4.2 joins on the fingerprint; older versions on the file id.
        for key in ["fingerprint", "id"] {
            if let Some(k) = jstr(r, key).filter(|k| !k.is_empty()) {
                self.certs.insert(k, facts.clone());
            }
        }
    }

    fn suricata_tls(&mut self, r: &Map<String, Value>) {
        let Some(tls) = r.get("tls").and_then(Value::as_object) else {
            self.stats.skipped += 1;
            return;
        };
        let (Some(mut sip), Some(mut sport), mut cip, cport) = (
            jstr(r, "dest_ip"),
            jport(r, "dest_port"),
            jstr(r, "src_ip"),
            jport(r, "src_port"),
        ) else {
            self.stats.skipped += 1;
            return;
        };
        // Flow direction is normally client -> server; swap if the event was
        // logged from the server side of a well-known TLS port.
        if let (Some(cp), Some(c)) = (cport, cip.clone()) {
            if is_tls_port(cp) && !is_tls_port(sport) {
                cip = Some(sip);
                sip = c;
                sport = cp;
            }
        }
        self.stats.suricata_tls += 1;
        let version = jstr(tls, "version")
            .or_else(|| jstr(tls, "server_handshake.version"))
            .map(|v| tp::normalize_version(&v))
            .filter(|v| !v.eq_ignore_ascii_case("unknown"));
        let cipher = jget(tls, "server_handshake.cipher").and_then(|c| match c {
            Value::Number(n) => n.as_u64().map(|id| tp::cipher_name(id as u16)),
            Value::String(s) => Some(s.clone()),
            _ => None,
        });
        let offered = jstr(tls, "ja3.string")
            .and_then(|s| tp::ja3_groups(&s))
            .map(|g| g.iter().any(|cp| tp::is_pq_codepoint(*cp)));
        let der = jstr(tls, "certificate").or_else(|| {
            tls.get("chain")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .map(str::to_string)
        });
        let cert = der
            .and_then(|b64| base64::engine::general_purpose::STANDARD.decode(b64).ok())
            .and_then(|d| certs::parse_cert(&d))
            .or_else(|| {
                jstr(tls, "subject").map(|subject| CertFacts {
                    subject,
                    issuer: jstr(tls, "issuerdn").unwrap_or_default(),
                    not_after: jtime(tls, "notafter"),
                    serial: jstr(tls, "serial"),
                    ..Default::default()
                })
            });
        self.observe(Observation {
            ts: jtime(r, "timestamp"),
            client: cip,
            server_ip: sip,
            server_port: sport,
            sni: jstr(tls, "sni").filter(|s| !s.is_empty()),
            version,
            cipher,
            group: None,
            client_offered_pq: offered,
            cert_ref: None,
            cert,
            sensor: "suricata",
        });
    }

    fn observe(&mut self, o: Observation) {
        let key = (
            o.server_ip.clone(),
            o.server_port,
            o.sni.clone().unwrap_or_default().to_ascii_lowercase(),
        );
        if !self.servers.contains_key(&key) && self.servers.len() >= self.limits.max_servers {
            self.stats.servers_dropped += 1;
            return;
        }
        let max_clients = self.limits.max_clients_per_server;
        let agg = self.servers.entry(key).or_insert_with(|| ServerAgg {
            summary: ServerSummary {
                ip: o.server_ip.clone(),
                port: o.server_port,
                sni: o.sni.clone().map(|s| s.to_ascii_lowercase()),
                ..Default::default()
            },
            clients: HashSet::new(),
            cert_ref: None,
        });
        let s = &mut agg.summary;
        s.connections += 1;
        s.sensors.insert(o.sensor.to_string());
        if let Some(ts) = o.ts {
            s.first_seen = Some(s.first_seen.map_or(ts, |f| f.min(ts)));
            s.last_seen = Some(s.last_seen.map_or(ts, |l| l.max(ts)));
        }
        if let Some(c) = o.client {
            if agg.clients.len() < max_clients {
                agg.clients.insert(c);
            }
        }
        if let Some(v) = &o.version {
            bump(&mut s.versions, v);
        }
        if let Some(c) = &o.cipher {
            bump(&mut s.ciphers, c);
        }
        if let Some(offered) = o.client_offered_pq {
            s.client_offers_seen += 1;
            if offered {
                s.client_pq_offers += 1;
            }
        }
        // Key exchange: the logged group, else what the version / cipher /
        // client offer still prove.
        let pre13 = o.version.as_deref().is_some_and(|v| {
            tp::classify_version(v) != PqcStatus::Unknown && !tp::version_can_be_pq(v)
        });
        let measured = o.group.is_some();
        let group = o.group.clone().or_else(|| {
            if pre13 {
                Some(
                    o.cipher
                        .as_deref()
                        .and_then(tp::kx_from_cipher)
                        .unwrap_or(KX_PRE13)
                        .to_string(),
                )
            } else if o.client_offered_pq == Some(false) {
                Some(KX_CLASSICAL_INFERRED.to_string())
            } else {
                None
            }
        });
        match group {
            Some(g) => {
                bump(&mut s.groups, &g);
                if measured {
                    s.kx_measured += 1;
                } else {
                    s.kx_inferred += 1;
                }
            }
            None => s.kx_unknown += 1,
        }
        if o.cert_ref.is_some() {
            agg.cert_ref = o.cert_ref;
        }
        if let Some(c) = o.cert {
            // Prefer full facts over subject-only ones.
            let better = !c.sig_alg.is_empty()
                || s.cert
                    .as_ref()
                    .map(|x| x.sig_alg.is_empty())
                    .unwrap_or(true);
            if better {
                s.cert = Some(c);
            }
        }
    }

    /// Finish: join certificates and return per-server summaries, the
    /// certificate cache (to carry into the next ingest) and the stats.
    pub fn finish(mut self) -> (Vec<ServerSummary>, CertCache, ParseStats) {
        self.flush();
        let mut out = Vec::with_capacity(self.servers.len());
        for (_, mut agg) in self.servers.drain() {
            agg.summary.clients = agg.clients.len() as u64;
            if let Some(r) = &agg.cert_ref {
                if let Some(f) = self.certs.get(r) {
                    agg.summary.cert = Some(f.clone());
                }
            }
            out.push(agg.summary);
        }
        out.sort_by(|a, b| (&a.ip, a.port, &a.sni).cmp(&(&b.ip, b.port, &b.sni)));
        (out, self.certs, self.stats)
    }
}

fn bump(m: &mut BTreeMap<String, u64>, k: &str) {
    if let Some(v) = m.get_mut(k) {
        *v += 1;
    } else if m.len() < MAX_DISTINCT {
        m.insert(k.to_string(), 1);
    } else {
        *m.entry("other".to_string()).or_insert(0) += 1;
    }
}

fn is_tls_port(p: u16) -> bool {
    matches!(
        p,
        443 | 465 | 636 | 853 | 989 | 990 | 993 | 995 | 2376 | 5061 | 6443 | 8443 | 9443
    )
}

/// Undo Zeek's ASCII-writer escaping (`#separator \x09` -> tab): separators
/// inside values and non-printable / non-ASCII bytes are written as `\xNN`,
/// so a UTF-8 subject arrives as `\xc3\xa9`. Decodes bytes, then UTF-8 (and
/// never slices a `str` mid-character).
fn unescape_zeek(s: &str) -> String {
    if !s.contains("\\x") {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1] == b'x' {
            let hex = std::str::from_utf8(&b[i + 2..i + 4]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Look up `a.b.c` flat (Zeek JSON) or nested (`{"a":{"b":…}}`).
fn jget<'a>(m: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    if let Some(v) = m.get(key) {
        return Some(v);
    }
    let mut parts = key.split('.');
    let mut cur = m.get(parts.next()?)?;
    for p in parts {
        cur = cur.as_object()?.get(p)?;
    }
    Some(cur)
}

fn jstr(m: &Map<String, Value>, key: &str) -> Option<String> {
    match jget(m, key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn jport(m: &Map<String, Value>, key: &str) -> Option<u16> {
    match jget(m, key)? {
        Value::Number(n) => n.as_u64().and_then(|p| u16::try_from(p).ok()),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn jbool(m: &Map<String, Value>, key: &str) -> Option<bool> {
    match jget(m, key)? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.as_str() {
            "T" | "true" => Some(true),
            "F" | "false" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn jlist(m: &Map<String, Value>, key: &str) -> Vec<String> {
    match jget(m, key) {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect(),
        Some(Value::String(s)) => s.split(',').map(String::from).collect(),
        _ => Vec::new(),
    }
}

fn jtime(m: &Map<String, Value>, key: &str) -> Option<DateTime<Utc>> {
    match jget(m, key)? {
        Value::Number(n) => n.as_f64().and_then(epoch),
        Value::String(s) => parse_time(s),
        _ => None,
    }
}

fn epoch(f: f64) -> Option<DateTime<Utc>> {
    if !f.is_finite() || f < 0.0 {
        return None;
    }
    DateTime::<Utc>::from_timestamp(f.trunc() as i64, ((f.fract()) * 1e9) as u32)
}

/// Zeek epoch (`1700000000.123456`), ISO-8601 Zeek JSON, Suricata
/// (`2025-03-01T10:00:00.123456+0000`) and naive (`2026-01-01T00:00:00`).
pub fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(f) = s.parse::<f64>() {
        return epoch(f);
    }
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    if let Ok(t) = DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z") {
        return Some(t.with_timezone(&Utc));
    }
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
        .ok()
        .map(|n| n.and_utc())
}

// ---- Classification ---------------------------------------------------------

/// The PQC verdict for one server.
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    /// Overall channel status (asset `pqc_status`).
    pub channel: PqcStatus,
    pub version: PqcStatus,
    pub cipher: PqcStatus,
    pub kex: PqcStatus,
    pub cert: PqcStatus,
    /// % of sessions with a known group that used a PQ (hybrid/pure) group.
    pub pq_share: Option<u64>,
    pub reasons: Vec<String>,
}

pub fn classify(s: &ServerSummary) -> Verdict {
    let mut reasons = Vec::new();
    let version = s
        .versions
        .keys()
        .map(|v| tp::classify_version(v))
        .fold(PqcStatus::Unknown, certs::worst);
    let cipher = s
        .ciphers
        .keys()
        .map(|c| tp::classify_cipher(c))
        .fold(PqcStatus::Unknown, certs::worst);

    let known: u64 = s.groups.values().sum();
    let mut pq = 0u64;
    let mut pure = 0u64;
    let mut classical_worst = PqcStatus::Unknown;
    for (g, n) in &s.groups {
        match tp::classify_group(g) {
            PqcStatus::PqcReady => {
                pq += n;
                pure += n;
            }
            PqcStatus::Hybrid => pq += n,
            other => classical_worst = certs::worst(classical_worst, other),
        }
    }
    let pq_share = (known > 0).then(|| pq * 100 / known);
    let kex = if known == 0 {
        PqcStatus::Unknown
    } else if pq == known {
        if pure == known {
            PqcStatus::PqcReady
        } else {
            PqcStatus::Hybrid
        }
    } else {
        if pq > 0 {
            reasons.push(format!(
                "server negotiates post-quantum key exchange, but {}% of observed sessions with a known group were classical",
                100 - pq * 100 / known
            ));
        }
        // An unknown group name (e.g. an unregistered codepoint) without any
        // classical evidence stays unknown.
        if classical_worst == PqcStatus::Unknown {
            PqcStatus::Unknown
        } else {
            classical_worst
        }
    };
    if s.kx_unknown > 0 && known > 0 {
        reasons.push(format!(
            "{} session(s) without an observable key-exchange group",
            s.kx_unknown
        ));
    }

    let channel = if version == PqcStatus::ClassicalWeak {
        reasons.push("deprecated protocol version observed".into());
        PqcStatus::ClassicalWeak
    } else if cipher == PqcStatus::ClassicalWeak {
        reasons.push("weak cipher suite observed".into());
        PqcStatus::ClassicalWeak
    } else if kex == PqcStatus::ClassicalWeak {
        reasons.push("weak key-exchange curve observed".into());
        PqcStatus::ClassicalWeak
    } else {
        kex
    };
    let cert = s
        .cert
        .as_ref()
        .map(CertFacts::pqc_status)
        .unwrap_or(PqcStatus::Unknown);
    Verdict {
        channel,
        version,
        cipher,
        kex,
        cert,
        pq_share,
        reasons,
    }
}

// ---- Persistence as asset tags + merge ---------------------------------------

/// `host:port`, bracketing IPv6.
pub fn endpoint(ip: &str, port: u16) -> String {
    if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

impl ServerSummary {
    pub fn asset_id(&self) -> String {
        format!(
            "passive-tls-{}",
            super::id_part(&format!(
                "{}-{}-{}",
                self.ip,
                self.port,
                self.sni.as_deref().unwrap_or("nosni")
            ))
        )
    }

    /// Display address: `sni@ip:port`, or `ip:port` without SNI.
    pub fn address(&self) -> String {
        match &self.sni {
            Some(s) => format!("{s}@{}", endpoint(&self.ip, self.port)),
            None => endpoint(&self.ip, self.port),
        }
    }

    /// The most-seen protocol version.
    pub fn dominant_version(&self) -> Option<String> {
        // Ties go to the older (weaker) version: the conservative display.
        self.versions
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
            .map(|(v, _)| v.clone())
    }

    /// How the key-exchange groups were established: `measured` (every
    /// session's group was logged by the sensor), `inferred` (derived from
    /// the protocol version, cipher suite or client offer), `mixed`, or `none`
    /// (no session's key exchange is known).
    pub fn kex_evidence(&self) -> &'static str {
        match (self.kx_measured > 0, self.kx_inferred > 0) {
            (true, false) => "measured",
            (false, true) => "inferred",
            (true, true) => "mixed",
            (false, false) => "none",
        }
    }

    /// Encode as asset tags (state that the next poll merges into).
    pub fn to_tags(&self, v: &Verdict) -> Vec<String> {
        let mut t = vec!["passive".to_string()];
        t.push(format!("server:{}", endpoint(&self.ip, self.port)));
        if let Some(s) = &self.sni {
            t.push(format!("sni:{s}"));
        }
        for s in &self.sensors {
            t.push(format!("sensor:{s}"));
        }
        for (k, n) in &self.versions {
            t.push(format!("seen_version:{k}={n}"));
        }
        for (k, n) in &self.ciphers {
            t.push(format!("seen_cipher:{k}={n}"));
        }
        for (k, n) in &self.groups {
            t.push(format!("seen_group:{k}={n}"));
        }
        if self.kx_unknown > 0 {
            t.push(format!("kx_unknown:{}", self.kx_unknown));
        }
        t.push(format!("kx_measured:{}", self.kx_measured));
        t.push(format!("kx_inferred:{}", self.kx_inferred));
        t.push(format!("kex_evidence:{}", self.kex_evidence()));
        if self.client_offers_seen > 0 {
            t.push(format!(
                "client_pq_offers:{}/{}",
                self.client_pq_offers, self.client_offers_seen
            ));
        }
        if let Some(p) = v.pq_share {
            t.push(format!("pq_kex_share:{p}%"));
        }
        t.push(format!("kex_pqc:{}", v.kex));
        t.push(format!("connections:{}", self.connections));
        t.push(format!("clients:{}", self.clients));
        if let Some(f) = self.first_seen {
            t.push(format!("first_seen:{}", f.to_rfc3339()));
        }
        if let Some(l) = self.last_seen {
            t.push(format!("last_seen:{}", l.to_rfc3339()));
        }
        if let Some(c) = &self.cert {
            if !c.subject.is_empty() {
                t.push(format!("cert_subject:{}", c.subject));
            }
            if !c.issuer.is_empty() {
                t.push(format!("cert_issuer:{}", c.issuer));
            }
            if !c.sig_alg.is_empty() {
                t.push(format!("cert_sig:{}", c.sig_alg));
            }
            if !c.key_alg.is_empty() {
                t.push(format!("cert_key:{}", c.key_alg));
            }
            if let Some(b) = c.key_bits {
                t.push(format!("cert_key_bits:{b}"));
            }
            if let Some(cv) = &c.curve {
                t.push(format!("cert_curve:{cv}"));
            }
            if let Some(na) = c.not_after {
                t.push(format!("cert_not_after:{}", na.to_rfc3339()));
            }
            t.push(format!("cert_pqc:{}", v.cert));
        }
        t
    }

    /// Rebuild a summary from tags written by [`to_tags`] (None if the tags
    /// don't describe a passive-TLS server).
    pub fn from_tags(tags: &[String]) -> Option<Self> {
        let mut s = ServerSummary::default();
        let mut cert = CertFacts::default();
        let mut have_cert = false;
        let mut have_server = false;
        let mut have_provenance = false;
        for tag in tags {
            let Some((k, v)) = tag.split_once(':') else {
                continue;
            };
            let count = |v: &str| -> Option<(String, u64)> {
                let (name, n) = v.rsplit_once('=')?;
                Some((name.to_string(), n.parse().ok()?))
            };
            match k {
                "server" => {
                    let (host, port) = v.rsplit_once(':')?;
                    s.ip = host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_string();
                    s.port = port.parse().ok()?;
                    have_server = true;
                }
                "sni" => s.sni = Some(v.to_string()),
                "sensor" => {
                    s.sensors.insert(v.to_string());
                }
                "seen_version" => {
                    if let Some((n, c)) = count(v) {
                        s.versions.insert(n, c);
                    }
                }
                "seen_cipher" => {
                    if let Some((n, c)) = count(v) {
                        s.ciphers.insert(n, c);
                    }
                }
                "seen_group" => {
                    if let Some((n, c)) = count(v) {
                        s.groups.insert(n, c);
                    }
                }
                "kx_unknown" => s.kx_unknown = v.parse().unwrap_or(0),
                "kx_measured" => {
                    s.kx_measured = v.parse().unwrap_or(0);
                    have_provenance = true;
                }
                "kx_inferred" => {
                    s.kx_inferred = v.parse().unwrap_or(0);
                    have_provenance = true;
                }
                "client_pq_offers" => {
                    if let Some((a, b)) = v.split_once('/') {
                        s.client_pq_offers = a.parse().unwrap_or(0);
                        s.client_offers_seen = b.parse().unwrap_or(0);
                    }
                }
                "connections" => s.connections = v.parse().unwrap_or(0),
                "clients" => s.clients = v.parse().unwrap_or(0),
                "first_seen" => s.first_seen = parse_time(v),
                "last_seen" => s.last_seen = parse_time(v),
                "cert_subject" => {
                    cert.subject = v.to_string();
                    have_cert = true;
                }
                "cert_issuer" => cert.issuer = v.to_string(),
                "cert_sig" => {
                    cert.sig_alg = v.to_string();
                    have_cert = true;
                }
                "cert_key" => cert.key_alg = v.to_string(),
                "cert_key_bits" => cert.key_bits = v.parse().ok(),
                "cert_curve" => cert.curve = Some(v.to_string()),
                "cert_not_after" => cert.not_after = parse_time(v),
                _ => {}
            }
        }
        if !have_server {
            return None;
        }
        if !have_provenance {
            // Stored before measured/inferred was tracked: the inferred
            // labels are synthetic, so the split follows from the names.
            for (g, n) in &s.groups {
                if tp::is_inferred_label(g) {
                    s.kx_inferred += n;
                } else {
                    s.kx_measured += n;
                }
            }
        }
        if have_cert {
            s.cert = Some(cert);
        }
        Some(s)
    }

    /// Fold a newer observation window into this (older) summary.
    pub fn merge(&mut self, newer: &ServerSummary) {
        let add = |a: &mut BTreeMap<String, u64>, b: &BTreeMap<String, u64>| {
            for (k, n) in b {
                if let Some(v) = a.get_mut(k) {
                    *v += n;
                } else if a.len() < MAX_DISTINCT {
                    a.insert(k.clone(), *n);
                } else {
                    *a.entry("other".into()).or_insert(0) += n;
                }
            }
        };
        add(&mut self.versions, &newer.versions);
        add(&mut self.ciphers, &newer.ciphers);
        add(&mut self.groups, &newer.groups);
        self.kx_unknown += newer.kx_unknown;
        self.kx_measured += newer.kx_measured;
        self.kx_inferred += newer.kx_inferred;
        self.client_pq_offers += newer.client_pq_offers;
        self.client_offers_seen += newer.client_offers_seen;
        self.connections += newer.connections;
        // Distinct clients can't be unioned without the sets; keep the max.
        self.clients = self.clients.max(newer.clients);
        self.first_seen = match (self.first_seen, newer.first_seen) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.last_seen = match (self.last_seen, newer.last_seen) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if newer.cert.is_some() {
            self.cert = newer.cert.clone();
        }
        self.sensors.extend(newer.sensors.iter().cloned());
    }
}

/// Merge fresh summaries with the previously stored rows (by asset id).
pub fn merge_with_existing(
    fresh: Vec<ServerSummary>,
    existing: &HashMap<String, AssetRow>,
) -> Vec<ServerSummary> {
    fresh
        .into_iter()
        .map(|s| match existing.get(&s.asset_id()) {
            Some(row) => match ServerSummary::from_tags(&row.tags) {
                Some(mut prev) => {
                    prev.merge(&s);
                    prev
                }
                None => s,
            },
            None => s,
        })
        .collect()
}

/// Build the inventory row for a server.
pub fn to_asset(
    s: &ServerSummary,
    v: &Verdict,
    environment: &str,
    extra_tags: &[String],
) -> AssetRow {
    let mut tags = extra_tags.to_vec();
    tags.extend(s.to_tags(v));
    AssetRow {
        id: s.asset_id(),
        kind: KIND.into(),
        address: s.address(),
        environment: environment.to_string(),
        tags,
        pqc_status: v.channel.to_string(),
        tls_version: s.dominant_version(),
        last_scanned: s.last_seen.or_else(|| Some(Utc::now())),
        source: SOURCE.into(),
    }
}

/// Findings for a server: one for the observed channel, one for its
/// certificate (when the sensor saw it — TLS 1.3 encrypts certificates, so
/// only TLS <= 1.2 sessions expose them to a passive sensor).
pub fn to_findings(s: &ServerSummary, v: &Verdict, now: DateTime<Utc>) -> Vec<Finding> {
    let label = s.address();
    let mut out = Vec::new();
    let versions = s.versions.keys().cloned().collect::<Vec<_>>().join(", ");
    let groups = s.groups.keys().cloned().collect::<Vec<_>>().join(", ");
    let ciphers = s.ciphers.keys().cloned().collect::<Vec<_>>().join(", ");
    let (category, severity) = match v.channel {
        PqcStatus::ClassicalWeak if v.version == PqcStatus::ClassicalWeak => {
            (FindingCategory::DeprecatedProtocol, FindingSeverity::High)
        }
        PqcStatus::ClassicalWeak => (FindingCategory::WeakAlgorithm, FindingSeverity::High),
        PqcStatus::ClassicalSecure => (FindingCategory::MissingPqc, FindingSeverity::Medium),
        PqcStatus::Hybrid | PqcStatus::PqcReady => {
            (FindingCategory::PqcReady, FindingSeverity::Info)
        }
        PqcStatus::Unknown => (FindingCategory::ClassicalCrypto, FindingSeverity::Low),
    };
    let remediation = match v.channel {
        PqcStatus::Hybrid | PqcStatus::PqcReady => None,
        PqcStatus::Unknown => Some(unknown_kex_remediation(s)),
        _ if v.pq_share.unwrap_or(0) > 0 => Some(
            "The server already negotiates hybrid ML-KEM with some clients; upgrade the remaining clients (TLS 1.3 + X25519MLKEM768) so no session falls back to classical key exchange."
                .to_string(),
        ),
        _ => Some(
            "Enable TLS 1.3 with the X25519MLKEM768 hybrid key-exchange group (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls/aws-lc-rs) on this server."
                .to_string(),
        ),
    };
    let mut meta = HashMap::from([
        ("source".to_string(), "passive".to_string()),
        (
            "sensors".to_string(),
            s.sensors.iter().cloned().collect::<Vec<_>>().join(","),
        ),
        ("connections".to_string(), s.connections.to_string()),
        ("clients".to_string(), s.clients.to_string()),
        ("key_exchange_groups".to_string(), groups.clone()),
        ("kex_pqc".to_string(), v.kex.to_string()),
        ("kex_evidence".to_string(), s.kex_evidence().to_string()),
        (
            "kx_measured_sessions".to_string(),
            s.kx_measured.to_string(),
        ),
        (
            "kx_inferred_sessions".to_string(),
            s.kx_inferred.to_string(),
        ),
        ("kx_unknown_sessions".to_string(), s.kx_unknown.to_string()),
    ]);
    if let Some(ver) = s.dominant_version() {
        meta.insert("tls_version".into(), ver);
    }
    if let Some(c) = s.ciphers.iter().max_by_key(|(_, n)| **n) {
        meta.insert("cipher_suite".into(), c.0.clone());
    }
    if let Some(p) = v.pq_share {
        meta.insert("pq_kex_share_pct".into(), p.to_string());
    }
    if let Some(f) = s.first_seen {
        meta.insert("first_seen".into(), f.to_rfc3339());
    }
    if let Some(l) = s.last_seen {
        meta.insert("last_seen".into(), l.to_rfc3339());
    }
    let mut description = format!(
        "Passively observed {} session(s) from {} client(s) to {label}: versions [{versions}], ciphers [{ciphers}], key exchange [{}].",
        s.connections,
        s.clients,
        if groups.is_empty() { "not observed".to_string() } else { groups.clone() },
    );
    match s.kex_evidence() {
        "measured" => description.push_str(" Key-exchange groups measured: logged by the sensor for every session with a known group."),
        "inferred" => description.push_str(" Key exchange inferred, not measured: the sensor did not log the negotiated group, so it was derived from the protocol version, cipher suite or client offer."),
        "mixed" => description.push_str(&format!(
            " Key exchange measured for {} session(s) and inferred for {}.",
            s.kx_measured, s.kx_inferred
        )),
        _ => {}
    }
    for r in &v.reasons {
        description.push(' ');
        description.push_str(r);
        description.push('.');
    }
    let location = AssetLocation {
        source_type: "passive_tls".into(),
        path: label.clone(),
        line: None,
    };
    let discovered_at = s.last_seen.unwrap_or(now);
    out.push(Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category,
        severity,
        title: format!("Passive TLS: {label}"),
        description,
        asset: CryptoAsset {
            id: uuid::Uuid::new_v4().to_string(),
            asset_type: CryptoAssetType::TlsConnection,
            name: format!("TLS sessions to {label}"),
            algorithm: Some(if groups.is_empty() {
                s.ciphers.keys().next().cloned().unwrap_or_default()
            } else {
                groups
            }),
            key_length: None,
            protocol_version: s.dominant_version(),
            location: location.clone(),
            discovered_by: "passive_tls".into(),
            discovered_at,
        },
        remediation,
        pqc_status: v.channel,
        metadata: meta,
    });

    if let Some(c) = &s.cert {
        let days = certs::days_left(c.not_after, now);
        let (category, severity) = match days {
            Some(d) if d < 0 => (
                FindingCategory::ExpiredCertificate,
                FindingSeverity::Critical,
            ),
            Some(d) if d < 30 => (FindingCategory::ExpiringCertificate, FindingSeverity::High),
            _ if v.cert == PqcStatus::ClassicalWeak => {
                (FindingCategory::ShortKeyLength, FindingSeverity::High)
            }
            _ if matches!(v.cert, PqcStatus::PqcReady | PqcStatus::Hybrid) => {
                (FindingCategory::PqcReady, FindingSeverity::Info)
            }
            _ => (FindingCategory::ClassicalCrypto, FindingSeverity::Info),
        };
        let mut meta = HashMap::from([("source".to_string(), "passive".to_string())]);
        if let Some(na) = c.not_after {
            meta.insert("not_after".into(), na.to_rfc3339());
        }
        out.push(Finding {
            id: uuid::Uuid::new_v4().to_string(),
            category,
            severity,
            title: format!("Passive TLS certificate: {label}"),
            description: format!(
                "Subject: {}, Issuer: {}, Signature: {}, Key: {}",
                c.subject,
                c.issuer,
                if c.sig_alg.is_empty() { "not logged" } else { &c.sig_alg },
                c.key_label()
            ),
            asset: CryptoAsset {
                id: uuid::Uuid::new_v4().to_string(),
                asset_type: CryptoAssetType::Certificate,
                name: format!("Certificate for {}", c.subject),
                algorithm: (!c.sig_alg.is_empty()).then(|| c.sig_alg.clone()),
                key_length: c.key_bits,
                protocol_version: None,
                location,
                discovered_by: "passive_tls".into(),
                discovered_at,
            },
            remediation: (!matches!(v.cert, PqcStatus::PqcReady | PqcStatus::Hybrid)).then(|| {
                "Plan reissuance with a PQC (ML-DSA) or composite certificate once clients support it."
                    .to_string()
            }),
            pqc_status: v.cert,
            metadata: meta,
        });
    }
    out
}

/// Advice when no session's key-exchange group is known, naming why for the
/// sensors that produced the sessions.
fn unknown_kex_remediation(s: &ServerSummary) -> String {
    let zeek = s.sensors.contains("zeek");
    let suricata = s.sensors.contains("suricata");
    let why = match (zeek, suricata) {
        (true, false) => "Zeek logged no `curve` for these sessions (a resumed TLS 1.3 session without a key share, or a group missing from an older Zeek's SSL::ec_curves table)",
        (false, true) => "Suricata does not log the negotiated group",
        _ => "the sensors did not log the negotiated group for these sessions",
    };
    format!(
        "Key exchange not observable from these logs ({why}). Use Zeek ssl.log (its `curve` column records the negotiated group) or an active scan to confirm."
    )
}

/// Convert summaries into asset rows + one scan result carrying the findings.
pub fn materialize(
    summaries: &[ServerSummary],
    environment: &str,
    extra_tags: &[String],
    started_at: DateTime<Utc>,
) -> (Vec<AssetRow>, Option<ScanResult>) {
    let now = Utc::now();
    let mut assets = Vec::with_capacity(summaries.len());
    let mut findings = Vec::new();
    for s in summaries {
        let v = classify(s);
        assets.push(to_asset(s, &v, environment, extra_tags));
        findings.extend(to_findings(s, &v, now));
    }
    let result = (!findings.is_empty()).then(|| ScanResult {
        scanner_id: "passive_tls".into(),
        target_id: uuid::Uuid::new_v4().to_string(),
        started_at,
        completed_at: now,
        findings,
        status: ScanStatus::Completed,
        error: None,
    });
    (assets, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Zeek ssl.log, JSON (LogAscii::use_json=T), as written by Zeek 7/8:
    // a TLS 1.3 session with X25519MLKEM768, one with plain x25519, an
    // older-Zeek "unknown-4588" spelling, and a TLS 1.2 RSA-kx session.
    const ZEEK_SSL_JSON: &str = r#"{"ts":1733140800.123456,"uid":"CAbc1","id.orig_h":"10.1.1.10","id.orig_p":51000,"id.resp_h":"10.2.0.5","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"X25519MLKEM768","server_name":"api.internal.example","resumed":false,"established":true,"ssl_history":"CsiI","cert_chain_fps":[],"client_cert_chain_fps":[],"sni_matches_cert":false}
{"ts":1733140805.5,"uid":"CAbc2","id.orig_h":"10.1.1.11","id.orig_p":51001,"id.resp_h":"10.2.0.5","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_256_GCM_SHA384","curve":"x25519","server_name":"api.internal.example","resumed":false,"established":true,"ssl_history":"CsiI"}
{"ts":1733140810.0,"uid":"CAbc3","id.orig_h":"10.1.1.12","id.orig_p":51002,"id.resp_h":"10.2.0.6","id.resp_p":8443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","curve":"unknown-4588","server_name":"pq.internal.example","resumed":false,"established":true}
{"ts":1733140820.0,"uid":"CAbc4","id.orig_h":"10.1.1.13","id.orig_p":51003,"id.resp_h":"10.2.0.7","id.resp_p":443,"version":"TLSv12","cipher":"TLS_RSA_WITH_AES_128_CBC_SHA","server_name":"legacy.internal.example","resumed":false,"established":true,"cert_chain_fps":["5e8c3f0a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccd","ca0000"]}
{"ts":1733140821.0,"uid":"CAbc5","id.orig_h":"10.1.1.14","id.orig_p":51004,"id.resp_h":"10.2.0.8","id.resp_p":443,"established":false}"#;

    const ZEEK_X509_JSON: &str = r#"{"ts":1733140820.0,"fingerprint":"5e8c3f0a1b2c3d4e5f60718293a4b5c6d7e8f90112233445566778899aabbccd","certificate.version":3,"certificate.serial":"0A1B2C","certificate.subject":"CN=legacy.internal.example,O=Example","certificate.issuer":"CN=Example Issuing CA 1,O=Example","certificate.not_valid_before":1700000000.0,"certificate.not_valid_after":1900000000.0,"certificate.key_alg":"rsaEncryption","certificate.sig_alg":"sha256WithRSAEncryption","certificate.key_type":"rsa","certificate.key_length":1024,"certificate.exponent":"65537","san.dns":["legacy.internal.example"],"basic_constraints.ca":false,"host_cert":true,"client_cert":false}"#;

    // The same kind of data as Zeek TSV (default LogAscii output).
    const ZEEK_SSL_TSV: &str = "#separator \\x09\n\
#set_separator\t,\n\
#empty_field\t(empty)\n\
#unset_field\t-\n\
#path\tssl\n\
#open\t2024-12-02-12-00-00\n\
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\tresumed\tlast_alert\tnext_protocol\testablished\tssl_history\tcert_chain_fps\tclient_cert_chain_fps\tsni_matches_cert\n\
#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tstring\tstring\tbool\tstring\tstring\tbool\tstring\tvector[string]\tvector[string]\tbool\n\
1733140800.000001\tCx1\t192.168.1.20\t50000\t192.168.5.1\t636\tTLSv12\tTLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\tsecp256r1\tldap.corp.example\tF\t-\t-\tT\tCsxknGIi\tfp-ldap-leaf,fp-ldap-ca\t(empty)\tT\n\
1733140801.000001\tCx2\t192.168.1.21\t50001\t192.168.5.1\t636\tTLSv10\tTLS_RSA_WITH_3DES_EDE_CBC_SHA\t-\tldap.corp.example\tF\t-\t-\tT\tCsxknGIi\tfp-ldap-leaf\t(empty)\tT\n\
#close\t2024-12-02-13-00-00\n\
#separator \\x09\n\
#set_separator\t,\n\
#empty_field\t(empty)\n\
#unset_field\t-\n\
#path\tx509\n\
#fields\tts\tfingerprint\tcertificate.version\tcertificate.serial\tcertificate.subject\tcertificate.issuer\tcertificate.not_valid_before\tcertificate.not_valid_after\tcertificate.key_alg\tcertificate.sig_alg\tcertificate.key_type\tcertificate.key_length\tcertificate.exponent\tcertificate.curve\tsan.dns\tsan.uri\tsan.email\tsan.ip\tbasic_constraints.ca\tbasic_constraints.path_len\thost_cert\tclient_cert\n\
#types\ttime\tstring\tcount\tstring\tstring\tstring\ttime\ttime\tstring\tstring\tstring\tcount\tstring\tstring\tvector[string]\tvector[string]\tvector[string]\tvector[addr]\tbool\tcount\tbool\tbool\n\
1733140800.000001\tfp-ldap-leaf\t3\t01\tCN=ldap.corp.example\tCN=Corp Root\t1700000000.000000\t1800000000.000000\tid-ecPublicKey\tecdsa-with-SHA256\tecdsa\t256\t-\tprime256v1\tldap.corp.example\t-\t-\t-\tF\t-\tT\tF\n";

    // Suricata 8 eve.json TLS events (extended + ja3 + server_handshake).
    const SURICATA_EVE: &str = r#"{"timestamp":"2024-12-02T12:00:00.123456+0000","flow_id":1234,"in_iface":"eth0","event_type":"tls","src_ip":"10.9.0.10","src_port":40000,"dest_ip":"10.9.1.1","dest_port":443,"proto":"TCP","tls":{"subject":"CN=portal.example","issuerdn":"CN=Example CA","serial":"00:AB","fingerprint":"aa:bb:cc","sni":"portal.example","version":"TLS 1.3","notbefore":"2024-01-01T00:00:00","notafter":"2025-06-01T00:00:00","ja3":{"hash":"abc","string":"771,4865-4866-4867,0-23-65281-10-11-35-16-5-13-51-45-43,29-23-24,0"},"server_handshake":{"version":"TLS 1.3","cipher":4866,"exts":[43,51]}}}
{"timestamp":"2024-12-02T12:00:05.000000+0000","flow_id":1235,"event_type":"tls","src_ip":"10.9.0.11","src_port":40001,"dest_ip":"10.9.1.1","dest_port":443,"proto":"TCP","tls":{"sni":"portal.example","version":"TLS 1.3","ja3":{"hash":"def","string":"771,4865-4866,0-10-51,4588-29-23,0"},"server_handshake":{"cipher":4865}}}
{"timestamp":"2024-12-02T12:00:09.000000+0000","event_type":"alert","src_ip":"10.9.0.12","dest_ip":"10.9.1.1"}
{"timestamp":"2024-12-02T12:00:10.000000+0000","flow_id":1236,"event_type":"tls","src_ip":"10.9.1.2","src_port":993,"dest_ip":"10.9.0.13","dest_port":53000,"proto":"TCP","tls":{"version":"TLSv1","sni":"mail.example","server_handshake":{"cipher":5}}}"#;

    fn ingest(text: &str) -> (Vec<ServerSummary>, ParseStats) {
        let mut ing = PassiveTlsIngest::new(Limits::default());
        ing.feed_bytes(text.as_bytes());
        let (s, _, st) = ing.finish();
        (s, st)
    }

    fn find<'a>(s: &'a [ServerSummary], ip: &str, port: u16) -> &'a ServerSummary {
        s.iter()
            .find(|x| x.ip == ip && x.port == port)
            .unwrap_or_else(|| panic!("server {ip}:{port} missing"))
    }

    #[test]
    fn zeek_json_ssl_and_x509_aggregate_and_classify() {
        let (s, st) = ingest(&format!("{ZEEK_SSL_JSON}\n{ZEEK_X509_JSON}\n"));
        assert_eq!(st.zeek_ssl, 4);
        assert_eq!(st.zeek_x509, 1);
        assert_eq!(st.skipped, 1, "un-established session skipped");
        assert_eq!(s.len(), 3);

        // Mixed hybrid + classical sessions -> classical (conservative), 50% PQ.
        let api = find(&s, "10.2.0.5", 443);
        assert_eq!(api.sni.as_deref(), Some("api.internal.example"));
        assert_eq!(api.connections, 2);
        assert_eq!(api.clients, 2);
        assert_eq!(api.groups.get("X25519MLKEM768"), Some(&1));
        assert_eq!(api.groups.get("x25519"), Some(&1));
        let v = classify(api);
        assert_eq!(v.channel, PqcStatus::ClassicalSecure);
        assert_eq!(v.pq_share, Some(50));
        assert!(v.reasons[0].contains("post-quantum"));
        assert_eq!(
            api.first_seen.unwrap().timestamp(),
            1733140800,
            "epoch ts parsed"
        );

        // Old-Zeek codepoint spelling still recognised as hybrid.
        let pq = find(&s, "10.2.0.6", 8443);
        assert_eq!(pq.groups.get("X25519MLKEM768"), Some(&1));
        assert_eq!(classify(pq).channel, PqcStatus::Hybrid);

        // TLS 1.2 RSA key transport + a joined RSA-1024 cert from x509.log.
        let legacy = find(&s, "10.2.0.7", 443);
        assert_eq!(legacy.groups.get(tp::KX_RSA), Some(&1));
        let v = classify(legacy);
        assert_eq!(v.kex, PqcStatus::ClassicalSecure);
        let cert = legacy.cert.as_ref().expect("x509 joined by fingerprint");
        assert_eq!(cert.key_alg, "RSA");
        assert_eq!(cert.key_bits, Some(1024));
        assert_eq!(v.cert, PqcStatus::ClassicalWeak);
    }

    #[test]
    fn x509_before_ssl_also_joins() {
        let (s, _) = ingest(&format!("{ZEEK_X509_JSON}\n{ZEEK_SSL_JSON}"));
        assert!(find(&s, "10.2.0.7", 443).cert.is_some());
    }

    #[test]
    fn zeek_tsv_with_header_switch() {
        let (s, st) = ingest(ZEEK_SSL_TSV);
        assert_eq!(st.zeek_ssl, 2);
        assert_eq!(st.zeek_x509, 1);
        let ldap = find(&s, "192.168.5.1", 636);
        assert_eq!(ldap.connections, 2);
        assert_eq!(ldap.versions.get("TLS 1.2"), Some(&1));
        assert_eq!(ldap.versions.get("TLS 1.0"), Some(&1));
        assert_eq!(ldap.groups.get("secp256r1"), Some(&1));
        assert_eq!(ldap.groups.get(tp::KX_RSA), Some(&1));
        let v = classify(ldap);
        assert_eq!(v.channel, PqcStatus::ClassicalWeak, "TLS 1.0 + 3DES seen");
        assert_eq!(v.version, PqcStatus::ClassicalWeak);
        let cert = ldap.cert.as_ref().unwrap();
        assert_eq!(cert.key_alg, "ECDSA");
        assert_eq!(cert.curve.as_deref(), Some("prime256v1"));
        assert_eq!(v.cert, PqcStatus::ClassicalSecure);
        let f = to_findings(ldap, &v, Utc::now());
        assert_eq!(f.len(), 2);
        assert!(matches!(f[0].category, FindingCategory::DeprecatedProtocol));
        assert_eq!(
            f[0].metadata.get("tls_version").map(String::as_str),
            Some("TLS 1.0"),
            "ties show the weaker version"
        );
    }

    #[test]
    fn suricata_eve_tls() {
        let (s, st) = ingest(SURICATA_EVE);
        assert_eq!(st.suricata_tls, 3);
        assert_eq!(st.skipped, 1, "non-TLS event skipped");
        let portal = find(&s, "10.9.1.1", 443);
        assert_eq!(portal.connections, 2);
        assert_eq!(portal.ciphers.get("TLS_AES_256_GCM_SHA384"), Some(&1));
        assert_eq!(portal.ciphers.get("TLS_AES_128_GCM_SHA256"), Some(&1));
        // Client 1 offered no PQ group -> classical inferred; client 2 offered
        // X25519MLKEM768 -> negotiated group unknowable from Suricata.
        assert_eq!(portal.groups.get(KX_CLASSICAL_INFERRED), Some(&1));
        assert_eq!(portal.kx_unknown, 1);
        assert_eq!((portal.client_pq_offers, portal.client_offers_seen), (1, 2));
        let v = classify(portal);
        assert_eq!(v.channel, PqcStatus::ClassicalSecure);
        let cert = portal.cert.as_ref().unwrap();
        assert_eq!(cert.subject, "CN=portal.example");
        assert_eq!(
            cert.not_after.unwrap().to_rfc3339(),
            "2025-06-01T00:00:00+00:00"
        );

        // Server-side flow: swapped so the server is 10.9.1.2:993.
        let mail = find(&s, "10.9.1.2", 993);
        assert_eq!(mail.versions.get("TLS 1.0"), Some(&1));
        assert_eq!(mail.ciphers.get("TLS_RSA_WITH_RC4_128_SHA"), Some(&1));
        assert_eq!(classify(mail).channel, PqcStatus::ClassicalWeak);
    }

    #[test]
    fn suricata_logged_certificate_is_parsed() {
        let der = x509_parser::pem::parse_x509_pem(certs::tests::RSA_CA_PEM.as_bytes())
            .unwrap()
            .1
            .contents;
        let b64 = base64::engine::general_purpose::STANDARD.encode(der);
        let line = format!(
            r#"{{"timestamp":"2024-12-02T12:00:00+0000","event_type":"tls","src_ip":"1.1.1.1","src_port":5,"dest_ip":"2.2.2.2","dest_port":443,"tls":{{"version":"TLS 1.2","certificate":"{b64}","server_handshake":{{"cipher":49199}}}}}}"#
        );
        let (s, _) = ingest(&line);
        let srv = find(&s, "2.2.2.2", 443);
        let c = srv.cert.as_ref().unwrap();
        assert_eq!(c.key_alg, "RSA");
        assert_eq!(c.sig_alg, "RSA-SHA256");
        // TLS 1.2 ECDHE without a logged curve: classical by protocol.
        assert_eq!(srv.groups.get(KX_PRE13), Some(&1));
        assert_eq!(classify(srv).channel, PqcStatus::ClassicalSecure);
    }

    #[test]
    fn chunked_input_and_bounds() {
        // Byte-at-a-time feeding gives the same result as one chunk.
        let mut ing = PassiveTlsIngest::new(Limits::default());
        for b in ZEEK_SSL_JSON.as_bytes().chunks(7) {
            ing.feed_bytes(b);
        }
        let (s, _, _) = ing.finish();
        assert_eq!(s.len(), 3);

        // Oversized lines are dropped without buffering them.
        let limits = Limits {
            max_line_bytes: 64,
            ..Default::default()
        };
        let mut ing = PassiveTlsIngest::new(limits);
        ing.feed_bytes(ZEEK_SSL_JSON.as_bytes());
        let (s, _, st) = ing.finish();
        assert!(s.is_empty());
        assert_eq!(st.oversized_lines, 5);

        // Server cap.
        let limits = Limits {
            max_servers: 1,
            ..Default::default()
        };
        let mut ing = PassiveTlsIngest::new(limits);
        ing.feed_bytes(ZEEK_SSL_JSON.as_bytes());
        let (s, _, st) = ing.finish();
        assert_eq!(s.len(), 1);
        assert_eq!(st.servers_dropped, 2);

        // Byte budget.
        let limits = Limits {
            max_total_bytes: 100,
            ..Default::default()
        };
        let mut ing = PassiveTlsIngest::new(limits);
        ing.feed_bytes(ZEEK_SSL_JSON.as_bytes());
        assert!(ing.is_full());
        let (_, _, st) = ing.finish();
        assert_eq!(st.bytes, 100);
        assert!(st.truncated);

        // Certificate cache is FIFO-bounded.
        let mut cache = CertCache::new(2);
        for k in ["a", "b", "c"] {
            cache.insert(k.into(), CertFacts::default());
        }
        assert_eq!(cache.len(), 2);
        assert!(cache.get("a").is_none());
    }

    #[test]
    fn tags_round_trip_and_merge() {
        let (s, _) = ingest(&format!("{ZEEK_SSL_JSON}\n{ZEEK_X509_JSON}"));
        let legacy = find(&s, "10.2.0.7", 443).clone();
        let v = classify(&legacy);
        let row = to_asset(&legacy, &v, "prod", &["team:infra".into()]);
        assert_eq!(row.kind, KIND);
        assert_eq!(row.source, SOURCE);
        assert_eq!(row.address, "legacy.internal.example@10.2.0.7:443");
        assert_eq!(row.pqc_status, "classical_secure");
        assert_eq!(row.tls_version.as_deref(), Some("TLS 1.2"));
        assert!(row.tags.contains(&"team:infra".to_string()));
        let back = ServerSummary::from_tags(&row.tags).unwrap();
        assert_eq!(back.ip, legacy.ip);
        assert_eq!(back.versions, legacy.versions);
        assert_eq!(back.groups, legacy.groups);
        assert_eq!(back.first_seen, legacy.first_seen);
        assert_eq!(back.cert.as_ref().unwrap().key_bits, Some(1024));

        // A later window with a hybrid session merges into the stored row.
        let existing = HashMap::from([(row.id.clone(), row)]);
        let mut newer = legacy.clone();
        newer.groups = BTreeMap::from([("X25519MLKEM768".into(), 3)]);
        newer.versions = BTreeMap::from([("TLS 1.3".into(), 3)]);
        newer.connections = 3;
        newer.first_seen = parse_time("2030-01-01T00:00:00Z");
        newer.last_seen = newer.first_seen;
        let merged = merge_with_existing(vec![newer], &existing);
        let m = &merged[0];
        assert_eq!(m.connections, 4);
        assert_eq!(
            m.first_seen, legacy.first_seen,
            "first_seen keeps the earliest"
        );
        assert_eq!(m.last_seen, parse_time("2030-01-01T00:00:00Z"));
        assert_eq!(classify(m).pq_share, Some(75));

        // IPv6 endpoints bracket and round-trip.
        let mut v6 = legacy.clone();
        v6.ip = "2001:db8::1".into();
        let t = v6.to_tags(&classify(&v6));
        assert!(t.contains(&"server:[2001:db8::1]:443".to_string()));
        assert_eq!(ServerSummary::from_tags(&t).unwrap().ip, "2001:db8::1");
    }

    #[test]
    fn materialize_builds_rows_and_findings() {
        let (s, _) = ingest(&format!("{ZEEK_SSL_JSON}\n{ZEEK_X509_JSON}"));
        let (rows, result) = materialize(&s, "prod", &[], Utc::now());
        assert_eq!(rows.len(), 3);
        let r = result.unwrap();
        // 3 channel findings + 1 certificate finding.
        assert_eq!(r.findings.len(), 4);
        let hybrid = r
            .findings
            .iter()
            .find(|f| f.title.contains("pq.internal.example"))
            .unwrap();
        assert!(matches!(hybrid.pqc_status, PqcStatus::Hybrid));
        assert!(matches!(hybrid.category, FindingCategory::PqcReady));
        assert_eq!(
            hybrid
                .metadata
                .get("key_exchange_groups")
                .map(String::as_str),
            Some("X25519MLKEM768")
        );
        let weak_cert = r
            .findings
            .iter()
            .find(|f| f.title.starts_with("Passive TLS certificate"))
            .unwrap();
        assert!(matches!(
            weak_cert.category,
            FindingCategory::ShortKeyLength
        ));
    }

    #[test]
    fn time_formats() {
        assert_eq!(parse_time("1733140800.5").unwrap().timestamp(), 1733140800);
        assert!(parse_time("2024-12-02T12:00:00.123456+0000").is_some());
        assert!(parse_time("2024-12-02T12:00:00.123456Z").is_some());
        assert!(parse_time("2026-01-01T00:00:00").is_some());
        assert!(parse_time("garbage").is_none());
    }

    // --- Fixture files (tests/fixtures/zeek, see its README) ----------------

    const FX_SSL: &str = include_str!("../../tests/fixtures/zeek/ssl.log");
    const FX_X509: &str = include_str!("../../tests/fixtures/zeek/x509.log");
    const FX_SSL_JSON: &str = include_str!("../../tests/fixtures/zeek/ssl-json.log");
    const FX_X509_JSON: &str = include_str!("../../tests/fixtures/zeek/x509-json.log");
    const FX_SSL_LEGACY: &str = include_str!("../../tests/fixtures/zeek/ssl-legacy.log");
    const FX_X509_LEGACY: &str = include_str!("../../tests/fixtures/zeek/x509-legacy.log");

    /// Ingest files as the watch connector does: one stream per file.
    fn ingest_files(files: &[&str]) -> (Vec<ServerSummary>, ParseStats) {
        let mut ing = PassiveTlsIngest::new(Limits::default());
        for f in files {
            ing.begin_stream(None);
            ing.feed_bytes(f.as_bytes());
            ing.flush();
        }
        let (s, _, st) = ing.finish();
        (s, st)
    }

    #[test]
    fn fixture_zeek_tsv_current_layout() {
        let (s, st) = ingest_files(&[FX_SSL, FX_X509]);
        assert_eq!(st.zeek_ssl, 5);
        assert_eq!(st.zeek_x509, 2);
        assert_eq!(st.skipped, 1, "failed handshake without version/cipher");
        assert_eq!(s.len(), 4);

        // TLS 1.3 + X25519MLKEM768, plus a resumed session with no curve.
        let pq = find(&s, "192.0.2.10", 443);
        assert_eq!(pq.sni.as_deref(), Some("pq.example.com"));
        assert_eq!(pq.connections, 2);
        assert_eq!(pq.clients, 1);
        assert_eq!(pq.versions.get("TLS 1.3"), Some(&2));
        assert_eq!(pq.ciphers.get("TLS_AES_128_GCM_SHA256"), Some(&2));
        assert_eq!(pq.groups.get("X25519MLKEM768"), Some(&1));
        assert_eq!((pq.kx_measured, pq.kx_inferred, pq.kx_unknown), (1, 0, 1));
        assert_eq!(pq.kex_evidence(), "measured");
        assert_eq!(pq.sensors.iter().collect::<Vec<_>>(), ["zeek"]);
        let v = classify(pq);
        assert_eq!(v.channel, PqcStatus::Hybrid);
        assert!(v
            .reasons
            .iter()
            .any(|r| r.contains("without an observable")));
        let f = to_findings(pq, &v, Utc::now());
        assert_eq!(f[0].metadata["kex_evidence"], "measured");
        assert_eq!(f[0].metadata["kx_measured_sessions"], "1");
        assert_eq!(f[0].metadata["kx_unknown_sessions"], "1");
        assert!(f[0].description.contains("measured"));

        // TLS 1.3 + plain x25519: classical, but measured.
        let c13 = find(&s, "192.0.2.11", 443);
        assert_eq!(c13.groups.get("x25519"), Some(&1));
        assert_eq!(c13.kex_evidence(), "measured");
        assert_eq!(c13.ciphers.get("TLS_AES_256_GCM_SHA384"), Some(&1));
        assert_eq!(classify(c13).channel, PqcStatus::ClassicalSecure);

        // TLS 1.2 ECDHE secp256r1 with its chain joined from x509.log.
        let legacy = find(&s, "192.0.2.12", 443);
        assert_eq!(legacy.sni.as_deref(), Some("legacy.example.com"));
        assert_eq!(legacy.versions.get("TLS 1.2"), Some(&1));
        assert_eq!(
            legacy.ciphers.get("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
            Some(&1)
        );
        assert_eq!(legacy.groups.get("secp256r1"), Some(&1));
        assert_eq!(legacy.kex_evidence(), "measured");
        let cert = legacy.cert.as_ref().expect("leaf joined by fingerprint");
        assert_eq!(cert.subject, "CN=legacy.example.com,O=Example Org,C=US");
        assert_eq!(cert.issuer, "CN=Example Issuing CA R1,O=Example Org,C=US");
        assert_eq!(cert.key_alg, "RSA");
        assert_eq!(cert.key_bits, Some(2048));
        assert!(!cert.is_ca, "the leaf, not the CA, describes the server");
        assert_eq!(cert.not_after.unwrap().timestamp(), 1830297600);

        // IPv6 + SecP256r1MLKEM768.
        let v6 = find(&s, "2001:db8::20", 8443);
        assert_eq!(v6.groups.get("SecP256r1MLKEM768"), Some(&1));
        assert_eq!(classify(v6).channel, PqcStatus::Hybrid);
        assert_eq!(v6.address(), "pq6.example.com@[2001:db8::20]:8443");
    }

    #[test]
    fn fixture_zeek_json_older_sensor_and_inferred_kx() {
        let (s, st) = ingest_files(&[FX_SSL_JSON, FX_X509_JSON]);
        assert_eq!((st.zeek_ssl, st.zeek_x509, st.skipped), (4, 1, 0));

        // An older Zeek logs the hybrid's codepoint: still measured.
        let old = find(&s, "192.0.2.30", 443);
        assert_eq!(old.groups.get("X25519MLKEM768"), Some(&1));
        assert_eq!(old.kex_evidence(), "measured");
        assert_eq!(classify(old).channel, PqcStatus::Hybrid);

        let cnsa = find(&s, "192.0.2.31", 443);
        assert_eq!(cnsa.groups.get("SecP384r1MLKEM1024"), Some(&1));
        assert_eq!(classify(cnsa).kex, PqcStatus::Hybrid);

        // Resumed TLS 1.2 with no curve: classical by protocol — inferred.
        let resumed = find(&s, "192.0.2.32", 443);
        assert_eq!(resumed.groups.get(KX_PRE13), Some(&1));
        assert_eq!((resumed.kx_measured, resumed.kx_inferred), (0, 1));
        assert_eq!(resumed.kex_evidence(), "inferred");
        let v = classify(resumed);
        assert_eq!(v.channel, PqcStatus::ClassicalSecure);
        let f = to_findings(resumed, &v, Utc::now());
        assert_eq!(f[0].metadata["kex_evidence"], "inferred");
        assert!(f[0].description.contains("inferred, not measured"));

        // RSA key transport (from the cipher suite) + the joined RSA-3072 leaf.
        let rsa = find(&s, "192.0.2.33", 443);
        assert_eq!(rsa.groups.get(tp::KX_RSA), Some(&1));
        assert_eq!(rsa.kex_evidence(), "inferred");
        let cert = rsa.cert.as_ref().unwrap();
        assert_eq!(cert.key_bits, Some(3072));
        assert_eq!(
            cert.sig_alg,
            qw_scanner::resolve_algorithm("sha256WithRSAEncryption")
        );

        // A later session to the same server with a logged curve -> mixed.
        let extra = r#"{"ts":1793580010.0,"uid":"CJ5","id.orig_h":"198.51.100.35","id.orig_p":53010,"id.resp_h":"192.0.2.32","id.resp_p":443,"version":"TLSv12","cipher":"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256","curve":"x25519","server_name":"resume.example.com","resumed":false,"established":true}"#;
        let (s, _) = ingest_files(&[FX_SSL_JSON, extra]);
        let mixed = find(&s, "192.0.2.32", 443);
        assert_eq!((mixed.kx_measured, mixed.kx_inferred), (1, 1));
        assert_eq!(mixed.kex_evidence(), "mixed");
    }

    #[test]
    fn fixture_zeek_pre_4_2_layout_joins_on_file_ids() {
        let (s, st) = ingest_files(&[FX_SSL_LEGACY, FX_X509_LEGACY]);
        assert_eq!((st.zeek_ssl, st.zeek_x509), (1, 1));
        let imap = find(&s, "192.0.2.40", 993);
        assert_eq!(imap.groups.get("secp384r1"), Some(&1));
        assert_eq!(imap.kex_evidence(), "measured");
        let cert = imap
            .cert
            .as_ref()
            .expect("joined via cert_chain_fuids / x509 id");
        assert_eq!(cert.key_alg, "ECDSA");
        assert_eq!(cert.key_bits, Some(384));
        assert_eq!(cert.curve.as_deref(), Some("secp384r1"));
        assert!(
            !cert.sig_alg.is_empty(),
            "x509 facts replace the subject-only ones"
        );
    }

    #[test]
    fn provenance_tags_round_trip_and_old_rows_derive_it() {
        let (s, _) = ingest_files(&[FX_SSL_JSON, FX_X509_JSON]);
        let srv = find(&s, "192.0.2.32", 443).clone();
        let tags = srv.to_tags(&classify(&srv));
        assert!(tags.contains(&"kx_measured:0".to_string()));
        assert!(tags.contains(&"kx_inferred:1".to_string()));
        assert!(tags.contains(&"kex_evidence:inferred".to_string()));
        let back = ServerSummary::from_tags(&tags).unwrap();
        assert_eq!((back.kx_measured, back.kx_inferred), (0, 1));

        // A row stored before provenance was tracked: split by label.
        let old: Vec<String> = vec![
            "server:192.0.2.9:443".into(),
            "seen_group:X25519MLKEM768=3".into(),
            format!("seen_group:{KX_PRE13}=2"),
            "kx_unknown:1".into(),
        ];
        let mut prev = ServerSummary::from_tags(&old).unwrap();
        assert_eq!((prev.kx_measured, prev.kx_inferred), (3, 2));
        assert_eq!(prev.kex_evidence(), "mixed");
        // Merging adds the newer window's counts.
        prev.merge(&srv);
        assert_eq!((prev.kx_measured, prev.kx_inferred), (3, 3));
    }

    #[test]
    fn unknown_kex_remediation_names_the_sensor() {
        // Only a resumed TLS 1.3 session (no curve): nothing known.
        let line = r#"{"ts":1793577605.0,"uid":"C9","id.orig_h":"198.51.100.21","id.orig_p":1,"id.resp_h":"192.0.2.10","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","server_name":"pq.example.com","resumed":true,"established":true}"#;
        let (s, _) = ingest(line);
        let v = classify(&s[0]);
        assert_eq!(v.channel, PqcStatus::Unknown);
        assert_eq!(s[0].kex_evidence(), "none");
        let f = to_findings(&s[0], &v, Utc::now());
        let r = f[0].remediation.as_deref().unwrap();
        assert!(r.contains("Zeek logged no `curve`"), "{r}");
        assert!(!r.contains("Suricata"), "{r}");

        let (s, _) = ingest(SURICATA_EVE);
        let mut portal = find(&s, "10.9.1.1", 443).clone();
        portal.groups.clear();
        portal.kx_inferred = 0;
        let v = classify(&portal);
        let f = to_findings(&portal, &v, Utc::now());
        assert!(f[0]
            .remediation
            .as_deref()
            .unwrap()
            .contains("Suricata does not log the negotiated group"));
    }

    #[test]
    fn tsv_values_are_unescaped() {
        let log = "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\tx509\n\
#fields\tts\tfingerprint\tcertificate.subject\tcertificate.issuer\tcertificate.key_type\tcertificate.key_length\tsan.dns\n\
#types\ttime\tstring\tstring\tstring\tstring\tcount\tvector[string]\n\
1793577600.0\tfpx\tCN=caf\\xc3\\xa9.example,O=A\\x09B\tCN=CA\trsa\t2048\ta\\x2cb.example,c.example\n\
#path\tssl\n\
#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tversion\tcipher\tcurve\tserver_name\tcert_chain_fps\n\
#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tstring\tstring\tvector[string]\n\
1793577600.0\tC1\t198.51.100.1\t1\t192.0.2.1\t443\tTLSv12\tTLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\tsecp256r1\tcaf\\xc3\\xa9.example\tfpx\n";
        let (s, _) = ingest(log);
        let srv = find(&s, "192.0.2.1", 443);
        assert_eq!(srv.sni.as_deref(), Some("café.example"));
        assert_eq!(srv.cert.as_ref().unwrap().subject, "CN=café.example,O=A\tB");
        assert_eq!(
            unescape_zeek("\\xzz\\x2"),
            "\\xzz\\x2",
            "malformed escapes pass through"
        );
    }
}
