//! CMDB context connector (`connector_type: cmdb`).
//!
//! Discovery says *what* crypto an asset uses; a CMDB says *whose* it is and
//! *what it is for*. This connector pulls configuration items (CIs) and their
//! relationships from a CMDB, matches them to the discovered inventory by
//! FQDN / hostname / IP / port (and Kubernetes namespace / service), and feeds
//! the result into the same business-context path as the hand-written
//! `assets:` config — so the business-risk work list, the migration program
//! and every other consumer of [`qw_cbom::BusinessContext`] get owner,
//! application, business service, environment and criticality without anyone
//! maintaining them twice.
//!
//! Sources:
//!
//! * **ServiceNow** Table API (`format: servicenow`, the default when the
//!   endpoint is an `http(s)://` URL): `cmdb_ci_service`, `cmdb_ci_appl` and
//!   `cmdb_ci_server` by default (any CI table via `tables:`), paginated with
//!   `sysparm_limit` / `sysparm_offset`, plus `cmdb_rel_ci` so a server that a
//!   business service depends on inherits the service's name, owner and
//!   criticality. Basic auth or an OAuth bearer token, both from env vars.
//! * **CSV / JSON files** (`format: csv | json`, or by file extension) — any
//!   other CMDB or architecture export; the same parser backs the
//!   `POST /api/context/cmdb` upload ([`super::cmdb_api`]).
//!
//! ```yaml
//! connectors:
//!   - name: snow
//!     connector_type: cmdb
//!     endpoints: ["https://acme.service-now.com"]
//!     tags:
//!       - "token_env:SERVICENOW_TOKEN"        # OAuth bearer, or:
//!       - "user_env:SERVICENOW_USER"          # basic auth user …
//!       - "password_env:SERVICENOW_PASSWORD"  # … and password
//!       # - "tables:cmdb_ci_service,cmdb_ci_appl,cmdb_ci_server,cmdb_ci_linux_server"
//!       # - "query:operational_status=1"      # encoded query applied to every CI table
//!       # - "field:owner=u_crypto_owner|managed_by"  # override a field mapping
//!       # - "page_size:1000" / "max_records:50000" / "max_depth:4"
//!       # - "no_relationships"
//!       # - "internal"   # on-prem instance: keep pulling when air_gapped
//!   - name: arch-export
//!     connector_type: cmdb
//!     endpoints: ["/etc/quantawatch/cmdb-export.csv"]
//! ```
//!
//! Precedence: explicit `assets:` config always wins. A declared asset keeps
//! every field it sets; fields it leaves empty are filled from the first CMDB
//! source that matches it (provenance `config+cmdb:<name>`). Inventory assets
//! and CI hosts the config does not cover get the CMDB's context with
//! provenance `cmdb:<name>`. Between CMDB sources, configured connectors win
//! in config order, then uploads in name order.
//!
//! The parsing, field mapping, relationship propagation and matching here are
//! pure functions with fixture tests; [`pull_servicenow`] is the only network
//! code and is exercised against a mock Table API.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use qw_cbom::migration_program::DeclaredAsset;
use qw_cbom::Criticality;
use qw_store::AssetRow;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{has_flag, tag_num, tag_value};
use crate::config::ConnectorConfig;
use crate::state::AppState;

/// Upper bound on CIs kept per source (a whole-estate `cmdb_ci` pull can be
/// large; matching only needs the CIs that carry an identifier).
pub const MAX_CIS: usize = 200_000;

/// Default ServiceNow CI tables.
pub const DEFAULT_TABLES: &[&str] = &["cmdb_ci_service", "cmdb_ci_appl", "cmdb_ci_server"];

// ---------------------------------------------------------------------------
// Model
// ---------------------------------------------------------------------------

/// One configuration item, normalized from whatever CMDB it came from.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CmdbCi {
    pub id: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ip_addresses: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub k8s_service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub business_service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Normalized label (`critical`/`high`/`medium`/`low`) when recognised,
    /// else the CMDB's raw value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub criticality: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_classification: Option<String>,
}

impl CmdbCi {
    /// Does this CI carry anything worth attaching to an asset?
    pub fn has_context(&self) -> bool {
        self.owner.is_some()
            || self.application.is_some()
            || self.business_service.is_some()
            || self.criticality.is_some()
            || self.environment.is_some()
            || self.data_classification.is_some()
    }

    fn is_service(&self) -> bool {
        self.class
            .as_deref()
            .is_some_and(|c| c.to_lowercase().contains("service") && !c.contains("kubernetes"))
    }

    fn is_application(&self) -> bool {
        self.class
            .as_deref()
            .is_some_and(|c| c.to_lowercase().contains("appl"))
    }
}

/// A directed CMDB relationship: `child` supports `parent` (ServiceNow
/// `cmdb_rel_ci`: a service *depends on* an application which *runs on* a
/// server — context flows from parent to child).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CmdbRelation {
    pub parent: String,
    pub child: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

/// Everything one CMDB source contributed, as stored per tenant.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CmdbSnapshot {
    /// Source name (`cmdb:<name>` in provenance).
    pub name: String,
    /// `servicenow` | `csv` | `json`
    pub kind: String,
    /// Instance URL, file path, or `upload`.
    pub origin: String,
    pub imported_at: Option<DateTime<Utc>>,
    /// CIs after relationship propagation.
    pub cis: Vec<CmdbCi>,
    pub relationships: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl CmdbSnapshot {
    pub fn provenance(&self) -> String {
        format!("cmdb:{}", self.name)
    }
}

// ---------------------------------------------------------------------------
// Field mapping
// ---------------------------------------------------------------------------

/// Logical fields a CMDB record is mapped onto.
pub const LOGICAL_FIELDS: &[&str] = &[
    "id",
    "name",
    "class",
    "fqdn",
    "host_name",
    "ip",
    "port",
    "url",
    "owner",
    "application",
    "business_service",
    "environment",
    "criticality",
    "data_classification",
    "k8s_namespace",
    "k8s_service",
];

/// Logical field -> candidate source columns (first non-empty wins).
#[derive(Debug, Clone, PartialEq)]
pub struct FieldMap {
    map: BTreeMap<&'static str, Vec<String>>,
}

fn fm(pairs: &[(&'static str, &[&str])]) -> FieldMap {
    FieldMap {
        map: pairs
            .iter()
            .map(|(k, v)| (*k, v.iter().map(|s| s.to_string()).collect()))
            .collect(),
    }
}

impl FieldMap {
    /// ServiceNow defaults (real column names; `busines_criticality` is
    /// ServiceNow's own spelling on `cmdb_ci_service`).
    pub fn servicenow() -> Self {
        fm(&[
            ("id", &["sys_id"]),
            ("name", &["name"]),
            ("class", &["sys_class_name"]),
            ("fqdn", &["fqdn"]),
            ("host_name", &["host_name"]),
            ("ip", &["ip_address"]),
            ("port", &["tcp_port"]),
            ("url", &["url"]),
            (
                "owner",
                &["owned_by", "managed_by", "support_group", "assigned_to"],
            ),
            ("application", &[]),
            ("business_service", &[]),
            ("environment", &["environment", "used_for"]),
            (
                "criticality",
                &["busines_criticality", "business_criticality", "criticality"],
            ),
            ("data_classification", &["data_classification"]),
            ("k8s_namespace", &[]),
            ("k8s_service", &[]),
        ])
    }

    /// Defaults for CSV / JSON exports: common column spellings.
    pub fn generic() -> Self {
        fm(&[
            ("id", &["id", "sys_id", "ci_id", "ci"]),
            ("name", &["name", "ci_name", "display_name"]),
            ("class", &["class", "sys_class_name", "ci_class", "type"]),
            ("fqdn", &["fqdn", "dns_name", "dns"]),
            ("host_name", &["host_name", "hostname", "host", "server"]),
            (
                "ip",
                &["ip", "ip_address", "ip_addresses", "ips", "ipv4", "ipv6"],
            ),
            ("port", &["port", "ports", "tcp_port"]),
            ("url", &["url", "address", "endpoint"]),
            (
                "owner",
                &[
                    "owner",
                    "owned_by",
                    "managed_by",
                    "support_group",
                    "team",
                    "assigned_to",
                ],
            ),
            ("application", &["application", "app", "app_name"]),
            (
                "business_service",
                &["business_service", "service", "business_application"],
            ),
            ("environment", &["environment", "env", "used_for"]),
            (
                "criticality",
                &[
                    "criticality",
                    "business_criticality",
                    "busines_criticality",
                    "tier",
                ],
            ),
            (
                "data_classification",
                &["data_classification", "classification"],
            ),
            (
                "k8s_namespace",
                &["k8s_namespace", "kubernetes_namespace", "namespace"],
            ),
            ("k8s_service", &["k8s_service", "kubernetes_service"]),
        ])
    }

    /// Replace the candidates of the named logical fields. A spec is
    /// `field=col|col2` entries separated by `;` or `,`. Unknown logical
    /// fields are an error (a typo should not silently map nothing).
    pub fn with_spec(mut self, spec: &str) -> Result<Self, String> {
        for entry in spec
            .split([';', ','])
            .map(str::trim)
            .filter(|e| !e.is_empty())
        {
            let (k, v) = entry
                .split_once('=')
                .or_else(|| entry.split_once(':'))
                .ok_or_else(|| format!("field mapping '{entry}' is not field=column"))?;
            let k = k.trim();
            let key = LOGICAL_FIELDS
                .iter()
                .find(|f| f.eq_ignore_ascii_case(k))
                .ok_or_else(|| {
                    format!(
                        "unknown field '{k}' (expected one of {})",
                        LOGICAL_FIELDS.join(", ")
                    )
                })?;
            let cols: Vec<String> = v
                .split('|')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .map(String::from)
                .collect();
            self.map.insert(key, cols);
        }
        Ok(self)
    }

    /// Apply every `field:<logical>=<col|col>` tag of a connector.
    pub fn with_tags(self, c: &ConnectorConfig) -> Result<Self, String> {
        let mut out = self;
        for t in &c.tags {
            if let Some(spec) = t.strip_prefix("field:") {
                out = out.with_spec(spec)?;
            }
        }
        Ok(out)
    }

    pub fn candidates(&self, field: &str) -> &[String] {
        self.map.get(field).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Every source column this map reads (for ServiceNow `sysparm_fields`).
    pub fn columns(&self) -> Vec<String> {
        let mut out: BTreeSet<String> = self.map.values().flatten().cloned().collect();
        out.insert("sys_id".into());
        out.into_iter().collect()
    }
}

/// Lowercase, non-alphanumerics to `_` — so `Owned By`, `owned_by` and
/// `owned-by` all address the same column.
pub fn norm_key(k: &str) -> String {
    let s: String = k
        .trim()
        .trim_start_matches('\u{feff}')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    s.trim_matches('_').to_string()
}

/// A record as normalized key -> non-empty string value.
pub type Record = HashMap<String, String>;

/// Display text of a JSON value: strings as-is, ServiceNow
/// `{display_value, value}` / reference `{name, value}` objects by display
/// value, arrays joined with `,`.
pub fn json_display(v: &Value) -> Option<String> {
    let s = match v {
        Value::Null => return None,
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(a) => a
            .iter()
            .filter_map(json_display)
            .collect::<Vec<_>>()
            .join(","),
        Value::Object(o) => {
            return ["display_value", "name", "value"]
                .iter()
                .find_map(|k| o.get(*k).and_then(json_display))
        }
    };
    let s = s.trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Raw value of a JSON value (ServiceNow `{display_value, value}` -> `value`,
/// e.g. a reference's sys_id).
pub fn json_raw(v: &Value) -> Option<String> {
    match v {
        Value::Object(o) => o
            .get("value")
            .and_then(json_display)
            .or_else(|| json_display(v)),
        _ => json_display(v),
    }
}

/// Flatten a JSON object into a [`Record`] (nested objects keep their
/// display value; `a.b` dot-walk keys are kept as `a_b`).
pub fn record_from_json(obj: &serde_json::Map<String, Value>) -> Record {
    obj.iter()
        .filter_map(|(k, v)| json_display(v).map(|s| (norm_key(k), s)))
        .collect()
}

fn first<'a>(r: &'a Record, map: &FieldMap, field: &str) -> Option<&'a str> {
    map.candidates(field)
        .iter()
        .find_map(|c| r.get(&norm_key(c)).map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Normalize a CMDB criticality: ServiceNow's `1 - most critical` …
/// `4 - not critical` scale and the free-text forms
/// [`Criticality::parse`] understands. Unrecognised values are kept raw.
pub fn normalize_criticality(raw: &str) -> String {
    let t = raw.trim();
    let lead: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    let by_rank = match lead.as_str() {
        "1" => Some("critical"),
        "2" => Some("high"),
        "3" => Some("medium"),
        "4" | "5" => Some("low"),
        _ => None,
    };
    if let Some(l) = by_rank {
        return l.to_string();
    }
    let lower = t.to_lowercase();
    let c = match lower.as_str() {
        s if s.contains("most critical") || s.contains("mission critical") => Criticality::Critical,
        s if s.contains("somewhat critical") => Criticality::High,
        s if s.contains("less critical") => Criticality::Medium,
        s if s.contains("not critical") => Criticality::Low,
        s => Criticality::parse(s),
    };
    match c {
        Criticality::Unknown => t.to_string(),
        c => c.label().to_string(),
    }
}

fn split_list(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| matches!(c, ',' | ';' | '|') || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Split `host[:port]`, `[v6]:port`, `scheme://host:port/path` into a
/// lowercase host and an optional port.
pub fn split_host_port(addr: &str) -> (String, Option<u16>) {
    let s = addr.trim();
    let s = s.split_once("://").map(|(_, r)| r).unwrap_or(s);
    let s = s.split(['/', '?', '#']).next().unwrap_or(s);
    let s = s.rsplit_once('@').map(|(_, h)| h).unwrap_or(s);
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse().ok());
            return (h.to_lowercase(), port);
        }
    }
    // A bare IPv6 address has several colons and no port.
    if s.matches(':').count() > 1 {
        return (s.to_lowercase(), None);
    }
    match s.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_lowercase(), Some(port)),
            Err(_) => (s.to_lowercase(), None),
        },
        None => (s.to_lowercase(), None),
    }
}

fn norm_host(h: &str) -> String {
    h.trim().trim_end_matches('.').to_lowercase()
}

fn norm_ip(s: &str) -> Option<String> {
    let s = s.trim().trim_start_matches('[').trim_end_matches(']');
    // Strip a CIDR suffix some CMDBs store with the address.
    let s = s.split('/').next().unwrap_or(s);
    s.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

/// Map one record onto a CI. `row` is used for a stable id when the record
/// has none.
pub fn ci_from_record(r: &Record, map: &FieldMap, row: usize) -> CmdbCi {
    let get = |f: &str| first(r, map, f).map(str::to_string);
    let mut ci = CmdbCi {
        name: get("name").unwrap_or_default(),
        class: get("class"),
        owner: get("owner"),
        application: get("application"),
        business_service: get("business_service"),
        environment: get("environment"),
        criticality: get("criticality").map(|c| normalize_criticality(&c)),
        data_classification: get("data_classification"),
        k8s_namespace: get("k8s_namespace").map(|s| s.to_lowercase()),
        k8s_service: get("k8s_service").map(|s| s.to_lowercase()),
        ..Default::default()
    };
    ci.id = get("id").unwrap_or_else(|| {
        if ci.name.is_empty() {
            format!("row-{row}")
        } else {
            ci.name.clone()
        }
    });

    let mut ips: Vec<String> = Vec::new();
    let mut ports: Vec<u16> = Vec::new();
    if let Some(v) = first(r, map, "ip") {
        ips.extend(split_list(v).filter_map(norm_ip));
    }
    if let Some(v) = first(r, map, "port") {
        ports.extend(split_list(v).filter_map(|p| p.parse::<u16>().ok()));
    }
    let mut fqdn = get("fqdn").map(|s| norm_host(&s)).filter(|s| !s.is_empty());
    let mut host = get("host_name")
        .map(|s| norm_host(&s))
        .filter(|s| !s.is_empty());
    if let Some(u) = first(r, map, "url") {
        let (h, p) = split_host_port(u);
        if let Some(p) = p {
            ports.push(p);
        }
        if let Some(ip) = norm_ip(&h) {
            ips.push(ip);
        } else if h.contains('.') && fqdn.is_none() {
            fqdn = Some(norm_host(&h));
        } else if !h.is_empty() && host.is_none() {
            host = Some(norm_host(&h));
        }
    }
    // An "FQDN" without a dot is a bare hostname.
    if fqdn.as_ref().is_some_and(|f| !f.contains('.')) {
        let f = fqdn.take();
        if host.is_none() {
            host = f;
        }
    }
    // A host_name that is really an FQDN doubles as the FQDN.
    if fqdn.is_none() {
        if let Some(h) = host
            .as_ref()
            .filter(|h| h.contains('.') && norm_ip(h).is_none())
        {
            fqdn = Some(h.clone());
        }
    }
    // An "FQDN" that is an IP literal is an IP.
    if let Some(ip) = fqdn.as_deref().and_then(norm_ip) {
        ips.push(ip);
        fqdn = None;
    }
    ips.sort();
    ips.dedup();
    ports.sort_unstable();
    ports.dedup();
    ci.ip_addresses = ips;
    ci.ports = ports;
    ci.fqdn = fqdn;
    ci.host_name = host;
    ci
}

// ---------------------------------------------------------------------------
// CSV / JSON import
// ---------------------------------------------------------------------------

/// Minimal RFC 4180 CSV reader (quoted fields, doubled quotes, embedded
/// newlines, CRLF, UTF-8 BOM). Also accepts `;` or tab as the delimiter when
/// the header line has no comma.
pub fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let text = text.trim_start_matches('\u{feff}');
    let header = text.lines().next().unwrap_or("");
    let delim = if header.contains(',') {
        ','
    } else if header.contains('\t') {
        '\t'
    } else if header.contains(';') {
        ';'
    } else {
        ','
    };
    let mut rows = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            match c {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                _ => field.push(c),
            }
            continue;
        }
        match c {
            '"' if field.is_empty() => quoted = true,
            c if c == delim => row.push(std::mem::take(&mut field)),
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut field));
                if row.iter().any(|f| !f.trim().is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
            }
            _ => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        if row.iter().any(|f| !f.trim().is_empty()) {
            rows.push(row);
        }
    }
    rows
}

/// What a file / upload contained.
#[derive(Debug, Default)]
pub struct ParsedImport {
    pub records: Vec<Record>,
    /// Raw-id relationships (JSON imports only).
    pub relationships: Vec<CmdbRelation>,
}

/// CSV text -> records keyed by normalized header.
pub fn records_from_csv(text: &str) -> Result<ParsedImport, String> {
    let rows = parse_csv(text);
    let mut it = rows.into_iter();
    let header: Vec<String> = it
        .next()
        .ok_or("empty CSV")?
        .iter()
        .map(|h| norm_key(h))
        .collect();
    if header.iter().all(|h| h.is_empty()) {
        return Err("CSV has no header row".into());
    }
    let records = it
        .map(|r| {
            header
                .iter()
                .zip(r)
                .filter(|(h, v)| !h.is_empty() && !v.trim().is_empty())
                .map(|(h, v)| (h.clone(), v.trim().to_string()))
                .collect::<Record>()
        })
        .filter(|r: &Record| !r.is_empty())
        .collect();
    Ok(ParsedImport {
        records,
        relationships: Vec::new(),
    })
}

/// JSON text -> records. Accepts an array of objects, or an object with the
/// records under `result` (ServiceNow export), `records`, `cis`, `items` or
/// `data`, plus optional `relationships: [{parent, child, type}]`.
pub fn records_from_json(text: &str) -> Result<ParsedImport, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))?;
    let arr = match &v {
        Value::Array(a) => a.clone(),
        Value::Object(o) => ["result", "records", "cis", "items", "data"]
            .iter()
            .find_map(|k| o.get(*k).and_then(Value::as_array).cloned())
            .ok_or("JSON object has no result/records/cis/items/data array")?,
        _ => return Err("expected a JSON array or object".into()),
    };
    let records = arr
        .iter()
        .filter_map(Value::as_object)
        .map(record_from_json)
        .filter(|r| !r.is_empty())
        .collect();
    let relationships = v
        .get("relationships")
        .map(parse_relationships)
        .unwrap_or_default();
    Ok(ParsedImport {
        records,
        relationships,
    })
}

/// Detect CSV vs JSON from the first non-blank character.
pub fn records_from_text(text: &str, format: Option<&str>) -> Result<ParsedImport, String> {
    let fmt = format.map(str::to_lowercase).unwrap_or_else(|| {
        match text
            .trim_start_matches('\u{feff}')
            .trim_start()
            .chars()
            .next()
        {
            Some('[') | Some('{') => "json".into(),
            _ => "csv".into(),
        }
    });
    match fmt.as_str() {
        "json" | "servicenow" => records_from_json(text),
        "csv" | "tsv" => records_from_csv(text),
        other => Err(format!("unsupported format '{other}' (csv or json)")),
    }
}

/// `cmdb_rel_ci` rows (or an import's `relationships`) -> relations by raw id.
pub fn parse_relationships(v: &Value) -> Vec<CmdbRelation> {
    let arr = v
        .get("result")
        .and_then(Value::as_array)
        .or_else(|| v.as_array());
    let mut out: Vec<CmdbRelation> = arr
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    Some(CmdbRelation {
                        parent: json_raw(r.get("parent")?)?,
                        child: json_raw(r.get("child")?)?,
                        kind: r.get("type").and_then(json_display),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out
}

/// Map records to CIs and propagate context along relationships.
pub fn build_cis(
    parsed: &ParsedImport,
    map: &FieldMap,
    max_depth: usize,
) -> (Vec<CmdbCi>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut cis: Vec<CmdbCi> = parsed
        .records
        .iter()
        .enumerate()
        .map(|(i, r)| ci_from_record(r, map, i))
        .collect();
    if cis.len() > MAX_CIS {
        warnings.push(format!("truncated to {MAX_CIS} CIs (had {})", cis.len()));
        cis.truncate(MAX_CIS);
    }
    let identified = cis.iter().any(|c| {
        c.fqdn.is_some()
            || c.host_name.is_some()
            || !c.ip_addresses.is_empty()
            || c.k8s_namespace.is_some()
    });
    if !cis.is_empty() && !identified {
        warnings.push(
            "no CI has an FQDN, hostname, IP or k8s namespace, so nothing can be matched (check the field mapping)"
                .into(),
        );
    }
    propagate(&mut cis, &parsed.relationships, max_depth);
    (cis, warnings)
}

fn crit_weight(c: Option<&str>) -> u8 {
    match c.map(Criticality::parse) {
        Some(Criticality::Critical) => 4,
        Some(Criticality::High) => 3,
        Some(Criticality::Medium) => 2,
        Some(Criticality::Low) => 1,
        _ => 0,
    }
}

/// Push context from parents to children along relationships, up to
/// `max_depth` hops: a service names its business service, an application
/// CI its application; children inherit missing owner / environment /
/// classification, the *highest* criticality of anything they support, and
/// the union of the business services they support.
pub fn propagate(cis: &mut [CmdbCi], rels: &[CmdbRelation], max_depth: usize) {
    for ci in cis.iter_mut() {
        if ci.is_service() && ci.business_service.is_none() && !ci.name.is_empty() {
            ci.business_service = Some(ci.name.clone());
        }
        if ci.is_application() && ci.application.is_none() && !ci.name.is_empty() {
            ci.application = Some(ci.name.clone());
        }
    }
    if rels.is_empty() {
        return;
    }
    let idx: HashMap<String, usize> = cis
        .iter()
        .enumerate()
        .map(|(i, c)| (c.id.clone(), i))
        .collect();
    let edges: Vec<(usize, usize)> = rels
        .iter()
        .filter_map(|r| Some((*idx.get(&r.parent)?, *idx.get(&r.child)?)))
        .filter(|(p, c)| p != c)
        .collect();
    for _ in 0..max_depth.max(1) {
        let mut changed = false;
        for &(p, c) in &edges {
            let parent = cis[p].clone();
            let child = &mut cis[c];
            for (dst, src) in [
                (&mut child.owner, &parent.owner),
                (&mut child.environment, &parent.environment),
                (&mut child.data_classification, &parent.data_classification),
                (&mut child.application, &parent.application),
            ] {
                if dst.is_none() && src.is_some() {
                    *dst = src.clone();
                    changed = true;
                }
            }
            if crit_weight(parent.criticality.as_deref())
                > crit_weight(child.criticality.as_deref())
            {
                child.criticality = parent.criticality.clone();
                changed = true;
            }
            if let Some(ps) = &parent.business_service {
                let mut set: BTreeSet<String> = child
                    .business_service
                    .as_deref()
                    .map(|s| s.split(", ").map(String::from).collect())
                    .unwrap_or_default();
                let before = set.len();
                set.extend(ps.split(", ").map(String::from));
                if set.len() != before {
                    child.business_service = Some(set.into_iter().collect::<Vec<_>>().join(", "));
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// Matching CIs to discovered assets
// ---------------------------------------------------------------------------

/// How a CI was tied to an asset.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CiMatch {
    pub asset_id: String,
    pub asset_address: String,
    pub source: String,
    pub ci_id: String,
    pub ci_name: String,
    /// fqdn | ip | hostname | short_hostname | certificate_dns | k8s_service | k8s_namespace
    pub matched_on: String,
    pub value: String,
    /// high | medium
    pub confidence: String,
    /// The asset's port is one the CI lists.
    pub port_matched: bool,
    /// Other CIs matched equally well (the first by specificity was used).
    pub ambiguous: bool,
}

/// Lookup tables over one source's CIs.
pub struct CmdbIndex<'a> {
    cis: &'a [CmdbCi],
    fqdn: HashMap<String, Vec<usize>>,
    host: HashMap<String, Vec<usize>>,
    short: HashMap<String, Vec<usize>>,
    ip: HashMap<String, Vec<usize>>,
    k8s_svc: HashMap<(String, String), Vec<usize>>,
    k8s_ns: HashMap<String, Vec<usize>>,
}

impl<'a> CmdbIndex<'a> {
    pub fn new(cis: &'a [CmdbCi]) -> Self {
        let mut ix = Self {
            cis,
            fqdn: HashMap::new(),
            host: HashMap::new(),
            short: HashMap::new(),
            ip: HashMap::new(),
            k8s_svc: HashMap::new(),
            k8s_ns: HashMap::new(),
        };
        for (i, c) in cis.iter().enumerate() {
            if let Some(f) = &c.fqdn {
                ix.fqdn.entry(f.clone()).or_default().push(i);
                if let Some(s) = f.split('.').next() {
                    ix.short.entry(s.to_string()).or_default().push(i);
                }
            }
            if let Some(h) = &c.host_name {
                if h.contains('.') {
                    ix.fqdn.entry(h.clone()).or_default().push(i);
                } else {
                    ix.host.entry(h.clone()).or_default().push(i);
                    ix.short.entry(h.clone()).or_default().push(i);
                }
            }
            for ip in &c.ip_addresses {
                ix.ip.entry(ip.clone()).or_default().push(i);
            }
            if let Some(ns) = &c.k8s_namespace {
                match &c.k8s_service {
                    Some(svc) => ix
                        .k8s_svc
                        .entry((ns.clone(), svc.clone()))
                        .or_default()
                        .push(i),
                    None => ix.k8s_ns.entry(ns.clone()).or_default().push(i),
                }
            }
        }
        for v in ix
            .fqdn
            .values_mut()
            .chain(ix.host.values_mut())
            .chain(ix.short.values_mut())
            .chain(ix.ip.values_mut())
            .chain(ix.k8s_svc.values_mut())
            .chain(ix.k8s_ns.values_mut())
        {
            v.sort_unstable();
            v.dedup();
        }
        ix
    }

    /// Best CI for an asset address (+ its tags), if any.
    pub fn match_asset(&self, address: &str, tags: &[String]) -> Option<(&'a CmdbCi, Hit)> {
        let (host, port) = split_host_port(address);
        let host = norm_host(&host);
        let tag = |k: &str| -> Vec<String> {
            tags.iter()
                .filter_map(|t| t.strip_prefix(k).map(|v| v.trim().to_lowercase()))
                .filter(|v| !v.is_empty())
                .collect()
        };

        let mut tries: Vec<(&'static str, String, Vec<usize>, Confidence)> = Vec::new();
        // 1. Kubernetes service DNS: <svc>.<ns>.svc[.cluster.local]
        if let Some((svc, ns)) = k8s_service_of(&host) {
            if let Some(v) = self.k8s_svc.get(&(ns.clone(), svc.clone())) {
                tries.push((
                    "k8s_service",
                    format!("{ns}/{svc}"),
                    v.clone(),
                    Confidence::High,
                ));
            }
        }
        // 2. Exact FQDN / IP.
        if let Some(ip) = norm_ip(&host) {
            if let Some(v) = self.ip.get(&ip) {
                tries.push(("ip", ip, v.clone(), Confidence::High));
            }
        } else if host.contains('.') {
            if let Some(v) = self.fqdn.get(&host) {
                tries.push(("fqdn", host.clone(), v.clone(), Confidence::High));
            }
        } else if let Some(v) = self.host.get(&host) {
            tries.push(("hostname", host.clone(), v.clone(), Confidence::High));
        }
        // 3. Certificate names (cert-manager `dns:` / `cn:` tags).
        for name in tag("dns:").into_iter().chain(tag("cn:")) {
            let name = norm_host(name.trim_start_matches("*."));
            if let Some(v) = self.fqdn.get(&name) {
                tries.push(("certificate_dns", name, v.clone(), Confidence::High));
            }
        }
        // 4. Short hostname against a dotted asset host (unique only).
        if host.contains('.') && norm_ip(&host).is_none() {
            if let Some(short) = host.split('.').next() {
                if let Some(v) = self.short.get(short) {
                    let distinct: HashSet<&str> =
                        v.iter().map(|i| self.cis[*i].id.as_str()).collect();
                    if distinct.len() == 1 {
                        tries.push((
                            "short_hostname",
                            short.to_string(),
                            v.clone(),
                            Confidence::Medium,
                        ));
                    }
                }
            }
        }
        // 5. Kubernetes namespace (from the service DNS name or the asset's tags).
        let mut namespaces: Vec<String> = k8s_service_of(&host)
            .map(|(_, ns)| ns)
            .into_iter()
            .collect();
        namespaces.extend(tag("namespace:"));
        namespaces.extend(tag("k8s_namespace:"));
        namespaces.extend(
            tag("secret:")
                .into_iter()
                .filter_map(|s| s.split_once('/').map(|(ns, _)| ns.to_string())),
        );
        for ns in namespaces {
            if let Some(v) = self.k8s_ns.get(&ns) {
                tries.push(("k8s_namespace", ns, v.clone(), Confidence::Medium));
            }
        }

        let (on, value, cands, conf) = tries.into_iter().find(|t| !t.2.is_empty())?;
        // Port refinement: a CI listing the asset's port beats a host-level
        // CI; a CI listing only *other* ports is a weaker match.
        let ranked: Vec<(usize, u8)> = cands
            .iter()
            .map(|&i| {
                let c = &self.cis[i];
                let port_rank = match (port, c.ports.is_empty()) {
                    (Some(p), false) if c.ports.contains(&p) => 2,
                    (_, true) => 1,
                    _ => 0,
                };
                let rich =
                    u8::from(c.application.is_some()) + u8::from(c.business_service.is_some());
                (i, port_rank * 4 + rich)
            })
            .collect();
        let best = ranked.iter().map(|r| r.1).max()?;
        let top: Vec<usize> = ranked.iter().filter(|r| r.1 == best).map(|r| r.0).collect();
        let chosen = top[0];
        let ci = &self.cis[chosen];
        let distinct: HashSet<&str> = top.iter().map(|i| self.cis[*i].id.as_str()).collect();
        let port_matched = port.is_some_and(|p| ci.ports.contains(&p));
        let port_conflict = port.is_some() && !ci.ports.is_empty() && !port_matched;
        let confidence = if port_conflict {
            Confidence::Medium
        } else {
            conf
        };
        Some((
            ci,
            Hit {
                matched_on: on,
                value,
                confidence,
                port_matched,
                ambiguous: distinct.len() > 1,
            },
        ))
    }
}

/// Match quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    High,
    Medium,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
        }
    }
}

/// Details of one index hit.
#[derive(Debug, Clone)]
pub struct Hit {
    pub matched_on: &'static str,
    pub value: String,
    pub confidence: Confidence,
    pub port_matched: bool,
    pub ambiguous: bool,
}

/// `<svc>.<ns>.svc[.cluster.local]` -> (svc, ns).
fn k8s_service_of(host: &str) -> Option<(String, String)> {
    let labels: Vec<&str> = host.split('.').collect();
    let pos = labels.iter().position(|l| *l == "svc")?;
    (pos >= 2).then(|| (labels[pos - 2].to_string(), labels[pos - 1].to_string()))
}

// ---------------------------------------------------------------------------
// Merging into the business-context path
// ---------------------------------------------------------------------------

/// The merged view: declared assets (config first) plus CMDB-derived ones,
/// and how each inventory asset was matched.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MergedContext {
    pub assets: Vec<DeclaredAsset>,
    pub matches: Vec<CiMatch>,
    pub unmatched_inventory: usize,
}

fn covered(config_hosts: &HashSet<String>, config_addrs: &HashSet<&str>, address: &str) -> bool {
    if config_addrs.contains(address) {
        return true;
    }
    let (h, _) = split_host_port(address);
    !h.is_empty() && config_hosts.contains(&norm_host(&h))
}

fn tags_for(snap: &CmdbSnapshot, ci: &CmdbCi, hit: Option<&Hit>) -> Vec<String> {
    let mut tags = vec![
        format!("source:{}", snap.provenance()),
        format!("cmdb_ci:{}", ci.id),
    ];
    if let Some(c) = &ci.class {
        tags.push(format!("cmdb_class:{c}"));
    }
    if let Some(h) = hit {
        tags.push(format!("cmdb_match:{}", h.matched_on));
        tags.push(format!("cmdb_confidence:{}", h.confidence.as_str()));
    }
    tags
}

/// Merge CMDB snapshots (in precedence order) into the declared assets.
///
/// * `config` — the `assets:` section; always first, and its fields win.
///   Empty fields are filled from the first source whose CI matches.
/// * every inventory asset not covered by config gets the first matching
///   source's CI context (`source = cmdb:<name>`);
/// * every CI host (FQDN / IP) not otherwise covered is added as a
///   host-level entry, so findings at addresses outside the inventory (a
///   scan target, a host-agent report) still resolve.
pub fn merge(
    config: Vec<DeclaredAsset>,
    snapshots: &[CmdbSnapshot],
    inventory: &[AssetRow],
) -> MergedContext {
    let indexes: Vec<(&CmdbSnapshot, CmdbIndex)> = snapshots
        .iter()
        .map(|s| (s, CmdbIndex::new(&s.cis)))
        .collect();
    let mut out = MergedContext::default();

    // 1. Config assets, enriched where they leave fields empty.
    let mut config = config;
    for a in config.iter_mut() {
        if a.source.is_none() {
            a.source = Some("config".into());
        }
        let Some((snap, ci, _)) = indexes.iter().find_map(|(s, ix)| {
            ix.match_asset(&a.address, &a.tags)
                .map(|(ci, h)| (*s, ci, h))
        }) else {
            continue;
        };
        let mut filled = false;
        for (dst, src) in [
            (&mut a.owner, &ci.owner),
            (&mut a.application, &ci.application),
            (&mut a.criticality, &ci.criticality),
            (&mut a.data_classification, &ci.data_classification),
            (&mut a.business_service, &ci.business_service),
        ] {
            if dst.is_none() && src.is_some() {
                *dst = src.clone();
                filled = true;
            }
        }
        if (a.environment.is_empty() || a.environment == "default") && ci.environment.is_some() {
            a.environment = ci.environment.clone().unwrap_or_default();
            filled = true;
        }
        if filled {
            a.source = Some(format!("config+{}", snap.provenance()));
            a.tags.push(format!("cmdb_ci:{}", ci.id));
        }
    }
    let config_addrs: HashSet<&str> = config.iter().map(|a| a.address.as_str()).collect();
    let config_hosts: HashSet<String> = config
        .iter()
        .map(|a| norm_host(&split_host_port(&a.address).0))
        .filter(|h| !h.is_empty())
        .collect();
    let mut seen_addr: HashSet<String> = HashSet::new();
    let mut derived: Vec<DeclaredAsset> = Vec::new();

    // 2. Inventory assets.
    for asset in inventory {
        if covered(&config_hosts, &config_addrs, &asset.address) {
            continue;
        }
        let Some((snap, ci, hit)) = indexes.iter().find_map(|(s, ix)| {
            ix.match_asset(&asset.address, &asset.tags)
                .map(|(ci, h)| (*s, ci, h))
        }) else {
            out.unmatched_inventory += 1;
            continue;
        };
        out.matches.push(CiMatch {
            asset_id: asset.id.clone(),
            asset_address: asset.address.clone(),
            source: snap.provenance(),
            ci_id: ci.id.clone(),
            ci_name: ci.name.clone(),
            matched_on: hit.matched_on.to_string(),
            value: hit.value.clone(),
            confidence: hit.confidence.as_str().to_string(),
            port_matched: hit.port_matched,
            ambiguous: hit.ambiguous,
        });
        if !ci.has_context() || !seen_addr.insert(asset.address.clone()) {
            continue;
        }
        let env = ci.environment.clone().unwrap_or_else(|| {
            if asset.environment == "default" {
                String::new()
            } else {
                asset.environment.clone()
            }
        });
        derived.push(DeclaredAsset {
            id: format!("{}:{}:{}", snap.provenance(), ci.id, asset.id),
            kind: asset.kind.clone(),
            address: asset.address.clone(),
            environment: env,
            tags: tags_for(snap, ci, Some(&hit)),
            application: ci.application.clone(),
            criticality: ci.criticality.clone(),
            owner: ci.owner.clone(),
            data_classification: ci.data_classification.clone(),
            federal: None,
            business_service: ci.business_service.clone(),
            source: Some(snap.provenance()),
        });
    }

    // 3. CI hosts themselves (host-level entries).
    let mut seen_host: HashSet<String> = derived
        .iter()
        .map(|d| norm_host(&split_host_port(&d.address).0))
        .collect();
    for (snap, _) in &indexes {
        for ci in snap.cis.iter().filter(|c| c.has_context()) {
            let hosts = ci
                .fqdn
                .iter()
                .chain(ci.host_name.iter().filter(|h| h.contains('.')))
                .chain(ci.ip_addresses.iter());
            for h in hosts {
                if config_hosts.contains(h) || !seen_host.insert(h.clone()) {
                    continue;
                }
                derived.push(DeclaredAsset {
                    id: format!("{}:{}", snap.provenance(), ci.id),
                    kind: ci.class.clone().unwrap_or_else(|| "cmdb_ci".into()),
                    address: h.clone(),
                    environment: ci.environment.clone().unwrap_or_default(),
                    tags: tags_for(snap, ci, None),
                    application: ci.application.clone(),
                    criticality: ci.criticality.clone(),
                    owner: ci.owner.clone(),
                    data_classification: ci.data_classification.clone(),
                    federal: None,
                    business_service: ci.business_service.clone(),
                    source: Some(snap.provenance()),
                });
            }
        }
    }

    out.assets = config;
    out.assets.extend(derived);
    out
}

// ---------------------------------------------------------------------------
// Per-tenant storage (settings table, `<tenant>::cmdb`; no schema change)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Stored {
    sources: BTreeMap<String, CmdbSnapshot>,
}

fn store_key(tenant: &str) -> String {
    format!("{tenant}::cmdb")
}

fn load(state: &AppState, tenant: &str) -> Stored {
    state
        .store
        .get_settings(&store_key(tenant))
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default()
}

fn save(state: &AppState, tenant: &str, s: &Stored) {
    let j = serde_json::to_string(s).unwrap_or_else(|_| "{}".into());
    state.store.put_settings(&store_key(tenant), &j);
}

/// Store (replace) one source's snapshot for a tenant.
pub fn put_snapshot(state: &AppState, tenant: &str, snap: CmdbSnapshot) {
    let mut s = load(state, tenant);
    s.sources.insert(snap.name.clone(), snap);
    save(state, tenant, &s);
}

/// Remove a source; true when it existed.
pub fn delete_snapshot(state: &AppState, tenant: &str, name: &str) -> bool {
    let mut s = load(state, tenant);
    let existed = s.sources.remove(name).is_some();
    if existed {
        save(state, tenant, &s);
    }
    existed
}

/// A tenant's CMDB snapshots in precedence order: configured `cmdb`
/// connectors (config order), then uploads by name.
pub fn snapshots(state: &AppState, tenant: &str) -> Vec<CmdbSnapshot> {
    let order: Vec<&str> = state
        .config
        .connectors
        .iter()
        .filter(|c| c.connector_type == "cmdb")
        .map(|c| c.name.as_str())
        .collect();
    let mut v: Vec<CmdbSnapshot> = load(state, tenant).sources.into_values().collect();
    v.sort_by_key(|s| {
        (
            order
                .iter()
                .position(|n| *n == s.name)
                .unwrap_or(usize::MAX),
            s.name.clone(),
        )
    });
    v
}

/// The merged business context for a tenant (config + CMDB).
pub fn merged_context(state: &AppState, tenant: &str) -> MergedContext {
    let config = crate::admin::migration::declared_assets(state);
    let snaps = snapshots(state, tenant);
    if snaps.is_empty() {
        let mut out = MergedContext {
            assets: config,
            ..Default::default()
        };
        for a in out.assets.iter_mut() {
            a.source.get_or_insert_with(|| "config".into());
        }
        return out;
    }
    merge(config, &snaps, &state.store.list_assets(tenant))
}

/// Declared assets with CMDB context merged in — what every business-context
/// consumer (risk ranking, migration program, M-23-02 export) should read.
pub fn effective_assets(state: &AppState, tenant: &str) -> Vec<DeclaredAsset> {
    merged_context(state, tenant).assets
}

/// Business context for one finding location.
pub fn context_for_location(assets: &[DeclaredAsset], location: &str) -> qw_cbom::BusinessContext {
    qw_cbom::migration_program::match_declared(assets, location)
        .map(DeclaredAsset::business_context)
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Connector: files and ServiceNow
// ---------------------------------------------------------------------------

/// Which kind of source a connector points at.
pub fn source_format(c: &ConnectorConfig) -> String {
    if let Some(f) = tag_value(c, "format") {
        return f.to_lowercase();
    }
    let ep = c.endpoints.first().map(String::as_str).unwrap_or("");
    let lower = ep.to_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        "servicenow".into()
    } else if lower.ends_with(".json") {
        "json".into()
    } else {
        "csv".into()
    }
}

/// Build a snapshot from file / upload text.
pub fn snapshot_from_text(
    name: &str,
    origin: &str,
    text: &str,
    format: Option<&str>,
    map: &FieldMap,
    max_depth: usize,
) -> Result<CmdbSnapshot, String> {
    let parsed = records_from_text(text, format)?;
    if parsed.records.is_empty() {
        return Err("no records found".into());
    }
    let (cis, warnings) = build_cis(&parsed, map, max_depth);
    Ok(CmdbSnapshot {
        name: name.to_string(),
        kind: format.map(str::to_lowercase).unwrap_or_else(|| {
            if text.trim_start().starts_with(['[', '{']) {
                "json".into()
            } else {
                "csv".into()
            }
        }),
        origin: origin.to_string(),
        imported_at: Some(Utc::now()),
        cis,
        relationships: parsed.relationships.len(),
        warnings,
    })
}

/// ServiceNow connection settings.
#[derive(Debug, Clone, PartialEq)]
pub struct SnSettings {
    pub instance: String,
    pub auth: SnAuth,
    pub tables: Vec<String>,
    pub query: Option<String>,
    pub rel_query: Option<String>,
    pub page_size: usize,
    pub max_records: usize,
    pub relationships: bool,
    pub max_depth: usize,
}

#[derive(Clone, PartialEq)]
pub enum SnAuth {
    Basic { user: String, password: String },
    Bearer(String),
}

impl std::fmt::Debug for SnAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Basic { user, .. } => write!(f, "Basic({user}, ***)"),
            Self::Bearer(_) => write!(f, "Bearer(***)"),
        }
    }
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Resolve instance URL and credentials. Credentials only ever come from
/// env vars named in tags (defaults `SERVICENOW_TOKEN`, else
/// `SERVICENOW_USER` / `SERVICENOW_PASSWORD`).
pub fn sn_settings(c: &ConnectorConfig) -> Result<SnSettings, String> {
    let instance = c
        .endpoints
        .first()
        .cloned()
        .or_else(|| env_nonempty("SERVICENOW_INSTANCE"))
        .ok_or("no instance URL (endpoints[0] or $SERVICENOW_INSTANCE)")?;
    let instance = instance.trim().trim_end_matches('/').to_string();
    if !instance.starts_with("https://") && !instance.starts_with("http://") {
        return Err(format!("instance '{instance}' is not an http(s) URL"));
    }
    let token = env_nonempty(tag_value(c, "token_env").unwrap_or("SERVICENOW_TOKEN"));
    let user = env_nonempty(tag_value(c, "user_env").unwrap_or("SERVICENOW_USER"));
    let pass = env_nonempty(tag_value(c, "password_env").unwrap_or("SERVICENOW_PASSWORD"));
    let auth = match (token, user, pass) {
        (Some(t), _, _) => SnAuth::Bearer(t),
        (None, Some(user), Some(password)) => SnAuth::Basic { user, password },
        _ => return Err("no credentials (token_env, or user_env + password_env)".into()),
    };
    let tables = tag_value(c, "tables")
        .map(|t| {
            t.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_TABLES.iter().map(|s| s.to_string()).collect());
    Ok(SnSettings {
        instance,
        auth,
        tables,
        query: tag_value(c, "query").map(String::from),
        rel_query: tag_value(c, "rel_query").map(String::from),
        page_size: tag_num(c, "page_size", 1000usize).clamp(1, 10_000),
        max_records: tag_num(c, "max_records", 50_000usize).clamp(1, MAX_CIS),
        relationships: !has_flag(c, "no_relationships"),
        max_depth: tag_num(c, "max_depth", 4usize).clamp(1, 10),
    })
}

/// Page through one Table API table.
async fn fetch_table(
    http: &reqwest::Client,
    s: &SnSettings,
    table: &str,
    fields: &str,
    query: Option<&str>,
    display: &str,
) -> Result<Vec<Value>, String> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let limit = s.page_size.min(s.max_records - out.len());
        let mut params: Vec<(&str, String)> = vec![
            ("sysparm_fields", fields.to_string()),
            ("sysparm_display_value", display.to_string()),
            ("sysparm_exclude_reference_link", "true".into()),
            ("sysparm_limit", limit.to_string()),
            ("sysparm_offset", offset.to_string()),
        ];
        // A stable order keeps offset pagination consistent across pages.
        let q = match query {
            Some(q) if !q.is_empty() => format!("{q}^ORDERBYsys_id"),
            _ => "ORDERBYsys_id".to_string(),
        };
        params.push(("sysparm_query", q));
        let mut req = http
            .get(format!("{}/api/now/table/{table}", s.instance))
            .header("Accept", "application/json")
            .query(&params);
        req = match &s.auth {
            SnAuth::Basic { user, password } => req.basic_auth(user, Some(password)),
            SnAuth::Bearer(t) => req.bearer_auth(t),
        };
        let resp = req.send().await.map_err(|e| format!("{table}: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("{table}: HTTP {}", status.as_u16()));
        }
        let v: Value = resp.json().await.map_err(|e| format!("{table}: {e}"))?;
        let page = v["result"].as_array().cloned().unwrap_or_default();
        let n = page.len();
        out.extend(page);
        offset += n;
        if n < limit || out.len() >= s.max_records {
            break;
        }
    }
    Ok(out)
}

/// Pull CIs and relationships from a ServiceNow instance.
pub async fn pull_servicenow(
    http: &reqwest::Client,
    c: &ConnectorConfig,
) -> Result<CmdbSnapshot, String> {
    let s = sn_settings(c)?;
    let map = FieldMap::servicenow().with_tags(c)?;
    let mut fields = map.columns();
    for f in ["sys_class_name", "name"] {
        if !fields.iter().any(|x| x == f) {
            fields.push(f.into());
        }
    }
    let fields = fields.join(",");
    let mut records: Vec<Record> = Vec::new();
    let mut warnings = Vec::new();
    for table in &s.tables {
        match fetch_table(http, &s, table, &fields, s.query.as_deref(), "all").await {
            Ok(rows) => {
                for r in rows.iter().filter_map(Value::as_object) {
                    let mut rec = record_from_json(r);
                    // `sys_id` must be the raw id (relationships use it), and
                    // the class defaults to the table read.
                    if let Some(id) = r.get("sys_id").and_then(json_raw) {
                        rec.insert("sys_id".into(), id);
                    }
                    rec.entry("sys_class_name".into())
                        .or_insert_with(|| table.clone());
                    records.push(rec);
                }
            }
            Err(e) => warnings.push(e),
        }
        if records.len() >= s.max_records {
            warnings.push(format!("stopped at max_records={}", s.max_records));
            break;
        }
    }
    if records.is_empty() && !warnings.is_empty() {
        return Err(warnings.join("; "));
    }
    let relationships = if s.relationships {
        match fetch_table(
            http,
            &s,
            "cmdb_rel_ci",
            "parent,child,type",
            s.rel_query.as_deref(),
            "all",
        )
        .await
        {
            Ok(rows) => parse_relationships(&Value::Array(rows)),
            Err(e) => {
                warnings.push(e);
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };
    let parsed = ParsedImport {
        records,
        relationships,
    };
    let (cis, mut w) = build_cis(&parsed, &map, s.max_depth);
    warnings.append(&mut w);
    Ok(CmdbSnapshot {
        name: c.name.clone(),
        kind: "servicenow".into(),
        origin: s.instance.clone(),
        imported_at: Some(Utc::now()),
        cis,
        relationships: parsed.relationships.len(),
        warnings,
    })
}

/// Read a CSV / JSON file source.
pub fn read_file_source(c: &ConnectorConfig) -> Result<CmdbSnapshot, String> {
    let path = c.endpoints.first().ok_or("no file path in endpoints[0]")?;
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let map = FieldMap::generic().with_tags(c)?;
    let fmt = source_format(c);
    snapshot_from_text(
        &c.name,
        path,
        &text,
        Some(&fmt),
        &map,
        tag_num(c, "max_depth", 4usize).clamp(1, 10),
    )
}

/// Is this ServiceNow pull allowed under `air_gapped`? Only for an instance
/// explicitly tagged `internal` (on-prem, inside the enclave); file sources
/// always run.
pub fn allowed_air_gapped(c: &ConnectorConfig) -> bool {
    source_format(c) != "servicenow" || has_flag(c, "internal")
}

/// Run one `cmdb` connector for a tenant and store the snapshot. Returns a
/// short status for logs / the sync API.
pub async fn run(state: &AppState, tenant: &str, c: &ConnectorConfig) -> Result<usize, String> {
    if state.config.air_gapped && !allowed_air_gapped(c) {
        return Err("air-gapped: ServiceNow pull skipped (tag the connector `internal` for an on-prem instance)".into());
    }
    let snap = if source_format(c) == "servicenow" {
        pull_servicenow(&state.http_client, c).await?
    } else {
        read_file_source(c)?
    };
    let n = snap.cis.len();
    put_snapshot(state, tenant, snap);
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn conn(endpoint: &str, tags: &[&str]) -> ConnectorConfig {
        ConnectorConfig {
            name: "snow".into(),
            connector_type: "cmdb".into(),
            environment: "default".into(),
            endpoints: vec![endpoint.to_string()],
            tags: tags.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// ServiceNow Table API shapes (`sysparm_display_value=all`,
    /// `sysparm_exclude_reference_link=true`), trimmed from the documented
    /// response format.
    fn sn_services() -> Value {
        json!({"result": [
            {"sys_id": {"display_value": "svc1", "value": "svc1"},
             "name": {"display_value": "Online Banking", "value": "Online Banking"},
             "sys_class_name": {"display_value": "Business Service", "value": "cmdb_ci_service"},
             "busines_criticality": {"display_value": "1 - most critical", "value": "1"},
             "owned_by": {"display_value": "Payments Team", "value": "u1"},
             "used_for": {"display_value": "Production", "value": "Production"}}
        ]})
    }
    fn sn_apps() -> Value {
        json!({"result": [
            {"sys_id": {"display_value": "app1", "value": "app1"},
             "name": {"display_value": "checkout-api", "value": "checkout-api"},
             "sys_class_name": {"display_value": "Application", "value": "cmdb_ci_appl"},
             "tcp_port": {"display_value": "8443", "value": "8443"},
             "support_group": {"display_value": "Checkout SRE", "value": "g1"}}
        ]})
    }
    fn sn_servers() -> Value {
        json!({"result": [
            {"sys_id": {"display_value": "srv1", "value": "srv1"},
             "name": {"display_value": "web01", "value": "web01"},
             "sys_class_name": {"display_value": "Linux Server", "value": "cmdb_ci_linux_server"},
             "fqdn": {"display_value": "web01.corp.example.com", "value": "web01.corp.example.com"},
             "host_name": {"display_value": "web01", "value": "web01"},
             "ip_address": {"display_value": "10.0.0.11", "value": "10.0.0.11"}},
            {"sys_id": {"display_value": "srv2", "value": "srv2"},
             "name": {"display_value": "db01", "value": "db01"},
             "sys_class_name": {"display_value": "Linux Server", "value": "cmdb_ci_linux_server"},
             "ip_address": {"display_value": "10.0.0.12", "value": "10.0.0.12"},
             "used_for": {"display_value": "Development", "value": "Development"},
             "busines_criticality": {"display_value": "", "value": ""}}
        ]})
    }
    fn sn_rels() -> Value {
        json!({"result": [
            {"parent": {"display_value": "Online Banking", "value": "svc1"},
             "child": {"display_value": "checkout-api", "value": "app1"},
             "type": {"display_value": "Depends on::Used by", "value": "t1"}},
            {"parent": {"display_value": "checkout-api", "value": "app1"},
             "child": {"display_value": "web01", "value": "srv1"},
             "type": {"display_value": "Runs on::Runs", "value": "t2"}}
        ]})
    }

    fn sn_parsed() -> ParsedImport {
        let mut records = Vec::new();
        for v in [sn_services(), sn_apps(), sn_servers()] {
            for r in v["result"].as_array().unwrap() {
                let mut rec = record_from_json(r.as_object().unwrap());
                rec.insert("sys_id".into(), json_raw(&r["sys_id"]).unwrap());
                records.push(rec);
            }
        }
        ParsedImport {
            records,
            relationships: parse_relationships(&sn_rels()),
        }
    }

    fn row(id: &str, address: &str, tags: &[&str]) -> AssetRow {
        AssetRow {
            id: id.into(),
            kind: "tls_endpoint".into(),
            address: address.into(),
            environment: "default".into(),
            tags: tags.iter().map(|s| s.to_string()).collect(),
            pqc_status: "unknown".into(),
            tls_version: None,
            last_scanned: None,
            source: "test".into(),
        }
    }

    fn snap(name: &str, cis: Vec<CmdbCi>) -> CmdbSnapshot {
        CmdbSnapshot {
            name: name.into(),
            kind: "csv".into(),
            origin: "test".into(),
            cis,
            ..Default::default()
        }
    }

    #[test]
    fn servicenow_records_map_and_propagate() {
        let (cis, warnings) = build_cis(&sn_parsed(), &FieldMap::servicenow(), 4);
        assert!(warnings.is_empty(), "{warnings:?}");
        let by = |id: &str| cis.iter().find(|c| c.id == id).unwrap();
        let svc = by("svc1");
        assert_eq!(svc.business_service.as_deref(), Some("Online Banking"));
        assert_eq!(svc.criticality.as_deref(), Some("critical"));
        assert_eq!(svc.owner.as_deref(), Some("Payments Team"));
        assert_eq!(svc.environment.as_deref(), Some("Production"));

        let app = by("app1");
        assert_eq!(app.application.as_deref(), Some("checkout-api"));
        assert_eq!(app.ports, vec![8443]);
        // Its own support group wins over the service owner.
        assert_eq!(app.owner.as_deref(), Some("Checkout SRE"));
        assert_eq!(app.criticality.as_deref(), Some("critical"));

        // Two hops down: the server inherits app, service and criticality.
        let web = by("srv1");
        assert_eq!(web.fqdn.as_deref(), Some("web01.corp.example.com"));
        assert_eq!(web.ip_addresses, vec!["10.0.0.11".to_string()]);
        assert_eq!(web.application.as_deref(), Some("checkout-api"));
        assert_eq!(web.business_service.as_deref(), Some("Online Banking"));
        assert_eq!(web.criticality.as_deref(), Some("critical"));
        assert_eq!(web.owner.as_deref(), Some("Checkout SRE"));
        assert_eq!(web.environment.as_deref(), Some("Production"));

        // Unrelated server keeps its own (empty criticality -> none).
        let db = by("srv2");
        assert_eq!(db.criticality, None);
        assert_eq!(db.business_service, None);
        assert_eq!(db.environment.as_deref(), Some("Development"));
    }

    #[test]
    fn depth_limit_stops_propagation() {
        let (cis, _) = build_cis(&sn_parsed(), &FieldMap::servicenow(), 1);
        let web = cis.iter().find(|c| c.id == "srv1").unwrap();
        // One round: app got the service context, the server only the app's.
        assert_eq!(web.application.as_deref(), Some("checkout-api"));
        assert_eq!(web.business_service, None);
    }

    #[test]
    fn shared_ci_gets_union_of_services_and_max_criticality() {
        let mk = |id: &str, class: &str, crit: Option<&str>| CmdbCi {
            id: id.into(),
            name: id.into(),
            class: Some(class.into()),
            criticality: crit.map(String::from),
            ..Default::default()
        };
        let mut cis = vec![
            mk("hr", "cmdb_ci_service", Some("low")),
            mk("pay", "cmdb_ci_service", Some("high")),
            mk("lb", "cmdb_ci_server", None),
        ];
        let rels = vec![
            CmdbRelation {
                parent: "hr".into(),
                child: "lb".into(),
                kind: None,
            },
            CmdbRelation {
                parent: "pay".into(),
                child: "lb".into(),
                kind: None,
            },
        ];
        propagate(&mut cis, &rels, 4);
        assert_eq!(cis[2].business_service.as_deref(), Some("hr, pay"));
        assert_eq!(cis[2].criticality.as_deref(), Some("high"));
    }

    #[test]
    fn criticality_normalization() {
        assert_eq!(normalize_criticality("1 - most critical"), "critical");
        assert_eq!(normalize_criticality("2 - somewhat critical"), "high");
        assert_eq!(normalize_criticality("3 - less critical"), "medium");
        assert_eq!(normalize_criticality("4 - not critical"), "low");
        assert_eq!(normalize_criticality("Tier-0"), "critical");
        assert_eq!(normalize_criticality("gold"), "gold");
    }

    const CSV: &str = "\u{feff}CI Name,FQDN,IP Address,Port,Owner,Application,Business Service,Environment,Criticality,Namespace,K8s Service\r\n\
api-gw,api.example.com,203.0.113.10,443,Edge Team,api-gateway,Customer Portal,production,tier-1,,\r\n\
\"pay, svc\",,,,\"Pay \"\"Core\"\" Team\",payments,Payments,production,critical,payments,checkout\r\n\
legacy,legacy01,10.1.1.5;10.1.1.6,8443,Ops,,,staging,low,,\r\n\
,,,,,,,,,,\r\n";

    #[test]
    fn csv_import_maps_columns() {
        let parsed = records_from_text(CSV, None).unwrap();
        assert_eq!(parsed.records.len(), 3);
        let (cis, warnings) = build_cis(&parsed, &FieldMap::generic(), 4);
        assert!(warnings.is_empty());
        assert_eq!(cis[0].id, "api-gw");
        assert_eq!(cis[0].fqdn.as_deref(), Some("api.example.com"));
        assert_eq!(cis[0].ports, vec![443]);
        assert_eq!(cis[0].criticality.as_deref(), Some("high"));
        assert_eq!(cis[1].name, "pay, svc");
        assert_eq!(cis[1].owner.as_deref(), Some("Pay \"Core\" Team"));
        assert_eq!(cis[1].k8s_namespace.as_deref(), Some("payments"));
        assert_eq!(cis[1].k8s_service.as_deref(), Some("checkout"));
        assert_eq!(cis[2].host_name.as_deref(), Some("legacy01"));
        assert_eq!(
            cis[2].ip_addresses,
            vec!["10.1.1.5".to_string(), "10.1.1.6".to_string()]
        );
    }

    #[test]
    fn field_map_overrides() {
        let csv = "host,u_crypto_owner,svc\nweb9.example.com,Crypto Office,Ledger\n";
        let map = FieldMap::generic()
            .with_spec("fqdn=host; owner=u_crypto_owner|owner, business_service=svc")
            .unwrap();
        let parsed = records_from_text(csv, Some("csv")).unwrap();
        let (cis, _) = build_cis(&parsed, &map, 4);
        assert_eq!(cis[0].fqdn.as_deref(), Some("web9.example.com"));
        assert_eq!(cis[0].owner.as_deref(), Some("Crypto Office"));
        assert_eq!(cis[0].business_service.as_deref(), Some("Ledger"));
        assert!(FieldMap::generic().with_spec("ownr=x").is_err());
        let c = conn("https://x", &["field:owner=u_owner"]);
        let m = FieldMap::servicenow().with_tags(&c).unwrap();
        assert_eq!(m.candidates("owner"), ["u_owner".to_string()]);
        assert!(m.columns().contains(&"u_owner".to_string()));
    }

    #[test]
    fn json_import_with_relationships() {
        let text = json!({
            "cis": [
                {"id": "s", "name": "Trading", "class": "business_service", "criticality": "critical", "owner": {"name": "Markets IT"}},
                {"id": "h", "name": "trade01", "hostname": "trade01.markets.example", "ip": ["192.0.2.5"]}
            ],
            "relationships": [{"parent": "s", "child": "h", "type": "Depends on::Used by"}]
        })
        .to_string();
        let parsed = records_from_text(&text, None).unwrap();
        let (cis, _) = build_cis(&parsed, &FieldMap::generic(), 4);
        let h = cis.iter().find(|c| c.id == "h").unwrap();
        assert_eq!(h.fqdn.as_deref(), Some("trade01.markets.example"));
        assert_eq!(h.ip_addresses, vec!["192.0.2.5".to_string()]);
        assert_eq!(h.business_service.as_deref(), Some("Trading"));
        assert_eq!(h.criticality.as_deref(), Some("critical"));
        assert_eq!(h.owner.as_deref(), Some("Markets IT"));
    }

    #[test]
    fn host_port_splitting() {
        assert_eq!(
            split_host_port("API.example.com:443"),
            ("api.example.com".into(), Some(443))
        );
        assert_eq!(
            split_host_port("https://h.example/x?y"),
            ("h.example".into(), None)
        );
        assert_eq!(
            split_host_port("[2001:db8::1]:8443"),
            ("2001:db8::1".into(), Some(8443))
        );
        assert_eq!(split_host_port("2001:db8::1"), ("2001:db8::1".into(), None));
        assert_eq!(
            k8s_service_of("checkout.payments.svc.cluster.local"),
            Some(("checkout".into(), "payments".into()))
        );
    }

    fn sample_cis() -> Vec<CmdbCi> {
        let parsed = records_from_text(CSV, None).unwrap();
        build_cis(&parsed, &FieldMap::generic(), 4).0
    }

    #[test]
    fn matching_rules() {
        let cis = sample_cis();
        let ix = CmdbIndex::new(&cis);
        let m = |a: &str, tags: &[&str]| {
            let tags: Vec<String> = tags.iter().map(|s| s.to_string()).collect();
            ix.match_asset(a, &tags)
                .map(|(ci, h)| (ci.id.clone(), h.matched_on, h.confidence, h.port_matched))
        };
        assert_eq!(
            m("API.example.com:443", &[]),
            Some(("api-gw".into(), "fqdn", Confidence::High, true))
        );
        assert_eq!(
            m("203.0.113.10:443", &[]),
            Some(("api-gw".into(), "ip", Confidence::High, true))
        );
        // Same host, port the CI does not list -> weaker.
        assert_eq!(
            m("api.example.com:8080", &[]),
            Some(("api-gw".into(), "fqdn", Confidence::Medium, false))
        );
        assert_eq!(
            m("legacy01:8443", &[]),
            Some(("legacy".into(), "hostname", Confidence::High, true))
        );
        assert_eq!(
            m("legacy01.dc1.example.com:8443", &[]),
            Some(("legacy".into(), "short_hostname", Confidence::Medium, true))
        );
        assert_eq!(
            m("checkout.payments.svc.cluster.local:443", &[]),
            Some(("pay, svc".into(), "k8s_service", Confidence::High, false))
        );
        assert_eq!(
            m("CN=whatever", &["dns:api.example.com"]),
            Some(("api-gw".into(), "certificate_dns", Confidence::High, false))
        );
        assert_eq!(m("unknown.example.org:443", &[]), None);
        assert_eq!(m("arn:aws:kms:us-east-1::key/1", &[]), None);
    }

    #[test]
    fn namespace_level_ci_matches_k8s_secrets() {
        let cis = vec![CmdbCi {
            id: "ns-pay".into(),
            name: "payments namespace".into(),
            k8s_namespace: Some("payments".into()),
            owner: Some("Payments".into()),
            ..Default::default()
        }];
        let ix = CmdbIndex::new(&cis);
        let (ci, hit) = ix
            .match_asset("CN=pay.internal", &["secret:payments/pay-tls".to_string()])
            .unwrap();
        assert_eq!(ci.id, "ns-pay");
        assert_eq!(hit.matched_on, "k8s_namespace");
        assert_eq!(hit.confidence, Confidence::Medium);
    }

    #[test]
    fn short_hostname_requires_uniqueness() {
        let cis = vec![
            CmdbCi {
                id: "a".into(),
                host_name: Some("web".into()),
                owner: Some("A".into()),
                ..Default::default()
            },
            CmdbCi {
                id: "b".into(),
                fqdn: Some("web.other.example".into()),
                owner: Some("B".into()),
                ..Default::default()
            },
        ];
        let ix = CmdbIndex::new(&cis);
        assert!(ix.match_asset("web.dc9.example:443", &[]).is_none());
    }

    fn declared(address: &str, app: Option<&str>, owner: Option<&str>) -> DeclaredAsset {
        DeclaredAsset {
            id: address.into(),
            kind: "tls_endpoint".into(),
            address: address.into(),
            environment: "default".into(),
            application: app.map(String::from),
            owner: owner.map(String::from),
            ..Default::default()
        }
    }

    #[test]
    fn merge_precedence_and_provenance() {
        let cis = sample_cis();
        let snaps = vec![snap("arch", cis)];
        let config = vec![declared("api.example.com:443", Some("edge"), None)];
        let inventory = vec![
            row("a1", "api.example.com:443", &[]),
            row("a2", "10.1.1.6:8443", &[]),
            row("a3", "nowhere.example:443", &[]),
        ];
        let merged = merge(config, &snaps, &inventory);

        // Config wins on application, CMDB fills owner/criticality/service/env.
        let cfg = &merged.assets[0];
        assert_eq!(cfg.application.as_deref(), Some("edge"));
        assert_eq!(cfg.owner.as_deref(), Some("Edge Team"));
        assert_eq!(cfg.criticality.as_deref(), Some("high"));
        assert_eq!(cfg.business_service.as_deref(), Some("Customer Portal"));
        assert_eq!(cfg.environment, "production");
        assert_eq!(cfg.source.as_deref(), Some("config+cmdb:arch"));

        // The config-covered inventory asset is not re-derived.
        assert!(!merged.matches.iter().any(|m| m.asset_id == "a1"));
        let m2 = merged.matches.iter().find(|m| m.asset_id == "a2").unwrap();
        assert_eq!(m2.ci_id, "legacy");
        assert_eq!(m2.matched_on, "ip");
        assert_eq!(merged.unmatched_inventory, 1);

        let ctx = context_for_location(&merged.assets, "10.1.1.6:8443");
        assert_eq!(ctx.owner.as_deref(), Some("Ops"));
        assert_eq!(ctx.criticality, Criticality::Low);
        assert_eq!(ctx.source.as_deref(), Some("cmdb:arch"));
        assert_eq!(ctx.environment.as_deref(), Some("staging"));

        // Host-level CI entries resolve findings outside the inventory, but
        // never shadow a config host.
        let ctx = context_for_location(&merged.assets, "10.1.1.5:22");
        assert_eq!(ctx.owner.as_deref(), Some("Ops"));
        let ctx = context_for_location(&merged.assets, "api.example.com:443");
        assert_eq!(ctx.application.as_deref(), Some("edge"));
        assert!(!merged
            .assets
            .iter()
            .any(|a| a.address == "api.example.com" && a.source.as_deref() == Some("cmdb:arch")));
    }

    #[test]
    fn earlier_source_wins() {
        let a = vec![CmdbCi {
            id: "x".into(),
            fqdn: Some("h.example".into()),
            owner: Some("First".into()),
            ..Default::default()
        }];
        let mut b = a.clone();
        b[0].owner = Some("Second".into());
        let merged = merge(
            Vec::new(),
            &[snap("one", a), snap("two", b)],
            &[row("r", "h.example:443", &[])],
        );
        assert_eq!(merged.matches[0].source, "cmdb:one");
        let ctx = context_for_location(&merged.assets, "h.example:443");
        assert_eq!(ctx.owner.as_deref(), Some("First"));
    }

    #[test]
    fn settings_from_tags_and_env() {
        std::env::set_var("QW_TEST_SN_TOKEN", "tok");
        let c = conn(
            "https://acme.service-now.com/",
            &[
                "token_env:QW_TEST_SN_TOKEN",
                "tables:cmdb_ci_service, cmdb_ci",
                "page_size:2",
                "no_relationships",
            ],
        );
        let s = sn_settings(&c).unwrap();
        std::env::remove_var("QW_TEST_SN_TOKEN");
        assert_eq!(s.instance, "https://acme.service-now.com");
        assert_eq!(s.auth, SnAuth::Bearer("tok".into()));
        assert_eq!(s.tables, vec!["cmdb_ci_service", "cmdb_ci"]);
        assert_eq!(s.page_size, 2);
        assert!(!s.relationships);
        assert!(format!("{:?}", s.auth).contains("***"));
        let c = conn(
            "https://x",
            &[
                "token_env:QW_TEST_SN_MISSING",
                "user_env:QW_TEST_SN_MISSING_U",
            ],
        );
        assert!(sn_settings(&c).is_err());
        assert!(sn_settings(&conn("ftp://x", &[])).is_err());
    }

    #[test]
    fn air_gap_rules() {
        assert!(!allowed_air_gapped(&conn(
            "https://acme.service-now.com",
            &[]
        )));
        assert!(allowed_air_gapped(&conn(
            "https://cmdb.corp",
            &["internal"]
        )));
        assert!(allowed_air_gapped(&conn("/data/cmdb.csv", &[])));
        assert_eq!(source_format(&conn("/data/x.json", &[])), "json");
        assert_eq!(source_format(&conn("/data/x.txt", &["format:csv"])), "csv");
    }

    /// End-to-end against a mock Table API: basic auth, `sysparm_*`
    /// parameters and offset pagination (page size 1 forces three pages).
    #[tokio::test]
    async fn pulls_from_a_mock_servicenow() {
        use axum::{
            extract::{Path, Query},
            http::HeaderMap,
            routing::get,
            Json, Router,
        };
        use std::collections::HashMap as Map;

        async fn table(
            Path(t): Path<String>,
            Query(q): Query<Map<String, String>>,
            headers: HeaderMap,
        ) -> axum::response::Response {
            use axum::response::IntoResponse;
            // "admin:secret"
            if headers.get("authorization").and_then(|v| v.to_str().ok())
                != Some("Basic YWRtaW46c2VjcmV0")
            {
                return (axum::http::StatusCode::UNAUTHORIZED, "no").into_response();
            }
            assert_eq!(q["sysparm_display_value"], "all");
            assert_eq!(q["sysparm_exclude_reference_link"], "true");
            assert!(q["sysparm_query"].ends_with("ORDERBYsys_id"));
            let all = match t.as_str() {
                "cmdb_ci_service" => sn_services(),
                "cmdb_ci_appl" => sn_apps(),
                "cmdb_ci_server" => {
                    assert!(q["sysparm_query"].starts_with("operational_status=1^"));
                    sn_servers()
                }
                "cmdb_rel_ci" => {
                    assert_eq!(q["sysparm_fields"], "parent,child,type");
                    sn_rels()
                }
                _ => return (axum::http::StatusCode::NOT_FOUND, "{}").into_response(),
            };
            if t != "cmdb_rel_ci" {
                assert!(q["sysparm_fields"]
                    .split(',')
                    .any(|f| f == "busines_criticality"));
            }
            let rows = all["result"].as_array().unwrap();
            let off: usize = q["sysparm_offset"].parse().unwrap();
            let lim: usize = q["sysparm_limit"].parse().unwrap();
            let page: Vec<Value> = rows.iter().skip(off).take(lim).cloned().collect();
            Json(json!({ "result": page })).into_response()
        }

        let app = Router::new().route("/api/now/table/{t}", get(table));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        std::env::set_var("QW_TEST_SN_USER", "admin");
        std::env::set_var("QW_TEST_SN_PASS", "secret");
        let c = conn(
            &format!("http://{addr}"),
            &[
                "user_env:QW_TEST_SN_USER",
                "password_env:QW_TEST_SN_PASS",
                "token_env:QW_TEST_SN_NO_TOKEN",
                "page_size:1",
                "query:operational_status=1",
            ],
        );
        // The query tag applies to every table; the mock only checks it on servers.
        let snap = pull_servicenow(&reqwest::Client::new(), &c).await.unwrap();
        std::env::remove_var("QW_TEST_SN_USER");
        std::env::remove_var("QW_TEST_SN_PASS");

        assert!(snap.warnings.is_empty(), "{:?}", snap.warnings);
        assert_eq!(snap.cis.len(), 4);
        assert_eq!(snap.relationships, 2);
        assert_eq!(snap.kind, "servicenow");
        let web = snap.cis.iter().find(|c| c.id == "srv1").unwrap();
        assert_eq!(web.business_service.as_deref(), Some("Online Banking"));
        assert_eq!(web.class.as_deref(), Some("Linux Server"));

        let merged = merge(
            Vec::new(),
            &[snap],
            &[row("w", "web01.corp.example.com:443", &[])],
        );
        let ctx = context_for_location(&merged.assets, "web01.corp.example.com:443");
        assert_eq!(ctx.criticality, Criticality::Critical);
        assert_eq!(ctx.application.as_deref(), Some("checkout-api"));
        assert_eq!(ctx.source.as_deref(), Some("cmdb:snow"));
    }
}
