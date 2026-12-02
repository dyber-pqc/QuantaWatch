//! Redfish connector — BMC hardware and firmware inventory (DMTF DSP0266).
//!
//! For each BMC listed in the connector's `endpoints` (e.g.
//! `https://10.0.0.21`), reads the service root, then the `Systems`,
//! `Managers` and `UpdateService/FirmwareInventory` collections, plus each
//! system's `SecureBoot` resource. Read-only GETs; nothing is changed on the BMC.
//!
//! Output: one `server_hardware` asset per ComputerSystem — make/model, BIOS,
//! BMC firmware, TPM interface type and firmware, Secure Boot state, CPU
//! instruction set and FPGAs (`Processors`, ProcessorType `FPGA`) and the
//! firmware inventory encoded as tags (consumed by the hardware upgrade engine,
//! see `qw_hardware::facts::from_redfish_tags`) — and one `firmware` asset per
//! SoftwareInventory member.
//!
//! Connector config:
//! ```yaml
//! connectors:
//!   - name: datacenter-bmcs
//!     connector_type: redfish
//!     endpoints: ["https://10.0.0.21", "https://10.0.0.22"]
//!     tags: ["user_env:REDFISH_USERNAME", "password_env:REDFISH_PASSWORD", "ca_cert:/etc/qw/bmc-ca.pem"]
//! ```
//! Credentials come from the environment (default `REDFISH_USERNAME` /
//! `REDFISH_PASSWORD`) and are sent with HTTP Basic authentication, which
//! DSP0266 requires services to support. BMCs usually present a self-signed
//! certificate: trust it with `ca_cert:<pem>`; `insecure` disables
//! verification (labs only).

use std::future::Future;

use base64::Engine;
use serde_json::Value;

use qw_store::AssetRow;

use crate::config::ConnectorConfig;

/// Cap on members followed per collection (defensive against huge chassis).
const MAX_MEMBERS: usize = 64;

/// Everything read from one BMC.
#[derive(Debug, Default, Clone)]
pub struct Snapshot {
    pub systems: Vec<SystemDoc>,
    pub managers: Vec<Value>,
    pub firmware: Vec<Value>,
}

#[derive(Debug, Default, Clone)]
pub struct SystemDoc {
    pub system: Value,
    pub secure_boot: Option<Value>,
    /// Members of the system's `Processors` collection (CPUs, FPGAs, GPUs).
    pub processors: Vec<Value>,
}

fn odata_id(v: &Value) -> Option<String> {
    v["@odata.id"].as_str().map(str::to_string)
}

/// Walk a Redfish service with `get(path) -> JSON`. Generic over the fetcher
/// so the same walk runs against HTTP and against test fixtures.
pub async fn collect<F, Fut>(get: F) -> Option<Snapshot>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Option<Value>>,
{
    let root = get("/redfish/v1".to_string()).await?;
    let members = |coll: Value| -> Vec<String> {
        coll["Members"]
            .as_array()
            .map(|m| m.iter().filter_map(odata_id).take(MAX_MEMBERS).collect())
            .unwrap_or_default()
    };
    let mut snap = Snapshot::default();

    if let Some(p) = root.get("Systems").and_then(odata_id) {
        if let Some(coll) = get(p).await {
            for m in members(coll) {
                let Some(system) = get(m).await else { continue };
                let secure_boot = match system.get("SecureBoot").and_then(odata_id) {
                    Some(sb) => get(sb).await,
                    None => None,
                };
                let mut processors = Vec::new();
                if let Some(pc) = system.get("Processors").and_then(odata_id) {
                    if let Some(coll) = get(pc).await {
                        for m in members(coll) {
                            if let Some(p) = get(m).await {
                                processors.push(p);
                            }
                        }
                    }
                }
                snap.systems.push(SystemDoc {
                    system,
                    secure_boot,
                    processors,
                });
            }
        }
    }
    if let Some(p) = root.get("Managers").and_then(odata_id) {
        if let Some(coll) = get(p).await {
            for m in members(coll) {
                if let Some(mgr) = get(m).await {
                    snap.managers.push(mgr);
                }
            }
        }
    }
    if let Some(p) = root.get("UpdateService").and_then(odata_id) {
        if let Some(fi) = get(p)
            .await
            .and_then(|us| us.get("FirmwareInventory").and_then(odata_id))
        {
            if let Some(coll) = get(fi).await {
                for m in members(coll) {
                    if let Some(item) = get(m).await {
                        snap.firmware.push(item);
                    }
                }
            }
        }
    }
    // A service that exposes nothing we can read (e.g. bad credentials) is
    // not an inventory.
    if snap.systems.is_empty() && snap.managers.is_empty() && snap.firmware.is_empty() {
        return None;
    }
    Some(snap)
}

/// Strip scheme, credentials, port and path: the BMC's host for asset ids.
fn host_of(base: &str) -> String {
    let s = base.split("://").nth(1).unwrap_or(base);
    let s = s.split('/').next().unwrap_or(s);
    let s = s.rsplit('@').next().unwrap_or(s);
    if s.starts_with('[') {
        return s
            .split(']')
            .next()
            .unwrap_or(s)
            .trim_start_matches('[')
            .to_string();
    }
    s.split(':').next().unwrap_or(s).to_string()
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn safe_id(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect()
}

/// Turn a snapshot into asset rows (pure; fixture-tested).
pub fn rows_from_snapshot(base: &str, snap: &Snapshot, c: &ConnectorConfig) -> Vec<AssetRow> {
    let base = base.trim_end_matches('/');
    let host = host_of(base);
    let now = chrono::Utc::now();
    let mut out = Vec::new();

    let bmc = snap
        .managers
        .iter()
        .find(|m| m["ManagerType"].as_str() == Some("BMC"))
        .or_else(|| snap.managers.first());

    // Firmware inventory tags shared by every system on this BMC.
    let mut fw_tags = Vec::new();
    let mut bios_date = None;
    let mut bios_from_inventory = None;
    for item in &snap.firmware {
        let name = text(&item["Name"])
            .or_else(|| text(&item["Id"]))
            .unwrap_or_else(|| "component".into());
        let version = text(&item["Version"]).unwrap_or_else(|| "unknown".into());
        fw_tags.push(format!("fw:{name}={version}"));
        if item["Updateable"].as_bool() == Some(false) {
            fw_tags.push(format!("fw_not_updateable:{name}"));
        }
        let label =
            format!("{} {}", name, text(&item["Id"]).unwrap_or_default()).to_ascii_uppercase();
        if label.contains("BIOS") || label.contains("UEFI") {
            bios_date = bios_date.or_else(|| text(&item["ReleaseDate"]));
            bios_from_inventory = bios_from_inventory.or_else(|| text(&item["Version"]));
        }
        let id = text(&item["Id"]).unwrap_or_else(|| name.clone());
        let mut tags = c.tags.clone();
        tags.push("redfish:firmware".into());
        tags.push(format!("component:{name}"));
        tags.push(format!("version:{version}"));
        if let Some(u) = item["Updateable"].as_bool() {
            tags.push(format!("updateable:{u}"));
        }
        if let Some(d) = text(&item["ReleaseDate"]) {
            tags.push(format!("release_date:{d}"));
        }
        if let Some(m) = text(&item["Manufacturer"]) {
            tags.push(format!("manufacturer:{m}"));
        }
        out.push(AssetRow {
            id: format!("redfish-{}-fw-{}", safe_id(&host), safe_id(&id)),
            kind: "firmware".into(),
            address: format!(
                "{base}{}",
                odata_id(item).unwrap_or_else(|| "/redfish/v1".into())
            ),
            environment: c.environment.clone(),
            tags,
            pqc_status: "unknown".into(),
            tls_version: None,
            last_scanned: Some(now),
            source: "redfish".into(),
        });
    }

    for sd in &snap.systems {
        let s = &sd.system;
        let sys_id = text(&s["Id"]).unwrap_or_else(|| "system".into());
        let mut tags = c.tags.clone();
        tags.push("redfish:system".into());
        let mut push = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                tags.push(format!("{k}:{v}"));
            }
        };
        push("manufacturer", text(&s["Manufacturer"]));
        push("model", text(&s["Model"]));
        push(
            "bios_version",
            text(&s["BiosVersion"]).or_else(|| bios_from_inventory.clone()),
        );
        push("bios_date", bios_date.clone());
        push("cpu", text(&s["ProcessorSummary"]["Model"]));
        push(
            "memory_gib",
            text(&s["MemorySummary"]["TotalSystemMemoryGiB"]),
        );
        // Instruction set of the first CPU, and every FPGA.
        if let Some(cpu) = sd
            .processors
            .iter()
            .find(|p| p["ProcessorType"].as_str() == Some("CPU"))
        {
            match text(&cpu["InstructionSet"]).filter(|v| v != "OEM") {
                Some(isa) => push("cpu_isa", Some(isa)),
                None => push(
                    "cpu_arch",
                    text(&cpu["ProcessorArchitecture"]).filter(|v| v != "OEM"),
                ),
            }
        }
        for p in sd
            .processors
            .iter()
            .filter(|p| p["ProcessorType"].as_str() == Some("FPGA"))
        {
            push(
                "fpga",
                text(&p["Model"])
                    .or_else(|| text(&p["FPGA"]["Model"]))
                    .or_else(|| text(&p["Name"]))
                    .or_else(|| text(&p["Id"])),
            );
            push("fpga_fw", text(&p["FPGA"]["FirmwareVersion"]));
            let host_prog = p["FPGA"]["ReconfigurationSlots"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|r| r["ProgrammableFromHost"].as_bool() == Some(true));
            if host_prog {
                push("fpga_host_programmable", Some("true".into()));
            }
        }
        for tm in s["TrustedModules"].as_array().into_iter().flatten() {
            push("tpm", text(&tm["InterfaceType"]));
            push("tpm_firmware", text(&tm["FirmwareVersion"]));
            push("tpm_state", text(&tm["Status"]["State"]));
        }
        if let Some(sb) = &sd.secure_boot {
            let on = match sb["SecureBootCurrentBoot"].as_str() {
                Some(cur) => Some(cur.eq_ignore_ascii_case("enabled")),
                None => sb["SecureBootEnable"].as_bool(),
            };
            push(
                "secure_boot",
                on.map(|b| if b { "on" } else { "off" }.to_string()),
            );
        }
        if let Some(m) = bmc {
            push("bmc_firmware", text(&m["FirmwareVersion"]));
            push("bmc_model", text(&m["Model"]));
        }
        tags.extend(fw_tags.iter().cloned());
        out.push(AssetRow {
            id: format!("redfish-{}-{}", safe_id(&host), safe_id(&sys_id)),
            kind: "server_hardware".into(),
            address: format!(
                "{base}{}",
                odata_id(s).unwrap_or_else(|| format!("/redfish/v1/Systems/{sys_id}"))
            ),
            environment: c.environment.clone(),
            tags,
            pqc_status: "unknown".into(),
            tls_version: None,
            last_scanned: Some(now),
            source: "redfish".into(),
        });
    }
    out
}

fn tag_value<'a>(c: &'a ConnectorConfig, key: &str) -> Option<&'a str> {
    c.tags.iter().find_map(|t| t.strip_prefix(key))
}

/// Build the HTTP client for BMCs: a pinned CA bundle (`ca_cert:`), no
/// verification (`insecure`, labs only), or the shared client.
fn bmc_client(c: &ConnectorConfig, shared: &reqwest::Client) -> reqwest::Client {
    let builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(20));
    if c.tags.iter().any(|t| t == "insecure") {
        tracing::warn!(connector = %c.name, "redfish: TLS verification DISABLED (insecure tag)");
        return builder
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap_or_else(|_| shared.clone());
    }
    if let Some(path) = tag_value(c, "ca_cert:") {
        match std::fs::read(path)
            .ok()
            .and_then(|pem| reqwest::Certificate::from_pem_bundle(&pem).ok())
        {
            Some(certs) => {
                let mut b = builder;
                for cert in certs {
                    b = b.add_root_certificate(cert);
                }
                if let Ok(client) = b.build() {
                    return client;
                }
            }
            None => tracing::warn!(connector = %c.name, path, "redfish: ca_cert unreadable"),
        }
    }
    shared.clone()
}

/// Discover hardware/firmware inventory from every BMC in `c.endpoints`.
pub async fn discover(client: &reqwest::Client, c: &ConnectorConfig) -> Vec<AssetRow> {
    let user_var = tag_value(c, "user_env:").unwrap_or("REDFISH_USERNAME");
    let pass_var = tag_value(c, "password_env:").unwrap_or("REDFISH_PASSWORD");
    let (Ok(user), Ok(pass)) = (std::env::var(user_var), std::env::var(pass_var)) else {
        tracing::warn!(connector = %c.name, user_var, pass_var, "redfish: credentials not set; skipping");
        return Vec::new();
    };
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    );
    let http = bmc_client(c, client);
    let mut out = Vec::new();
    for ep in &c.endpoints {
        let base = ep
            .trim_end_matches('/')
            .trim_end_matches("/redfish/v1")
            .to_string();
        let get = |path: String| {
            let http = http.clone();
            let auth = auth.clone();
            let url = format!("{base}{path}");
            async move {
                let r = http
                    .get(&url)
                    .header("Authorization", auth)
                    .header("Accept", "application/json")
                    .send()
                    .await
                    .ok()?;
                if !r.status().is_success() {
                    tracing::debug!(url, status = %r.status(), "redfish: GET failed");
                    return None;
                }
                r.json::<Value>().await.ok()
            }
        };
        match collect(get).await {
            Some(snap) => out.extend(rows_from_snapshot(&base, &snap, c)),
            None => tracing::warn!(connector = %c.name, bmc = %base, "redfish: no inventory read"),
        }
    }
    tracing::info!(connector = %c.name, discovered = out.len(), "Redfish connector");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn fixture() -> HashMap<String, Value> {
        let text = include_str!("../testdata/redfish/rackmount-tpm12.json");
        serde_json::from_str(text).unwrap()
    }

    fn conn(tags: &[&str]) -> ConnectorConfig {
        ConnectorConfig {
            name: "bmcs".into(),
            connector_type: "redfish".into(),
            environment: "prod".into(),
            endpoints: vec![],
            tags: tags.iter().map(|s| s.to_string()).collect(),
        }
    }

    async fn snapshot() -> Snapshot {
        let map = Arc::new(fixture());
        collect(|p| {
            let map = map.clone();
            async move { map.get(&p).cloned() }
        })
        .await
        .expect("snapshot")
    }

    #[test]
    fn hosts_are_extracted() {
        assert_eq!(host_of("https://10.0.0.21"), "10.0.0.21");
        assert_eq!(
            host_of("https://bmc-7.example:8443/redfish/v1"),
            "bmc-7.example"
        );
        assert_eq!(host_of("https://[fd00::5]:443"), "fd00::5");
    }

    #[tokio::test]
    async fn walks_the_fixture_service() {
        let snap = snapshot().await;
        assert_eq!(snap.systems.len(), 1);
        assert!(snap.systems[0].secure_boot.is_some());
        assert_eq!(snap.managers.len(), 1);
        assert_eq!(snap.firmware.len(), 4);
    }

    #[tokio::test]
    async fn fixture_rows_and_tags() {
        let snap = snapshot().await;
        let rows = rows_from_snapshot("https://10.0.0.21/", &snap, &conn(&["site:dc1"]));
        let sys = rows.iter().find(|r| r.kind == "server_hardware").unwrap();
        assert_eq!(sys.id, "redfish-10-0-0-21-437XR1138R2");
        assert_eq!(
            sys.address,
            "https://10.0.0.21/redfish/v1/Systems/437XR1138R2"
        );
        for t in [
            "site:dc1",
            "redfish:system",
            "manufacturer:Contoso",
            "model:3500RX",
            "bios_version:P79 v1.33 (02/28/2015)",
            "bios_date:2015-02-28T00:00:00Z",
            "tpm:TPM1_2",
            "tpm_firmware:4.13",
            "secure_boot:on",
            "bmc_firmware:1.00",
            "fw:BMC Firmware=1.00",
            "fw_not_updateable:CPLD",
        ] {
            assert!(
                sys.tags.iter().any(|x| x == t),
                "missing tag {t}: {:?}",
                sys.tags
            );
        }
        assert_eq!(rows.iter().filter(|r| r.kind == "firmware").count(), 4);
        assert!(rows.iter().all(|r| r.source == "redfish"));
    }

    #[tokio::test]
    async fn fpga_and_instruction_set_from_processors() {
        let map: HashMap<String, Value> =
            serde_json::from_str(include_str!("../testdata/redfish/fpga-accelerator.json"))
                .unwrap();
        let map = Arc::new(map);
        let snap = collect(|p| {
            let map = map.clone();
            async move { map.get(&p).cloned() }
        })
        .await
        .expect("snapshot");
        assert_eq!(snap.systems[0].processors.len(), 2);
        let rows = rows_from_snapshot("https://10.0.0.30", &snap, &conn(&[]));
        let sys = rows.iter().find(|r| r.kind == "server_hardware").unwrap();
        for t in [
            "cpu_isa:RV64",
            "fpga:Example Accelerator Card",
            "fpga_fw:3.1.0",
            "fpga_host_programmable:true",
        ] {
            assert!(
                sys.tags.iter().any(|x| x == t),
                "missing {t}: {:?}",
                sys.tags
            );
        }
        let dev = qw_hardware::facts::from_redfish_tags(&sys.id, &sys.id, &sys.address, &sys.tags);
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 2).unwrap();
        let a = qw_hardware::Engine::builtin().assess(&dev, None, today);
        let rules: Vec<_> = a.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(
            rules.contains(&"fpga-bitstream-auth-undeclared"),
            "{rules:?}"
        );
        assert!(rules.contains(&"fpga-host-programmable"), "{rules:?}");
        assert_eq!(dev.facts["cpu.arch"], serde_json::json!("riscv64"));
    }

    #[tokio::test]
    async fn fixture_feeds_the_hardware_engine() {
        let snap = snapshot().await;
        let rows = rows_from_snapshot("https://10.0.0.21", &snap, &conn(&[]));
        let sys = rows.iter().find(|r| r.kind == "server_hardware").unwrap();
        let dev = qw_hardware::facts::from_redfish_tags(&sys.id, &sys.id, &sys.address, &sys.tags);
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 2).unwrap();
        let a = qw_hardware::Engine::builtin().assess(&dev, None, today);
        assert_eq!(a.verdict, qw_hardware::Verdict::Replace);
        let rules: Vec<_> = a.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"tpm-1.2-fixed-algorithms"), "{rules:?}");
        assert!(rules.contains(&"bmc-firmware-classical"), "{rules:?}");
        assert!(
            rules.contains(&"firmware-component-not-updatable"),
            "{rules:?}"
        );
        assert!(rules.contains(&"firmware-stale"), "{rules:?}");
    }

    /// End to end over HTTP with Basic auth against a mock BMC.
    #[tokio::test]
    async fn discovers_over_http_with_basic_auth() {
        use axum::{
            extract::State, http::HeaderMap, http::StatusCode, http::Uri, response::IntoResponse,
        };
        let map = Arc::new(fixture());
        async fn serve(
            State(map): State<Arc<HashMap<String, Value>>>,
            headers: HeaderMap,
            uri: Uri,
        ) -> axum::response::Response {
            // "rfuser:rfpass"
            let ok = headers.get("authorization").and_then(|v| v.to_str().ok())
                == Some("Basic cmZ1c2VyOnJmcGFzcw==");
            if !ok {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            match map.get(uri.path()) {
                Some(v) => axum::Json(v.clone()).into_response(),
                None => StatusCode::NOT_FOUND.into_response(),
            }
        }
        let app = axum::Router::new().fallback(serve).with_state(map);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        std::env::set_var("QW_TEST_RF_USER", "rfuser");
        std::env::set_var("QW_TEST_RF_PASS", "rfpass");
        std::env::set_var("QW_TEST_RF_BADPASS", "wrong");
        let mut c = conn(&["user_env:QW_TEST_RF_USER", "password_env:QW_TEST_RF_PASS"]);
        c.endpoints = vec![format!("http://{addr}/redfish/v1/")];
        let rows = discover(&reqwest::Client::new(), &c).await;
        assert_eq!(
            rows.iter().filter(|r| r.kind == "server_hardware").count(),
            1
        );
        assert_eq!(rows.len(), 5);

        let mut bad = conn(&[
            "user_env:QW_TEST_RF_USER",
            "password_env:QW_TEST_RF_BADPASS",
        ]);
        bad.endpoints = c.endpoints.clone();
        assert!(discover(&reqwest::Client::new(), &bad).await.is_empty());

        let mut missing = conn(&["user_env:QW_TEST_RF_NOPE"]);
        missing.endpoints = c.endpoints.clone();
        assert!(discover(&reqwest::Client::new(), &missing).await.is_empty());
    }
}
