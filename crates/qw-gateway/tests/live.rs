//! Live checks against real cloud accounts, a real Kubernetes cluster and real
//! TEE hardware. They are `#[ignore]`d and also skip unless their environment
//! is set, so `cargo test` never touches the network or a device. The
//! `Live integrations` workflow (`.github/workflows/live.yml`) runs them:
//!
//!   cargo test -p qw-gateway --test live -- --ignored --nocapture
//!
//! * `QW_LIVE_CLOUD` = comma list of `aws`, `azure`, `gcp`, `kubernetes`, with
//!   each connector's usual credentials in the environment and
//!   `QW_LIVE_<PROVIDER>_ENDPOINTS` / `QW_LIVE_<PROVIDER>_TAGS` (comma lists)
//!   for its connector config. Each provider must return at least one asset
//!   unless `QW_LIVE_ALLOW_EMPTY=1`.
//! * `QW_LIVE_TEE` = `nitro`, `sev-snp` or `tdx`: collect fresh evidence from
//!   the device and verify it offline against the pinned vendor roots.
//!   SEV-SNP needs the chip's VCEK: `QW_LIVE_SEV_VCEK` (PEM/DER file), else it
//!   is fetched from AMD KDS.

use qw_gateway::config::ConnectorConfig;
use qw_tee::{collect, nitro, sev, tdx};

fn list(var: &str) -> Vec<String> {
    std::env::var(var)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn fresh_report_data() -> ([u8; 32], [u8; 64]) {
    let seed = format!("quantawatch live check {}", now());
    let digest = qw_tpm::sha256(seed.as_bytes());
    let mut rd = [0u8; 64];
    rd[..32].copy_from_slice(&digest);
    (digest, rd)
}

#[tokio::test]
#[ignore = "live: needs cloud credentials (QW_LIVE_CLOUD)"]
async fn live_cloud_connectors() {
    let providers = list("QW_LIVE_CLOUD");
    if providers.is_empty() {
        eprintln!("QW_LIVE_CLOUD not set: skipped");
        return;
    }
    let allow_empty = std::env::var("QW_LIVE_ALLOW_EMPTY").is_ok_and(|v| v == "1");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .unwrap();
    let mut failures = Vec::new();
    for p in providers {
        let up = p.to_ascii_uppercase();
        let c = ConnectorConfig {
            name: format!("live-{p}"),
            connector_type: p.clone(),
            environment: "live".into(),
            endpoints: list(&format!("QW_LIVE_{up}_ENDPOINTS")),
            tags: list(&format!("QW_LIVE_{up}_TAGS")),
        };
        let rows = qw_gateway::cloud::discover(&client, &c).await;
        println!("{p}: {} asset(s)", rows.len());
        for r in rows.iter().take(50) {
            println!(
                "  [{}] {} {} pqc={} tags={}",
                r.source,
                r.kind,
                r.address,
                r.pqc_status,
                r.tags.join(",")
            );
        }
        if rows.is_empty() && !allow_empty {
            failures.push(p);
        }
    }
    assert!(
        failures.is_empty(),
        "no assets discovered from: {failures:?} (credentials, permissions or an empty \
         account; set QW_LIVE_ALLOW_EMPTY=1 for an empty account)"
    );
}

async fn fetch_vcek(report: &sev::SnpReport) -> Vec<u8> {
    if let Ok(path) = std::env::var("QW_LIVE_SEV_VCEK") {
        let b = std::fs::read(&path).expect("QW_LIVE_SEV_VCEK readable");
        return sev::certs_from_pem_or_der(&b).expect("VCEK parses").remove(0);
    }
    let client = reqwest::Client::new();
    for product in ["Milan", "Genoa", "Turin"] {
        let url = sev::kds_vcek_url(product, report);
        if let Ok(r) = client.get(&url).send().await {
            if r.status().is_success() {
                println!("VCEK from {url}");
                return r.bytes().await.unwrap().to_vec();
            }
        }
    }
    panic!("could not fetch this chip's VCEK from AMD KDS; set QW_LIVE_SEV_VCEK");
}

#[tokio::test]
#[ignore = "live: needs TEE hardware (QW_LIVE_TEE)"]
async fn live_tee_evidence() {
    let platform = std::env::var("QW_LIVE_TEE").unwrap_or_default();
    let (digest, rd) = fresh_report_data();
    match platform.as_str() {
        "" => eprintln!("QW_LIVE_TEE not set: skipped"),
        "nitro" => {
            let doc = collect::nitro_attestation_document(&digest, &digest)
                .expect("NSM attestation document");
            let v = nitro::verify_document(&doc, &digest, &nitro::NitroTrust::aws(), None)
                .expect("document verifies against the pinned AWS Nitro root");
            println!("Nitro: module {} PCR0 {:?}", v.module_id, v.pcr(0));
            println!("warnings: {:?}", v.warnings);
        }
        "sev-snp" => {
            let (vmpl, report) = (0..=3)
                .find_map(|vmpl| {
                    collect::sev_snp_report(&rd, vmpl)
                        .ok()
                        .map(|r| (vmpl, r))
                })
                .expect("SEV-SNP report at some VMPL");
            let parsed = sev::parse_report(&report).expect("report parses");
            let vcek = fetch_vcek(&parsed).await;
            let v = sev::verify_report(&report, &vcek, &digest, &sev::SevTrust::amd(), now())
                .expect("report verifies against the pinned AMD roots");
            println!(
                "SEV-SNP: VMPL {vmpl}, product root {}, measurement {}",
                v.product_root, v.measurement
            );
            println!("warnings: {:?}", v.warnings);
        }
        "tdx" => {
            let quote = collect::tdx_quote(&rd).expect("TDX quote via configfs-tsm");
            let v = tdx::verify_quote(&quote, &digest, &tdx::TdxTrust::intel(), now())
                .expect("quote verifies against the pinned Intel root");
            println!(
                "TDX: MRTD {} FMSPC {:?} TCB status {:?}",
                v.mr_td, v.fmspc, v.tcb_status
            );
            println!("warnings: {:?}", v.warnings);
        }
        other => panic!("QW_LIVE_TEE must be nitro, sev-snp or tdx, not {other:?}"),
    }
}
