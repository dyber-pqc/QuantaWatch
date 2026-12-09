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
//!   is fetched from AMD KDS; the KDS CRL is always fetched and required.
//!   TDX fetches the Intel PCS collateral for the quote's FMSPC and evaluates
//!   the TCB status (`QW_LIVE_TDX_ACCEPT` = comma list of accepted statuses,
//!   default `UpToDate`).

use qw_gateway::attest_tee::http_get;
use qw_gateway::config::ConnectorConfig;
use qw_tee::{collect, fetch, nitro, sev, tdx};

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
            failures.push(format!("{p}: no assets"));
        }
        // Assets found but none classified means the connector listed
        // identifiers without reading what they are.
        if !rows.is_empty() && rows.iter().all(|r| r.pqc_status == "unknown") {
            failures.push(format!("{p}: no asset was classified (all pqc=unknown)"));
        }
        // Asset kinds the test estate is known to hold (for example
        // `load_balancer_listener,cdn_distribution`): each must be found and
        // classified.
        for kind in list(&format!("QW_LIVE_{up}_EXPECT")) {
            let of_kind: Vec<_> = rows.iter().filter(|r| r.kind == kind).collect();
            if of_kind.is_empty() {
                failures.push(format!("{p}: expected {kind} assets, found none"));
            } else if of_kind.iter().all(|r| r.pqc_status == "unknown") {
                failures.push(format!("{p}: {kind} assets found but none classified"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "live discovery failed: {failures:?} (credentials, permissions or an empty \
         account; set QW_LIVE_ALLOW_EMPTY=1 for an empty account)"
    );
}

/// The VCEK from `QW_LIVE_SEV_VCEK`, else fetched from AMD KDS (the same
/// `qw_tee::fetch` code the gateway and `qw verify-attestation --fetch-vcek`
/// use), and the product's KDS CRL.
async fn sev_endorsements(report: &sev::SnpReport) -> (Vec<u8>, Vec<u8>) {
    let client = reqwest::Client::new();
    let get = |url: String| {
        let c = client.clone();
        async move { http_get(&c, url).await }
    };
    let (product, vcek) = match std::env::var("QW_LIVE_SEV_VCEK") {
        Ok(path) => {
            let b = std::fs::read(&path).expect("QW_LIVE_SEV_VCEK readable");
            let vcek = sev::certs_from_pem_or_der(&b)
                .expect("VCEK parses")
                .remove(0);
            let p = sev::product_from_ek_cert(&vcek)
                .or_else(|| sev::product_from_report(report))
                .expect("product of the VCEK");
            (p, vcek)
        }
        Err(_) => {
            let (p, vcek) = fetch::fetch_vcek(&get, report, None, None)
                .await
                .expect("VCEK from AMD KDS (or set QW_LIVE_SEV_VCEK)");
            println!("VCEK from {}", sev::kds_vcek_url(p.as_str(), report));
            (p, vcek)
        }
    };
    let crl = fetch::fetch_kds_crl(&get, product, None, now())
        .await
        .expect("AMD KDS CRL");
    println!("CRL from {}", sev::kds_crl_url(product));
    (vcek, crl)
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
                .find_map(|vmpl| collect::sev_snp_report(&rd, vmpl).ok().map(|r| (vmpl, r)))
                .expect("SEV-SNP report at some VMPL");
            let parsed = sev::parse_report(&report).expect("report parses");
            let (vcek, crl) = sev_endorsements(&parsed).await;
            let v = sev::verify_report_with(
                &report,
                &vcek,
                &digest,
                &sev::SevTrust::amd(),
                &[crl],
                &sev::RevocationPolicy {
                    require_crl: true,
                    ..Default::default()
                },
                now(),
            )
            .expect("report verifies against the pinned AMD roots and the KDS CRL");
            println!(
                "SEV-SNP: VMPL {vmpl}, product root {}, measurement {}, reported TCB {}",
                v.product_root, v.measurement, v.reported_tcb
            );
            println!("revocation: {:?}", v.revocation);
            println!("warnings: {:?}", v.warnings);
            println!("not evaluated: {:?}", v.not_evaluated);
        }
        "tdx" => {
            let quote = collect::tdx_quote(&rd).expect("TDX quote via configfs-tsm");
            // Intel PCS collateral for this platform's FMSPC; set
            // QW_LIVE_TDX_ACCEPT (comma list) to accept statuses other than
            // UpToDate.
            let client = reqwest::Client::new();
            let get = |url: String| {
                let c = client.clone();
                async move { http_get(&c, url).await }
            };
            let pck = tdx::pck_info(&quote).expect("PCK FMSPC");
            let collateral = fetch::fetch_tdx_collateral(&get, &pck, None, now())
                .await
                .expect("Intel PCS collateral");
            let mut policy = tdx::TcbPolicy::default();
            if let Ok(list) = std::env::var("QW_LIVE_TDX_ACCEPT") {
                policy.accepted = tdx::TcbStatus::parse_list(&list).expect("TCB statuses");
            }
            let v = tdx::verify_quote_with(
                &quote,
                &digest,
                &tdx::TdxTrust::intel(),
                Some(&collateral),
                &policy,
                now(),
            )
            .expect("quote verifies against the pinned Intel root and PCS collateral");
            println!(
                "TDX: MRTD {} FMSPC {:?} TCB status {}",
                v.mr_td, v.fmspc, v.tcb_status
            );
            println!("TCB evaluation: {:?}", v.tcb);
            println!("warnings: {:?}", v.warnings);
            println!("not evaluated: {:?}", v.not_evaluated);
        }
        other => panic!("QW_LIVE_TEE must be nitro, sev-snp or tdx, not {other:?}"),
    }
}
