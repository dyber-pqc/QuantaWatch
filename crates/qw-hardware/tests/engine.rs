//! End-to-end: agent reports / manual devices -> verdicts, lifecycle,
//! recommendations, procurement output.

use chrono::NaiveDate;
use qw_hardware::facts::{from_agent_inventory, Device};
use qw_hardware::{Catalog, DeviceOverride, Engine, RuleSet, Verdict};
use serde_json::{json, Value};

fn today() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 12, 2).unwrap()
}

fn report(name: &str) -> Value {
    let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn rules_hit(a: &qw_hardware::Assessment) -> Vec<&str> {
    a.findings.iter().map(|f| f.rule.as_str()).collect()
}

#[test]
fn windows10_with_tpm12_must_be_replaced() {
    let engine = Engine::builtin();
    let dev = from_agent_inventory("e1", "FIN-WS-0142", &report("agent-win10-tpm12.json"));
    assert_eq!(dev.class, "workstation");
    let ov = DeviceOverride {
        in_service_date: NaiveDate::from_ymd_opt(2019, 1, 15),
        ..Default::default()
    };
    let a = engine.assess(&dev, Some(&ov), today());
    let hits = rules_hit(&a);
    assert_eq!(a.verdict, Verdict::Replace, "{hits:?}");
    for r in [
        "tpm-1.2-fixed-algorithms",
        "windows10-no-tpm2",
        "secure-boot-ca-2023-missing",
        "secure-boot-classical-chain",
        "cpu-no-avx2",
        "firmware-stale",
        "smartcard-readers-present",
    ] {
        assert!(hits.contains(&r), "missing {r} in {hits:?}");
    }
    // AES unknown on PowerShell 5.1 -> the no-AES rule must NOT fire.
    assert!(!hits.contains(&"cpu-no-aes"));
    // Every finding carries a reason and at least one https citation.
    for f in &a.findings {
        assert!(!f.reason.is_empty());
        assert!(f.sources.iter().all(|s| s.url.starts_with("https://")));
        assert!(!f.sources.is_empty());
    }
    // The reason template was rendered.
    let stale = a
        .findings
        .iter()
        .find(|f| f.rule == "firmware-stale")
        .unwrap();
    assert!(stale.reason.contains("2018-09-14"), "{}", stale.reason);
    // Refresh 2023-01-15 (4y workstation) is long past: replace now (P0).
    assert_eq!(
        a.lifecycle.refresh_date,
        NaiveDate::from_ymd_opt(2023, 1, 15)
    );
    assert_eq!(
        a.lifecycle.replace_before,
        NaiveDate::from_ymd_opt(2023, 1, 15)
    );
    assert_eq!(a.lifecycle.priority, "P0");
    let caps: Vec<_> = a
        .recommendations
        .iter()
        .map(|r| r.capability.as_str())
        .collect();
    assert!(caps.contains(&"platform-root-of-trust-pqc"), "{caps:?}");
    assert!(caps.contains(&"os-pqc-support"), "{caps:?}");
    assert_eq!(a.recommendations[0].kind, "replace");
}

#[test]
fn server2022_is_software_upgradable_with_open_tpm_question() {
    let engine = Engine::builtin();
    let dev = from_agent_inventory("e2", "APP-SRV-07", &report("agent-server2022.json"));
    assert_eq!(dev.class, "server");
    let a = engine.assess(&dev, None, today());
    let hits = rules_hit(&a);
    assert_eq!(a.verdict, Verdict::SoftwareUpgradable, "{hits:?}");
    assert!(hits.contains(&"windows-server-pre-2025"));
    assert!(hits.contains(&"tpm-2.0-pre-pqc-revision"));
    assert!(hits.contains(&"secure-boot-classical-chain"));
    assert!(!hits.contains(&"cpu-no-avx2"));
    assert!(!hits.contains(&"firmware-stale"));
    let tpm = a
        .findings
        .iter()
        .find(|f| f.rule == "tpm-2.0-pre-pqc-revision")
        .unwrap();
    assert!(tpm.reason.contains("1.59"));
    assert_eq!(a.counts.unknown, 2);
    // OS category: support-and-prefer by 2027-12-31 -> 12 months away -> P0.
    assert_eq!(a.lifecycle.cnsa_category, "operating_systems");
    assert_eq!(a.lifecycle.action_by, NaiveDate::from_ymd_opt(2027, 12, 31));
}

#[test]
fn virtual_machines_skip_hardware_rules() {
    let engine = Engine::builtin();
    let dev = from_agent_inventory("e3", "web-01", &report("agent-linux-vm.json"));
    assert_eq!(dev.class, "virtual_machine");
    let a = engine.assess(&dev, None, today());
    let hits = rules_hit(&a);
    assert_eq!(a.verdict, Verdict::SoftwareUpgradable, "{hits:?}");
    assert!(hits.contains(&"linux-openssl-no-pqc"));
    assert!(hits.contains(&"virtual-machine"));
    for hw in ["tpm-absent", "firmware-stale", "secure-boot-disabled"] {
        assert!(!hits.contains(&hw), "{hw} must not apply to a VM");
    }
}

fn hsm(updatable: bool, algs: Value) -> Device {
    Device {
        id: "hsm-1".into(),
        name: "PKI root HSM".into(),
        class: "hsm".into(),
        source: "manual".into(),
        address: None,
        facts: [
            ("crypto.hw_algorithms".to_string(), algs),
            ("crypto.firmware_updatable".to_string(), json!(updatable)),
        ]
        .into_iter()
        .collect(),
    }
}

#[test]
fn fixed_function_hsm_without_mlkem_is_replace_and_catalog_is_optional() {
    let catalog = Catalog::from_text(
        "entries:\n  - capability: hsm-pqc\n    name: Example qualified HSM\n    notes: operator-qualified\n",
    )
    .unwrap();
    let engine = Engine::with_rules(RuleSet::builtin(), Some(catalog), &Default::default());
    let a = engine.assess(
        &hsm(false, json!(["RSA-4096", "ECDSA-P384", "AES-256"])),
        None,
        today(),
    );
    assert_eq!(a.verdict, Verdict::Replace);
    assert_eq!(a.recommendations[0].capability, "hsm-pqc");
    assert!(a.recommendations[0]
        .requirement
        .contains("FIPS 140-3 Level 3"));
    assert_eq!(a.recommendations[0].catalog_matches.len(), 1);
    // HSM default category: niche equipment, exclusive by 2033.
    assert_eq!(
        a.lifecycle.cnsa_exclusive_by,
        NaiveDate::from_ymd_opt(2033, 12, 31)
    );

    // No catalog -> no product names at all.
    let plain = Engine::builtin().assess(&hsm(false, json!(["RSA-4096"])), None, today());
    assert!(plain
        .recommendations
        .iter()
        .all(|r| r.catalog_matches.is_empty()));

    // Updatable firmware -> unknown (ask the vendor), not replace.
    let upd = Engine::builtin().assess(&hsm(true, json!(["RSA-4096"])), None, today());
    assert_eq!(upd.verdict, Verdict::Unknown);
    // PQC present -> no action.
    let ok = Engine::builtin().assess(
        &hsm(true, json!(["ML-KEM-1024", "ML-DSA-87", "AES-256"])),
        None,
        today(),
    );
    assert_eq!(ok.verdict, Verdict::NoAction);
}

#[test]
fn operator_declared_end_of_support_forces_replace() {
    let engine = Engine::builtin();
    let dev = from_agent_inventory("e2", "APP-SRV-07", &report("agent-server2022.json"));
    let ov = DeviceOverride {
        vendor_support_end: NaiveDate::from_ymd_opt(2026, 6, 30),
        ..Default::default()
    };
    let a = engine.assess(&dev, Some(&ov), today());
    assert_eq!(a.verdict, Verdict::Replace);
    assert!(rules_hit(&a).contains(&"vendor-support-ended"));
    assert!(a.has_override);
}

/// Capability requirements and procurement language must never name vendors,
/// products or the publisher's own hardware.
#[test]
fn recommendations_and_procurement_are_vendor_neutral() {
    let deny = [
        "dyber",
        "intel",
        "amd",
        "nvidia",
        "qualcomm",
        "apple",
        "microsoft",
        "windows",
        "dell",
        "lenovo",
        "hewlett",
        "hpe",
        "supermicro",
        "cisco",
        "juniper",
        "fortinet",
        "palo alto",
        "thales",
        "entrust",
        "utimaco",
        "infineon",
        "nuvoton",
        "stmicro",
        "ibm",
        "google",
        "amazon",
        "aws",
        "azure",
        "yubico",
        "broadcom",
        "marvell",
        "samsung",
    ];
    let rules = RuleSet::builtin();
    let mut texts: Vec<String> = Vec::new();
    for c in &rules.capabilities {
        texts.push(format!(
            "{} {} {}",
            c.title,
            c.requirement,
            c.standards.join(" ")
        ));
    }
    for c in rules
        .procurement
        .common
        .iter()
        .chain(rules.procurement.classes.values().flatten())
    {
        texts.push(format!("{} {}", c.text, c.rationale));
    }
    let engine = Engine::builtin();
    for class in rules.device_classes.iter().map(|c| c.id.clone()) {
        texts.push(
            engine
                .requirements(&class, today())
                .unwrap()
                .to_markdown()
                // Citations (titles/URLs of vendor docs) are allowed; strip them.
                .lines()
                .filter(|l| !l.contains("](http"))
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    for t in &texts {
        let low = format!(" {} ", t.to_lowercase());
        for d in deny {
            let hit = low.match_indices(d).any(|(i, _)| {
                !low.as_bytes()[i - 1].is_ascii_alphanumeric()
                    && !low.as_bytes()[i + d.len()].is_ascii_alphanumeric()
            });
            assert!(!hit, "vendor/product name '{d}' in: {t}");
        }
    }
    assert!(!qw_hardware::rules::BUILTIN_RULES
        .to_lowercase()
        .contains("dyber"));
}

#[test]
fn procurement_export() {
    let engine = Engine::builtin();
    let doc = engine.requirements("vpn_gateway", today()).unwrap();
    let md = doc.to_markdown();
    assert!(md.starts_with("# Procurement requirements: VPN gateway"));
    for needle in [
        "RFC 9370",
        "ML-KEM-1024",
        "ML-DSA-87",
        "FIPS 140-3",
        "PERF-1",
        "2030-12-31",
    ] {
        assert!(md.contains(needle), "missing {needle}");
    }
    let json = serde_json::to_value(&doc).unwrap();
    assert_eq!(json["deviceClass"], "vpn_gateway");
    assert!(json["classSpecific"].as_array().unwrap().len() >= 3);
    assert!(engine.requirements("toaster", today()).is_err());
}
