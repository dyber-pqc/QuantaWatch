//! Device facts: a flat `key -> JSON value` map the rules match against.
//!
//! Facts come from three places, normalized to the same keys:
//! * the host agent's report (`hardware` section plus the existing `tpm`,
//!   `secureBoot`, `measuredBoot`, `osCrypto` and `platform` sections),
//! * the Redfish connector's asset tags (BMC firmware inventory), and
//! * operator overrides / manually declared devices (HSMs, VPN gateways and
//!   other appliances an agent cannot run on).
//!
//! Fact keys:
//!
//! | key | type | meaning |
//! |-----|------|---------|
//! | `device.source` | str | host-agent, redfish, manual |
//! | `device.virtual` | bool | virtual machine |
//! | `device.manufacturer`, `device.model` | str | system make / model (observed, informational) |
//! | `os.family` | str | windows, linux, macos |
//! | `os.product_type` | str | workstation, server, domain_controller (Windows) |
//! | `os.build_number` | num | Windows build (e.g. 26100) |
//! | `os.pqc_kem`, `os.pqc_sig` | bool | OS crypto provider offers ML-KEM / ML-DSA |
//! | `cpu.arch`, `cpu.model` | str | x86_64 / arm64 / riscv64 / ppc64le / s390x; model string |
//! | `cpu.isa` | str | RISC-V ISA string (`rv64imafdc_zkn...`) or Redfish InstructionSet |
//! | `cpu.ext.<name>` | bool | aes, pclmulqdq, sha, vaes, vpclmulqdq, avx2, avx512f, sse42, popcnt, arm_aes, arm_pmull, arm_sha1, arm_sha2, arm_sha3, arm_sha512, rv_zkne, rv_zknd, rv_zknh, rv_zksed, rv_zksh, rv_zkr, rv_zvkned, rv_zvknha, rv_zvknhb, rv_zvkg, rv_zvbc, rv_v |
//! | `memory.gib` | num | installed memory |
//! | `firmware.type` | str | UEFI, Legacy |
//! | `firmware.vendor`, `firmware.version` | str | platform firmware |
//! | `firmware.release_date` | date | firmware release date |
//! | `firmware.age_years` | num | derived from `firmware.release_date` |
//! | `tpm.present` | bool | |
//! | `tpm.spec_family` | str | "1.2" or "2.0" |
//! | `tpm.spec_revision` | str | library revision, e.g. "1.38" |
//! | `tpm.manufacturer`, `tpm.firmware_version` | str | |
//! | `tpm.algorithms` | [str] | algorithms read from the TPM (when readable) |
//! | `tpm.pqc` | bool | derived: algorithms include ML-KEM / ML-DSA |
//! | `secure_boot.enabled`, `secure_boot.ca2023` | bool | |
//! | `secure_boot.keys_measured` | bool | the agent sent the PK / KEK / db / dbx variables and the gateway parsed them |
//! | `secure_boot.anchor_algorithms` | [str] | key algorithms of the certificates enrolled in PK, KEK and db (measured) |
//! | `secure_boot.pk.algorithm` | str | platform key algorithm (measured) |
//! | `secure_boot.classical_anchor`, `secure_boot.pqc_anchor` | bool | a classical / post-quantum key is enrolled in PK, KEK or db (measured) |
//! | `secure_boot.test_key` | bool | a "DO NOT TRUST" test key is enrolled (PKfail, CVE-2024-8105; measured) |
//! | `measured_boot.pcr_bank` | str | active PCR bank(s) |
//! | `bmc.present`, `bmc.firmware_version`, `bmc.model` | | management controller |
//! | `fw.components` | [str] | `name=version` firmware inventory |
//! | `fw.not_updateable` | [str] | components the update service cannot update |
//! | `lifecycle.vendor_support_end` | date | operator-declared |
//! | `lifecycle.firmware_updates_available` | bool | operator-declared |
//! | `lifecycle.in_service_date` | date | operator-declared |
//! | `crypto.hw_algorithms` | [str] | algorithms implemented by crypto hardware (operator-declared) |
//! | `crypto.firmware_updatable` | bool | operator-declared |
//! | `crypto.boot_root_key` | str | boot-root key algorithm, e.g. RSA-3072 |
//! | `crypto.boot_root_fused` | bool | the boot root is fused / in ROM |
//! | `crypto.boot_root_revocable` | bool | spare / revocable root-key slots exist (operator-declared) |
//! | `crypto.boot_rom_algorithms` | [str] | signature algorithms the immutable boot ROM can verify (operator-declared) |
//! | `crypto.boot_rom_pqc` | bool | derived: the boot ROM can verify LMS/XMSS/ML-DSA/SLH-DSA |
//! | `crypto.pci_accelerators` | num | PCI encryption controllers (class 0x10) seen by the host agent |
//! | `silicon.side_channel_tested` | bool | side-channel / fault-injection evaluation recorded (operator-declared) |
//! | `fpga.present`, `fpga.count` | bool, num | FPGAs found (Linux FPGA manager / PCI ids, Windows PnP, Redfish) |
//! | `fpga.devices`, `fpga.vendors` | [str] | what was found |
//! | `fpga.firmware_version` | str | FPGA / configuration firmware (Redfish) |
//! | `fpga.host_programmable` | bool | Redfish: a reconfiguration slot is programmable from the host |
//! | `fpga.bitstream_auth` | str | bitstream authentication algorithm, or `none` (operator-declared) |
//! | `fpga.bitstream_auth_updatable` | bool | configuration-security firmware can be updated (operator-declared) |
//! | `fpga.bitstream_auth_pqc` | bool | derived: bitstream authentication is quantum-resistant |
//! | `fpga.bitstream_encryption` | str | e.g. AES-GCM-256 (operator-declared) |
//! | `fpga.reconfigurable` | bool | field-reprogrammable (false = one-time-programmable / locked) |
//! | `fpga.fabric_crypto` | [str] | algorithms the loaded design implements (operator-declared) |
//! | `fpga.fabric_pqc` | bool | derived: the design implements ML-KEM / ML-DSA |
//! | `security_devices.smartcard_readers` | num | |

use std::collections::BTreeMap;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Flat fact map. Keys are dotted paths (see the module docs).
pub type Facts = BTreeMap<String, Value>;

/// A device the engine can assess.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub id: String,
    pub name: String,
    /// Device class id (server, workstation, laptop, virtual_machine, bmc,
    /// network_device, vpn_gateway, hsm, storage, embedded, other).
    #[serde(default = "default_class")]
    pub class: String,
    /// host-agent | redfish | manual
    #[serde(default = "default_source")]
    pub source: String,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub facts: Facts,
}

fn default_class() -> String {
    "other".into()
}
fn default_source() -> String {
    "manual".into()
}

/// Operator-supplied, per-device lifecycle data and fact overrides.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DeviceOverride {
    /// Re-classify the device (e.g. a Linux host that is really a VPN gateway).
    pub device_class: Option<String>,
    pub in_service_date: Option<NaiveDate>,
    pub service_life_years: Option<f64>,
    /// Planned refresh date; wins over in-service date + service life.
    pub refresh_date: Option<NaiveDate>,
    pub vendor_support_end: Option<NaiveDate>,
    pub firmware_updates_available: Option<bool>,
    /// Extra / corrected facts (keys as in the module docs).
    pub facts: Facts,
    pub notes: Option<String>,
}

/// Everything the gateway persists per tenant for the hardware engine.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TenantHardware {
    pub overrides: BTreeMap<String, DeviceOverride>,
    /// Devices declared by hand (appliances no agent runs on).
    pub manual_devices: Vec<Device>,
}

fn put(f: &mut Facts, k: &str, v: Value) {
    if !v.is_null() {
        f.insert(k.to_string(), v);
    }
}

fn put_str(f: &mut Facts, k: &str, v: Option<&str>) {
    if let Some(s) = v.map(str::trim).filter(|s| !s.is_empty()) {
        f.insert(k.to_string(), Value::String(s.to_string()));
    }
}

fn put_bool(f: &mut Facts, k: &str, v: &Value) {
    if let Some(b) = v.as_bool() {
        f.insert(k.to_string(), Value::Bool(b));
    }
}

fn put_num(f: &mut Facts, k: &str, v: Option<f64>) {
    if let Some(n) = v.filter(|n| n.is_finite()) {
        if let Some(num) = serde_json::Number::from_f64(n) {
            f.insert(k.to_string(), Value::Number(num));
        }
    }
}

fn num_of(v: &Value) -> Option<f64> {
    v.as_f64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<f64>().ok()))
}

/// SMBIOS chassis type (DMTF DSP0134 7.4.1) -> device class.
pub fn class_from_chassis(chassis: u64) -> Option<&'static str> {
    match chassis {
        8 | 9 | 10 | 11 | 14 | 30 | 31 | 32 => Some("laptop"),
        3 | 4 | 5 | 6 | 7 | 13 | 15 | 16 | 24 | 34 | 35 | 36 => Some("workstation"),
        17 | 23 | 25 | 28 | 29 => Some("server"),
        22 => Some("storage"),
        _ => None,
    }
}

/// Whether a list of algorithm names includes a post-quantum KEM or signature.
pub fn has_pqc_algorithm(algs: &[String]) -> bool {
    algs.iter().any(|a| {
        let a = a.to_ascii_lowercase().replace(['-', '_'], "");
        a.contains("mlkem") || a.contains("mldsa") || a.contains("kyber") || a.contains("dilithium")
    })
}

/// Whether a list of signature algorithm names includes a quantum-resistant
/// one (LMS, XMSS, ML-DSA, SLH-DSA / SPHINCS+).
pub fn has_pqc_signature(algs: &[String]) -> bool {
    algs.iter().any(|a| {
        let a = a.to_ascii_lowercase().replace(['-', '_', ' '], "");
        a.contains("lms")
            || a.contains("xmss")
            || a.contains("mldsa")
            || a.contains("slhdsa")
            || a.contains("sphincs")
            || a.contains("dilithium")
    })
}

/// Accepts a JSON list or a comma-separated string.
fn list_or_csv(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect(),
        _ => string_list(v),
    }
}

/// PCI vendor ids of FPGA vendors (PCI-SIG assigned). An FPGA vendor's id on
/// an accelerator card means the device is, or carries, an FPGA.
pub const FPGA_PCI_VENDORS: &[(&str, &str)] = &[
    ("10ee", "AMD (Xilinx)"),
    ("1172", "Intel (Altera)"),
    ("1204", "Lattice"),
    ("11aa", "Microchip (Actel)"),
];

/// FPGA vendor for a PCI vendor id (`0x10ee`, `10EE`).
pub fn fpga_vendor(pci_vendor: &str) -> Option<&'static str> {
    let v = pci_vendor
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X")
        .to_ascii_lowercase();
    FPGA_PCI_VENDORS
        .iter()
        .find(|(id, _)| *id == v)
        .map(|(_, n)| *n)
}

/// RISC-V extensions named in an ISA string (`rv64imafdcv_zicsr_zkn_zvkned`)
/// that matter for crypto, as `cpu.ext.rv_*` facts. `zkn` / `zvkn` imply
/// their component extensions.
pub fn riscv_extensions(isa: &str) -> BTreeMap<String, bool> {
    let isa = isa.trim().to_ascii_lowercase();
    let mut parts = isa.split('_');
    let base = parts.next().unwrap_or_default();
    let exts: Vec<&str> = parts.collect();
    let has = |e: &str| exts.contains(&e);
    let single = base
        .strip_prefix("rv64")
        .or_else(|| base.strip_prefix("rv32"))
        .unwrap_or("");
    let zkn = has("zkn") || has("zk");
    let zks = has("zks");
    let zvkn = has("zvkn") || has("zvknc") || has("zvkng");
    let mut out = BTreeMap::new();
    out.insert("rv_zkne".into(), zkn || has("zkne"));
    out.insert("rv_zknd".into(), zkn || has("zknd"));
    out.insert("rv_zknh".into(), zkn || has("zknh"));
    out.insert("rv_zksed".into(), zks || has("zksed"));
    out.insert("rv_zksh".into(), zks || has("zksh"));
    out.insert("rv_zkr".into(), has("zk") || has("zkr"));
    out.insert("rv_zvkned".into(), zvkn || has("zvkned"));
    out.insert("rv_zvknha".into(), has("zvknha"));
    out.insert("rv_zvknhb".into(), zvkn || has("zvknhb"));
    out.insert(
        "rv_zvkg".into(),
        has("zvkg") || has("zvkng") || has("zvksg"),
    );
    out.insert(
        "rv_zvbc".into(),
        has("zvbc") || has("zvknc") || has("zvksc"),
    );
    out.insert("rv_v".into(), single.contains('v') || has("v"));
    out
}

fn string_list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Normalize "2.0, 0, 1.38" / "2.0" / "TPM2_0" to a spec family.
fn spec_family(s: &str) -> Option<&'static str> {
    let s = s.to_ascii_uppercase();
    if s.starts_with("2.0") || s.contains("TPM2") || s == "2" {
        Some("2.0")
    } else if s.starts_with("1.2") || s.contains("TPM1_2") || s == "1" {
        Some("1.2")
    } else {
        None
    }
}

/// Build a device from a host-agent report (the raw JSON the agent posted).
pub fn from_agent_inventory(id: &str, hostname: &str, inv: &Value) -> Device {
    let mut f = Facts::new();
    let platform = &inv["platform"];
    let hw = &inv["hardware"];

    f.insert("device.source".into(), Value::String("host-agent".into()));
    let virt = platform["virtualMachine"].as_bool().unwrap_or(false);
    f.insert("device.virtual".into(), Value::Bool(virt));
    put_str(
        &mut f,
        "device.manufacturer",
        hw["system"]["manufacturer"].as_str(),
    );
    put_str(&mut f, "device.model", hw["system"]["model"].as_str());

    // ---- OS ----
    let os_kind = inv["osKind"].as_str().unwrap_or_default();
    let family = platform["family"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(if os_kind.starts_with("windows") {
            "windows"
        } else {
            os_kind
        });
    put_str(&mut f, "os.family", Some(family));
    put_str(&mut f, "os.name", inv["os"].as_str());
    if family == "windows" {
        put_str(&mut f, "os.product_type", platform["productType"].as_str());
        if let Some(b) = platform["build"]
            .as_str()
            .and_then(|b| b.split('.').next())
            .and_then(|b| b.parse::<f64>().ok())
        {
            put_num(&mut f, "os.build_number", Some(b));
        }
    }
    put_bool(&mut f, "os.pqc_kem", &inv["osCrypto"]["mlKem"]);
    put_bool(&mut f, "os.pqc_sig", &inv["osCrypto"]["mlDsa"]);

    // ---- CPU / memory ----
    let cpu = &hw["cpu"];
    let arch = cpu["arch"]
        .as_str()
        .or(platform["arch"].as_str())
        .map(normalize_arch);
    put_str(&mut f, "cpu.arch", arch.as_deref());
    put_str(&mut f, "cpu.model", cpu["model"].as_str());
    if let Some(ext) = cpu["extensions"].as_object() {
        for (k, v) in ext {
            put_bool(&mut f, &format!("cpu.ext.{k}"), v);
        }
    }
    if let Some(isa) = cpu["isa"].as_str().filter(|s| !s.trim().is_empty()) {
        put_str(&mut f, "cpu.isa", Some(isa));
        if isa.trim().to_ascii_lowercase().starts_with("rv") {
            for (k, v) in riscv_extensions(isa) {
                f.entry(format!("cpu.ext.{k}")).or_insert(Value::Bool(v));
            }
        }
    }
    put_num(&mut f, "memory.gib", num_of(&hw["memory"]["totalGiB"]));

    // ---- firmware ----
    let fw = &hw["firmware"];
    put_str(&mut f, "firmware.type", fw["type"].as_str());
    put_str(&mut f, "firmware.vendor", fw["vendor"].as_str());
    put_str(&mut f, "firmware.version", fw["version"].as_str());
    if let Some(d) = fw["releaseDate"].as_str().and_then(parse_date) {
        f.insert(
            "firmware.release_date".into(),
            Value::String(d.format("%Y-%m-%d").to_string()),
        );
    }

    // ---- TPM: the v2 `tpm` section, refined by `hardware.tpm` ----
    let tpm = &inv["tpm"];
    put_bool(&mut f, "tpm.present", &tpm["present"]);
    put_str(&mut f, "tpm.kind", tpm["kind"].as_str());
    // The POSIX agent sends a default version even with no TPM: only trust
    // it when a TPM is present.
    if tpm["present"].as_bool() == Some(true) {
        if let Some(fam) = tpm["version"].as_str().and_then(spec_family) {
            f.insert("tpm.spec_family".into(), Value::String(fam.into()));
        }
    }
    put_str(&mut f, "tpm.manufacturer", tpm["manufacturer"].as_str());
    let htpm = &hw["tpm"];
    if htpm.is_object() {
        if let Some(fam) = htpm["specFamily"].as_str().and_then(spec_family) {
            f.insert("tpm.spec_family".into(), Value::String(fam.into()));
            f.entry("tpm.present".into()).or_insert(Value::Bool(true));
        }
        put_str(&mut f, "tpm.spec_revision", htpm["specRevision"].as_str());
        put_str(&mut f, "tpm.manufacturer", htpm["manufacturer"].as_str());
        put_str(
            &mut f,
            "tpm.firmware_version",
            htpm["firmwareVersion"].as_str(),
        );
        let algs = string_list(&htpm["algorithms"]);
        if !algs.is_empty() {
            f.insert("tpm.pqc".into(), Value::Bool(has_pqc_algorithm(&algs)));
            f.insert("tpm.algorithms".into(), serde_json::json!(algs));
        }
    }

    // ---- boot chain ----
    put_bool(&mut f, "secure_boot.enabled", &inv["secureBoot"]["enabled"]);
    put_bool(&mut f, "secure_boot.ca2023", &inv["secureBoot"]["ca2023"]);
    // Measured key stores (the gateway replaces the agent's raw variables
    // with this summary on ingest).
    let keys = &inv["secureBoot"]["keys"];
    if keys["variables"].as_array().is_some_and(|v| !v.is_empty()) {
        f.insert("secure_boot.keys_measured".into(), Value::Bool(true));
        let algs = string_list(&keys["anchorAlgorithms"]);
        if !algs.is_empty() {
            f.insert(
                "secure_boot.anchor_algorithms".into(),
                serde_json::json!(algs),
            );
        }
        put_bool(
            &mut f,
            "secure_boot.classical_anchor",
            &keys["classicalAnchor"],
        );
        put_bool(&mut f, "secure_boot.pqc_anchor", &keys["pqcAnchor"]);
        put_bool(&mut f, "secure_boot.test_key", &keys["testPlatformKey"]);
        let pk = keys["variables"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|v| v["name"] == "PK")
            .and_then(|v| v["certificates"].get(0))
            .and_then(|c| c["keyAlgorithm"].as_str());
        put_str(&mut f, "secure_boot.pk.algorithm", pk);
    }
    if inv["measuredBoot"]["present"].as_bool() == Some(true) {
        put_str(
            &mut f,
            "measured_boot.pcr_bank",
            inv["measuredBoot"]["pcrBank"].as_str(),
        );
    }

    // ---- FPGAs and crypto accelerators ----
    let fpga = &hw["fpga"];
    if let Some(devs) = fpga["devices"].as_array() {
        let mut names = Vec::new();
        let mut vendors = Vec::new();
        for d in devs {
            let vendor = d["vendor"].as_str().map(str::to_string).or_else(|| {
                d["vendorId"]
                    .as_str()
                    .and_then(fpga_vendor)
                    .map(str::to_string)
            });
            let label = [
                vendor.clone(),
                d["name"].as_str().map(str::to_string),
                d["deviceId"].as_str().map(|x| format!("device {x}")),
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
            if !label.is_empty() {
                names.push(label);
            }
            if let Some(v) = vendor {
                if !vendors.contains(&v) {
                    vendors.push(v);
                }
            }
        }
        f.insert("fpga.present".into(), Value::Bool(!devs.is_empty()));
        put_num(&mut f, "fpga.count", Some(devs.len() as f64));
        if !names.is_empty() {
            f.insert("fpga.devices".into(), serde_json::json!(names));
        }
        if !vendors.is_empty() {
            f.insert("fpga.vendors".into(), serde_json::json!(vendors));
        }
    }
    put_num(
        &mut f,
        "crypto.pci_accelerators",
        num_of(&hw["cryptoAccelerators"]["pciEncryptionControllers"]),
    );

    // ---- attached security devices ----
    put_num(
        &mut f,
        "security_devices.smartcard_readers",
        num_of(&hw["securityDevices"]["smartcardReaders"]),
    );

    let class = if virt {
        "virtual_machine"
    } else if let Some(c) = hw["system"]["chassisTypes"]
        .as_array()
        .and_then(|a| {
            a.iter()
                .filter_map(Value::as_u64)
                .find_map(class_from_chassis)
        })
        .or_else(|| {
            hw["system"]["chassisType"]
                .as_u64()
                .and_then(class_from_chassis)
        })
    {
        c
    } else {
        match (family, platform["productType"].as_str()) {
            ("windows", Some("server" | "domain_controller")) => "server",
            ("windows", _) | ("macos", _) => "workstation",
            ("linux", _) => "server",
            _ => "other",
        }
    };

    Device {
        id: id.to_string(),
        name: hostname.to_string(),
        class: class.to_string(),
        source: "host-agent".into(),
        address: inv["fqdn"].as_str().map(str::to_string),
        facts: f,
    }
}

fn normalize_arch(a: &str) -> String {
    match a.to_ascii_lowercase().as_str() {
        "amd64" | "x64" | "x86_64" | "x86-64" | "x86" => "x86_64".into(),
        "aarch64" | "arm64" | "arm" | "arm-a64" => "arm64".into(),
        "riscv64" | "riscv" | "rv64" | "risc-v" => "riscv64".into(),
        "riscv32" | "rv32" => "riscv32".into(),
        "ppc64le" | "power" | "powerisa" => "ppc64le".into(),
        other => other.to_string(),
    }
}

/// Accepts `YYYY-MM-DD`, an RFC 3339 timestamp, or `MM/DD/YYYY` (SMBIOS).
pub fn parse_date(s: &str) -> Option<NaiveDate> {
    let s = s.trim();
    if let Some(d) = s
        .get(..10)
        .and_then(|p| NaiveDate::parse_from_str(p, "%Y-%m-%d").ok())
    {
        return Some(d);
    }
    NaiveDate::parse_from_str(s, "%m/%d/%Y").ok()
}

/// Build a device from the tags of a Redfish `server_hardware` asset row (see
/// `qw_gateway::redfish`). Tags are `key:value`; firmware entries are
/// `fw:<name>=<version>` and `fw_not_updateable:<name>`.
pub fn from_redfish_tags(id: &str, name: &str, address: &str, tags: &[String]) -> Device {
    let mut f = Facts::new();
    f.insert("device.source".into(), Value::String("redfish".into()));
    f.insert("device.virtual".into(), Value::Bool(false));
    let mut components = Vec::new();
    let mut not_updateable = Vec::new();
    let mut fpgas = Vec::new();
    for t in tags {
        let Some((k, v)) = t.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k {
            "manufacturer" => put_str(&mut f, "device.manufacturer", Some(v)),
            "model" => put_str(&mut f, "device.model", Some(v)),
            "bios_version" => put_str(&mut f, "firmware.version", Some(v)),
            "bios_date" => {
                if let Some(d) = parse_date(v) {
                    f.insert(
                        "firmware.release_date".into(),
                        Value::String(d.format("%Y-%m-%d").to_string()),
                    );
                }
            }
            "bmc_firmware" => {
                f.insert("bmc.present".into(), Value::Bool(true));
                put_str(&mut f, "bmc.firmware_version", Some(v));
            }
            "bmc_model" => put_str(&mut f, "bmc.model", Some(v)),
            "cpu" => put_str(&mut f, "cpu.model", Some(v)),
            "cpu_arch" => put_str(&mut f, "cpu.arch", Some(&normalize_arch(v))),
            "cpu_isa" => {
                put_str(&mut f, "cpu.isa", Some(v));
                if !f.contains_key("cpu.arch") {
                    put_str(&mut f, "cpu.arch", Some(&normalize_arch(v)));
                }
            }
            "fpga" => fpgas.push(v.to_string()),
            "fpga_fw" => put_str(&mut f, "fpga.firmware_version", Some(v)),
            "fpga_host_programmable" => {
                f.insert(
                    "fpga.host_programmable".into(),
                    Value::Bool(matches!(v, "true" | "yes")),
                );
            }
            "memory_gib" => put_num(&mut f, "memory.gib", v.parse().ok()),
            "tpm" => {
                if let Some(fam) = spec_family(v) {
                    f.insert("tpm.present".into(), Value::Bool(true));
                    f.insert("tpm.spec_family".into(), Value::String(fam.into()));
                }
            }
            "tpm_state" if v.eq_ignore_ascii_case("absent") => {
                f.insert("tpm.present".into(), Value::Bool(false));
            }
            "tpm_firmware" => put_str(&mut f, "tpm.firmware_version", Some(v)),
            "secure_boot" => {
                f.insert(
                    "secure_boot.enabled".into(),
                    Value::Bool(matches!(v, "on" | "enabled" | "true")),
                );
            }
            "fw" => components.push(v.to_string()),
            "fw_not_updateable" => not_updateable.push(v.to_string()),
            _ => {}
        }
    }
    if !components.is_empty() {
        f.insert("fw.components".into(), serde_json::json!(components));
    }
    if !not_updateable.is_empty() {
        f.insert(
            "fw.not_updateable".into(),
            serde_json::json!(not_updateable),
        );
    }
    if !fpgas.is_empty() {
        f.insert("fpga.present".into(), Value::Bool(true));
        put_num(&mut f, "fpga.count", Some(fpgas.len() as f64));
        f.insert("fpga.devices".into(), serde_json::json!(fpgas));
    }
    Device {
        id: id.to_string(),
        name: name.to_string(),
        class: "server".into(),
        source: "redfish".into(),
        address: Some(address.to_string()),
        facts: f,
    }
}

/// Apply an operator override to a device (class, lifecycle facts, extra facts).
pub fn apply_override(device: &mut Device, ov: &DeviceOverride) {
    if let Some(c) = ov.device_class.as_ref().filter(|c| !c.is_empty()) {
        device.class = c.clone();
    }
    for (k, v) in &ov.facts {
        if v.is_null() {
            device.facts.remove(k);
        } else {
            device.facts.insert(k.clone(), v.clone());
        }
    }
    if let Some(d) = ov.vendor_support_end {
        put(
            &mut device.facts,
            "lifecycle.vendor_support_end",
            Value::String(d.format("%Y-%m-%d").to_string()),
        );
    }
    if let Some(d) = ov.in_service_date {
        put(
            &mut device.facts,
            "lifecycle.in_service_date",
            Value::String(d.format("%Y-%m-%d").to_string()),
        );
    }
    if let Some(b) = ov.firmware_updates_available {
        device.facts.insert(
            "lifecycle.firmware_updates_available".into(),
            Value::Bool(b),
        );
    }
    // Keep derived TPM PQC flag consistent with declared algorithms.
    let algs = string_list(
        &device
            .facts
            .get("tpm.algorithms")
            .cloned()
            .unwrap_or_default(),
    );
    if !algs.is_empty() {
        device
            .facts
            .insert("tpm.pqc".into(), Value::Bool(has_pqc_algorithm(&algs)));
    }
}

/// Facts derived from others relative to `today` (e.g. firmware age), and
/// the post-quantum flags derived from declared algorithm lists.
pub fn derive(facts: &mut Facts, today: NaiveDate) {
    let list = |facts: &Facts, k: &str| facts.get(k).map(list_or_csv).unwrap_or_default();
    let rom = list(facts, "crypto.boot_rom_algorithms");
    if !rom.is_empty() {
        facts.insert(
            "crypto.boot_rom_pqc".into(),
            Value::Bool(has_pqc_signature(&rom)),
        );
    }
    let auth = list(facts, "fpga.bitstream_auth");
    if !auth.is_empty() {
        facts.insert(
            "fpga.bitstream_auth_pqc".into(),
            Value::Bool(has_pqc_signature(&auth)),
        );
    }
    let fabric = list(facts, "fpga.fabric_crypto");
    if !fabric.is_empty() {
        facts.insert(
            "fpga.fabric_pqc".into(),
            Value::Bool(has_pqc_algorithm(&fabric)),
        );
    }
    // Declaring FPGA facts on a device means it has one.
    if facts
        .keys()
        .any(|k| k.starts_with("fpga.bitstream") || k.starts_with("fpga.fabric"))
    {
        facts
            .entry("fpga.present".to_string())
            .or_insert(Value::Bool(true));
    }
    if let Some(d) = facts
        .get("firmware.release_date")
        .and_then(Value::as_str)
        .and_then(parse_date)
    {
        let years = (today - d).num_days() as f64 / 365.25;
        let years = (years * 10.0).floor() / 10.0;
        put_num(facts, "firmware.age_years", Some(years.max(0.0)));
    }
}

/// Human display of a fact value (for reason templates).
pub fn display(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => {
            let x = n.as_f64().unwrap_or_default();
            if x.fract() == 0.0 {
                format!("{}", x as i64)
            } else {
                format!("{x}")
            }
        }
        Value::Bool(b) => b.to_string(),
        Value::Array(a) => a.iter().map(display).collect::<Vec<_>>().join(", "),
        Value::Null => "unknown".into(),
        Value::Object(_) => v.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn agent_report_facts() {
        let inv = json!({
            "hostname": "ws1", "os": "Windows 10 Pro", "osKind": "windows",
            "platform": {"family": "windows", "build": "19045.5011", "productType": "workstation", "virtualMachine": false},
            "tpm": {"present": true, "version": "2.0", "manufacturer": "XYZ"},
            "secureBoot": {"enabled": true, "ca2023": false},
            "measuredBoot": {"present": true, "pcrBank": "SHA-256"},
            "osCrypto": {"mlKem": false, "mlDsa": false},
            "hardware": {
                "system": {"manufacturer": "Acme", "model": "M1", "chassisTypes": [10]},
                "cpu": {"arch": "AMD64", "model": "Some CPU", "extensions": {"aes": true, "avx2": null, "sse42": true}},
                "memory": {"totalGiB": 7.8},
                "firmware": {"type": "UEFI", "version": "1.2.3", "releaseDate": "2019-04-02"},
                "tpm": {"specFamily": "2.0", "specRevision": "1.38", "firmwareVersion": "7.2"},
                "securityDevices": {"smartcardReaders": 1}
            }
        });
        let d = from_agent_inventory("e1", "ws1", &inv);
        assert_eq!(d.class, "laptop");
        assert_eq!(d.facts["os.build_number"], json!(19045.0));
        assert_eq!(d.facts["os.product_type"], json!("workstation"));
        assert_eq!(d.facts["cpu.arch"], json!("x86_64"));
        assert_eq!(d.facts["cpu.ext.aes"], json!(true));
        assert!(
            !d.facts.contains_key("cpu.ext.avx2"),
            "null = unknown, not false"
        );
        assert_eq!(d.facts["tpm.spec_revision"], json!("1.38"));
        assert_eq!(d.facts["secure_boot.ca2023"], json!(false));
        assert_eq!(d.facts["firmware.release_date"], json!("2019-04-02"));
        assert_eq!(d.facts["security_devices.smartcard_readers"], json!(1.0));
        assert!(!d.facts.contains_key("secure_boot.keys_measured"));
    }

    #[test]
    fn measured_secure_boot_keys() {
        let inv = json!({
            "hostname": "ws2",
            "secureBoot": {"enabled": true, "keys": {
                "variables": [
                    {"name": "PK", "parsed": true, "certificates": [{"keyAlgorithm": "RSA-2048", "testKey": true}]},
                    {"name": "db", "parsed": true, "certificates": [{"keyAlgorithm": "RSA-2048"}, {"keyAlgorithm": "RSA-4096"}]}
                ],
                "testPlatformKey": true, "anchorAlgorithms": ["RSA-2048", "RSA-4096"],
                "classicalAnchor": true, "pqcAnchor": false
            }}
        });
        let d = from_agent_inventory("e2", "ws2", &inv);
        assert_eq!(d.facts["secure_boot.keys_measured"], json!(true));
        assert_eq!(d.facts["secure_boot.test_key"], json!(true));
        assert_eq!(d.facts["secure_boot.pk.algorithm"], json!("RSA-2048"));
        assert_eq!(
            d.facts["secure_boot.anchor_algorithms"],
            json!(["RSA-2048", "RSA-4096"])
        );
        assert_eq!(d.facts["secure_boot.pqc_anchor"], json!(false));
    }

    #[test]
    fn virtual_machines_are_classified() {
        let inv =
            json!({"osKind": "linux", "platform": {"family": "linux", "virtualMachine": true}});
        assert_eq!(
            from_agent_inventory("v", "v", &inv).class,
            "virtual_machine"
        );
    }

    #[test]
    fn absent_tpm_has_no_spec_family() {
        // The POSIX agent reports version "2.0" even when no TPM exists.
        let inv = json!({"osKind": "linux", "platform": {"family": "linux"},
                         "tpm": {"present": false, "version": "2.0", "kind": "tpm"}});
        let d = from_agent_inventory("x", "x", &inv);
        assert_eq!(d.facts["tpm.present"], json!(false));
        assert!(!d.facts.contains_key("tpm.spec_family"));
    }

    #[test]
    fn redfish_tags_to_facts() {
        let tags: Vec<String> = [
            "redfish:system",
            "manufacturer:Contoso",
            "tpm:TPM1_2",
            "bmc_firmware:2.10",
            "bios_date:03/15/2017",
            "secure_boot:off",
            "fw:BMC=2.10",
            "fw_not_updateable:CPLD",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let d = from_redfish_tags("r1", "srv", "https://bmc", &tags);
        assert_eq!(d.facts["tpm.spec_family"], json!("1.2"));
        assert_eq!(d.facts["bmc.present"], json!(true));
        assert_eq!(d.facts["firmware.release_date"], json!("2017-03-15"));
        assert_eq!(d.facts["secure_boot.enabled"], json!(false));
        assert_eq!(d.facts["fw.not_updateable"], json!(["CPLD"]));
    }

    #[test]
    fn redfish_fpga_and_riscv_tags() {
        let tags: Vec<String> = [
            "redfish:system",
            "cpu_isa:RV64",
            "fpga:Example Accelerator Card",
            "fpga_fw:3.1",
            "fpga_host_programmable:true",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let d = from_redfish_tags("r2", "srv", "https://bmc", &tags);
        assert_eq!(d.facts["cpu.arch"], json!("riscv64"));
        assert_eq!(d.facts["fpga.present"], json!(true));
        assert_eq!(d.facts["fpga.firmware_version"], json!("3.1"));
        assert_eq!(d.facts["fpga.host_programmable"], json!(true));
    }

    #[test]
    fn riscv_isa_strings() {
        let e = riscv_extensions("rv64imafdc_zicsr_zkn");
        assert!(e["rv_zkne"] && e["rv_zknd"] && e["rv_zknh"]);
        assert!(!e["rv_zvkned"] && !e["rv_v"]);
        let e = riscv_extensions("rv64gcv_zvkng");
        assert!(e["rv_v"] && e["rv_zvkned"] && e["rv_zvknhb"] && e["rv_zvkg"]);
        assert!(!e["rv_zkne"]);
    }

    #[test]
    fn pqc_signature_names() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(has_pqc_signature(&v(&["LMS-SHA256"])));
        assert!(has_pqc_signature(&v(&["SLH-DSA-SHA2-128s"])));
        assert!(has_pqc_signature(&v(&["ML-DSA-87"])));
        assert!(!has_pqc_signature(&v(&["RSA-3072", "ECDSA-P384"])));
        assert_eq!(fpga_vendor("0x10EE"), Some("AMD (Xilinx)"));
        assert_eq!(fpga_vendor("8086"), None);
    }

    #[test]
    fn overrides_merge_and_derive() {
        let mut d = Device {
            id: "x".into(),
            name: "x".into(),
            class: "other".into(),
            source: "manual".into(),
            address: None,
            facts: Facts::new(),
        };
        let ov = DeviceOverride {
            device_class: Some("hsm".into()),
            vendor_support_end: NaiveDate::from_ymd_opt(2024, 1, 1),
            facts: [("tpm.algorithms".to_string(), json!(["RSA", "ML-KEM-768"]))]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        apply_override(&mut d, &ov);
        assert_eq!(d.class, "hsm");
        assert_eq!(d.facts["lifecycle.vendor_support_end"], json!("2024-01-01"));
        assert_eq!(d.facts["tpm.pqc"], json!(true));

        let mut f = Facts::new();
        f.insert("firmware.release_date".into(), json!("2016-12-02"));
        derive(&mut f, NaiveDate::from_ymd_opt(2026, 12, 2).unwrap());
        assert_eq!(f["firmware.age_years"], json!(9.9));
    }
}
