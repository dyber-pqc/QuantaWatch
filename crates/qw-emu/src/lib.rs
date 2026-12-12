//! Firmware emulation for QuantaWatch: run what a firmware image carries on
//! an emulated product chosen from where the image comes from.
//!
//! | The image is                         | Emulated product                                  |
//! |--------------------------------------|---------------------------------------------------|
//! | UEFI platform firmware (x64 / AA64)  | `uefi-x86_64` (q35 + SMM) / `uefi-aarch64` (virt) |
//! | an embedded-Linux root file system   | `linux-x86_64` / `linux-aarch64`                  |
//!
//! Products run on QuantaVirt QEMU, Dyber's QEMU build
//! (<https://github.com/dyber-pqc/qemu>). See [`uefi`] and [`linux`] for what
//! each twin measures.

pub mod fat;
pub mod hbs;
pub mod keystore;
pub mod linux;
pub mod qemu;
pub mod services;
pub mod sign;
pub mod uefi;
pub mod varstore;

use anyhow::Result;
use chrono::Utc;
use qemu::{Arch, QuantaVirt};
use qw_scanner::scanners::firmware::{self, ffs, FirmwareReport, Limits};
use qw_scanner::types::{
    AssetLocation, CryptoAsset, CryptoAssetType, Finding, FindingCategory, FindingSeverity,
    PqcStatus,
};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// An emulated product an image can run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Product {
    UefiX86_64,
    UefiAarch64,
    LinuxX86_64,
    LinuxAarch64,
    LinuxMips,
    LinuxMipsel,
    LinuxMips64,
    LinuxMips64el,
}

impl Product {
    pub fn name(self) -> &'static str {
        match self {
            Product::UefiX86_64 => "uefi-x86_64",
            Product::UefiAarch64 => "uefi-aarch64",
            Product::LinuxX86_64 => "linux-x86_64",
            Product::LinuxAarch64 => "linux-aarch64",
            Product::LinuxMips => "linux-mips",
            Product::LinuxMipsel => "linux-mipsel",
            Product::LinuxMips64 => "linux-mips64",
            Product::LinuxMips64el => "linux-mips64el",
        }
    }
    pub fn describe(self) -> &'static str {
        match self {
            Product::UefiX86_64 => {
                "x86-64 UEFI platform (Q35 chipset, SMM, EDK II, pflash variable store)"
            }
            Product::UefiAarch64 => "AArch64 UEFI platform (virt machine, EDK II / AAVMF)",
            Product::LinuxX86_64 => {
                "x86-64 embedded-Linux device (Q35, virtio network, QuantaWatch kernel)"
            }
            Product::LinuxAarch64 => {
                "AArch64 embedded-Linux device (virt, virtio network, QuantaWatch kernel)"
            }
            Product::LinuxMips => {
                "MIPS32 big-endian embedded-Linux device (Malta, virtio network, QuantaWatch kernel)"
            }
            Product::LinuxMipsel => {
                "MIPS32 little-endian embedded-Linux device (Malta, virtio network, QuantaWatch kernel)"
            }
            Product::LinuxMips64 => {
                "MIPS64 big-endian embedded-Linux device (Malta, virtio network, QuantaWatch kernel)"
            }
            Product::LinuxMips64el => {
                "MIPS64 little-endian embedded-Linux device (Malta, virtio network, QuantaWatch kernel)"
            }
        }
    }
    /// The Linux device product for a CPU.
    pub fn linux(cpu: linux::LinuxCpu) -> Product {
        use linux::LinuxCpu as C;
        match cpu {
            C::X86_64 => Product::LinuxX86_64,
            C::Aarch64 => Product::LinuxAarch64,
            C::Mips => Product::LinuxMips,
            C::Mipsel => Product::LinuxMipsel,
            C::Mips64 => Product::LinuxMips64,
            C::Mips64el => Product::LinuxMips64el,
        }
    }
}

/// What an image is and which products it runs on, without running it.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub artifact: String,
    pub products: Vec<Product>,
    pub uefi_drivers: usize,
    pub secure_boot_variables: Vec<String>,
    /// Firmware files holding signature lists (default keys stored as
    /// files, as Phoenix, Insyde and AMI do), with the role they fill.
    pub key_files: Vec<String>,
    pub rootfs: Vec<String>,
    /// Why parts of the image cannot run here.
    pub unsupported: Vec<String>,
}

pub struct Analysis {
    pub plan: Plan,
    pub report: FirmwareReport,
    pub ffs: Vec<ffs::FfsFile>,
    pub uefi_arch: Option<Arch>,
    pub rootfs: Vec<linux::RootFs>,
}

pub const UNPACK_CAP: usize = 512 << 20;

/// The Secure Boot variable a signature-list file holds defaults for: by
/// AMI's file GUIDs, then by the file's name.
pub fn key_file_role(f: &ffs::FfsFile) -> Option<&'static str> {
    match f.guid.to_ascii_lowercase().as_str() {
        "cc0f8a3f-3dea-4376-9679-5426ba0a907e" => return Some("PK"),
        "9fe7de69-0aea-470a-b50a-139813649189" => return Some("KEK"),
        "fbf95065-427f-47b3-8077-d13c60710998" => return Some("db"),
        "9d7a05e9-f740-44c3-858b-75586a8f9c8e" => return Some("dbx"),
        _ => {}
    }
    let n: String = f
        .name
        .as_deref()?
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase();
    if n.contains("dbx") || n.contains("forbidden") || n.contains("revok") {
        Some("dbx")
    } else if n.contains("kek") || n.contains("keyexchange") {
        Some("KEK")
    } else if n.contains("dbt") || n.contains("dbr") {
        None
    } else if n.starts_with("pk")
        || n.ends_with("pk")
        || n.contains("pkdefault")
        || n.contains("platformkey")
    {
        Some("PK")
    } else if n.starts_with("db")
        || n.ends_with("db")
        || n.contains("dbdefault")
        || n.contains("signaturedb")
        || n.contains("authorized")
    {
        Some("db")
    } else {
        None
    }
}

/// `arch` overrides the UEFI architecture read from the image (a variable
/// store alone does not say which CPU its platform has).
pub fn analyze(artifact: &str, image: &[u8], arch: Option<Arch>) -> Analysis {
    let report = firmware::analyze(
        artifact,
        image,
        Limits {
            max_unpacked_bytes: UNPACK_CAP as u64,
            max_depth: 8,
        },
    );
    let mut report = report;
    let files = ffs::files(image, UNPACK_CAP);
    let mut key_files = Vec::new();
    for f in files.iter().filter(|f| f.signature_lists.is_some()) {
        let role = key_file_role(f);
        key_files.push(format!(
            "{} ({}): {}",
            f.guid,
            f.name.as_deref().unwrap_or("unnamed"),
            role.unwrap_or("role unknown")
        ));
        if let (Some(role), Some(data)) = (role, &f.signature_lists) {
            let live = role.to_string();
            let default = format!("{role}Default");
            if !report.secure_boot_data.contains_key(&live)
                && !report.secure_boot_data.contains_key(&default)
            {
                report.secure_boot_data.insert(default, data.clone());
            }
        }
    }
    // Default keys in a vendor's own variable store (Phoenix SCT records).
    let mut taken: Vec<&str> = Vec::new();
    for k in keystore::phoenix_records(image) {
        key_files.push(format!(
            "Phoenix variable-store record at 0x{:x}: {} ({} certificate(s){}{})",
            k.offset,
            k.role.unwrap_or("role unknown"),
            k.subjects.len(),
            if k.hashes > 0 {
                format!(", {} hash(es)", k.hashes)
            } else {
                String::new()
            },
            if k.subjects.is_empty() {
                String::new()
            } else {
                format!(": {}", k.subjects.join("; "))
            }
        ));
        let Some(role) = k.role else { continue };
        if taken.contains(&role) {
            continue;
        }
        taken.push(role);
        let default = format!("{role}Default");
        if !report.secure_boot_data.contains_key(role)
            && !report.secure_boot_data.contains_key(&default)
        {
            report.secure_boot_data.insert(default, k.data);
        }
    }
    let mut uefi_arch = uefi::image_arch(&files);
    let mut unsupported = Vec::new();
    if arch.is_some() && (uefi_arch.is_some() || !report.secure_boot_data.is_empty()) {
        uefi_arch = arch;
    } else if uefi_arch.is_none() && !report.secure_boot_data.is_empty() {
        // A variable store alone: its keys apply to an x86-64 platform
        // unless the image says otherwise.
        uefi_arch = Some(Arch::X86_64);
    }
    let pe_machines: Vec<u16> = files.iter().filter_map(|f| f.machine()).collect();
    if uefi_arch.is_none() && !pe_machines.is_empty() {
        unsupported.push(format!(
            "UEFI executables for machine type(s) {:?}: QuantaVirt QEMU runs x86-64 and AArch64 UEFI",
            pe_machines
                .iter()
                .map(|m| format!("0x{m:04x}"))
                .collect::<std::collections::BTreeSet<_>>()
        ));
    }
    let rootfs = linux::find_rootfs(image, UNPACK_CAP);
    let mut products = Vec::new();
    match uefi_arch {
        Some(Arch::X86_64) => products.push(Product::UefiX86_64),
        Some(Arch::Aarch64) => products.push(Product::UefiAarch64),
        None => {}
    }
    let mut rootfs_desc = Vec::new();
    for r in &rootfs {
        match linux::rootfs_arch(r) {
            Some(a) => {
                rootfs_desc.push(format!("{} ({}-bit {})", r.source, a.bits, a.machine));
                match a.runs_on {
                    Some(cpu) => products.push(Product::linux(cpu)),
                    None => unsupported.push(format!(
                        "{}: {} programs need a QuantaVirt QEMU build with that target",
                        r.source, a.machine
                    )),
                }
            }
            None => rootfs_desc.push(format!("{} (no ELF programs)", r.source)),
        }
    }
    products.dedup();
    let drivers = uefi_arch
        .map(|a| uefi::dxe_drivers(&files, a).len())
        .unwrap_or(0);
    Analysis {
        plan: Plan {
            artifact: artifact.to_string(),
            products,
            uefi_drivers: drivers,
            secure_boot_variables: report.secure_boot_data.keys().cloned().collect(),
            key_files,
            rootfs: rootfs_desc,
            unsupported,
        },
        report,
        ffs: files,
        uefi_arch,
        rootfs,
    }
}

pub struct Options {
    pub qemu: Option<PathBuf>,
    /// UEFI platform architecture, when the image does not say.
    pub arch: Option<Arch>,
    /// EDK II build for UEFI twins (default: the emulator's).
    pub uefi_firmware: uefi::PlatformFirmware,
    pub kernel: Option<PathBuf>,
    /// Images to submit to the Secure Boot twin (bootloaders, drivers).
    pub candidates: Vec<(String, Vec<u8>)>,
    pub secure_boot: bool,
    /// Also ask the image's own security driver (SecurityStubDxe).
    pub image_verifier: bool,
    /// Take the security driver from this image instead: (name, bytes).
    pub verifier_from: Option<(String, Vec<u8>)>,
    pub drivers: bool,
    pub linux: bool,
    pub max_drivers: usize,
    pub driver_timeout_secs: u64,
    pub driver_budget: Duration,
    pub driver_filter: Option<String>,
    pub linux_settle_secs: u64,
    pub linux_timeout_secs: u64,
    pub work_dir: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            qemu: None,
            arch: None,
            uefi_firmware: uefi::PlatformFirmware::default(),
            kernel: None,
            candidates: Vec::new(),
            secure_boot: true,
            image_verifier: true,
            verifier_from: None,
            drivers: true,
            linux: true,
            max_drivers: 64,
            driver_timeout_secs: 10,
            driver_budget: Duration::from_secs(1200),
            driver_filter: None,
            linux_settle_secs: 45,
            linux_timeout_secs: 300,
            work_dir: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Emulation {
    pub plan: Plan,
    pub emulator: String,
    pub emulator_prefix: String,
    pub secure_boot: Option<uefi::SecureBootTwin>,
    pub drivers: Option<uefi::DriverEmulation>,
    pub linux: Vec<linux::LinuxTwin>,
    /// Twins that could not run, with the reason.
    pub errors: Vec<String>,
    pub findings: Vec<Finding>,
}

pub async fn emulate(artifact: &str, image: &[u8], o: &Options) -> Result<Emulation> {
    let a = analyze(artifact, image, o.arch);
    let qv = QuantaVirt::locate(o.qemu.as_deref())?;
    let tmp;
    let work: &Path = match &o.work_dir {
        Some(p) => {
            std::fs::create_dir_all(p)?;
            p
        }
        None => {
            tmp = std::env::temp_dir().join(format!("qw-emu-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&tmp)?;
            &tmp
        }
    };
    let mut e = Emulation {
        plan: a.plan.clone(),
        emulator: qv.version.clone(),
        emulator_prefix: qv.prefix.display().to_string(),
        secure_boot: None,
        drivers: None,
        linux: Vec::new(),
        errors: Vec::new(),
        findings: Vec::new(),
    };
    if let Some(arch) = a.uefi_arch {
        if o.secure_boot {
            let dir = work.join("secure-boot");
            std::fs::create_dir_all(&dir)?;
            let vfiles;
            let image_verifier = if !o.image_verifier {
                None
            } else if let Some((name, data)) = &o.verifier_from {
                vfiles = analyze(name, data, Some(arch)).ffs;
                let v = uefi::security_driver(&vfiles, arch).map(|f| (f, name.clone()));
                if v.is_none() {
                    e.errors.push(format!(
                        "{name}: no security driver (SecurityStubDxe) for {arch:?}"
                    ));
                }
                v
            } else {
                uefi::security_driver(&a.ffs, arch).map(|f| (f, artifact.to_string()))
            };
            let so = uefi::SecureBootOptions {
                arch,
                image_verifier,
                firmware: &o.uefi_firmware,
                candidates: &o.candidates,
                work: &dir,
            };
            match uefi::secure_boot_twin(&qv, &a.report, &so) {
                Ok(t) => e.secure_boot = Some(t),
                Err(err) => e.errors.push(format!("Secure Boot twin: {err:#}")),
            }
        }
        if o.drivers && a.plan.uefi_drivers > 0 {
            let dir = work.join("drivers");
            std::fs::create_dir_all(&dir)?;
            let dopt = uefi::DriverOptions {
                arch,
                firmware: &o.uefi_firmware,
                max_drivers: o.max_drivers,
                driver_timeout_secs: o.driver_timeout_secs,
                budget: o.driver_budget,
                only: o.driver_filter.as_deref(),
                work: &dir,
            };
            match uefi::emulate_drivers(&qv, &a.ffs, &dopt) {
                Ok(d) => e.drivers = Some(d),
                Err(err) => e.errors.push(format!("driver emulation: {err:#}")),
            }
        }
    }
    if o.linux {
        for (i, r) in a.rootfs.iter().enumerate() {
            if linux::rootfs_arch(r).and_then(|x| x.runs_on).is_none() {
                continue;
            }
            let dir = work.join(format!("linux-{i}"));
            std::fs::create_dir_all(&dir)?;
            let lo = linux::LinuxOptions {
                kernel: o.kernel.as_deref(),
                settle_secs: o.linux_settle_secs,
                timeout_secs: o.linux_timeout_secs,
                work: &dir,
            };
            match linux::linux_twin(&qv, artifact, r, &lo).await {
                Ok(t) => e.linux.push(t),
                Err(err) => e.errors.push(format!("Linux twin ({}): {err:#}", r.source)),
            }
        }
    }
    e.findings = findings(artifact, &a.report.sha256, &e);
    if o.work_dir.is_none() {
        let _ = std::fs::remove_dir_all(work);
    }
    Ok(e)
}

/// Where an emulation finding comes from.
struct Origin<'a> {
    artifact: &'a str,
    sha256: &'a str,
    product: &'a str,
    emulator: &'a str,
}

fn finding(
    o: &Origin<'_>,
    f: (FindingCategory, FindingSeverity, PqcStatus),
    title: String,
    description: String,
    asset: (CryptoAssetType, String, Option<String>),
    remediation: Option<String>,
) -> Finding {
    let metadata = HashMap::from([
        ("emulated".to_string(), "true".to_string()),
        ("emulation_product".to_string(), o.product.to_string()),
        ("emulator".to_string(), o.emulator.to_string()),
        ("firmware_sha256".to_string(), o.sha256.to_string()),
        ("artifact".to_string(), o.artifact.to_string()),
    ]);
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category: f.0,
        severity: f.1,
        title,
        description,
        asset: CryptoAsset {
            id: uuid::Uuid::new_v4().to_string(),
            asset_type: asset.0,
            name: asset.1,
            algorithm: asset.2,
            key_length: None,
            protocol_version: None,
            location: AssetLocation {
                source_type: "firmware-emulation".into(),
                path: format!("{}!emulated/{}", o.artifact, o.product),
                line: None,
            },
            discovered_by: "firmware-emulation".into(),
            discovered_at: Utc::now(),
        },
        remediation,
        pqc_status: f.2,
        metadata,
    }
}

/// Findings from what the twins measured.
pub fn findings(artifact: &str, sha256: &str, e: &Emulation) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(t) = &e.secure_boot {
        let product = match t.arch {
            Arch::X86_64 => Product::UefiX86_64.name(),
            Arch::Aarch64 => Product::UefiAarch64.name(),
        };
        let f = |c, title, desc, asset, rem| {
            finding(
                &Origin {
                    artifact,
                    sha256,
                    product,
                    emulator: &e.emulator,
                },
                c,
                title,
                desc,
                asset,
                rem,
            )
        };
        if t.enforcing == Some(false) {
            let admitted: Vec<&str> = t
                .results
                .iter()
                .filter(|r| r.kind == "control" && r.admitted == Some(true))
                .map(|r| r.name.as_str())
                .collect();
            out.push(f(
                (FindingCategory::UnsignedArtifact, FindingSeverity::High, PqcStatus::Unknown),
                "Emulated platform with this image's Secure Boot keys admits unverified code".into(),
                format!(
                    "With the image's keys ({}) enrolled, the twin's image verifier admitted: {}. Secure Boot active: {}.",
                    t.keys_source,
                    admitted.join(", "),
                    t.secure_boot_active
                ),
                (CryptoAssetType::SigningKey, "Secure Boot policy".into(), None),
                Some("Enroll a Platform Key and make sure db holds only the certificates the platform should trust.".into()),
            ));
        }
        // Verdict sources: the twin's EDK II verifier, then the image's own.
        let mut sources: Vec<(String, Option<bool>, &Vec<uefi::VerifyResult>)> =
            vec![("The emulated platform".to_string(), t.enforcing, &t.results)];
        if let Some(v) = t.image_verifier.as_ref().filter(|v| v.installed) {
            sources.push((
                format!("The image's own verifier ({})", v.driver),
                v.enforcing,
                &v.results,
            ));
        }
        for (who, enforcing, results) in sources {
            if enforcing != Some(true) {
                continue;
            }
            let own = !who.starts_with("The emulated");
            let pq_label = |a: &str| ["ML-DSA", "LMS", "XMSS"].iter().any(|p| a.starts_with(p));
            let pq: Vec<&uefi::VerifyResult> = results
                .iter()
                .filter(|r| r.kind == "probe")
                .filter(|r| r.algorithm.as_deref().is_some_and(pq_label))
                .collect();
            let classical_ok: Vec<&str> = results
                .iter()
                .filter(|r| r.kind == "probe" && r.admitted == Some(true))
                .filter_map(|r| r.algorithm.as_deref())
                .filter(|a| !pq_label(a))
                .collect();
            for r in pq {
                let a = r.algorithm.clone().unwrap_or_default();
                let hash_based = a == "LMS" || a == "XMSS";
                let what = if hash_based {
                    format!(
                        "{a} (stateful hash-based, the CNSA 2.0 algorithms for firmware signing)"
                    )
                } else {
                    a.clone()
                };
                let subject = if own {
                    "Image's own verifier"
                } else {
                    "Firmware image verifier"
                };
                if r.admitted == Some(false) {
                    out.push(f(
                        (FindingCategory::MissingPqc, FindingSeverity::Medium, PqcStatus::ClassicalSecure),
                        format!("{subject} cannot accept post-quantum ({a}) signatures"),
                        format!(
                            "{who} rejected an image signed with {what} whose certificate was enrolled in db ({}), while it admitted {}. Boot-chain signatures for this platform stay classical until the verifier is updated.",
                            r.status.clone().unwrap_or_default(),
                            if classical_ok.is_empty() { "none".to_string() } else { classical_ok.join(", ") }
                        ),
                        (CryptoAssetType::SigningKey, "UEFI image verification".into(), Some(a.clone())),
                        Some(if hash_based {
                            "CNSA 2.0 calls for LMS or XMSS firmware signatures (preferred from 2025, exclusive by 2030): plan a firmware update whose image verifier supports them, or replacement where the verifier cannot be updated.".into()
                        } else {
                            "Plan for an image verifier (DxeImageVerificationLib / vendor equivalent) with ML-DSA support, and a db certificate migration.".into()
                        }),
                    ));
                } else if r.admitted == Some(true) {
                    out.push(f(
                        (FindingCategory::PqcReady, FindingSeverity::Info, PqcStatus::PqcReady),
                        format!("{subject} accepts {a} signatures"),
                        format!("{who} admitted an image signed with {what} whose certificate was enrolled in db."),
                        (CryptoAssetType::SigningKey, "UEFI image verification".into(), Some(a.clone())),
                        None,
                    ));
                }
            }
        }
        for r in t.results.iter().filter(|r| r.kind == "candidate") {
            let Some(adm) = r.admitted else { continue };
            out.push(f(
                (
                    FindingCategory::ClassicalCrypto,
                    FindingSeverity::Info,
                    PqcStatus::Unknown,
                ),
                format!(
                    "{} {} by the emulated platform's Secure Boot policy",
                    r.name,
                    if adm { "is admitted" } else { "is rejected" }
                ),
                format!(
                    "The image verifier returned {}.",
                    r.status.clone().unwrap_or_default()
                ),
                (CryptoAssetType::SigningKey, r.name.clone(), None),
                None,
            ));
        }
    }
    if let Some(d) = &e.drivers {
        let product = match d.arch {
            Arch::X86_64 => Product::UefiX86_64.name(),
            Arch::Aarch64 => Product::UefiAarch64.name(),
        };
        for r in &d.drivers {
            let mut provides: Vec<&str> = r
                .installs
                .iter()
                .filter_map(|g| uefi::crypto_protocol(g))
                .collect();
            provides.sort();
            provides.dedup();
            let mut uses: Vec<&str> = r
                .calls
                .iter()
                .filter(|c| c.status == "EFI_SUCCESS")
                .filter_map(|c| uefi::crypto_protocol(&c.guid))
                .collect();
            uses.sort();
            uses.dedup();
            if provides.is_empty() && uses.is_empty() {
                continue;
            }
            let mut desc = String::new();
            if !provides.is_empty() {
                desc.push_str(&format!("Provides: {}. ", provides.join("; ")));
            }
            if !uses.is_empty() {
                desc.push_str(&format!("Uses: {}. ", uses.join("; ")));
            }
            desc.push_str(&format!(
                "Observed by running the driver on the emulated platform ({}).",
                r.outcome
            ));
            out.push(finding(
                &Origin {
                    artifact,
                    sha256,
                    product,
                    emulator: &e.emulator,
                },
                (
                    FindingCategory::ClassicalCrypto,
                    FindingSeverity::Info,
                    PqcStatus::Unknown,
                ),
                format!(
                    "UEFI driver {} {} cryptographic services",
                    r.name,
                    if provides.is_empty() {
                        "uses"
                    } else {
                        "provides"
                    }
                ),
                desc,
                (CryptoAssetType::CryptoLibrary, r.name.clone(), None),
                None,
            ));
        }
    }
    for t in &e.linux {
        out.extend(t.findings.iter().cloned());
        let product = format!("linux-{}", t.arch.machine);
        let origin = Origin {
            artifact,
            sha256,
            product: &product,
            emulator: &e.emulator,
        };
        // Weak settings in the device's configuration, whether or not the
        // daemon started in the twin.
        for c in t.configured.iter().filter(|c| !c.weak.is_empty()) {
            let live = !t.not_started.contains(c);
            let mut f = finding(
                &origin,
                (
                    if c.protocol == "ssh" {
                        FindingCategory::WeakAlgorithm
                    } else {
                        FindingCategory::DeprecatedProtocol
                    },
                    FindingSeverity::High,
                    PqcStatus::ClassicalWeak,
                ),
                format!(
                    "{} on port {} is configured to allow {}",
                    c.daemon,
                    c.port,
                    c.weak.join(", ")
                ),
                format!(
                    "The device's {} ({}) enables {}. {}",
                    c.daemon,
                    c.source,
                    c.weak.join(", "),
                    if live {
                        "The daemon listened in the twin."
                    } else {
                        "The daemon did not listen in the twin, so this comes from its configuration alone."
                    }
                ),
                (
                    CryptoAssetType::ProtocolEndpoint,
                    format!("{} {}/{}", c.daemon, c.protocol, c.port),
                    None,
                ),
                Some("Remove the broken and deprecated algorithms from the configuration.".into()),
            );
            f.asset.location.path = format!("{artifact}!{}", c.source);
            f.metadata
                .insert("configured_only".into(), (!live).to_string());
            out.push(f);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_files_get_their_roles() {
        let f = |guid: &str, name: Option<&str>| ffs::FfsFile {
            guid: guid.into(),
            file_type: 0x01,
            name: name.map(String::from),
            pe: None,
            signature_lists: Some(vec![1]),
        };
        let z = "00000000-0000-0000-0000-000000000000";
        assert_eq!(
            key_file_role(&f("FBF95065-427F-47B3-8077-D13C60710998", None)),
            Some("db")
        );
        assert_eq!(key_file_role(&f(z, Some("PkDefault"))), Some("PK"));
        assert_eq!(key_file_role(&f(z, Some("KEK_Default"))), Some("KEK"));
        assert_eq!(key_file_role(&f(z, Some("DefaultDbx"))), Some("dbx"));
        assert_eq!(key_file_role(&f(z, Some("SecureBootDb"))), Some("db"));
        assert_eq!(key_file_role(&f(z, Some("dbtDefault"))), None);
        assert_eq!(key_file_role(&f(z, Some("Logo"))), None);
        assert_eq!(key_file_role(&f(z, None)), None);
    }

    #[test]
    fn variable_store_alone_plans_an_x86_uefi_twin() {
        let s = sign::Signer::generate(sign::Algorithm::Rsa2048, "pk").unwrap();
        let esl = sign::x509_signature_list(&s.cert_der, &[1; 16]);
        let vars = varstore::enroll(
            &varstore::test_template(),
            &[varstore::Var {
                name: "PK",
                guid: qw_scanner::scanners::firmware::efi::GLOBAL_VARIABLE,
                attributes: varstore::NV_BS_RT_AT,
                data: &esl,
            }],
        )
        .unwrap();
        let a = analyze("vars.fd", &vars, None);
        assert_eq!(a.plan.products, vec![Product::UefiX86_64]);
        let a64 = analyze("vars.fd", &vars, Some(Arch::Aarch64));
        assert_eq!(a64.plan.products, vec![Product::UefiAarch64]);
        assert_eq!(a.plan.secure_boot_variables, vec!["PK".to_string()]);
        assert_eq!(a.plan.uefi_drivers, 0);
    }
}
