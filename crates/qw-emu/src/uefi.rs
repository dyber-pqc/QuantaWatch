//! UEFI twins: an emulated machine (EDK II on QuantaVirt QEMU) set up with what
//! a firmware image carries.
//!
//! * **Secure Boot policy twin** - the image's own PK / KEK / db / dbx are
//!   enrolled; the harness then asks the firmware's verifier to load
//!   unsigned and untrusted images, probes signed with RSA, ECDSA, ML-DSA,
//!   LMS and XMSS keys enrolled for the run, and any candidate images you supply
//!   (a bootloader, a driver), and reports what it admits.
//! * **Driver emulation** - the image's DXE drivers run one by one inside
//!   the emulated machine (Secure Boot off), each under a watchdog, while
//!   the harness records the protocols it looks up and installs: which
//!   drivers provide or use hashing, PKCS#7 verification, image
//!   verification, TLS, RNG or TPM services.
//!
//! The verifier and the services around a driver are EDK II's, the code
//! most vendor firmware is built from; the keys and drivers are the
//! image's. The report says so.

use crate::fat;
use crate::qemu::{self, Arch, Exit, QuantaVirt};
use crate::sign::{self, Algorithm, Signer};
use crate::varstore::{self, Var};
use anyhow::{bail, Result};
use qw_scanner::scanners::firmware::{efi, ffs, FirmwareReport};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const HARNESS_X86_64: &[u8] = include_bytes!("../prebuilt/qw-harness-x86_64.efi");
pub const HARNESS_AARCH64: &[u8] = include_bytes!("../prebuilt/qw-harness-aarch64.efi");

/// QuantaWatch's owner GUID for signature-list entries it enrolls.
const OWNER: [u8; 16] = efi::guid(
    0x5157_7457,
    0x656d,
    0x4775,
    [0x9a, 0x77, 0x51, 0x57, 0x2d, 0x45, 0x4d, 0x55],
);

const EFI_SECURITY_VIOLATION: u64 = (1 << 63) | 26;
const EFI_ACCESS_DENIED: u64 = (1 << 63) | 15;

fn harness(arch: Arch) -> &'static [u8] {
    match arch {
        Arch::X86_64 => HARNESS_X86_64,
        Arch::Aarch64 => HARNESS_AARCH64,
    }
}

/// EFI_STATUS as text.
pub fn status_name(s: u64) -> String {
    if s == 0 {
        return "EFI_SUCCESS".into();
    }
    let code = s & !(1 << 63);
    let name = match code {
        1 => "EFI_LOAD_ERROR",
        2 => "EFI_INVALID_PARAMETER",
        3 => "EFI_UNSUPPORTED",
        5 => "EFI_BUFFER_TOO_SMALL",
        9 => "EFI_OUT_OF_RESOURCES",
        14 => "EFI_NOT_FOUND",
        15 => "EFI_ACCESS_DENIED",
        18 => "EFI_TIMEOUT",
        21 => "EFI_ABORTED",
        26 => "EFI_SECURITY_VIOLATION",
        27 => "EFI_CRC_ERROR",
        _ => return format!("0x{s:x}"),
    };
    name.into()
}

/// Which architecture the image's executables are built for.
pub fn image_arch(files: &[ffs::FfsFile]) -> Option<Arch> {
    let (mut x, mut a) = (0usize, 0usize);
    for f in files {
        match f.machine() {
            Some(0x8664) => x += 1,
            Some(0xaa64) => a += 1,
            _ => {}
        }
    }
    match (x, a) {
        (0, 0) => None,
        _ if a > x => Some(Arch::Aarch64),
        _ => Some(Arch::X86_64),
    }
}

/// The EDK II build a twin boots. By default the emulator's own Secure
/// Boot build (`edk2-x86_64-secure-code.fd`, and `edk2-aarch64-secure-code.fd`
/// from QuantaVirt QEMU 11.1.4-3 on, else `edk2-aarch64-code.fd`) with its empty
/// variable template; `code` / `vars_template` replace them, e.g. with a
/// vendor's or a distribution's build.
#[derive(Debug, Clone, Default)]
pub struct PlatformFirmware {
    pub code: Option<PathBuf>,
    pub vars_template: Option<PathBuf>,
}

impl PlatformFirmware {
    fn code(&self, qv: &QuantaVirt, arch: Arch) -> Result<PathBuf> {
        match &self.code {
            Some(p) => Ok(p.clone()),
            None => match arch {
                Arch::X86_64 => qv.firmware("edk2-x86_64-secure-code.fd"),
                Arch::Aarch64 => qv
                    .firmware("edk2-aarch64-secure-code.fd")
                    .or_else(|_| qv.firmware("edk2-aarch64-code.fd")),
            },
        }
    }
}

/// Machine arguments for a twin of `arch`.
fn machine(
    qv: &QuantaVirt,
    arch: Arch,
    fw: &PlatformFirmware,
    vars: &Path,
    disk: &Path,
) -> Result<Vec<String>> {
    let code = fw.code(qv, arch)?;
    let s = |v: &str| v.to_string();
    let mut a = match arch {
        Arch::X86_64 => vec![
            s("-machine"),
            s("q35,smm=on"),
            s("-global"),
            s("driver=cfi.pflash01,property=secure,value=on"),
            s("-global"),
            s("ICH9-LPC.disable_s3=1"),
            s("-drive"),
            format!(
                "if=pflash,format=raw,unit=0,readonly=on,file={}",
                code.display()
            ),
        ],
        Arch::Aarch64 => vec![
            s("-machine"),
            s("virt"),
            s("-cpu"),
            s("max"),
            s("-drive"),
            format!(
                "if=pflash,format=raw,unit=0,readonly=on,file={}",
                code.display()
            ),
        ],
    };
    if qemu::kvm_usable(arch) {
        a.extend([s("-accel"), s("kvm")]);
    } else {
        a.extend([s("-accel"), s("tcg")]);
    }
    a.extend([
        s("-m"),
        s("1024"),
        s("-drive"),
        format!("if=pflash,format=raw,unit=1,file={}", vars.display()),
        s("-drive"),
        format!("if=none,id=esp,format=raw,file={}", disk.display()),
        s("-device"),
        s("virtio-blk-pci,drive=esp,bootindex=0"),
        s("-nodefaults"),
        s("-display"),
        s("none"),
        s("-serial"),
        s("stdio"),
        s("-net"),
        s("none"),
        s("-no-reboot"),
    ]);
    Ok(a)
}

fn vars_template(qv: &QuantaVirt, arch: Arch, fw: &PlatformFirmware) -> Result<Vec<u8>> {
    if let Some(p) = &fw.vars_template {
        return Ok(std::fs::read(p)?);
    }
    let name = match arch {
        Arch::X86_64 => "edk2-i386-vars.fd",
        Arch::Aarch64 => "edk2-arm-vars.fd",
    };
    Ok(std::fs::read(qv.firmware(name)?)?)
}

/// One boot of a twin: write the disk and variables, run, return output.
fn boot(
    qv: &QuantaVirt,
    arch: Arch,
    fw: &PlatformFirmware,
    work: &Path,
    vars: &[u8],
    files: &[(String, Vec<u8>)],
    (total, idle): (Duration, Duration),
) -> Result<qemu::Run> {
    let vars_path = work.join("vars.fd");
    let disk_path = work.join("esp.img");
    std::fs::write(&vars_path, vars)?;
    std::fs::write(&disk_path, fat::image(files)?)?;
    let args = machine(qv, arch, fw, &vars_path, &disk_path)?;
    qemu::run(&qv.system(arch)?, &args, total, idle, |l| {
        !l.contains("QWH:DONE")
    })
}

fn qwh(line: &str) -> Option<&str> {
    line.find("QWH:").map(|i| line[i + 4..].trim())
}

fn ready(lines: &[String]) -> Option<(String, bool)> {
    lines.iter().filter_map(|l| qwh(l)).find_map(|l| {
        let rest = l.strip_prefix("READY ")?;
        let vendor = rest
            .split(" revision=")
            .next()
            .unwrap_or("")
            .trim_start_matches("vendor=")
            .to_string();
        let sb = rest.rsplit("secureboot=").next().unwrap_or("") == "1";
        Some((vendor, sb))
    })
}

// ------------------------------------------------------------ Secure Boot

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResult {
    pub name: String,
    /// control, probe or candidate.
    pub kind: String,
    pub algorithm: Option<String>,
    pub status: Option<String>,
    pub admitted: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecureBootTwin {
    pub arch: Arch,
    /// The image's own security driver, asked about the same images.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_verifier: Option<ImageVerifier>,
    pub firmware: String,
    /// The EDK II build that ran.
    pub firmware_code: String,
    pub secure_boot_active: bool,
    /// Where the enrolled keys came from.
    pub keys_source: String,
    pub enrolled: BTreeMap<String, usize>,
    pub enforcing: Option<bool>,
    pub results: Vec<VerifyResult>,
    pub elapsed_secs: u64,
    pub notes: Vec<String>,
}

/// Verdicts of the image's own verifier: the driver in the image that
/// provides the Security2 architectural protocol (SecurityStubDxe with the
/// vendor's image verification library), loaded into the twin and asked
/// directly, in place of the twin's EDK II verifier.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageVerifier {
    pub driver: String,
    pub guid: String,
    /// Where the driver came from (the image, or --verifier-from).
    pub source: String,
    pub start_status: Option<String>,
    /// It installed a Security2 interface the harness could call.
    pub installed: bool,
    pub enforcing: Option<bool>,
    pub results: Vec<VerifyResult>,
}

/// GUID of EDK II's SecurityStubDxe, the usual home of a platform's image
/// verifier.
pub const SECURITY_STUB_DXE: &str = "f80697e9-7fd6-4665-8646-88e33ef71dfc";

/// The driver in `files` that provides image verification for `arch`.
pub fn security_driver(files: &[ffs::FfsFile], arch: Arch) -> Option<&ffs::FfsFile> {
    let drivers = dxe_drivers(files, arch);
    drivers
        .iter()
        .find(|f| f.guid.eq_ignore_ascii_case(SECURITY_STUB_DXE))
        .or_else(|| {
            drivers.iter().find(|f| {
                let n = f.label().to_ascii_lowercase();
                n.contains("securitystub") || n.contains("imageverification")
            })
        })
        .copied()
}

pub struct SecureBootOptions<'a> {
    pub arch: Arch,
    /// The image's security driver to ask as well: (file, source).
    pub image_verifier: Option<(&'a ffs::FfsFile, String)>,
    pub firmware: &'a PlatformFirmware,
    pub candidates: &'a [(String, Vec<u8>)],
    pub work: &'a Path,
}

pub fn secure_boot_twin(
    qv: &QuantaVirt,
    report: &FirmwareReport,
    o: &SecureBootOptions<'_>,
) -> Result<SecureBootTwin> {
    let arch = o.arch;
    let mut notes = Vec::new();
    let sbd = &report.secure_boot_data;
    let pick = |live: &str, default: &str| -> Option<(String, Vec<u8>)> {
        sbd.get(live)
            .map(|d| (live.to_string(), d.clone()))
            .or_else(|| sbd.get(default).map(|d| (default.to_string(), d.clone())))
    };
    let pk = pick("PK", "PKDefault");
    let kek = pick("KEK", "KEKDefault");
    let db = pick("db", "dbDefault");
    let dbx = pick("dbx", "dbxDefault");
    let mut sources: Vec<String> = [&pk, &kek, &db, &dbx]
        .iter()
        .filter_map(|v| v.as_ref().map(|(n, _)| n.clone()))
        .collect();

    // Keys for this run only.
    let harness_key = Signer::generate(Algorithm::Rsa2048, "QuantaWatch twin harness")?;
    let untrusted = Signer::generate(Algorithm::Rsa2048, "QuantaWatch untrusted control")?;
    let probes: Vec<Signer> = Algorithm::ALL
        .iter()
        .map(|&a| Signer::generate(a, &format!("QuantaWatch probe {}", a.label())))
        .collect::<Result<_>>()?;
    let twin_pk;
    let pk_data = match &pk {
        Some((_, d)) => d.clone(),
        None => {
            twin_pk = Signer::generate(Algorithm::Rsa2048, "QuantaWatch twin PK")?;
            notes.push("The image carries no Platform Key; the twin uses a PK generated for this run, so Secure Boot is active with the image's other keys.".into());
            sources.push("generated PK".into());
            sign::x509_signature_list(&twin_pk.cert_der, &OWNER)
        }
    };
    let mut db_data = db.as_ref().map(|(_, d)| d.clone()).unwrap_or_default();
    if db.is_none() {
        notes.push("The image carries no db: only the run's own certificates are trusted.".into());
    }
    db_data.extend(sign::x509_signature_list(&harness_key.cert_der, &OWNER));
    for p in &probes {
        db_data.extend(sign::x509_signature_list(&p.cert_der, &OWNER));
    }
    let mut vars = vec![
        Var {
            name: "PK",
            guid: efi::GLOBAL_VARIABLE,
            attributes: varstore::NV_BS_RT_AT,
            data: &pk_data,
        },
        Var {
            name: "db",
            guid: efi::IMAGE_SECURITY_DATABASE,
            attributes: varstore::NV_BS_RT_AT,
            data: &db_data,
        },
        Var {
            name: "SecureBootEnable",
            guid: varstore::SECURE_BOOT_ENABLE,
            attributes: varstore::NV_BS,
            data: &[1],
        },
        Var {
            name: "CustomMode",
            guid: varstore::CUSTOM_MODE,
            attributes: varstore::NV_BS,
            data: &[0],
        },
    ];
    if let Some((_, d)) = &kek {
        vars.push(Var {
            name: "KEK",
            guid: efi::GLOBAL_VARIABLE,
            attributes: varstore::NV_BS_RT_AT,
            data: d,
        });
    }
    if let Some((_, d)) = &dbx {
        vars.push(Var {
            name: "dbx",
            guid: efi::IMAGE_SECURITY_DATABASE,
            attributes: varstore::NV_BS_RT_AT,
            data: d,
        });
    }
    let enrolled: BTreeMap<String, usize> = vars
        .iter()
        .filter(|v| v.attributes == varstore::NV_BS_RT_AT)
        .map(|v| (v.name.to_string(), v.data.len()))
        .collect();
    let vars_file = varstore::enroll(&vars_template(qv, arch, o.firmware)?, &vars)?;

    // The disk: the signed harness, controls, probes and candidates.
    let payload = harness(arch);
    let mut files = vec![(
        format!("EFI/BOOT/{}", arch.boot_file()),
        harness_key.sign_pe(payload)?,
    )];
    let mut job = String::new();
    let mut plan: Vec<(String, String, String, Option<String>)> = Vec::new();
    let mut add = |file: String,
                   data: Vec<u8>,
                   name: String,
                   kind: &str,
                   alg: Option<String>,
                   files: &mut Vec<(String, Vec<u8>)>,
                   job: &mut String| {
        job.push_str(&format!("VERIFY \\QW\\{file}\n"));
        plan.push((format!("\\QW\\{file}"), name, kind.to_string(), alg));
        files.push((format!("QW/{file}"), data));
    };
    add(
        "UNSIGNED.EFI".into(),
        payload.to_vec(),
        "unsigned image".into(),
        "control",
        None,
        &mut files,
        &mut job,
    );
    add(
        "UNTRUST.EFI".into(),
        untrusted.sign_pe(payload)?,
        "image signed by a key not in db".into(),
        "control",
        Some("RSA-2048".into()),
        &mut files,
        &mut job,
    );
    for (i, p) in probes.iter().enumerate() {
        add(
            format!("P{i}.EFI"),
            p.sign_pe(payload)?,
            format!(
                "probe signed with {} (certificate enrolled in db)",
                p.algorithm.label()
            ),
            "probe",
            Some(p.algorithm.label().into()),
            &mut files,
            &mut job,
        );
    }
    for (i, (name, data)) in o.candidates.iter().enumerate() {
        add(
            format!("C{i}.EFI"),
            data.clone(),
            name.clone(),
            "candidate",
            None,
            &mut files,
            &mut job,
        );
    }
    // The image's own verifier: signed with the run's harness key so the
    // twin's firmware admits it, then asked about every image above.
    let verifier_plan: Vec<(String, String, String, Option<String>)> = plan.clone();
    let mut verifier_note = None;
    if let Some((f, _)) = &o.image_verifier {
        match f.pe.as_deref().map(|pe| harness_key.sign_pe(pe)) {
            Some(Ok(signed)) => {
                files.push(("QW/SECDRV.EFI".into(), signed));
                job.push_str("SECDRV \\QW\\SECDRV.EFI\n");
                for (path, ..) in &verifier_plan {
                    job.push_str(&format!("VVERIFY {path}\n"));
                }
            }
            Some(Err(e)) => {
                verifier_note = Some(format!(
                    "The image's security driver could not be prepared: {e:#}"
                ))
            }
            None => verifier_note = Some("The image's security driver has no PE32 image.".into()),
        }
    }
    if let Some(n) = verifier_note {
        notes.push(n);
    }
    files.push(("QW/JOB.TXT".into(), job.into_bytes()));

    let run = boot(
        qv,
        arch,
        o.firmware,
        o.work,
        &vars_file,
        &files,
        (Duration::from_secs(600), Duration::from_secs(240)),
    )?;
    let Some((firmware, sb_active)) = ready(&run.lines) else {
        let tail: Vec<&String> = run.lines.iter().rev().take(15).collect();
        bail!(
            "the twin did not start the harness ({:?} after {}s); console tail: {:?}",
            run.exit,
            run.elapsed.as_secs(),
            tail.into_iter().rev().collect::<Vec<_>>()
        );
    };
    let mut status: BTreeMap<String, u64> = BTreeMap::new();
    let mut vstatus: BTreeMap<String, u64> = BTreeMap::new();
    let mut secdrv: Option<(u64, bool)> = None;
    for l in run.lines.iter().filter_map(|l| qwh(l)) {
        let (rest, map) = if let Some(r) = l.strip_prefix("VERIFY ") {
            (r, &mut status)
        } else if let Some(r) = l.strip_prefix("VVERIFY ") {
            (r, &mut vstatus)
        } else {
            if let Some(r) = l.strip_prefix("SECDRV START ") {
                let w: Vec<&str> = r.split_whitespace().collect();
                if let [st, "FOUND", found, ..] = w[..] {
                    secdrv = Some((
                        u64::from_str_radix(st, 16).unwrap_or(u64::MAX),
                        found == "1",
                    ));
                }
            } else if let Some(r) = l.strip_prefix("SECDRV ") {
                notes.push(format!("The image's security driver did not run: {r}."));
            }
            continue;
        };
        let mut p = rest.split_whitespace();
        if let (Some(path), Some(s)) = (p.next(), p.next()) {
            if let Ok(v) = u64::from_str_radix(s, 16) {
                map.insert(path.to_string(), v);
            }
        }
    }
    let results: Vec<VerifyResult> = plan
        .into_iter()
        .map(|(path, name, kind, algorithm)| {
            let s = status.get(&path).copied();
            VerifyResult {
                name,
                kind,
                algorithm,
                status: s.map(status_name),
                admitted: s.map(|v| v == 0),
            }
        })
        .collect();
    let rejected = |r: &VerifyResult| {
        r.status.as_deref().is_some_and(|s| {
            s == status_name(EFI_SECURITY_VIOLATION) || s == status_name(EFI_ACCESS_DENIED)
        })
    };
    let controls: Vec<&VerifyResult> = results.iter().filter(|r| r.kind == "control").collect();
    let enforcing = if !sb_active {
        notes.push(
            "The firmware reported Secure Boot inactive with the keys enrolled: this EDK II build \
             has no Secure Boot support (pass a Secure Boot-capable build with --uefi-code / \
             --uefi-vars), so nothing is concluded about the image's policy."
                .into(),
        );
        None
    } else if controls.iter().all(|r| r.admitted.is_some()) {
        Some(controls.iter().all(|r| rejected(r)))
    } else {
        None
    };
    let image_verifier = o.image_verifier.as_ref().map(|(f, source)| {
        let vresults: Vec<VerifyResult> = verifier_plan
            .iter()
            .map(|(path, name, kind, algorithm)| {
                let s = vstatus.get(path).copied();
                VerifyResult {
                    name: name.clone(),
                    kind: kind.clone(),
                    algorithm: algorithm.clone(),
                    status: s.map(status_name),
                    admitted: s.map(|v| v == 0),
                }
            })
            .collect();
        let vcontrols: Vec<&VerifyResult> =
            vresults.iter().filter(|r| r.kind == "control").collect();
        let installed = secdrv.is_some_and(|(_, f)| f);
        if secdrv.is_some() && !installed {
            notes.push(format!(
                "The image's security driver ({}) started but installed no Security2 interface; its verdicts are unavailable.",
                f.label()
            ));
        }
        ImageVerifier {
            driver: f.label(),
            guid: f.guid.clone(),
            source: source.clone(),
            start_status: secdrv.map(|(s, _)| status_name(s)),
            installed,
            enforcing: (sb_active
                && installed
                && !vcontrols.is_empty()
                && vcontrols.iter().all(|r| r.admitted.is_some()))
            .then(|| vcontrols.iter().all(|r| rejected(r))),
            results: vresults,
        }
    });
    if run.exit != Exit::Exited(None) && !run.lines.iter().any(|l| l.contains("QWH:DONE")) {
        notes.push(format!(
            "The twin ended before the harness finished ({:?}).",
            run.exit
        ));
    }
    Ok(SecureBootTwin {
        arch,
        firmware,
        firmware_code: o.firmware.code(qv, arch)?.display().to_string(),
        secure_boot_active: sb_active,
        keys_source: if sources.is_empty() {
            "none".into()
        } else {
            sources.join(", ")
        },
        enrolled,
        enforcing,
        results,
        image_verifier,
        elapsed_secs: run.elapsed.as_secs(),
        notes,
    })
}

// ------------------------------------------------------------ drivers

/// Protocol GUIDs that mark a cryptographic service, with their meaning.
pub const CRYPTO_PROTOCOLS: &[(&str, &str)] = &[
    (
        "2c2275c9-3a7b-426f-be54-2d22bd9d1092",
        "EDK II crypto services (EDKII_CRYPTO_PROTOCOL: OpenSSL-based hashing, RSA, PKCS#7, TLS)",
    ),
    (
        "f46b2eb2-e0d7-4c96-a3b1-0c61bb245c42",
        "EDK II SMM crypto services (EDKII_SMM_CRYPTO_PROTOCOL)",
    ),
    (
        "47889fb2-d671-4fab-a0ca-df0e44df70d6",
        "PKCS#7 signature verification (EFI_PKCS7_VERIFY_PROTOCOL)",
    ),
    (
        "a46423e3-4617-49f1-b9ff-d1bfa9115839",
        "image authentication (EFI_SECURITY_ARCH_PROTOCOL)",
    ),
    (
        "94ab2f58-1438-4ef1-9152-18941a3a0e68",
        "image verification / Secure Boot (EFI_SECURITY2_ARCH_PROTOCOL)",
    ),
    (
        "c5184932-dba5-46db-a5ba-cc0bda9c1435",
        "hashing (EFI_HASH_PROTOCOL)",
    ),
    (
        "42881c98-a4f3-44b0-a39d-dfa18667d8cd",
        "hashing (EFI_HASH_SERVICE_BINDING)",
    ),
    (
        "55b1d734-c5e1-49db-9647-b16afb0e305b",
        "hashing (EFI_HASH2_PROTOCOL)",
    ),
    (
        "da836f8d-217f-4ca0-99c2-1ca4e16077ea",
        "hashing (EFI_HASH2_SERVICE_BINDING)",
    ),
    (
        "00ca959f-6cfa-4db1-95bc-e46c47514390",
        "TLS (EFI_TLS_PROTOCOL)",
    ),
    (
        "952cb795-ff36-48cf-a249-4df486d6ab8d",
        "TLS (EFI_TLS_SERVICE_BINDING)",
    ),
    (
        "1682fe44-bd7a-4407-b7c7-dca37ca3922d",
        "TLS configuration (EFI_TLS_CONFIGURATION_PROTOCOL)",
    ),
    (
        "7a59b29b-910b-4171-8242-a85a0df25b5b",
        "HTTP(S) boot (EFI_HTTP_PROTOCOL)",
    ),
    (
        "3152bca5-eade-433d-862e-c01cdc291f44",
        "random numbers (EFI_RNG_PROTOCOL)",
    ),
    (
        "607f766c-7455-42be-930b-e4d76db2720f",
        "TPM 2.0 measurement (EFI_TCG2_PROTOCOL)",
    ),
    (
        "f541796d-a62e-4954-a775-9584f61b9cdd",
        "TPM 1.2 measurement (EFI_TCG_PROTOCOL)",
    ),
    (
        "86c77a67-0b97-4633-a187-49104d0685c7",
        "firmware update with signed capsules (EFI_FIRMWARE_MANAGEMENT_PROTOCOL)",
    ),
    (
        "1e5668e2-8481-11d4-bcf1-0080c73c8881",
        "UEFI variables incl. authenticated Secure Boot variables (EFI_VARIABLE_ARCH_PROTOCOL)",
    ),
    (
        "ed32d533-99e6-4209-9cc0-2d72cdd998a7",
        "SMM variables (EFI_SMM_VARIABLE_PROTOCOL)",
    ),
    (
        "81d1675c-86f6-48df-bd95-9a6e4f0925c3",
        "variable policy (EDKII_VARIABLE_POLICY_PROTOCOL)",
    ),
];

pub fn crypto_protocol(guid: &str) -> Option<&'static str> {
    CRYPTO_PROTOCOLS
        .iter()
        .find(|(g, _)| g.eq_ignore_ascii_case(guid))
        .map(|(_, d)| *d)
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolCall {
    pub function: String,
    pub guid: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverRun {
    pub index: usize,
    pub name: String,
    pub guid: String,
    pub load: Option<String>,
    pub start: Option<String>,
    /// returned; reset (the machine reset while it ran: a fault, or the
    /// watchdog after a hang); hung (no output and no reset); not-loaded;
    /// not-run.
    pub outcome: String,
    pub calls: Vec<ProtocolCall>,
    pub installs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DriverEmulation {
    pub arch: Arch,
    pub firmware: String,
    pub drivers: Vec<DriverRun>,
    /// Drivers in the image not run (other architecture, over the limit).
    pub skipped: usize,
    pub boots: usize,
    pub elapsed_secs: u64,
    pub notes: Vec<String>,
}

pub struct DriverOptions<'a> {
    pub arch: Arch,
    pub firmware: &'a PlatformFirmware,
    pub max_drivers: usize,
    pub driver_timeout_secs: u64,
    pub budget: Duration,
    pub only: Option<&'a str>,
    pub work: &'a Path,
}

/// The DXE drivers of `image` for `arch`.
pub fn dxe_drivers(files: &[ffs::FfsFile], arch: Arch) -> Vec<&ffs::FfsFile> {
    files
        .iter()
        .filter(|f| {
            matches!(f.file_type, 0x07 | 0x0c)
                && f.pe.is_some()
                && f.machine() == Some(arch.pe_machine())
        })
        .collect()
}

pub fn emulate_drivers(
    qv: &QuantaVirt,
    files: &[ffs::FfsFile],
    o: &DriverOptions<'_>,
) -> Result<DriverEmulation> {
    let started = Instant::now();
    let all = dxe_drivers(files, o.arch);
    let selected: Vec<&ffs::FfsFile> = all
        .iter()
        .copied()
        .filter(|f| {
            o.only.is_none_or(|n| {
                f.label()
                    .to_ascii_lowercase()
                    .contains(&n.to_ascii_lowercase())
            })
        })
        .take(o.max_drivers)
        .collect();
    let skipped = files
        .iter()
        .filter(|f| matches!(f.file_type, 0x07 | 0x0c))
        .count()
        - selected.len();
    let mut runs: Vec<DriverRun> = selected
        .iter()
        .enumerate()
        .map(|(i, f)| DriverRun {
            index: i,
            name: f.label(),
            guid: f.guid.clone(),
            load: None,
            start: None,
            outcome: "not-run".into(),
            calls: Vec::new(),
            installs: Vec::new(),
        })
        .collect();
    let template = vars_template(qv, o.arch, o.firmware)?;
    let mut notes = Vec::new();
    let mut firmware = String::new();
    let mut next = 0usize;
    let mut boots = 0usize;
    while next < selected.len() {
        if started.elapsed() > o.budget {
            notes.push(format!(
                "Time budget reached; {} driver(s) not run.",
                selected.len() - next
            ));
            break;
        }
        boots += 1;
        let first = next;
        let mut files_out = vec![(
            format!("EFI/BOOT/{}", o.arch.boot_file()),
            harness(o.arch).to_vec(),
        )];
        let mut job = String::new();
        for (i, f) in selected.iter().enumerate().skip(next) {
            let name = format!("D{i:04}.EFI");
            job.push_str(&format!(
                "DRIVER {i} {} \\QW\\{name}\n",
                o.driver_timeout_secs
            ));
            files_out.push((format!("QW/{name}"), f.pe.clone().unwrap_or_default()));
        }
        files_out.push(("QW/JOB.TXT".into(), job.into_bytes()));
        let idle = Duration::from_secs(o.driver_timeout_secs * 3 + 60);
        let remaining = o
            .budget
            .saturating_sub(started.elapsed())
            .max(Duration::from_secs(60));
        let run = boot(
            qv,
            o.arch,
            o.firmware,
            o.work,
            &template,
            &files_out,
            (remaining, idle),
        )?;
        if firmware.is_empty() {
            if let Some((fw, _)) = ready(&run.lines) {
                firmware = fw;
            }
        }
        let mut current: Option<usize> = None;
        let mut done = false;
        let mut refused: Option<usize> = None;
        for l in run.lines.iter().filter_map(|l| qwh(l)) {
            if l == "DONE" {
                done = true;
                continue;
            }
            let Some(rest) = l.strip_prefix("DRV ") else {
                continue;
            };
            let mut p = rest.splitn(3, ' ');
            let (Some(i), Some(what)) = (p.next().and_then(|i| i.parse::<usize>().ok()), p.next())
            else {
                continue;
            };
            let arg = p.next().unwrap_or("");
            let Some(r) = runs.get_mut(i) else { continue };
            match what {
                "BEGIN" => {
                    current = Some(i);
                    r.outcome = "reset".into();
                }
                "LOAD" => {
                    let s = u64::from_str_radix(arg, 16).unwrap_or(u64::MAX);
                    if i > first && (s == EFI_ACCESS_DENIED || s == EFI_SECURITY_VIOLATION) {
                        // An earlier driver in this boot changed how the
                        // platform judges images (its own image verifier,
                        // its own variable services): run the rest on a
                        // fresh machine.
                        r.outcome = "not-run".into();
                        refused = Some(i);
                        break;
                    }
                    r.load = Some(status_name(s));
                    if s != 0 {
                        r.outcome = "not-loaded".into();
                        current = None;
                        next = i + 1;
                    }
                }
                "START" => {
                    r.start = Some(status_name(
                        u64::from_str_radix(arg, 16).unwrap_or(u64::MAX),
                    ));
                    r.outcome = "returned".into();
                }
                "CALL" => {
                    let mut c = arg.split_whitespace();
                    if let (Some(f), Some(g), Some(s)) = (c.next(), c.next(), c.next()) {
                        r.calls.push(ProtocolCall {
                            function: f.into(),
                            guid: g.into(),
                            status: status_name(u64::from_str_radix(s, 16).unwrap_or(u64::MAX)),
                        });
                    }
                }
                "INSTALL" => r.installs.push(arg.to_string()),
                "END" => {
                    current = None;
                    next = i + 1;
                }
                "READ-FAILED" => {
                    r.outcome = "not-loaded".into();
                    next = i + 1;
                }
                _ => {}
            }
        }
        if let Some(i) = refused {
            notes.push(format!(
                "After {} ran, the platform refused to load further images; the twin restarted from {}.",
                runs[i - 1].name, runs[i].name
            ));
            next = i;
            continue;
        }
        if done {
            break;
        }
        match current {
            Some(i) => {
                // The driver that was running when the machine stopped.
                runs[i].outcome = match run.exit {
                    Exit::Exited(_) => "reset".into(),
                    _ => "hung".into(),
                };
                next = i + 1;
            }
            None if next >= selected.len() => break,
            None => {
                if boots > 1 && run.lines.iter().all(|l| qwh(l).is_none()) {
                    bail!("the driver twin did not start the harness ({:?})", run.exit);
                }
            }
        }
        if boots > selected.len() + 5 {
            notes.push("Stopped restarting the twin: no progress.".into());
            break;
        }
    }
    Ok(DriverEmulation {
        arch: o.arch,
        firmware,
        drivers: runs,
        skipped,
        boots,
        elapsed_secs: started.elapsed().as_secs(),
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_harness_lines() {
        let lines = vec![
            "garbage \x1b[0mQWH:READY vendor=EDK II revision=00010000 secureboot=1".to_string(),
            "QWH:VERIFY \\QW\\P0.EFI 0000000000000000".into(),
        ];
        assert_eq!(ready(&lines), Some(("EDK II".into(), true)));
        assert_eq!(qwh(&lines[1]), Some("VERIFY \\QW\\P0.EFI 0000000000000000"));
        assert_eq!(
            status_name(EFI_SECURITY_VIOLATION),
            "EFI_SECURITY_VIOLATION"
        );
        assert!(crypto_protocol("47889FB2-D671-4FAB-A0CA-DF0E44DF70D6").is_some());
    }

    #[test]
    fn the_security_driver_is_found_by_guid_then_name() {
        let pe = harness(Arch::X86_64).to_vec();
        let file = |guid: &str, name: &str| ffs::FfsFile {
            guid: guid.into(),
            file_type: 0x07,
            name: Some(name.into()),
            pe: Some(pe.clone()),
            signature_lists: None,
        };
        let files = vec![
            file("11111111-1111-1111-1111-111111111111", "PcRtc"),
            file(
                "22222222-2222-2222-2222-222222222222",
                "VendorImageVerificationDxe",
            ),
            file(SECURITY_STUB_DXE, "SecurityStubDxe"),
        ];
        assert_eq!(
            security_driver(&files, Arch::X86_64).unwrap().guid,
            SECURITY_STUB_DXE
        );
        assert_eq!(
            security_driver(&files[..2], Arch::X86_64).unwrap().label(),
            files[1].label()
        );
        assert!(security_driver(&files[..1], Arch::X86_64).is_none());
        assert!(security_driver(&files, Arch::Aarch64).is_none());
    }

    #[test]
    fn harness_binaries_are_efi_applications_for_their_architecture() {
        for (bin, machine) in [(HARNESS_X86_64, 0x8664u16), (HARNESS_AARCH64, 0xaa64)] {
            let pe = u32::from_le_bytes(bin[0x3c..0x40].try_into().unwrap()) as usize;
            assert_eq!(&bin[pe..pe + 4], b"PE\0\0");
            assert_eq!(u16::from_le_bytes([bin[pe + 4], bin[pe + 5]]), machine);
            // Subsystem: EFI application.
            assert_eq!(
                u16::from_le_bytes([bin[pe + 24 + 68], bin[pe + 24 + 69]]),
                10
            );
        }
    }
}
