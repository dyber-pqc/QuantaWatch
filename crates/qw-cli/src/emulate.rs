//! `qw emulate <image>`: run a firmware image on the emulated product its
//! origin calls for (a UEFI platform twin, an embedded-Linux device twin) on
//! QuantaVirt QEMU, and report what the running firmware does with
//! cryptography. `--plan` only says which products the image runs on.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Args;

#[derive(Args)]
pub struct EmulateArgs {
    /// Firmware image: a UEFI capsule or flash image, a variable store, an
    /// embedded-Linux firmware or root file system
    pub image: PathBuf,
    /// Only analyze the image and print the products it runs on
    #[arg(long)]
    pub plan: bool,
    /// QuantaVirt QEMU (or another QEMU) installation prefix (default: $QW_QEMU_DIR, then
    /// /opt/quantavirt/qemu, then qemu-system-* on PATH)
    #[arg(long, value_name = "DIR")]
    pub qemu: Option<PathBuf>,
    /// UEFI platform CPU (x86_64 or aarch64) when the image does not say,
    /// e.g. for a variable store on its own
    #[arg(long)]
    pub arch: Option<String>,
    /// EDK II code flash for UEFI twins instead of the emulator's own (e.g.
    /// a Secure Boot-capable AArch64 build)
    #[arg(long, value_name = "FILE")]
    pub uefi_code: Option<PathBuf>,
    /// Empty variable store matching --uefi-code
    #[arg(long, value_name = "FILE")]
    pub uefi_vars: Option<PathBuf>,
    /// Emulation kernel for Linux twins (default: $QW_EMU_KERNEL_<ARCH>,
    /// then <qemu prefix>/share/quantawatch/quantawatch-emu-kernel-<arch>)
    #[arg(long, value_name = "FILE")]
    pub kernel: Option<PathBuf>,
    /// An EFI image (bootloader, driver, option ROM) to submit to the
    /// platform's Secure Boot policy; repeatable
    #[arg(long = "candidate", value_name = "FILE")]
    pub candidates: Vec<PathBuf>,
    /// Skip the Secure Boot policy twin
    #[arg(long)]
    pub no_secure_boot: bool,
    /// Do not also ask the image's own security driver (SecurityStubDxe)
    #[arg(long)]
    pub no_image_verifier: bool,
    /// Take the security driver to ask from this firmware image (for
    /// example the platform's BIOS when the image is a key store)
    #[arg(long, value_name = "FILE")]
    pub verifier_from: Option<PathBuf>,
    /// Skip DXE driver emulation
    #[arg(long)]
    pub no_drivers: bool,
    /// Skip embedded-Linux twins
    #[arg(long)]
    pub no_linux: bool,
    /// Run at most this many drivers
    #[arg(long, default_value_t = 64)]
    pub max_drivers: usize,
    /// Only drivers whose name or GUID contains this text
    #[arg(long, value_name = "TEXT")]
    pub driver: Option<String>,
    /// Watchdog per driver, seconds
    #[arg(long, default_value_t = 10)]
    pub driver_timeout: u64,
    /// Time for all driver emulation, seconds
    #[arg(long, default_value_t = 1800)]
    pub driver_budget: u64,
    /// Seconds a Linux twin gets to start its services before ports are read
    #[arg(long, default_value_t = 45)]
    pub settle: u64,
    /// Keep the twins' disks, variable stores and initramfs here
    #[arg(long, value_name = "DIR")]
    pub work_dir: Option<PathBuf>,
    /// Print the full report as JSON
    #[arg(long)]
    pub json: bool,
    /// Write the report (JSON) to a file
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Exit non-zero when a finding at or above this severity is found
    /// (info, low, medium, high, critical)
    #[arg(long, value_name = "SEVERITY")]
    pub fail_on: Option<String>,
}

fn severity_rank(s: &str) -> Option<u8> {
    Some(match s.to_ascii_lowercase().as_str() {
        "info" => 0,
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => return None,
    })
}

pub async fn run(a: EmulateArgs) -> Result<i32> {
    let data = std::fs::read(&a.image).with_context(|| format!("reading {}", a.image.display()))?;
    let artifact = a.image.display().to_string();
    let fail_rank = match &a.fail_on {
        Some(s) => Some(severity_rank(s).ok_or_else(|| anyhow::anyhow!("unknown severity '{s}'"))?),
        None => None,
    };
    let arch = match a.arch.as_deref() {
        None => None,
        Some("x86_64") | Some("x64") | Some("amd64") => Some(qw_emu::qemu::Arch::X86_64),
        Some("aarch64") | Some("arm64") | Some("aa64") => Some(qw_emu::qemu::Arch::Aarch64),
        Some(o) => anyhow::bail!("unknown --arch '{o}' (x86_64 or aarch64)"),
    };
    if a.plan {
        let an = qw_emu::analyze(&artifact, &data, arch);
        if a.json {
            println!("{}", serde_json::to_string_pretty(&an.plan)?);
        } else {
            print_plan(&an.plan);
        }
        return Ok(0);
    }
    let mut candidates = Vec::new();
    for c in &a.candidates {
        let bytes = std::fs::read(c).with_context(|| format!("reading {}", c.display()))?;
        let name = c
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        candidates.push((name, bytes));
    }
    let verifier_from = match &a.verifier_from {
        Some(p) => Some((
            p.display().to_string(),
            std::fs::read(p).with_context(|| format!("reading {}", p.display()))?,
        )),
        None => None,
    };
    let o = qw_emu::Options {
        qemu: a.qemu,
        arch,
        uefi_firmware: qw_emu::uefi::PlatformFirmware {
            code: a.uefi_code,
            vars_template: a.uefi_vars,
        },
        kernel: a.kernel,
        candidates,
        secure_boot: !a.no_secure_boot,
        image_verifier: !a.no_image_verifier,
        verifier_from,
        drivers: !a.no_drivers,
        linux: !a.no_linux,
        max_drivers: a.max_drivers,
        driver_timeout_secs: a.driver_timeout,
        driver_budget: Duration::from_secs(a.driver_budget),
        driver_filter: a.driver,
        linux_settle_secs: a.settle,
        linux_timeout_secs: a.settle + 240,
        work_dir: a.work_dir,
    };
    let e = qw_emu::emulate(&artifact, &data, &o).await?;
    let json = serde_json::to_string_pretty(&e)?;
    if let Some(out) = &a.output {
        if let Some(dir) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(out, &json)?;
        eprintln!("Report written to {}", out.display());
    }
    if a.json {
        println!("{json}");
    } else {
        print_report(&e);
    }
    let worst = e
        .findings
        .iter()
        .filter_map(|f| severity_rank(&format!("{:?}", f.severity)))
        .max();
    Ok(match (fail_rank, worst) {
        (Some(t), Some(w)) if w >= t => 2,
        _ => 0,
    })
}

fn print_plan(p: &qw_emu::Plan) {
    println!("QuantaWatch firmware emulation plan: {}", p.artifact);
    if p.products.is_empty() {
        println!("  No emulated product runs this image.");
    }
    for prod in &p.products {
        println!("  Product: {} - {}", prod.name(), prod.describe());
    }
    if p.uefi_drivers > 0 {
        println!("  UEFI DXE drivers to emulate: {}", p.uefi_drivers);
    }
    if !p.secure_boot_variables.is_empty() {
        println!(
            "  Secure Boot variables to enroll: {}",
            p.secure_boot_variables.join(", ")
        );
    }
    for k in &p.key_files {
        println!("  Key file: {k}");
    }
    for r in &p.rootfs {
        println!("  Root file system: {r}");
    }
    for u in &p.unsupported {
        println!("  Not runnable here: {u}");
    }
}

fn print_report(e: &qw_emu::Emulation) {
    print_plan(&e.plan);
    println!("  Emulator: {} ({})", e.emulator, e.emulator_prefix);
    if let Some(t) = &e.secure_boot {
        println!();
        println!(
            "Secure Boot twin ({}, firmware {}):",
            t.arch.name(),
            t.firmware
        );
        println!("  Keys enrolled from: {}", t.keys_source);
        println!(
            "  Secure Boot active: {}   enforcing: {}",
            t.secure_boot_active,
            match t.enforcing {
                Some(true) => "yes",
                Some(false) => "NO",
                None => "unknown",
            }
        );
        let verdict = |r: &qw_emu::uefi::VerifyResult| match (&r.status, r.admitted) {
            (Some(s), Some(true)) => format!("admitted ({s})"),
            (Some(s), _) => format!("rejected ({s})"),
            _ => "no result".into(),
        };
        for r in &t.results {
            println!("  {:<9} {:<62} {}", r.kind, r.name, verdict(r));
        }
        if let Some(v) = &t.image_verifier {
            println!();
            println!(
                "  Image's own verifier: {} ({}) from {}   installed: {}   enforcing: {}",
                v.driver,
                v.guid,
                v.source,
                v.installed,
                match v.enforcing {
                    Some(true) => "yes",
                    Some(false) => "NO",
                    None => "unknown",
                }
            );
            if v.installed {
                for r in &v.results {
                    println!("  {:<9} {:<62} {}", r.kind, r.name, verdict(r));
                }
            }
        }
        for n in &t.notes {
            println!("  note: {n}");
        }
    }
    if let Some(d) = &e.drivers {
        println!();
        println!(
            "Driver emulation ({}, {} boot(s), {}s): {} driver(s) run",
            d.arch.name(),
            d.boots,
            d.elapsed_secs,
            d.drivers.len()
        );
        for r in &d.drivers {
            let crypto: Vec<&str> = r
                .installs
                .iter()
                .filter_map(|g| qw_emu::uefi::crypto_protocol(g))
                .chain(
                    r.calls
                        .iter()
                        .filter(|c| c.status == "EFI_SUCCESS")
                        .filter_map(|c| qw_emu::uefi::crypto_protocol(&c.guid)),
                )
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            println!(
                "  {:<40} {:<10} {} lookups, {} installs{}",
                r.name,
                r.outcome,
                r.calls.len(),
                r.installs.len(),
                if crypto.is_empty() {
                    String::new()
                } else {
                    format!("  crypto: {}", crypto.join("; "))
                }
            );
        }
        for n in &d.notes {
            println!("  note: {n}");
        }
    }
    for t in &e.linux {
        println!();
        println!(
            "Linux twin: {} on {} ({}s)",
            t.rootfs, t.machine, t.elapsed_secs
        );
        println!(
            "  Booted: {}   kernel {}   init {}",
            t.booted,
            t.kernel_release.as_deref().unwrap_or("?"),
            t.init
        );
        println!(
            "  Listening (reachable): {:?}   loopback only: {:?}",
            t.listening, t.loopback_only
        );
        for s in &t.services {
            println!(
                "  tcp/{:<6} {:<12} {} finding(s)",
                s.port, s.protocol, s.findings
            );
        }
        for c in &t.configured {
            let started = !t.not_started.contains(c);
            println!(
                "  configured: {:<14} {}/{:<6} {:<11} {}{}",
                c.daemon,
                c.protocol,
                c.port,
                if started { "listening" } else { "NOT STARTED" },
                c.source,
                if c.weak.is_empty() {
                    String::new()
                } else {
                    format!("   weak: {}", c.weak.join(", "))
                }
            );
        }
        for n in &t.notes {
            println!("  note: {n}");
        }
    }
    for err in &e.errors {
        println!();
        println!("Not run: {err}");
    }
    println!();
    println!("Findings: {}", e.findings.len());
    for f in &e.findings {
        println!("  [{:?}] {}", f.severity, f.title);
    }
}
