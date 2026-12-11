//! QuantaVirt QEMU: locating an installation and running a machine with its
//! serial console on a pipe.
//!
//! QuantaVirt QEMU is Dyber's QEMU build (QEMU 11.1 with post-quantum TLS for
//! migration, VNC, NBD and chardevs). Its release package installs under
//! `/opt/quantavirt/qemu` and carries `qemu-system-x86_64`,
//! `qemu-system-aarch64` and the EDK II firmware (OVMF / AAVMF) twins boot.
//! Any QEMU with the same layout works; the report names what ran.

use anyhow::{anyhow, bail, Context, Result};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

pub const DEFAULT_PREFIX: &str = "/opt/quantavirt/qemu";
pub const RELEASES: &str = "https://github.com/dyber-pqc/qemu/releases";

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub fn name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86_64",
            Arch::Aarch64 => "aarch64",
        }
    }
    /// Default removable-media boot file name.
    pub fn boot_file(self) -> &'static str {
        match self {
            Arch::X86_64 => "BOOTX64.EFI",
            Arch::Aarch64 => "BOOTAA64.EFI",
        }
    }
    /// IMAGE_FILE_MACHINE_*.
    pub fn pe_machine(self) -> u16 {
        match self {
            Arch::X86_64 => 0x8664,
            Arch::Aarch64 => 0xaa64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct QuantaVirt {
    pub prefix: PathBuf,
    /// First line of `qemu-system-* --version`.
    pub version: String,
}

impl QuantaVirt {
    /// `explicit`, then `$QW_QEMU_DIR`, then the QuantaVirt QEMU prefix, then a
    /// `qemu-system-x86_64` on PATH (its `../share/qemu` must hold firmware).
    pub fn locate(explicit: Option<&Path>) -> Result<QuantaVirt> {
        let mut tried = Vec::new();
        let mut candidates: Vec<PathBuf> = Vec::new();
        if let Some(p) = explicit {
            candidates.push(p.to_path_buf());
        }
        if let Ok(p) = std::env::var("QW_QEMU_DIR") {
            candidates.push(PathBuf::from(p));
        }
        candidates.push(PathBuf::from(DEFAULT_PREFIX));
        if let Some(path) = std::env::var_os("PATH") {
            for d in std::env::split_paths(&path) {
                if d.join(exe("qemu-system-x86_64")).is_file() {
                    if let Some(prefix) = d.parent() {
                        candidates.push(prefix.to_path_buf());
                    }
                }
            }
        }
        for c in candidates {
            let bin = c.join("bin").join(exe("qemu-system-x86_64"));
            let alt = c.join("bin").join(exe("qemu-system-aarch64"));
            if bin.is_file() || alt.is_file() {
                let probe = if bin.is_file() { bin } else { alt };
                let version = Command::new(&probe)
                    .arg("--version")
                    .output()
                    .ok()
                    .and_then(|o| String::from_utf8(o.stdout).ok())
                    .and_then(|s| s.lines().next().map(str::to_string))
                    .unwrap_or_else(|| "unknown version".into());
                return Ok(QuantaVirt { prefix: c, version });
            }
            tried.push(c.display().to_string());
        }
        bail!(
            "QuantaVirt QEMU not found (looked in {}). Install a release from {RELEASES} \
             (or pass --qemu <prefix> / set QW_QEMU_DIR)",
            tried.join(", ")
        )
    }

    pub fn system(&self, arch: Arch) -> Result<PathBuf> {
        self.system_named(arch.name())
    }

    /// `qemu-system-<target>` of this installation.
    pub fn system_named(&self, target: &str) -> Result<PathBuf> {
        let p = self
            .prefix
            .join("bin")
            .join(exe(&format!("qemu-system-{target}")));
        if !p.is_file() {
            bail!("{} has no qemu-system-{target}", self.prefix.display());
        }
        Ok(p)
    }

    /// A firmware file from `share/qemu`, decompressing a `.bz2`-less name
    /// only (QuantaVirt QEMU ships them uncompressed).
    pub fn firmware(&self, name: &str) -> Result<PathBuf> {
        for dir in ["share/qemu", "share/quantavirt", "pc-bios"] {
            let p = self.prefix.join(dir).join(name);
            if p.is_file() {
                return Ok(p);
            }
        }
        bail!("firmware {name} not found under {}", self.prefix.display())
    }
}

fn exe(name: &str) -> String {
    if cfg!(windows) {
        format!("{name}.exe")
    } else {
        name.to_string()
    }
}

/// Whether hardware acceleration is usable for `arch` on this host.
pub fn kvm_usable(arch: Arch) -> bool {
    let host = if cfg!(target_arch = "x86_64") {
        Arch::X86_64
    } else if cfg!(target_arch = "aarch64") {
        Arch::Aarch64
    } else {
        return false;
    };
    host == arch
        && cfg!(target_os = "linux")
        && std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub enum Exit {
    /// The guest powered off or reset (QEMU runs with `-no-reboot`).
    Exited(Option<i32>),
    /// No console output for the idle limit.
    Stalled,
    /// The overall limit was reached.
    TimedOut,
}

pub struct Run {
    pub lines: Vec<String>,
    pub exit: Exit,
    pub elapsed: Duration,
}

/// Run `binary args`, collecting console lines until the guest exits, goes
/// quiet for `idle`, or `total` passes. `on_line` sees each line as it
/// arrives and may ask to stop early (returns false).
pub fn run(
    binary: &Path,
    args: &[String],
    total: Duration,
    idle: Duration,
    mut on_line: impl FnMut(&str) -> bool,
) -> Result<Run> {
    let started = Instant::now();
    let mut child = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {}", binary.display()))?;
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let stderr = child.stderr.take().ok_or_else(|| anyhow!("no stderr"))?;
    let (tx, rx) = mpsc::channel::<String>();
    let tx2 = tx.clone();
    std::thread::spawn(move || {
        // Console output is not always UTF-8 or newline-terminated per line.
        let mut r = BufReader::new(stdout);
        let mut buf = Vec::new();
        while r
            .read_until(b'\n', &mut buf)
            .map(|n| n > 0)
            .unwrap_or(false)
        {
            let line = String::from_utf8_lossy(&buf).replace(['\r', '\n'], "");
            if tx.send(line).is_err() {
                break;
            }
            buf.clear();
        }
    });
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if tx2.send(format!("[qemu] {line}")).is_err() {
                break;
            }
        }
    });
    let mut lines = Vec::new();
    let mut last = Instant::now();
    let exit = loop {
        if started.elapsed() > total {
            break Exit::TimedOut;
        }
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(line) => {
                last = Instant::now();
                let go_on = on_line(&line);
                lines.push(line);
                if !go_on {
                    break Exit::Exited(None);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(st) = child.try_wait()? {
                    // Drain what is left.
                    while let Ok(l) = rx.recv_timeout(Duration::from_millis(200)) {
                        on_line(&l);
                        lines.push(l);
                    }
                    break Exit::Exited(st.code());
                }
                if last.elapsed() > idle {
                    break Exit::Stalled;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let st = child.wait()?;
                break Exit::Exited(st.code());
            }
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Ok(Run {
        lines,
        exit,
        elapsed: started.elapsed(),
    })
}
