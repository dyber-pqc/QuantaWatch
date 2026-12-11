//! Embedded-Linux twins: a device's root file system booted on QuantaVirt QEMU
//! with a QuantaWatch kernel for its CPU, its own init started, and the
//! network services it brings up measured with QuantaWatch's TLS and SSH
//! scanners - what the device actually negotiates, not what its files
//! suggest.
//!
//! The root file system (SquashFS 4.0 or a cpio archive, plain, gzip or xz)
//! becomes an initramfs with a small QuantaWatch init in front of the
//! device's own: it mounts the kernel file systems, gives the first network
//! interface the emulator's address, starts a reporter in the background,
//! and hands over to `/sbin/init` (or runs `rcS`). After a settling time the
//! reporter lists the listening TCP ports; QuantaWatch forwards each one to
//! the host through QEMU's monitor and scans it.
//!
//! The network is QEMU user networking with `restrict=on`: the device can
//! reach nothing outside the emulator. Supported CPUs follow QuantaVirt QEMU's
//! targets: x86-64 (and i386 user space), AArch64 (and 32-bit ARM user
//! space via the kernel's compat layer). MIPS and PowerPC devices need a
//! QuantaVirt QEMU build with those targets.

use crate::qemu::{self, Arch, QuantaVirt};
use anyhow::{anyhow, bail, Context, Result};
use qw_scanner::registry::Scanner;
use qw_scanner::scanners::firmware::{lzma, squashfs};
use qw_scanner::types::{Finding, ScanTarget, SshScannerConfig, TlsScannerConfig};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct RootFs {
    pub source: String,
    pub entries: Vec<squashfs::Entry>,
}

impl RootFs {
    pub(crate) fn get(&self, path: &str) -> Option<&squashfs::Entry> {
        self.entries.iter().find(|e| e.path == path)
    }

    /// Follow symlinks inside the file system.
    pub(crate) fn file(&self, path: &str) -> Option<&[u8]> {
        let mut p = path.trim_start_matches('/').to_string();
        for _ in 0..8 {
            match &self.get(&p)?.kind {
                squashfs::Kind::File(d) => return Some(d),
                squashfs::Kind::Symlink(t) => {
                    let joined = if t.starts_with('/') {
                        t.clone()
                    } else {
                        match p.rsplit_once('/') {
                            Some((dir, _)) => format!("{dir}/{t}"),
                            None => t.clone(),
                        }
                    };
                    p = normalize(&joined);
                }
                _ => return None,
            }
        }
        None
    }

    pub(crate) fn exists(&self, path: &str) -> bool {
        self.get(path.trim_start_matches('/')).is_some()
    }
}

/// `a/./b/../c` -> `a/c`, without a leading slash.
fn normalize(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    parts.join("/")
}

/// The emulated CPU (and board) a device's programs run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LinuxCpu {
    X86_64,
    Aarch64,
    /// MIPS32r2 big-endian (most MIPS routers), Malta board.
    Mips,
    /// MIPS32r2 little-endian, Malta board.
    Mipsel,
    Mips64,
    Mips64el,
}

impl LinuxCpu {
    /// QuantaVirt QEMU target, kernel and product suffix.
    pub fn name(self) -> &'static str {
        match self {
            LinuxCpu::X86_64 => "x86_64",
            LinuxCpu::Aarch64 => "aarch64",
            LinuxCpu::Mips => "mips",
            LinuxCpu::Mipsel => "mipsel",
            LinuxCpu::Mips64 => "mips64",
            LinuxCpu::Mips64el => "mips64el",
        }
    }
    pub fn board(self) -> &'static str {
        match self {
            LinuxCpu::X86_64 => "q35",
            LinuxCpu::Aarch64 => "virt",
            _ => "malta",
        }
    }
    fn machine_args(self) -> Vec<String> {
        let cpu = match self {
            LinuxCpu::X86_64 | LinuxCpu::Aarch64 => "max",
            LinuxCpu::Mips | LinuxCpu::Mipsel => "24Kf",
            LinuxCpu::Mips64 | LinuxCpu::Mips64el => "MIPS64R2-generic",
        };
        ["-machine", self.board(), "-cpu", cpu]
            .map(String::from)
            .to_vec()
    }
    fn console(self) -> &'static str {
        match self {
            LinuxCpu::Aarch64 => "ttyAMA0",
            _ => "ttyS0",
        }
    }
    /// Guest memory, MiB (Malta's 32-bit kernels map 256 MiB directly).
    fn memory(self) -> u32 {
        match self {
            LinuxCpu::Mips | LinuxCpu::Mipsel => 256,
            LinuxCpu::Mips64 | LinuxCpu::Mips64el => 512,
            _ => 1024,
        }
    }
    /// The host architecture KVM could accelerate, if any.
    fn kvm(self) -> Option<Arch> {
        match self {
            LinuxCpu::X86_64 => Some(Arch::X86_64),
            LinuxCpu::Aarch64 => Some(Arch::Aarch64),
            _ => None,
        }
    }
}

/// CPU of the root file system's programs, from an ELF header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ElfArch {
    pub machine: String,
    pub bits: u8,
    pub big_endian: bool,
    /// The QuantaVirt QEMU target that runs it, if any.
    pub runs_on: Option<LinuxCpu>,
}

pub fn elf_arch(elf: &[u8]) -> Option<ElfArch> {
    if elf.get(..4)? != b"\x7fELF" {
        return None;
    }
    let bits = match elf[4] {
        1 => 32,
        2 => 64,
        _ => return None,
    };
    let be = elf[5] == 2;
    let m = if be {
        u16::from_be_bytes([elf[18], elf[19]])
    } else {
        u16::from_le_bytes([elf[18], elf[19]])
    };
    let (machine, runs_on) = match m {
        0x3e => ("x86-64", Some(LinuxCpu::X86_64)),
        0x03 => ("i386", Some(LinuxCpu::X86_64)),
        0xb7 => ("aarch64", (!be).then_some(LinuxCpu::Aarch64)),
        0x28 => ("arm", (!be).then_some(LinuxCpu::Aarch64)),
        // ELFCLASS32 covers o32 and n32; both run on the matching kernel.
        0x08 => (
            "mips",
            Some(match (bits, be) {
                (32, true) => LinuxCpu::Mips,
                (32, false) => LinuxCpu::Mipsel,
                (_, true) => LinuxCpu::Mips64,
                (_, false) => LinuxCpu::Mips64el,
            }),
        ),
        0x14 => ("powerpc", None),
        0x15 => ("powerpc64", None),
        0xf3 => ("riscv", None),
        _ => ("other", None),
    };
    Some(ElfArch {
        machine: machine.into(),
        bits,
        big_endian: be,
        runs_on,
    })
}

// ------------------------------------------------------------ extraction

fn cpio_read(b: &[u8]) -> Option<Vec<squashfs::Entry>> {
    let mut out = Vec::new();
    let mut o = 0usize;
    while o + 110 <= b.len() && out.len() < 200_000 {
        let h = &b[o..o + 110];
        if &h[..6] != b"070701" && &h[..6] != b"070702" {
            return None;
        }
        let field = |i: usize| -> Option<usize> {
            usize::from_str_radix(std::str::from_utf8(&h[6 + i * 8..14 + i * 8]).ok()?, 16).ok()
        };
        let (mode, size, namesize) = (field(1)?, field(6)?, field(11)?);
        let name = b.get(o + 110..o + 110 + namesize.saturating_sub(1))?;
        let name = String::from_utf8_lossy(name)
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        let data_start = (o + 110 + namesize + 3) & !3;
        let data = b.get(data_start..data_start.checked_add(size)?)?;
        if name == "TRAILER!!!" {
            return Some(out);
        }
        let kind = match mode & 0o170000 {
            0o040000 => squashfs::Kind::Dir,
            0o100000 => squashfs::Kind::File(data.to_vec()),
            0o120000 => squashfs::Kind::Symlink(String::from_utf8_lossy(data).to_string()),
            _ => squashfs::Kind::Special,
        };
        if !name.is_empty() && name != "." {
            out.push(squashfs::Entry {
                path: name,
                mode: (mode & 0o7777) as u16,
                kind,
            });
        }
        o = (data_start + size + 3) & !3;
    }
    (!out.is_empty()).then_some(out)
}

/// Root file systems found in `image`, largest first.
pub fn find_rootfs(image: &[u8], cap: usize) -> Vec<RootFs> {
    let mut out = Vec::new();
    for o in memchr_iter(image, b"hsqs") {
        if !squashfs::is_v4(&image[o..]) {
            continue;
        }
        if let Some(img) = squashfs::read(&image[o..], cap) {
            if !img.entries.is_empty() {
                out.push(RootFs {
                    source: format!("SquashFS ({}) at 0x{o:x}", img.compression),
                    entries: img.entries,
                });
            }
        }
    }
    for o in memchr_iter(image, b"070701") {
        if o == 0 || image.get(o.wrapping_sub(1)) == Some(&0) {
            if let Some(e) = cpio_read(&image[o..]) {
                out.push(RootFs {
                    source: format!("cpio at 0x{o:x}"),
                    entries: e,
                });
                break;
            }
        }
    }
    for o in memchr_iter(image, &[0x1f, 0x8b, 0x08]) {
        if let Some(d) = lzma::decompress_gzip(&image[o..], cap) {
            if let Some(e) = cpio_read(&d) {
                out.push(RootFs {
                    source: format!("gzip cpio at 0x{o:x}"),
                    entries: e,
                });
            }
        }
    }
    for o in memchr_iter(image, &[0xfd, b'7', b'z', b'X', b'Z', 0]) {
        if let Some(d) = lzma::decompress_xz(&image[o..], cap) {
            if let Some(e) = cpio_read(&d) {
                out.push(RootFs {
                    source: format!("xz cpio at 0x{o:x}"),
                    entries: e,
                });
            }
        }
    }
    out.retain(|r| r.exists("bin/sh") || r.exists("bin/busybox") || r.exists("sbin/init"));
    out.sort_by_key(|r| std::cmp::Reverse(r.entries.len()));
    out
}

fn memchr_iter<'a>(hay: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    let mut start = 0usize;
    std::iter::from_fn(move || {
        let i = hay
            .get(start..)?
            .windows(needle.len())
            .position(|w| w == needle)?;
        let at = start + i;
        start = at + 1;
        Some(at)
    })
}

pub fn rootfs_arch(r: &RootFs) -> Option<ElfArch> {
    for p in ["bin/busybox", "bin/sh", "sbin/init", "init", "bin/ls"] {
        if let Some(a) = r.file(p).and_then(elf_arch) {
            return Some(a);
        }
    }
    r.entries.iter().find_map(|e| match &e.kind {
        squashfs::Kind::File(d) => elf_arch(d),
        _ => None,
    })
}

// ------------------------------------------------------------ initramfs

const INIT: &str = r#"#!/bin/sh
# QuantaWatch emulation init: kernel file systems, the emulator's network
# address, a background reporter, then the device's own init.
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc 2>/dev/null
mount -t sysfs sysfs /sys 2>/dev/null
mount -t devtmpfs devtmpfs /dev 2>/dev/null
mkdir -p /dev/pts /tmp /var/run /var/lock /run 2>/dev/null
mount -t devpts devpts /dev/pts 2>/dev/null
mount -t tmpfs tmpfs /tmp 2>/dev/null
qw_net() {
  for d in br-lan eth0; do
    [ -e /sys/class/net/$d ] || continue
    ip link set $d up 2>/dev/null || ifconfig $d up 2>/dev/null
    ip addr add 10.0.2.15/24 dev $d 2>/dev/null || ifconfig $d 10.0.2.15 netmask 255.255.255.0 2>/dev/null
    return 0
  done
}
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up 2>/dev/null
qw_net
echo "QWL:UP $(uname -r 2>/dev/null)"
(
  sleep @SETTLE@
  qw_net
  echo "QWL:TCP"
  cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | while read l; do echo "QWL:N $l"; done
  echo "QWL:READY"
) > /dev/console 2>&1 &
@START@
echo "QWL:NO-INIT"
while true; do sleep 3600; done
"#;

fn start_command(r: &RootFs) -> (String, String) {
    for p in ["sbin/init", "etc/preinit", "init", "linuxrc"] {
        if r.file(p).is_some() {
            return (format!("exec /{p}"), format!("/{p}"));
        }
    }
    for p in ["etc/init.d/rcS", "etc/rc.d/rcS", "etc/rc"] {
        if r.file(p).is_some() {
            return (
                format!("/bin/sh /{p} >/dev/console 2>&1 &"),
                format!("/{p}"),
            );
        }
    }
    (String::new(), "none".into())
}

/// newc cpio of the root file system plus the QuantaWatch init.
pub fn initramfs(r: &RootFs, settle_secs: u64) -> (Vec<u8>, String) {
    let mut out = Vec::new();
    let mut ino = 1u32;
    let mut add = |name: &str, mode: u32, data: &[u8], out: &mut Vec<u8>| {
        let hdr = format!(
            "070701{ino:08x}{mode:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            0, 0, 1, 0, data.len(), 0, 0, 0, 0, name.len() + 1, 0
        );
        ino += 1;
        out.extend(hdr.as_bytes());
        out.extend(name.as_bytes());
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    };
    let mut dirs: BTreeMap<String, ()> = BTreeMap::new();
    for d in ["proc", "sys", "dev", "tmp", "run", "var", "var/run"] {
        dirs.insert(d.into(), ());
    }
    for e in &r.entries {
        if e.path == "qw-init" {
            continue;
        }
        match &e.kind {
            squashfs::Kind::Dir => {
                dirs.remove(&e.path);
                add(&e.path, 0o040000 | u32::from(e.mode), &[], &mut out);
            }
            squashfs::Kind::File(d) => add(&e.path, 0o100000 | u32::from(e.mode), d, &mut out),
            squashfs::Kind::Symlink(t) => add(&e.path, 0o120777, t.as_bytes(), &mut out),
            squashfs::Kind::Special => {}
        }
    }
    for d in dirs.keys() {
        if !r.exists(d) {
            add(d, 0o040755, &[], &mut out);
        }
    }
    let (start, init) = start_command(r);
    let script = INIT
        .replace("@SETTLE@", &settle_secs.to_string())
        .replace("@START@", &start);
    add("qw-init", 0o100755, script.as_bytes(), &mut out);
    add("TRAILER!!!", 0, &[], &mut out);
    (out, init)
}

// ------------------------------------------------------------ run

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Service {
    pub port: u16,
    /// tls, ssh, or other (first bytes did not identify it).
    pub protocol: String,
    pub reachable: bool,
    pub findings: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinuxTwin {
    pub rootfs: String,
    pub arch: ElfArch,
    pub machine: String,
    pub kernel: String,
    pub init: String,
    pub booted: bool,
    pub kernel_release: Option<String>,
    pub listening: Vec<u16>,
    pub loopback_only: Vec<u16>,
    pub services: Vec<Service>,
    /// What the root file system is configured to serve.
    pub configured: Vec<crate::services::Configured>,
    /// Configured services that did not listen in the twin.
    pub not_started: Vec<crate::services::Configured>,
    pub elapsed_secs: u64,
    pub notes: Vec<String>,
    #[serde(skip)]
    pub findings: Vec<Finding>,
}

pub struct LinuxOptions<'a> {
    pub kernel: Option<&'a Path>,
    pub settle_secs: u64,
    pub timeout_secs: u64,
    pub work: &'a Path,
}

/// The QuantaWatch emulation kernel for `arch`: `explicit`, then
/// `$QW_EMU_KERNEL_<ARCH>`, then `<prefix>/share/quantawatch/`.
pub fn kernel_path(qv: &QuantaVirt, arch: LinuxCpu, explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    let var = format!("QW_EMU_KERNEL_{}", arch.name().to_ascii_uppercase());
    if let Ok(p) = std::env::var(&var) {
        return Ok(PathBuf::from(p));
    }
    let name = format!("quantawatch-emu-kernel-{}", arch.name());
    for dir in [
        qv.prefix.join("share/quantawatch"),
        qv.prefix.join("share/qemu"),
    ] {
        let p = dir.join(&name);
        if p.is_file() {
            return Ok(p);
        }
    }
    bail!("no emulation kernel for {} (pass --kernel, set {var}, or install {name} from the QuantaWatch release)", arch.name())
}

fn free_port() -> Result<u16> {
    Ok(TcpListener::bind("127.0.0.1:0")?.local_addr()?.port())
}

/// The device's last console lines, without the reporter's socket table.
fn console_tail(lines: &[String]) -> Vec<String> {
    let mut tail: Vec<String> = lines
        .iter()
        .filter(|l| !l.contains("QWL:N "))
        .rev()
        .take(30)
        .cloned()
        .collect();
    tail.reverse();
    tail
}

/// LISTEN sockets from /proc/net/tcp{,6} lines: (port, reachable from
/// outside the guest).
pub fn listening(lines: &[String]) -> Vec<(u16, bool)> {
    let mut out: BTreeMap<u16, bool> = BTreeMap::new();
    for l in lines.iter().filter_map(|l| l.split("QWL:N ").nth(1)) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 4 || f[3] != "0A" {
            continue;
        }
        let Some((addr, port)) = f[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port, 16) else {
            continue;
        };
        let loopback = addr == "0100007F" || addr == "00000000000000000000000001000000";
        let e = out.entry(port).or_insert(false);
        *e |= !loopback;
    }
    out.into_iter().collect()
}

struct Qmp {
    s: BufReader<TcpStream>,
}

impl Qmp {
    fn connect(port: u16) -> Result<Qmp> {
        let deadline = Instant::now() + Duration::from_secs(20);
        let s = loop {
            match TcpStream::connect(("127.0.0.1", port)) {
                Ok(s) => break s,
                Err(_) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(250))
                }
                Err(e) => return Err(e).context("connecting to the QEMU monitor"),
            }
        };
        s.set_read_timeout(Some(Duration::from_secs(10)))?;
        let mut q = Qmp {
            s: BufReader::new(s),
        };
        q.read()?; // greeting
        q.exec(r#"{"execute":"qmp_capabilities"}"#)?;
        Ok(q)
    }
    fn read(&mut self) -> Result<serde_json::Value> {
        loop {
            let mut line = String::new();
            if self.s.read_line(&mut line)? == 0 {
                bail!("monitor closed");
            }
            let v: serde_json::Value = serde_json::from_str(line.trim())?;
            if v.get("event").is_none() {
                return Ok(v);
            }
        }
    }
    fn exec(&mut self, cmd: &str) -> Result<serde_json::Value> {
        self.s.get_mut().write_all(cmd.as_bytes())?;
        self.s.get_mut().write_all(b"\r\n")?;
        let v = self.read()?;
        if let Some(e) = v.get("error") {
            bail!("monitor: {e}");
        }
        Ok(v)
    }
    fn hmp(&mut self, line: &str) -> Result<String> {
        let cmd = serde_json::json!({"execute": "human-monitor-command", "arguments": {"command-line": line}});
        let v = self.exec(&cmd.to_string())?;
        Ok(v["return"].as_str().unwrap_or("").to_string())
    }
}

fn first_bytes(port: u16) -> Option<Vec<u8>> {
    let mut s =
        TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(5)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let mut buf = [0u8; 64];
    match s.read(&mut buf) {
        Ok(n) => Some(buf[..n].to_vec()),
        Err(_) => Some(Vec::new()),
    }
}

/// Whether a silent server answers plain HTTP.
fn answers_http(port: u16) -> bool {
    let Ok(mut s) =
        TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(5))
    else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    if s.write_all(b"HEAD / HTTP/1.0\r\n\r\n").is_err() {
        return false;
    }
    let mut buf = [0u8; 8];
    matches!(s.read(&mut buf), Ok(n) if n >= 5 && &buf[..5] == b"HTTP/")
}

pub async fn linux_twin(
    qv: &QuantaVirt,
    artifact: &str,
    r: &RootFs,
    o: &LinuxOptions<'_>,
) -> Result<LinuxTwin> {
    let started = Instant::now();
    let arch = rootfs_arch(r).ok_or_else(|| anyhow!("no ELF programs in {}", r.source))?;
    let Some(target) = arch.runs_on else {
        bail!(
            "{} programs ({}-bit, {}) need a QuantaVirt QEMU build with that target; QuantaVirt QEMU runs x86-64, AArch64 and MIPS devices",
            arch.machine,
            arch.bits,
            if arch.big_endian { "big-endian" } else { "little-endian" }
        );
    };
    let kernel = kernel_path(qv, target, o.kernel)?;
    let (cpio, init) = initramfs(r, o.settle_secs);
    let initrd = o.work.join("rootfs.cpio");
    std::fs::write(&initrd, cpio)?;
    let qmp_port = free_port()?;
    let s = |v: &str| v.to_string();
    let mut args = target.machine_args();
    let kvm = target.kvm().is_some_and(qemu::kvm_usable);
    args.extend([s("-accel"), s(if kvm { "kvm" } else { "tcg" })]);
    let console = target.console();
    args.extend([
        s("-m"),
        target.memory().to_string(),
        s("-kernel"),
        kernel.display().to_string(),
        s("-initrd"),
        initrd.display().to_string(),
        s("-append"),
        format!("console={console} rdinit=/qw-init panic=-1 loglevel=3"),
        s("-nodefaults"),
        s("-display"),
        s("none"),
        s("-serial"),
        s("stdio"),
        s("-no-reboot"),
        s("-netdev"),
        s("user,id=n0,restrict=on"),
        s("-device"),
        s("virtio-net-pci,netdev=n0"),
        s("-device"),
        s("virtio-rng-pci"),
        s("-qmp"),
        format!("tcp:127.0.0.1:{qmp_port},server=on,wait=off"),
    ]);
    let mut child = Command::new(qv.system_named(target.name())?)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (tx, rx) = mpsc::channel::<String>();
    let out = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;
    let tx2 = tx.clone();
    std::thread::spawn(move || {
        let mut r = BufReader::new(out);
        let mut buf = Vec::new();
        while r
            .read_until(b'\n', &mut buf)
            .map(|n| n > 0)
            .unwrap_or(false)
        {
            if tx
                .send(String::from_utf8_lossy(&buf).replace(['\r', '\n'], ""))
                .is_err()
            {
                break;
            }
            buf.clear();
        }
    });
    let err = child.stderr.take().ok_or_else(|| anyhow!("no stderr"))?;
    std::thread::spawn(move || {
        for l in BufReader::new(err).lines().map_while(Result::ok) {
            let _ = tx2.send(format!("[qemu] {l}"));
        }
    });
    let mut lines = Vec::new();
    let mut ready = false;
    let deadline = started + Duration::from_secs(o.timeout_secs);
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(l) => {
                let done = l.contains("QWL:READY");
                lines.push(l);
                if done {
                    ready = true;
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if child.try_wait()?.is_some() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let booted = lines.iter().any(|l| l.contains("QWL:UP"));
    let kernel_release = lines
        .iter()
        .find_map(|l| l.split("QWL:UP ").nth(1).map(|s| s.trim().to_string()));
    let mut notes = Vec::new();
    let ports = listening(&lines);
    let mut services = Vec::new();
    let mut findings = Vec::new();
    if ready {
        let mut qmp = Qmp::connect(qmp_port)?;
        for &(port, outside) in &ports {
            if !outside {
                continue;
            }
            let hp = free_port()?;
            let reply = qmp.hmp(&format!(
                "hostfwd_add n0 tcp:127.0.0.1:{hp}-10.0.2.15:{port}"
            ))?;
            if !reply.trim().is_empty() {
                notes.push(format!("forwarding port {port}: {}", reply.trim()));
                continue;
            }
            let first = first_bytes(hp);
            let addr = format!("127.0.0.1:{hp}");
            let (mut protocol, result) = match &first {
                Some(b) if b.starts_with(b"SSH-") => (
                    "ssh",
                    Some(
                        qw_scanner::scanners::ssh::SshScanner::new(SshScannerConfig::default())
                            .scan(&ScanTarget::ssh(&addr))
                            .await,
                    ),
                ),
                Some(b) if b.is_empty() => (
                    "tls",
                    Some(
                        qw_scanner::scanners::tls::TlsScanner::new(TlsScannerConfig::default())
                            .scan(&ScanTarget::tls(&addr))
                            .await,
                    ),
                ),
                Some(_) => ("other", None),
                None => ("unreachable", None),
            };
            let tls_found = matches!(&result, Some(Ok(res)) if !res.findings.is_empty());
            if protocol == "tls" && !tls_found && answers_http(hp) {
                // Silent until spoken to, like TLS, but plaintext HTTP.
                protocol = "http";
            }
            let mut n = 0;
            if let Some(Ok(res)) = result.filter(|_| protocol != "http") {
                for mut f in res.findings {
                    f.asset.location.path =
                        format!("{artifact}!emulated/{}/tcp/{port}", arch.machine);
                    f.asset.location.source_type = "firmware-emulation".into();
                    f.metadata.insert("emulated".into(), "true".into());
                    f.metadata.insert(
                        "emulation_product".into(),
                        format!("linux-{} on {}", target.name(), qv.version),
                    );
                    f.metadata.insert("guest_port".into(), port.to_string());
                    f.metadata.insert("rootfs".into(), r.source.clone());
                    // The scanners saw the forwarded address; name the device.
                    let device = format!("emulated device port {port}");
                    f.title = f
                        .title
                        .replace(&addr, &device)
                        .replace("127.0.0.1", &device);
                    f.description = f
                        .description
                        .replace(&addr, &device)
                        .replace("127.0.0.1", &device);
                    if !f.title.contains(&device) {
                        f.title = format!("{} ({device})", f.title);
                    }
                    f.asset.name = f
                        .asset
                        .name
                        .replace(&addr, &device)
                        .replace("127.0.0.1", &device);
                    findings.push(f);
                    n += 1;
                }
            }
            services.push(Service {
                port,
                protocol: protocol.into(),
                reachable: first.is_some(),
                findings: n,
            });
        }
        if !ports.iter().any(|p| p.1) {
            notes.push(format!(
                "Nothing listens beyond the device's loopback after {} s; console tail: {:?}",
                started.elapsed().as_secs(),
                console_tail(&lines)
            ));
        }
    } else {
        notes.push(format!(
            "The device did not report ready; console tail: {:?}",
            console_tail(&lines)
        ));
    }
    let _ = child.kill();
    let _ = child.wait();
    if lines.iter().any(|l| l.contains("QWL:NO-INIT")) {
        notes.push(
            "The device's init returned or was not found; its services may not have started."
                .into(),
        );
    }
    let configured = crate::services::configured(r);
    let live: Vec<u16> = ports.iter().filter(|p| p.1).map(|p| p.0).collect();
    let not_started: Vec<crate::services::Configured> = configured
        .iter()
        .filter(|c| !live.contains(&c.port))
        .cloned()
        .collect();
    if booted && !not_started.is_empty() {
        notes.push(format!(
            "Configured but not listening in the twin (they may need the vendor's hardware or services the twin lacks; their configured cryptography is still reported): {}.",
            not_started
                .iter()
                .map(|c| format!("{} {}/{} ({})", c.daemon, c.protocol, c.port, c.source))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(LinuxTwin {
        configured,
        not_started,
        rootfs: r.source.clone(),
        arch,
        machine: format!("{} ({})", target.name(), target.board()),
        kernel: kernel.display().to_string(),
        init,
        booted,
        kernel_release,
        listening: ports.iter().filter(|p| p.1).map(|p| p.0).collect(),
        loopback_only: ports.iter().filter(|p| !p.1).map(|p| p.0).collect(),
        services,
        elapsed_secs: started.elapsed().as_secs(),
        notes,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf(machine: u16) -> Vec<u8> {
        let mut e = b"\x7fELF\x02\x01\x01\0".to_vec();
        e.extend([0u8; 8]);
        e.extend(2u16.to_le_bytes());
        e.extend(machine.to_le_bytes());
        e.extend([0u8; 40]);
        e
    }

    #[test]
    fn rootfs_from_squashfs_arch_and_initramfs() {
        let busybox = elf(0xb7);
        let fs = squashfs::build_test_image(&[
            ("bin/busybox", Some(&busybox[..]), None),
            ("bin/sh", None, Some("busybox")),
            ("sbin/init", None, Some("../bin/busybox")),
            (
                "etc/inittab",
                Some(&b"::sysinit:/etc/init.d/rcS\n"[..]),
                None,
            ),
        ]);
        let mut image = vec![0u8; 4096];
        image.extend(fs);
        let roots = find_rootfs(&image, 1 << 24);
        assert_eq!(roots.len(), 1);
        let a = rootfs_arch(&roots[0]).unwrap();
        assert_eq!(a.machine, "aarch64");
        assert_eq!(a.runs_on, Some(LinuxCpu::Aarch64));
        let (cpio, init) = initramfs(&roots[0], 30);
        assert_eq!(init, "/sbin/init");
        let back = cpio_read(&cpio).unwrap();
        let qw = back.iter().find(|e| e.path == "qw-init").unwrap();
        let squashfs::Kind::File(script) = &qw.kind else {
            panic!()
        };
        let script = String::from_utf8_lossy(script);
        assert!(script.contains("exec /sbin/init") && script.contains("sleep 30"));
        assert!(back
            .iter()
            .any(|e| e.path == "proc" && e.kind == squashfs::Kind::Dir));
        assert!(back
            .iter()
            .any(|e| e.path == "bin/sh" && e.kind == squashfs::Kind::Symlink("busybox".into())));
        assert_eq!(elf_arch(&elf(0xf3)).unwrap().runs_on, None);
    }

    #[test]
    fn listening_ports_from_proc_net_tcp() {
        let lines: Vec<String> = [
            "QWL:N sl  local_address rem_address   st tx_queue rx_queue",
            "QWL:N 0: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 1",
            "QWL:N 1: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 2",
            "QWL:N 2: 0F02000A:0016 0202000A:C350 01 00000000:00000000 00:00000000 00000000 0 0 3",
            "QWL:N 0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 0",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(
            listening(&lines),
            vec![(22, true), (53, false), (443, true)]
        );
    }

    #[test]
    fn mips_elf_variants() {
        // ELF header: class, data (byte order), e_machine 8 at offset 18.
        let elf = |class: u8, be: bool| {
            let mut h = vec![0u8; 64];
            h[..4].copy_from_slice(b"\x7fELF");
            h[4] = class;
            h[5] = if be { 2 } else { 1 };
            if be {
                h[19] = 8;
            } else {
                h[18] = 8;
            }
            h
        };
        let cpu = |class, be| elf_arch(&elf(class, be)).unwrap().runs_on;
        assert_eq!(cpu(1, true), Some(LinuxCpu::Mips));
        assert_eq!(cpu(1, false), Some(LinuxCpu::Mipsel));
        assert_eq!(cpu(2, true), Some(LinuxCpu::Mips64));
        assert_eq!(cpu(2, false), Some(LinuxCpu::Mips64el));
        assert_eq!(LinuxCpu::Mips.board(), "malta");
        assert_eq!(
            crate::Product::linux(LinuxCpu::Mips64el).name(),
            "linux-mips64el"
        );
    }
}
