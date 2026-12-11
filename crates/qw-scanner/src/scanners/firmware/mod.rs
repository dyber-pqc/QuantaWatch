//! Firmware image analysis.
//!
//! Unpacks a firmware image (a UEFI capsule or SPI flash dump, a signed EFI
//! binary or option ROM, a U-Boot FIT / uImage, an embedded-Linux archive)
//! and inventories the cryptography built into it:
//!
//! * **Secure Boot keys** - `EFI_SIGNATURE_LIST`s in NV variable stores and
//!   default-key files, labelled with their variable (PK, KEK, db, dbx and the
//!   `*Default` copies) where the store names them;
//! * **signatures** - Authenticode on EFI images, PKCS#7 in UEFI capsules and
//!   authenticated-variable updates, `EFI_CERT_BLOCK_RSA_2048_SHA256` capsule
//!   signatures, and U-Boot FIT signature nodes - with digest and signature
//!   algorithms and the signer;
//! * **trust anchors** - U-Boot verified-boot keys, embedded X.509
//!   certificates and public keys, and any private key left in the image
//!   (reported by public fingerprint only);
//! * **crypto libraries** - the binary scanner's detectors run on every
//!   PE/ELF found, plus OpenSSL build markers for EDK II CryptoPkg builds,
//!   which carry no version string.
//!
//! Packed regions are unpacked recursively, within a byte budget: UEFI
//! sections compressed with LZMA (incl. the x86 BCJ variant), EFI 1.1 /
//! Tiano or Brotli, xz and gzip streams, cpio archives and SquashFS 4.0 file
//! systems (gzip, xz, LZMA, zstd), whose files keep their paths. LZO and LZ4
//! SquashFS images and vendor-modified SquashFS 3.x are reported as not
//! unpacked.
//! Nothing is executed and nothing is verified cryptographically: this is an
//! inventory of what the firmware *uses*.

pub mod efi;
pub mod fdt;
pub mod ffs;
pub mod lzma;
pub mod pe;
pub mod pkcs7;
pub mod secure_boot;
pub mod squashfs;
pub mod tiano;

#[cfg(test)]
mod tests;

use crate::registry::{Scanner, ScannerError};
use crate::scanners::binary::inspect::{self, Detection};
use crate::scanners::cryptolib::ids;
use crate::scanners::keystore::der::{self, Family, KeyInfo};
use crate::scanners::keystore::pem;
use crate::types::*;
use async_trait::async_trait;
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

/// Locations listed per finding (the rest are counted).
const MAX_LISTED: usize = 10;
const MAX_PE_PER_BLOB: usize = 4096;
const MAX_GZIP_TRIES: usize = 512;
const MAX_WALK_FILES: usize = 50_000;
/// File extensions treated as firmware when walking a directory.
const FIRMWARE_EXTS: &[&str] = &[
    "bin", "cap", "fd", "rom", "fw", "img", "efi", "itb", "fit", "uimage", "hpm", "upd", "scap",
    "bio", "dtb", "cpio", "xz", "gz", "lzma",
];

pub struct FirmwareScanner {
    config: FirmwareScannerConfig,
}

impl FirmwareScanner {
    pub fn new(config: FirmwareScannerConfig) -> Self {
        Self { config }
    }
}

/// A certificate seen in the image: every role it plays and where.
#[derive(Debug, Clone, Default)]
pub struct CertSighting {
    pub der: Vec<u8>,
    pub roles: BTreeSet<String>,
    pub locations: BTreeSet<String>,
}

/// A bare public key (no certificate) or an embedded private key.
#[derive(Debug, Clone)]
pub struct KeySighting {
    pub role: String,
    pub algorithm: String,
    pub family: Family,
    pub bits: Option<u32>,
    pub fingerprint: Option<String>,
    pub private: bool,
    pub detail: Option<String>,
    pub locations: BTreeSet<String>,
}

/// A signature over a firmware component.
#[derive(Debug, Clone)]
pub struct SignatureSighting {
    /// "authenticode", "pkcs7", "uefi-pkcs7", "capsule-rsa2048-sha256",
    /// "fit-signature".
    pub kind: String,
    pub digest: String,
    pub signature: String,
    pub key_algorithm: Option<String>,
    pub key_bits: Option<u32>,
    /// SHA-256 of the signer certificate, when the signature carries it.
    pub signer_sha256: Option<String>,
    pub signer_subject: Option<String>,
    /// FIT `key-name-hint`.
    pub key_name: Option<String>,
    pub locations: BTreeSet<String>,
}

/// A FIT image hash node.
#[derive(Debug, Clone)]
pub struct HashSighting {
    pub algorithm: String,
    pub locations: BTreeSet<String>,
}

/// Everything found in one firmware image.
#[derive(Debug, Clone, Default)]
pub struct FirmwareReport {
    pub artifact: String,
    pub sha256: String,
    pub size: u64,
    pub formats: BTreeSet<String>,
    pub certs: BTreeMap<String, CertSighting>,
    pub keys: BTreeMap<String, KeySighting>,
    pub signatures: BTreeMap<String, SignatureSighting>,
    pub hashes: BTreeMap<String, HashSighting>,
    /// Revocation / allow-list hash entries per Secure Boot variable.
    pub hash_entries: BTreeMap<String, usize>,
    pub libs: Vec<Detection>,
    pub pe_images: usize,
    pub efi_images: usize,
    pub signed_images: usize,
    pub volumes: usize,
    pub unpacked_regions: usize,
    pub unpacked_bytes: u64,
    /// Packed regions that were not unpacked, by kind.
    pub opaque: BTreeMap<String, usize>,
    pub notes: Vec<String>,
    /// Raw signature-database contents (concatenated EFI_SIGNATURE_LISTs) of
    /// each named Secure Boot variable the image carries (live copies only):
    /// what an emulated twin of the platform enrolls.
    pub secure_boot_data: BTreeMap<String, Vec<u8>>,
}

impl FirmwareReport {
    /// One-paragraph summary for people.
    pub fn summary(&self) -> String {
        let formats = if self.formats.is_empty() {
            "unrecognized".to_string()
        } else {
            self.formats.iter().cloned().collect::<Vec<_>>().join(", ")
        };
        let mut s = format!(
            "{} ({} bytes, sha256 {}): {formats}. {} regions unpacked ({} bytes), {} firmware volumes, {} PE images ({} EFI, {} signed). {} certificates, {} keys, {} distinct signatures, {} crypto library sightings.",
            self.artifact,
            self.size,
            &self.sha256[..16.min(self.sha256.len())],
            self.unpacked_regions,
            self.unpacked_bytes,
            self.volumes,
            self.pe_images,
            self.efi_images,
            self.signed_images,
            self.certs.len(),
            self.keys.len(),
            self.signatures.len(),
            self.libs.len()
        );
        if !self.opaque.is_empty() {
            s.push_str(&format!(
                " Not unpacked: {}.",
                self.opaque
                    .iter()
                    .map(|(k, n)| format!("{n} {k}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        for n in &self.notes {
            s.push(' ');
            s.push_str(n);
        }
        s
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_unpacked_bytes: u64,
    pub max_depth: usize,
}

impl From<&FirmwareScannerConfig> for Limits {
    fn from(c: &FirmwareScannerConfig) -> Self {
        Self {
            max_unpacked_bytes: c.max_unpacked_bytes,
            max_depth: c.max_depth,
        }
    }
}

/// OpenSSL build markers (EDK II CryptoPkg strips the version string).
#[derive(Default)]
struct OpensslMarkers {
    any: Option<String>,
    v111: bool,
    v3: bool,
}

struct Analyzer {
    limits: Limits,
    report: FirmwareReport,
    seen: HashSet<[u8; 32]>,
    ossl: OpensslMarkers,
}

fn hex_sha256(b: &[u8]) -> String {
    der::sha256_hex(b)
}

fn digest32(b: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(b).into()
}

fn at(loc: &str, off: usize) -> String {
    format!("{loc}@0x{off:x}")
}

/// Analyze one image's bytes.
pub fn analyze(artifact: &str, data: &[u8], limits: Limits) -> FirmwareReport {
    let mut a = Analyzer {
        limits,
        report: FirmwareReport {
            artifact: artifact.to_string(),
            sha256: hex_sha256(data),
            size: data.len() as u64,
            ..Default::default()
        },
        seen: HashSet::new(),
        ossl: OpensslMarkers::default(),
    };
    if efi::is_intel_flash_descriptor(data) {
        a.report.formats.insert("intel-flash-descriptor".into());
    }
    if data.get(..16) == Some(&efi::FMP_CAPSULE[..]) {
        a.report.formats.insert("uefi-fmp-capsule".into());
    }
    a.blob(data, "", 0, &[]);
    a.finish_openssl();
    a.report
}

impl Analyzer {
    fn budget_left(&self) -> u64 {
        self.limits
            .max_unpacked_bytes
            .saturating_sub(self.report.unpacked_bytes)
    }

    /// Analyze one blob. `loc` names it inside the image (empty = the image
    /// itself); `files` maps byte ranges to file names (cpio members).
    fn blob(&mut self, b: &[u8], loc: &str, depth: usize, files: &[(usize, usize, String)]) {
        let name_at = |off: usize| -> String {
            match files.iter().find(|(s, e, _)| off >= *s && off < *e) {
                Some((s, _, n)) => format!("{loc}/{n}@0x{:x}", off - s),
                None => at(loc, off),
            }
        };

        // ---- structure ----
        let vols = efi::find_volumes(b);
        if !vols.is_empty() {
            self.report.formats.insert("uefi-firmware-volume".into());
            self.report.volumes += vols.len();
        }
        if vols.iter().any(|(_, l)| *l == "nvram")
            || memchr::memmem::find(b, &efi::AUTH_VARIABLE_STORE).is_some()
        {
            self.report.formats.insert("uefi-variable-store".into());
        }

        // ---- PE images and their Authenticode signatures ----
        let pes = pe::find_all(b, MAX_PE_PER_BLOB);
        let mut signed_ranges: Vec<(usize, usize)> = Vec::new();
        for p in &pes {
            self.report.pe_images += 1;
            if p.is_efi() {
                self.report.efi_images += 1;
                self.report.formats.insert("efi-pe".into());
            } else {
                self.report.formats.insert("pe".into());
            }
            let img = &b[p.offset..p.offset + p.extent];
            let label = format!("{} ({})", name_at(p.offset), p.subsystem_label());
            inspect::inspect(
                &format!("{}.efi", name_at(p.offset)),
                img,
                &mut self.report.libs,
            );
            let mut signed = false;
            for &(o, l, ty) in &p.certificates {
                if ty != pe::WIN_CERT_TYPE_PKCS_SIGNED_DATA {
                    continue;
                }
                if let Some(sd) = pkcs7::parse(&b[o..o + l]) {
                    signed = true;
                    signed_ranges.push((o, o + sd.raw.len()));
                    self.signed_data(&sd, "authenticode", &label);
                }
            }
            if signed {
                self.report.signed_images += 1;
            }
        }

        // ---- other PKCS#7 signatures (capsules, update payloads, detached) ----
        for sd in pkcs7::find_all(b) {
            let off = sd.raw.as_ptr() as usize - b.as_ptr() as usize;
            if signed_ranges.iter().any(|(s, e)| off >= *s && off < *e) {
                continue;
            }
            self.signed_data(&sd, "pkcs7", &name_at(off));
        }
        // WIN_CERTIFICATE_UEFI_GUID carrying a bare PKCS#7 SignedData
        // (authenticated variables, FMP capsule authentication).
        for g in memchr::memmem::find_iter(b, &efi::CERT_TYPE_PKCS7) {
            let Some(h) = g.checked_sub(8) else { continue };
            let len = u32::from_le_bytes(b[h..h + 4].try_into().unwrap_or([0; 4])) as usize;
            if b.get(h + 4..h + 8) != Some(&[0x00, 0x02, 0xf1, 0x0e])
                || len < 24
                || h + len > b.len()
            {
                continue;
            }
            if let Some(sd) = pkcs7::parse_bare(&b[g + 16..h + len]) {
                // A ContentInfo already found above is not counted twice.
                let off = g + 16;
                if pkcs7::parse(&b[off..]).is_some() {
                    continue;
                }
                self.signed_data(&sd, "uefi-pkcs7", &name_at(h));
            }
        }
        for h in efi::find_rsa2048_sha256_blocks(b) {
            // EFI_CERT_BLOCK_RSA_2048_SHA256: HashType GUID, 256-byte public
            // key (modulus), 256-byte signature.
            let modulus = &b[h + 8 + 16 + 16..h + 8 + 16 + 16 + 256];
            let fp = hex_sha256(modulus);
            let loc = name_at(h);
            self.key(
                &format!("rsa2048-modulus:{fp}"),
                KeySighting {
                    role: "capsule-signing-key".into(),
                    algorithm: "RSA-2048".into(),
                    family: Family::Rsa,
                    bits: Some(2048),
                    fingerprint: Some(fp.clone()),
                    private: false,
                    detail: Some("public key of an EFI_CERT_BLOCK_RSA_2048_SHA256 signature (fingerprint = SHA-256 of the modulus)".into()),
                    locations: BTreeSet::new(),
                },
                &loc,
            );
            self.signature(
                SignatureSighting {
                    kind: "capsule-rsa2048-sha256".into(),
                    digest: "SHA-256".into(),
                    signature: "RSA-2048 (PKCS#1 v1.5)".into(),
                    key_algorithm: Some("RSA-2048".into()),
                    key_bits: Some(2048),
                    signer_sha256: Some(fp),
                    signer_subject: None,
                    key_name: None,
                    locations: BTreeSet::new(),
                },
                &loc,
            );
        }

        // ---- Secure Boot signature databases ----
        // A variable's data is several lists back to back; only the first
        // follows the name, the rest inherit it.
        let mut prev: Option<(usize, efi::VarSlot)> = None;
        for list in efi::find_sig_lists(b) {
            let slot = match (efi::variable_at(b, list.offset), prev) {
                (efi::VarSlot::None, Some((end, p))) if end == list.offset => p,
                (s, _) => s,
            };
            prev = Some((list.offset + list.size, slot));
            let var = match slot {
                // A superseded copy is not what the platform trusts; its
                // certificates are still carved below as embedded.
                efi::VarSlot::Deleted(_) => continue,
                efi::VarSlot::Live(v) => Some(v),
                efi::VarSlot::None => None,
            };
            let role = match var {
                Some(v) => format!("secure-boot:{v}"),
                None => "secure-boot:signature-list".to_string(),
            };
            let loc = name_at(list.offset);
            if let Some(v) = var {
                self.report.formats.insert("uefi-secure-boot-keys".into());
                let d = self
                    .report
                    .secure_boot_data
                    .entry(v.to_string())
                    .or_default();
                let raw = &b[list.offset..list.offset + list.size];
                // The same store can be seen again from an unpacked copy.
                if memchr::memmem::find(d, raw).is_none() {
                    d.extend_from_slice(raw);
                }
            }
            for e in &list.entries {
                match e.sig_type {
                    efi::SigType::X509 => self.cert(e.data, Some(&role), &loc),
                    efi::SigType::Rsa2048 => {
                        let fp = hex_sha256(e.data);
                        self.key(
                            &format!("rsa2048-modulus:{fp}"),
                            KeySighting {
                                role: role.clone(),
                                algorithm: "RSA-2048".into(),
                                family: Family::Rsa,
                                bits: Some(2048),
                                fingerprint: Some(fp),
                                private: false,
                                detail: Some("EFI_CERT_RSA2048 signature-list entry (fingerprint = SHA-256 of the modulus)".into()),
                                locations: BTreeSet::new(),
                            },
                            &loc,
                        );
                    }
                    t => {
                        let key = format!("{} {}", var.unwrap_or("signature-list"), t.label());
                        *self.report.hash_entries.entry(key).or_default() += 1;
                    }
                }
            }
        }

        // ---- device trees: FIT signatures and verified-boot keys ----
        for (off, f) in fdt::find_all(b) {
            self.report.formats.insert(
                if f.is_fit {
                    "u-boot-fit"
                } else {
                    "device-tree"
                }
                .into(),
            );
            let loc = name_at(off);
            for it in f.items {
                let (hash, sig, bits) = fdt::split_algo(&it.algo);
                let where_ = format!("{loc}:{}", it.path);
                match it.kind {
                    fdt::FdtItemKind::FitSignature => self.signature(
                        SignatureSighting {
                            kind: "fit-signature".into(),
                            digest: hash,
                            signature: sig.clone(),
                            key_algorithm: Some(sig),
                            key_bits: bits,
                            signer_sha256: None,
                            signer_subject: None,
                            key_name: it.key_name,
                            locations: BTreeSet::new(),
                        },
                        &where_,
                    ),
                    fdt::FdtItemKind::FitHash => {
                        let s = self.report.hashes.entry(hash.clone()).or_insert_with(|| {
                            HashSighting {
                                algorithm: hash.clone(),
                                locations: BTreeSet::new(),
                            }
                        });
                        s.locations.insert(where_);
                    }
                    fdt::FdtItemKind::VerifiedBootKey => {
                        let bits = it.key_bits.or(bits);
                        let alg = if sig.starts_with("RSA") {
                            bits.map(|b| format!("RSA-{b}")).unwrap_or(sig.clone())
                        } else {
                            sig.clone()
                        };
                        let family = if alg.starts_with("RSA") {
                            Family::Rsa
                        } else if alg.starts_with("ECDSA") {
                            Family::Ec
                        } else {
                            Family::Unknown
                        };
                        let id = format!(
                            "fit-key:{}:{}:{alg}",
                            it.key_name.as_deref().unwrap_or(""),
                            it.path
                        );
                        self.key(
                            &id,
                            KeySighting {
                                role: "u-boot-verified-boot-key".into(),
                                algorithm: alg,
                                family,
                                bits,
                                fingerprint: None,
                                private: false,
                                detail: Some(format!(
                                    "U-Boot verified-boot key '{}' ({}, {} required: {})",
                                    it.key_name.as_deref().unwrap_or("?"),
                                    it.algo,
                                    it.path,
                                    it.required.as_deref().unwrap_or("no")
                                )),
                                locations: BTreeSet::new(),
                            },
                            &where_,
                        );
                    }
                }
            }
        }

        // ---- carving: certificates, keys, PEM ----
        self.carve_der(b, &name_at);
        self.carve_pem(b, &name_at);
        self.markers(b, loc);
        if b.starts_with(&[0x27, 0x05, 0x19, 0x56]) {
            self.report.formats.insert("u-boot-uimage".into());
        }

        // ---- recursion into packed regions ----
        if depth >= self.limits.max_depth {
            return;
        }
        for s in efi::find_sections(b) {
            let cap = self.budget_left().min(usize::MAX as u64) as usize;
            match efi::unpack_section(b, &s, cap) {
                Some(d) => self.child(&d, &format!("{}!{}", at(loc, s.offset), s.kind), depth),
                None => *self.report.opaque.entry(s.kind.to_string()).or_default() += 1,
            }
        }
        // xz
        for o in memchr::memmem::find_iter(b, &[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
            let cap = self.budget_left() as usize;
            if cap == 0 {
                break;
            }
            if let Some(d) = lzma::decompress_xz(&b[o..], cap) {
                self.report.formats.insert("xz".into());
                self.child(&d, &format!("{}!xz", at(loc, o)), depth);
            }
        }
        // gzip
        let mut tries = 0;
        for o in memchr::memmem::find_iter(b, &[0x1f, 0x8b, 0x08]) {
            if b.get(o + 3).is_some_and(|f| f & 0xe0 != 0) {
                continue;
            }
            tries += 1;
            if tries > MAX_GZIP_TRIES {
                self.report.notes.push(format!(
                    "Stopped trying gzip candidates in {} after {MAX_GZIP_TRIES}.",
                    if loc.is_empty() { "the image" } else { loc }
                ));
                break;
            }
            let cap = self.budget_left() as usize;
            if cap == 0 {
                break;
            }
            if let Some(d) = lzma::decompress_gzip(&b[o..], cap) {
                self.report.formats.insert("gzip".into());
                self.child(&d, &format!("{}!gzip", at(loc, o)), depth);
            }
        }
        // cpio (newc) archives: walk members so libraries and keys are named.
        for o in memchr::memmem::find_iter(b, b"07070") {
            if !(b.get(o + 5) == Some(&b'1') || b.get(o + 5) == Some(&b'2')) {
                continue;
            }
            if let Some(members) = cpio_members(&b[o..]) {
                self.report.formats.insert("cpio".into());
                let base = at(loc, o);
                for (name, s, e) in &members {
                    let data = &b[o + s..o + e];
                    inspect::inspect(&format!("{base}/{name}"), data, &mut self.report.libs);
                }
                // Keys and certificates inside members are carved from this
                // blob already; nothing more to unpack unless members are
                // themselves compressed, which the scans above cover.
                break;
            }
        }
        // SquashFS root file systems: files are analyzed with their paths.
        for o in memchr::memmem::find_iter(b, b"hsqs") {
            if !squashfs::is_v4(&b[o..]) {
                continue;
            }
            self.report.formats.insert("squashfs".into());
            let cap = self.budget_left().min(usize::MAX as u64) as usize;
            let Some(img) = squashfs::read(&b[o..], cap) else {
                *self.report.opaque.entry("squashfs".into()).or_default() += 1;
                continue;
            };
            let base = format!("{}!squashfs", at(loc, o));
            if let Some(why) = &img.truncated {
                self.report.notes.push(format!(
                    "SquashFS ({}) at {base} read in part: {why}.",
                    img.compression
                ));
                if img.entries.is_empty() {
                    *self.report.opaque.entry("squashfs".into()).or_default() += 1;
                    continue;
                }
            }
            let mut all = Vec::new();
            let mut files = Vec::new();
            for e in &img.entries {
                if let squashfs::Kind::File(d) = &e.kind {
                    files.push((all.len(), all.len() + d.len(), e.path.clone()));
                    all.extend_from_slice(d);
                }
            }
            for (s, e, name) in &files {
                inspect::inspect(
                    &format!("{base}/{name}"),
                    &all[*s..*e],
                    &mut self.report.libs,
                );
            }
            self.child_files(&all, &base, depth, &files);
        }
    }

    fn child(&mut self, data: &[u8], loc: &str, depth: usize) {
        self.child_files(data, loc, depth, &[]);
    }

    /// Analyze an unpacked region; `files` names byte ranges within it.
    fn child_files(
        &mut self,
        data: &[u8],
        loc: &str,
        depth: usize,
        files: &[(usize, usize, String)],
    ) {
        if !self.seen.insert(digest32(data)) {
            return;
        }
        if self.report.unpacked_bytes + data.len() as u64 > self.limits.max_unpacked_bytes {
            self.report.notes.push(format!(
                "Unpacking budget of {} bytes reached; {loc} and later regions were not analyzed.",
                self.limits.max_unpacked_bytes
            ));
            return;
        }
        self.report.unpacked_regions += 1;
        self.report.unpacked_bytes += data.len() as u64;
        self.blob(data, loc, depth + 1, files);
    }

    fn cert(&mut self, cert_der: &[u8], role: Option<&str>, loc: &str) {
        let sha = hex_sha256(cert_der);
        let c = self
            .report
            .certs
            .entry(sha)
            .or_insert_with(|| CertSighting {
                der: cert_der.to_vec(),
                ..Default::default()
            });
        if let Some(r) = role {
            c.roles.insert(r.to_string());
        }
        c.locations.insert(loc.to_string());
    }

    fn key(&mut self, id: &str, k: KeySighting, loc: &str) {
        let e = self.report.keys.entry(id.to_string()).or_insert(k);
        e.locations.insert(loc.to_string());
    }

    fn signature(&mut self, s: SignatureSighting, loc: &str) {
        let id = format!(
            "{}|{}|{}|{}|{}",
            s.kind,
            s.digest,
            s.signature,
            s.signer_sha256.as_deref().unwrap_or(""),
            s.key_name.as_deref().unwrap_or("")
        );
        let e = self.report.signatures.entry(id).or_insert(s);
        e.locations.insert(loc.to_string());
    }

    fn signed_data(&mut self, sd: &pkcs7::SignedData<'_>, kind: &str, loc: &str) {
        for c in &sd.certs {
            self.cert(c, Some(&format!("{kind}-chain")), loc);
        }
        for s in &sd.signers {
            let signer = s.cert.and_then(|i| sd.certs.get(i)).copied();
            let (subject, key) = match signer {
                Some(c) => {
                    self.cert(c, Some(&format!("{kind}-signer")), loc);
                    let parsed = x509_parser::parse_x509_certificate(c).ok();
                    (
                        parsed.as_ref().map(|(_, x)| x.subject().to_string()),
                        parsed
                            .and_then(|(_, x)| der::parse_spki(x.tbs_certificate.subject_pki.raw)),
                    )
                }
                None => (None, None),
            };
            self.signature(
                SignatureSighting {
                    kind: kind.to_string(),
                    digest: s.digest.clone(),
                    signature: s.signature.clone(),
                    key_algorithm: key.as_ref().map(|k| k.algorithm.clone()),
                    key_bits: key.as_ref().and_then(|k| k.bits),
                    signer_sha256: signer.map(hex_sha256),
                    signer_subject: subject,
                    key_name: None,
                    locations: BTreeSet::new(),
                },
                loc,
            );
        }
    }

    /// DER certificates, SubjectPublicKeyInfos and unencrypted private keys.
    fn carve_der(&mut self, b: &[u8], name_at: &dyn Fn(usize) -> String) {
        let mut covered = 0usize;
        let mut i = 0usize;
        let n = b.len();
        while let Some(rel) = memchr::memchr(0x30, &b[i..]) {
            let o = i + rel;
            i = o + 1;
            if o + 8 > n {
                break;
            }
            let (len, hdr) = match b[o + 1] {
                0x82 => (u16::from_be_bytes([b[o + 2], b[o + 3]]) as usize, 4usize),
                0x81 => (b[o + 2] as usize, 3),
                0x83 => (
                    u32::from_be_bytes([0, b[o + 2], b[o + 3], b[o + 4]]) as usize,
                    5,
                ),
                l if l < 0x80 => (l as usize, 2),
                _ => continue,
            };
            let end = o + hdr + len;
            if len < 32 || end > n {
                continue;
            }
            let body = &b[o + hdr..end];
            let item = &b[o..end];
            // Certificate: SEQUENCE { tbs SEQUENCE, ... }
            if o >= covered
                && body.first() == Some(&0x30)
                && len > 200
                && x509_parser::parse_x509_certificate(item).is_ok_and(|(rest, _)| rest.is_empty())
            {
                self.cert(item, None, &name_at(o));
                covered = end;
                i = end;
                continue;
            }
            if o < covered {
                continue;
            }
            // Private keys: PKCS#8 / PKCS#1 / SEC1 start with INTEGER 0 or 1.
            if body.starts_with(&[0x02, 0x01, 0x00]) || body.starts_with(&[0x02, 0x01, 0x01]) {
                let k = der::parse_pkcs8(item)
                    .or_else(|| der::parse_pkcs1_private(item))
                    .or_else(|| der::parse_sec1(item, None));
                if let Some(k) = k {
                    self.private_key(&k, &name_at(o));
                    covered = end;
                    i = end;
                    continue;
                }
            }
            // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }.
            if body.first() == Some(&0x30) && body.get(2) == Some(&0x06) {
                if let Some((alg, rest)) = der::read_tlv(body) {
                    if alg.tag == 0x30
                        && rest.first() == Some(&0x03)
                        && der::read_tlv(rest).is_some_and(|(_, r)| r.is_empty())
                    {
                        if let Some(k) = der::parse_spki(item) {
                            if k.family != Family::Unknown {
                                let fp = k.fingerprint.clone().unwrap_or_default();
                                self.key(
                                    &format!("spki:{fp}"),
                                    KeySighting {
                                        role: "embedded-public-key".into(),
                                        algorithm: k.algorithm.clone(),
                                        family: k.family,
                                        bits: k.bits,
                                        fingerprint: k.fingerprint.clone(),
                                        private: false,
                                        detail: None,
                                        locations: BTreeSet::new(),
                                    },
                                    &name_at(o),
                                );
                                covered = end;
                                i = end;
                            }
                        }
                    }
                }
            }
        }
    }

    fn private_key(&mut self, k: &KeyInfo, loc: &str) {
        let fp = k
            .fingerprint
            .clone()
            .unwrap_or_else(|| format!("unknown-{loc}"));
        self.key(
            &format!("private:{fp}"),
            KeySighting {
                role: "embedded-private-key".into(),
                algorithm: k.algorithm.clone(),
                family: k.family,
                bits: k.bits,
                fingerprint: k.fingerprint.clone(),
                private: true,
                detail: None,
                locations: BTreeSet::new(),
            },
            loc,
        );
    }

    fn carve_pem(&mut self, b: &[u8], name_at: &dyn Fn(usize) -> String) {
        for o in memchr::memmem::find_iter(b, b"-----BEGIN ") {
            let window = &b[o..b.len().min(o + 64 * 1024)];
            let Some(end) = memchr::memmem::find(window, b"-----END ") else {
                continue;
            };
            let stop = window[end..]
                .iter()
                .position(|c| *c == b'\n')
                .map(|p| end + p + 1)
                .unwrap_or(window.len());
            let Ok(text) = std::str::from_utf8(&window[..stop]) else {
                continue;
            };
            for blk in pem::parse_blocks(text) {
                let loc = name_at(o);
                match blk.label.as_str() {
                    "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
                        if x509_parser::parse_x509_certificate(&blk.der).is_ok() {
                            self.cert(&blk.der, Some("embedded-pem"), &loc);
                        }
                    }
                    "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" => {
                        let k = der::parse_pkcs8(&blk.der)
                            .or_else(|| der::parse_pkcs1_private(&blk.der))
                            .or_else(|| der::parse_sec1(&blk.der, None));
                        if let Some(k) = k {
                            self.private_key(&k, &loc);
                        }
                    }
                    "PUBLIC KEY" => {
                        if let Some(k) = der::parse_spki(&blk.der) {
                            let fp = k.fingerprint.clone().unwrap_or_default();
                            self.key(
                                &format!("spki:{fp}"),
                                KeySighting {
                                    role: "embedded-public-key".into(),
                                    algorithm: k.algorithm.clone(),
                                    family: k.family,
                                    bits: k.bits,
                                    fingerprint: k.fingerprint.clone(),
                                    private: false,
                                    detail: None,
                                    locations: BTreeSet::new(),
                                },
                                &loc,
                            );
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    /// OpenSSL build markers that survive EDK II's version-string stripping.
    fn markers(&mut self, b: &[u8], loc: &str) {
        let find = |s: &[u8]| memchr::memmem::find(b, s).is_some();
        let any = find(b"OpenSSL PKCS#1 RSA")
            || find(b"OpenSSL RSA method")
            || find(b"OpenSSL HMAC method");
        if !any {
            return;
        }
        if self.ossl.any.is_none() {
            self.ossl.any = Some(if loc.is_empty() {
                "image".into()
            } else {
                loc.to_string()
            });
        }
        // 1.1.1 added SipHash and X448; 3.x names its providers.
        if find(b"OpenSSL SIPHASH method") || find(b"OpenSSL X448 algorithm") {
            self.ossl.v111 = true;
        }
        if find(b"OpenSSL Default Provider")
            || find(b"OpenSSL Base Provider")
            || find(b"OSSL_PROVIDER")
        {
            self.ossl.v3 = true;
        }
    }

    fn finish_openssl(&mut self) {
        let Some(loc) = self.ossl.any.take() else {
            return;
        };
        // A versioned OpenSSL detection from the binary detectors wins.
        if self
            .report
            .libs
            .iter()
            .any(|d| d.component == ids::OPENSSL && d.version.is_some())
        {
            return;
        }
        let line = if self.ossl.v3 {
            "3.x"
        } else if self.ossl.v111 {
            "1.1.1"
        } else {
            "unknown"
        };
        self.report.libs.push(Detection {
            component: ids::OPENSSL.to_string(),
            version: None,
            path: loc,
            source: "build-markers",
            linkage: "static",
            extra: vec![("version_line_inferred".into(), line.into())],
        });
    }
}

/// cpio "newc" members: (name, data start, data end) relative to `b`.
fn cpio_members(b: &[u8]) -> Option<Vec<(String, usize, usize)>> {
    let mut out = Vec::new();
    let mut o = 0usize;
    for _ in 0..MAX_WALK_FILES {
        let hdr = b.get(o..o + 110)?;
        if &hdr[..5] != b"07070" {
            return None;
        }
        let field = |i: usize| -> Option<usize> {
            let s = std::str::from_utf8(&hdr[6 + i * 8..14 + i * 8]).ok()?;
            usize::from_str_radix(s, 16).ok()
        };
        let mode = field(1)?;
        let size = field(6)?;
        let namesize = field(11)?;
        let name_start = o + 110;
        let name = b.get(name_start..name_start + namesize.saturating_sub(1))?;
        let name = String::from_utf8_lossy(name).to_string();
        let data_start = (name_start + namesize + 3) & !3;
        let data_end = data_start.checked_add(size)?;
        if data_end > b.len() {
            return None;
        }
        if name == "TRAILER!!!" {
            return (!out.is_empty()).then_some(out);
        }
        if mode & 0o170000 == 0o100000 && size > 0 {
            out.push((name, data_start, data_end));
        }
        o = (data_end + 3) & !3;
    }
    (!out.is_empty()).then_some(out)
}

// --------------------------------------------------------------- findings --

fn test_key_marker(s: &str) -> bool {
    let u = s.to_ascii_uppercase();
    u.contains("DO NOT TRUST") || u.contains("DO NOT SHIP")
}

/// Roles that make a key a trust anchor the platform verifies against.
fn is_anchor_role(r: &str) -> bool {
    matches!(
        r,
        "secure-boot:PK"
            | "secure-boot:KEK"
            | "secure-boot:db"
            | "secure-boot:PKDefault"
            | "secure-boot:KEKDefault"
            | "secure-boot:dbDefault"
            | "u-boot-verified-boot-key"
            | "capsule-signing-key"
    )
}

fn is_revocation_role(r: &str) -> bool {
    r == "secure-boot:dbx" || r == "secure-boot:dbxDefault"
}

fn role_text(r: &str) -> String {
    match r {
        "secure-boot:PK" => "Secure Boot Platform Key (PK)".into(),
        "secure-boot:KEK" => "Secure Boot Key Exchange Key (KEK)".into(),
        "secure-boot:db" => "Secure Boot allowed-signature database (db)".into(),
        "secure-boot:dbx" => "Secure Boot revocation database (dbx)".into(),
        "secure-boot:PKDefault" => "default Platform Key (PKDefault)".into(),
        "secure-boot:KEKDefault" => "default KEK (KEKDefault)".into(),
        "secure-boot:dbDefault" => "default db (dbDefault)".into(),
        "secure-boot:dbxDefault" => "default dbx (dbxDefault)".into(),
        "secure-boot:signature-list" => {
            "Secure Boot signature list (variable not named in the image)".into()
        }
        "authenticode-signer" => "Authenticode signer of an EFI image".into(),
        "authenticode-chain" => "certificate in an Authenticode chain".into(),
        "pkcs7-signer" | "uefi-pkcs7-signer" => "PKCS#7 signer (capsule / update payload)".into(),
        "pkcs7-chain" | "uefi-pkcs7-chain" => "certificate in a PKCS#7 signature".into(),
        "embedded-pem" | "embedded" => "certificate embedded in the image".into(),
        other => other.to_string(),
    }
}

struct Ctx<'a> {
    artifact: &'a str,
    report: &'a FirmwareReport,
}

impl Ctx<'_> {
    fn meta(&self) -> HashMap<String, String> {
        HashMap::from([
            ("firmware_sha256".to_string(), self.report.sha256.clone()),
            (
                "firmware_formats".to_string(),
                self.report
                    .formats
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            ("artifact".to_string(), self.artifact.to_string()),
        ])
    }

    #[allow(clippy::too_many_arguments)]
    fn finding(
        &self,
        category: FindingCategory,
        severity: FindingSeverity,
        pqc_status: PqcStatus,
        title: String,
        description: String,
        asset_type: CryptoAssetType,
        name: String,
        algorithm: Option<String>,
        key_length: Option<u32>,
        first_location: &str,
        remediation: Option<String>,
        mut metadata: HashMap<String, String>,
    ) -> Finding {
        metadata.extend(self.meta());
        Finding {
            id: uuid::Uuid::new_v4().to_string(),
            category,
            severity,
            title,
            description,
            asset: CryptoAsset {
                id: uuid::Uuid::new_v4().to_string(),
                asset_type,
                name,
                algorithm,
                key_length,
                protocol_version: None,
                location: AssetLocation {
                    source_type: "firmware".to_string(),
                    path: if first_location.is_empty() {
                        self.artifact.to_string()
                    } else {
                        format!(
                            "{}!/{}",
                            self.artifact,
                            first_location.trim_start_matches('@')
                        )
                    },
                    line: None,
                },
                discovered_by: "firmware".to_string(),
                discovered_at: Utc::now(),
            },
            remediation,
            pqc_status,
            metadata,
        }
    }
}

fn locations_meta(m: &mut HashMap<String, String>, locs: &BTreeSet<String>) {
    m.insert(
        "firmware_locations".into(),
        locs.iter()
            .take(MAX_LISTED)
            .cloned()
            .collect::<Vec<_>>()
            .join(";"),
    );
    m.insert("location_count".into(), locs.len().to_string());
}

const FIRMWARE_PQC_REMEDIATION: &str = "Firmware trust anchors move only with a firmware update: ask the platform vendor for firmware that verifies quantum-resistant signatures (ML-DSA, or LMS / XMSS for firmware signing per NIST SP 800-208) and a key-rollover plan. CNSA 2.0 expects quantum-resistant software and firmware signing to be preferred now and used exclusively by 2030.";

fn weak_digest(d: &str) -> bool {
    let d = d.to_ascii_uppercase().replace(['-', '_'], "");
    d.contains("SHA1") || d.contains("MD5") || d == "CRC32"
}

fn pqc_alg(a: &str) -> bool {
    let a = a.to_ascii_uppercase();
    a.contains("ML-DSA")
        || a.contains("SLH-DSA")
        || a.contains("LMS")
        || a.contains("XMSS")
        || a.contains("DILITHIUM")
}

/// Findings for one firmware report.
pub fn findings(report: &FirmwareReport) -> Vec<Finding> {
    let ctx = Ctx {
        artifact: &report.artifact,
        report,
    };
    let mut out = Vec::new();

    // ---- certificates ----
    for (sha, c) in &report.certs {
        let Some(summary) = crate::certinfo::classify_cert(&c.der) else {
            continue;
        };
        let key = x509_parser::parse_x509_certificate(&c.der)
            .ok()
            .and_then(|(_, x)| der::parse_spki(x.tbs_certificate.subject_pki.raw));
        let roles: Vec<String> = if c.roles.is_empty() {
            vec!["embedded".to_string()]
        } else {
            c.roles.iter().cloned().collect()
        };
        let anchor = roles.iter().any(|r| is_anchor_role(r));
        // A signature list whose variable the image does not name may hold
        // default db/KEK/PK entries or dbx revocations.
        let unnamed_list = !anchor && roles.iter().any(|r| r == "secure-boot:signature-list");
        // Templates ship with an all-zero modulus (e.g. vendor "example" keys).
        let placeholder = key.as_ref().is_some_and(|k| k.bits == Some(0));
        let revoked_only = roles.iter().all(|r| is_revocation_role(r));
        let test_key = test_key_marker(&summary.subject) || test_key_marker(&summary.issuer);
        let alg = key
            .as_ref()
            .map(|k| k.algorithm.clone())
            .unwrap_or_else(|| summary.algorithm.clone());
        let bits = key.as_ref().and_then(|k| k.bits).or(summary.rsa_bits);
        let key_weak = key.as_ref().is_some_and(|k| {
            (k.family == Family::Rsa && k.bits.is_some_and(|b| b < 2048)) || k.family == Family::Dsa
        });
        let sig_weak = summary.pqc_status == PqcStatus::ClassicalWeak;
        let key_pqc = key.as_ref().is_some_and(|k| k.family.is_pqc())
            || summary.pqc_status == PqcStatus::PqcReady;
        let role_desc = roles
            .iter()
            .map(|r| role_text(r))
            .collect::<Vec<_>>()
            .join("; ");
        let expired = summary.not_after < Utc::now();
        let mut desc = format!(
            "Certificate {} (issuer {}) in firmware {}: key {alg}, signature {}, valid until {}. Role: {role_desc}. Seen at {} location(s).",
            summary.subject,
            summary.issuer,
            report.artifact,
            summary.algorithm,
            summary.not_after.format("%Y-%m-%d"),
            c.locations.len()
        );
        if unnamed_list {
            desc.push_str(" The image does not name the variable this signature list belongs to, so it may be a default db / KEK / PK entry or a dbx revocation.");
        }
        if expired && !revoked_only {
            desc.push_str(" It has expired; firmware generally does not enforce certificate validity periods, so it still verifies what it signed.");
        }
        let (category, severity, status, title, remediation) = if test_key && anchor {
            (
                FindingCategory::HardcodedKey,
                FindingSeverity::Critical,
                PqcStatus::ClassicalWeak,
                format!("Untrusted test key as firmware trust anchor (PKfail): {}", summary.subject),
                Some("This is a vendor test key whose private key must be assumed public (PKfail, CVE-2024-8105 / CERT/CC VU#455367): anyone can sign code this platform trusts. Install the vendor's firmware update that replaces the Platform Key, or enroll your own PK/KEK, and treat KEK/db/dbx as untrusted until then.".into()),
            )
        } else if test_key {
            (
                FindingCategory::HardcodedKey,
                FindingSeverity::High,
                PqcStatus::ClassicalWeak,
                format!("Test certificate embedded in firmware: {}", summary.subject),
                Some("A certificate marked as a test key ships in production firmware; confirm it is not trusted for verification, and ask the vendor to remove it.".into()),
            )
        } else if placeholder {
            (
                FindingCategory::ClassicalCrypto,
                FindingSeverity::Info,
                PqcStatus::Unknown,
                format!(
                    "Placeholder certificate in firmware (empty public key): {}",
                    summary.subject
                ),
                None,
            )
        } else if revoked_only {
            (
                FindingCategory::ClassicalCrypto,
                FindingSeverity::Info,
                summary.pqc_status,
                format!("Certificate revoked in dbx: {}", summary.subject),
                None,
            )
        } else if key_weak || sig_weak {
            (
                if key_weak {
                    FindingCategory::ShortKeyLength
                } else {
                    FindingCategory::WeakAlgorithm
                },
                FindingSeverity::High,
                PqcStatus::ClassicalWeak,
                format!(
                    "Weak firmware certificate: {} ({alg}, {})",
                    summary.subject, summary.algorithm
                ),
                Some(FIRMWARE_PQC_REMEDIATION.into()),
            )
        } else if key_pqc {
            (
                FindingCategory::PqcReady,
                FindingSeverity::Info,
                PqcStatus::PqcReady,
                format!("Post-quantum firmware certificate: {}", summary.subject),
                None,
            )
        } else {
            (
                FindingCategory::MissingPqc,
                if anchor {
                    FindingSeverity::High
                } else {
                    FindingSeverity::Medium
                },
                PqcStatus::ClassicalSecure,
                if anchor {
                    format!(
                        "Classical firmware trust anchor: {} ({alg})",
                        summary.subject
                    )
                } else if unnamed_list {
                    format!(
                        "Classical certificate in a Secure Boot signature list: {} ({alg})",
                        summary.subject
                    )
                } else {
                    format!(
                        "Quantum-vulnerable certificate in firmware: {} ({alg})",
                        summary.subject
                    )
                },
                Some(FIRMWARE_PQC_REMEDIATION.into()),
            )
        };
        let mut m = HashMap::from([
            ("subject".to_string(), summary.subject.clone()),
            ("issuer".to_string(), summary.issuer.clone()),
            ("not_after".to_string(), summary.not_after.to_rfc3339()),
            ("signature_algorithm".to_string(), summary.algorithm.clone()),
            ("cert_sha256".to_string(), sha.clone()),
            ("firmware_roles".to_string(), roles.join(",")),
            ("test_key".to_string(), test_key.to_string()),
        ]);
        if let Some(fp) = key.as_ref().and_then(|k| k.fingerprint.clone()) {
            m.insert("fingerprint_sha256".into(), fp);
        }
        locations_meta(&mut m, &c.locations);
        out.push(ctx.finding(
            category,
            severity,
            status,
            title,
            desc,
            CryptoAssetType::Certificate,
            format!("Certificate: {}", summary.subject),
            Some(alg),
            bits,
            c.locations.iter().next().map(String::as_str).unwrap_or(""),
            remediation,
            m,
        ));
    }

    // ---- bare keys ----
    for k in report.keys.values() {
        let first = k.locations.iter().next().map(String::as_str).unwrap_or("");
        let mut m = HashMap::from([
            ("firmware_roles".to_string(), k.role.clone()),
            (
                "key_kind".to_string(),
                if k.private { "private" } else { "public" }.to_string(),
            ),
        ]);
        if let Some(fp) = &k.fingerprint {
            m.insert("fingerprint_sha256".into(), fp.clone());
        }
        if let Some(d) = &k.detail {
            m.insert("detail".into(), d.clone());
        }
        locations_meta(&mut m, &k.locations);
        let anchor = is_anchor_role(&k.role);
        let weak = (k.family == Family::Rsa && k.bits.is_some_and(|b| b < 2048))
            || k.family == Family::Dsa;
        let (category, severity, status, title, remediation) = if k.private {
            (
                FindingCategory::HardcodedKey,
                FindingSeverity::Critical,
                if k.family.is_pqc() { PqcStatus::PqcReady } else { PqcStatus::ClassicalSecure },
                format!("Private key embedded in firmware: {}", k.algorithm),
                Some("A private key ships inside the firmware image, so anyone with the image has it. Treat it as compromised: revoke whatever trusts its public key and have the vendor rebuild without it.".into()),
            )
        } else if k.family.is_pqc() {
            (
                FindingCategory::PqcReady,
                FindingSeverity::Info,
                PqcStatus::PqcReady,
                format!("Post-quantum key in firmware: {}", k.algorithm),
                None,
            )
        } else if weak {
            (
                FindingCategory::ShortKeyLength,
                FindingSeverity::High,
                PqcStatus::ClassicalWeak,
                format!("Weak key in firmware: {}", k.algorithm),
                Some(FIRMWARE_PQC_REMEDIATION.into()),
            )
        } else {
            (
                FindingCategory::MissingPqc,
                if anchor {
                    FindingSeverity::High
                } else {
                    FindingSeverity::Medium
                },
                if k.family == Family::Unknown {
                    PqcStatus::Unknown
                } else {
                    PqcStatus::ClassicalSecure
                },
                if anchor {
                    format!(
                        "Classical firmware verification key: {} ({})",
                        k.algorithm,
                        role_text(&k.role)
                    )
                } else {
                    format!("Quantum-vulnerable public key in firmware: {}", k.algorithm)
                },
                Some(FIRMWARE_PQC_REMEDIATION.into()),
            )
        };
        let desc = format!(
            "{} {} key ({}) in firmware {}{}. Seen at {} location(s).",
            k.algorithm,
            if k.private { "private" } else { "public" },
            role_text(&k.role),
            report.artifact,
            k.detail
                .as_ref()
                .map(|d| format!(": {d}"))
                .unwrap_or_default(),
            k.locations.len()
        );
        let tag = k
            .fingerprint
            .as_ref()
            .map(|f| format!(" ({})", &f[..16.min(f.len())]))
            .unwrap_or_default();
        out.push(ctx.finding(
            category,
            severity,
            status,
            title,
            desc,
            if k.family.is_kem() {
                CryptoAssetType::EncryptionKey
            } else {
                CryptoAssetType::SigningKey
            },
            format!(
                "{} {} key{tag}",
                k.algorithm,
                if k.private { "private" } else { "public" }
            ),
            Some(k.algorithm.clone()),
            k.bits,
            first,
            remediation,
            m,
        ));
    }

    // ---- signatures ----
    for s in report.signatures.values() {
        let first = s.locations.iter().next().map(String::as_str).unwrap_or("");
        let alg = s
            .key_algorithm
            .clone()
            .unwrap_or_else(|| s.signature.clone());
        let what = match s.kind.as_str() {
            "authenticode" => "Authenticode signature on EFI images",
            "pkcs7" => "PKCS#7 signature",
            "uefi-pkcs7" => "UEFI PKCS#7 signature (authenticated variable / capsule)",
            "capsule-rsa2048-sha256" => "UEFI capsule RSA2048/SHA-256 signature",
            "fit-signature" => "U-Boot FIT signature",
            other => other,
        };
        let signer = s
            .signer_subject
            .clone()
            .or_else(|| s.key_name.as_ref().map(|k| format!("key '{k}'")))
            .unwrap_or_else(|| "unknown signer".into());
        let weak = weak_digest(&s.digest)
            || s.key_bits
                .is_some_and(|b| alg.to_ascii_uppercase().starts_with("RSA") && b < 2048);
        let pqc = pqc_alg(&alg) || pqc_alg(&s.signature);
        let (category, severity, status) = if weak {
            (
                FindingCategory::WeakAlgorithm,
                FindingSeverity::High,
                PqcStatus::ClassicalWeak,
            )
        } else if pqc {
            (
                FindingCategory::PqcReady,
                FindingSeverity::Info,
                PqcStatus::PqcReady,
            )
        } else {
            (
                FindingCategory::MissingPqc,
                FindingSeverity::Medium,
                PqcStatus::ClassicalSecure,
            )
        };
        let title = if pqc {
            format!("Firmware signed with a post-quantum algorithm: {alg} ({what})")
        } else {
            format!("Firmware signed with {alg} / {} ({what})", s.digest)
        };
        let desc = format!(
            "{what} in {}: digest {}, signature {}, key {alg}, signer {signer}. {} signed item(s).",
            report.artifact,
            s.digest,
            s.signature,
            s.locations.len()
        );
        let mut m = HashMap::from([
            ("signature_kind".to_string(), s.kind.clone()),
            ("digest_algorithm".to_string(), s.digest.clone()),
            ("signature_algorithm".to_string(), s.signature.clone()),
            ("signer".to_string(), signer.clone()),
        ]);
        if let Some(sh) = &s.signer_sha256 {
            m.insert("signer_sha256".into(), sh.clone());
        }
        locations_meta(&mut m, &s.locations);
        out.push(ctx.finding(
            category,
            severity,
            status,
            title,
            desc,
            CryptoAssetType::SigningKey,
            format!("{what} key ({signer})"),
            Some(alg),
            s.key_bits,
            first,
            (!pqc).then(|| FIRMWARE_PQC_REMEDIATION.to_string()),
            m,
        ));
    }

    // ---- FIT hashes (integrity digests) ----
    for h in report.hashes.values() {
        if !weak_digest(&h.algorithm) {
            continue;
        }
        let mut m = HashMap::new();
        locations_meta(&mut m, &h.locations);
        out.push(ctx.finding(
            FindingCategory::WeakAlgorithm,
            FindingSeverity::Low,
            PqcStatus::ClassicalWeak,
            format!("FIT image hash uses {}", h.algorithm),
            format!(
                "{} FIT hash node(s) in {} use {}, which does not resist deliberate collisions. A configuration signature still protects them only if it covers these images.",
                h.locations.len(),
                report.artifact,
                h.algorithm
            ),
            CryptoAssetType::HashFunction,
            h.algorithm.clone(),
            Some(h.algorithm.clone()),
            None,
            h.locations.iter().next().map(String::as_str).unwrap_or(""),
            Some("Rebuild the FIT with sha256 (or stronger) hash nodes and signed configurations.".into()),
            m,
        ));
    }

    // ---- crypto libraries ----
    let ctx_pairs: Vec<(String, String)> = ctx.meta().into_iter().collect();
    let mut libs = crate::scanners::binary::build_findings(
        &report.libs,
        &report.artifact,
        "firmware",
        "firmware",
        &ctx_pairs,
        Utc::now().date_naive(),
    );
    for f in &mut libs {
        match f.metadata.get("version_line_inferred").map(String::as_str) {
            Some("1.1.1") => {
                f.category = FindingCategory::VulnerableLibrary;
                f.severity = FindingSeverity::Medium;
                f.pqc_status = PqcStatus::ClassicalWeak;
                f.title = "OpenSSL 1.1.1 line in firmware (inferred from build markers; end of life 2023-09-11)".into();
                f.description.push_str(" No version string is present (EDK II CryptoPkg strips it); OpenSSL 1.1.1-only algorithm markers (SipHash, X448) with no OpenSSL 3 provider names indicate the 1.1.1 line, which reached end of life on 2023-09-11 and has no post-quantum algorithms.");
                f.remediation = Some("Ask the platform vendor for firmware built on a supported OpenSSL (EDK II moved CryptoPkg to OpenSSL 3).".into());
            }
            Some("3.x") => {
                f.title = "OpenSSL 3.x in firmware (inferred from build markers)".into();
                f.description.push_str(" No version string is present; OpenSSL 3 provider names indicate the 3.x line. The exact release (and so its post-quantum support) cannot be read from the image.");
            }
            Some(_) => {
                f.description.push_str(" No version string is present (EDK II CryptoPkg strips it), and the release line could not be inferred.");
            }
            None => {}
        }
    }
    out.extend(libs);
    out
}

// ----------------------------------------------------------------- scanner --

fn is_candidate(p: &Path) -> bool {
    let ext = p
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    FIRMWARE_EXTS.contains(&ext.as_str())
}

/// Analyze a file, or every firmware-looking file under a directory.
pub fn analyze_path(root: &Path, config: &FirmwareScannerConfig) -> Vec<FirmwareReport> {
    let limits = Limits::from(config);
    let mut files = Vec::new();
    if root.is_file() {
        files.push(root.to_path_buf());
    } else {
        let mut stack = vec![(root.to_path_buf(), 0usize)];
        let mut visited = 0usize;
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            let mut entries: Vec<_> = rd.flatten().collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                visited += 1;
                if visited > MAX_WALK_FILES {
                    break;
                }
                let p = e.path();
                match e.file_type() {
                    Ok(t) if t.is_dir() && depth < 16 => stack.push((p, depth + 1)),
                    Ok(t) if t.is_file() && is_candidate(&p) => files.push(p),
                    _ => {}
                }
            }
        }
        files.sort();
    }
    let mut out = Vec::new();
    for f in files {
        let Ok(meta) = std::fs::metadata(&f) else {
            continue;
        };
        if meta.len() > config.max_file_bytes || meta.len() < 16 {
            continue;
        }
        let Ok(data) = std::fs::read(&f) else {
            continue;
        };
        out.push(analyze(&f.to_string_lossy(), &data, limits));
    }
    out
}

#[async_trait]
impl Scanner for FirmwareScanner {
    fn id(&self) -> &str {
        "firmware"
    }
    fn display_name(&self) -> &str {
        "Firmware Image Analysis"
    }
    fn categories(&self) -> Vec<FindingCategory> {
        vec![
            FindingCategory::MissingPqc,
            FindingCategory::WeakAlgorithm,
            FindingCategory::ShortKeyLength,
            FindingCategory::HardcodedKey,
            FindingCategory::VulnerableLibrary,
            FindingCategory::PqcReady,
            FindingCategory::ClassicalCrypto,
        ]
    }
    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::FirmwarePath)
    }
    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let started_at = Utc::now();
        let root = std::path::PathBuf::from(&target.address);
        if !root.exists() {
            return Err(ScannerError::Other(format!(
                "path not found: {}",
                target.address
            )));
        }
        let cfg = self.config.clone();
        let reports = tokio::task::spawn_blocking(move || analyze_path(&root, &cfg))
            .await
            .map_err(|e| ScannerError::Other(format!("firmware analysis task failed: {e}")))?;
        for r in &reports {
            tracing::info!(target: "firmware", "{}", r.summary());
        }
        let findings = reports.iter().flat_map(findings).collect();
        Ok(ScanResult {
            scanner_id: "firmware".to_string(),
            target_id: target.id.clone(),
            started_at,
            completed_at: Utc::now(),
            findings,
            status: ScanStatus::Completed,
            error: None,
        })
    }
}
