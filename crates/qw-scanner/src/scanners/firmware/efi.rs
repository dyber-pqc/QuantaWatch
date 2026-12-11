//! UEFI structures: GUIDs, `EFI_SIGNATURE_LIST`, `WIN_CERTIFICATE`, GUID-defined
//! and compressed sections, and authenticated-variable headers.
//!
//! Layouts follow the UEFI Specification (2.10: 32.4.1 signature database,
//! 32.2.4 `WIN_CERTIFICATE`, 8.2 variable services) and the PI Specification
//! (volume 3: firmware volumes, files and sections).

use super::{lzma, tiano};

pub type Guid = [u8; 16];

/// A GUID in its on-disk (mixed-endian) byte order.
pub const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Guid {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

pub fn guid_string(g: &[u8]) -> String {
    if g.len() < 16 {
        return String::new();
    }
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
        u16::from_le_bytes([g[4], g[5]]),
        u16::from_le_bytes([g[6], g[7]]),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    )
}

// --- Signature database entry types (UEFI 32.4.1) -------------------------
pub const CERT_X509: Guid = guid(
    0xa5c059a1,
    0x94e4,
    0x4aa7,
    [0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72],
);
pub const CERT_RSA2048: Guid = guid(
    0x3c5766e8,
    0x269c,
    0x4e34,
    [0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3, 0xb6],
);
pub const CERT_RSA2048_SHA256: Guid = guid(
    0xe2b36190,
    0x879b,
    0x4a3d,
    [0xad, 0x8d, 0xf2, 0xe7, 0xbb, 0xa3, 0x27, 0x84],
);
pub const CERT_RSA2048_SHA1: Guid = guid(
    0x67f8444f,
    0x8743,
    0x48f1,
    [0xa3, 0x28, 0x1e, 0xaa, 0xb8, 0x73, 0x6a, 0x80],
);
pub const CERT_SHA1: Guid = guid(
    0x826ca512,
    0xcf10,
    0x4ac9,
    [0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66, 0x31, 0xbd],
);
pub const CERT_SHA224: Guid = guid(
    0x0b6e5233,
    0xa65c,
    0x44c9,
    [0x94, 0x07, 0xd9, 0xab, 0x83, 0xbf, 0xc8, 0xbd],
);
pub const CERT_SHA256: Guid = guid(
    0xc1c41626,
    0x504c,
    0x4092,
    [0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28],
);
pub const CERT_SHA384: Guid = guid(
    0xff3e5307,
    0x9fd0,
    0x48c9,
    [0x85, 0xf1, 0x8a, 0xd5, 0x6c, 0x70, 0x1e, 0x01],
);
pub const CERT_SHA512: Guid = guid(
    0x093e0fae,
    0xa6c4,
    0x4f50,
    [0x9f, 0x1b, 0xd4, 0x1e, 0x2b, 0x89, 0xc1, 0x9a],
);
pub const CERT_X509_SHA256: Guid = guid(
    0x3bd2a492,
    0x96c0,
    0x4079,
    [0xb4, 0x20, 0xfc, 0xf9, 0x8e, 0xf1, 0x03, 0xed],
);
pub const CERT_X509_SHA384: Guid = guid(
    0x7076876e,
    0x80c2,
    0x4ee6,
    [0xaa, 0xd2, 0x28, 0xb3, 0x49, 0xa6, 0x86, 0x5b],
);
pub const CERT_X509_SHA512: Guid = guid(
    0x446dbf63,
    0x2502,
    0x4cda,
    [0xbc, 0xfa, 0x24, 0x65, 0xd2, 0xb0, 0xfe, 0x9d],
);

// --- WIN_CERTIFICATE_UEFI_GUID cert types (UEFI 32.2.4) -------------------
pub const CERT_TYPE_PKCS7: Guid = guid(
    0x4aafd29d,
    0x68df,
    0x49ee,
    [0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7],
);
pub const CERT_TYPE_RSA2048_SHA256: Guid = guid(
    0xa7717414,
    0xc616,
    0x4977,
    [0x94, 0x20, 0x84, 0x47, 0x12, 0xa7, 0x35, 0xbf],
);

// --- GUID-defined section encodings (PI vol. 3, EDK II) ------------------
pub const SECTION_LZMA: Guid = guid(
    0xee4e5898,
    0x3914,
    0x4259,
    [0x9d, 0x6e, 0xdc, 0x7b, 0xd7, 0x94, 0x03, 0xcf],
);
pub const SECTION_LZMA_F86: Guid = guid(
    0xd42ae6bd,
    0x1352,
    0x4bfb,
    [0x90, 0x9a, 0xca, 0x72, 0xa6, 0xea, 0xe8, 0x89],
);
pub const SECTION_TIANO: Guid = guid(
    0xa31280ad,
    0x481e,
    0x41b6,
    [0x95, 0xe8, 0x12, 0x7f, 0x4c, 0x98, 0x47, 0x79],
);
pub const SECTION_BROTLI: Guid = guid(
    0x3d532050,
    0x5cda,
    0x4fd0,
    [0x87, 0x9e, 0x0f, 0x7f, 0x63, 0x0d, 0x5a, 0xfb],
);

// --- Volumes, stores and capsules ----------------------------------------
pub const FFS2: Guid = guid(
    0x8c8ce578,
    0x8a3d,
    0x4f1c,
    [0x99, 0x35, 0x89, 0x61, 0x85, 0xc3, 0x2d, 0xd3],
);
pub const FFS3: Guid = guid(
    0x5473c07a,
    0x3dcb,
    0x4dca,
    [0xbd, 0x6f, 0x1e, 0x96, 0x89, 0xe7, 0x34, 0x9a],
);
pub const NVRAM_FV: Guid = guid(
    0xfff12b8d,
    0x7696,
    0x4c8b,
    [0xa9, 0x85, 0x27, 0x47, 0x07, 0x5b, 0x4f, 0x50],
);
pub const AUTH_VARIABLE_STORE: Guid = guid(
    0xaaf32c78,
    0x947b,
    0x439a,
    [0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92],
);
pub const VARIABLE_STORE: Guid = guid(
    0xddcf3616,
    0x3275,
    0x4164,
    [0x98, 0xb6, 0xfe, 0x85, 0x70, 0x7f, 0xfe, 0x7d],
);
pub const FMP_CAPSULE: Guid = guid(
    0x6dcbd5ed,
    0xe82d,
    0x4c44,
    [0xbd, 0xa1, 0x71, 0x94, 0x19, 0x9a, 0xd9, 0x2a],
);
pub const GLOBAL_VARIABLE: Guid = guid(
    0x8be4df61,
    0x93ca,
    0x11d2,
    [0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c],
);
pub const IMAGE_SECURITY_DATABASE: Guid = guid(
    0xd719b2cb,
    0x3d3a,
    0x4596,
    [0xa3, 0xbc, 0xda, 0xd0, 0x0e, 0x67, 0x65, 0x6f],
);

/// What an `EFI_SIGNATURE_LIST` entry type holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigType {
    X509,
    Rsa2048,
    Rsa2048Sha256,
    Rsa2048Sha1,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    X509Sha256,
    X509Sha384,
    X509Sha512,
}

impl SigType {
    pub fn from_guid(g: &[u8]) -> Option<Self> {
        let g: &Guid = g.get(..16)?.try_into().ok()?;
        Some(match *g {
            CERT_X509 => Self::X509,
            CERT_RSA2048 => Self::Rsa2048,
            CERT_RSA2048_SHA256 => Self::Rsa2048Sha256,
            CERT_RSA2048_SHA1 => Self::Rsa2048Sha1,
            CERT_SHA1 => Self::Sha1,
            CERT_SHA224 => Self::Sha224,
            CERT_SHA256 => Self::Sha256,
            CERT_SHA384 => Self::Sha384,
            CERT_SHA512 => Self::Sha512,
            CERT_X509_SHA256 => Self::X509Sha256,
            CERT_X509_SHA384 => Self::X509Sha384,
            CERT_X509_SHA512 => Self::X509Sha512,
            _ => return None,
        })
    }

    /// Size of one entry's data (after the 16-byte owner GUID), or `None`
    /// for variable-size X.509 entries.
    pub fn fixed_data_size(self) -> Option<usize> {
        Some(match self {
            Self::X509 => return None,
            Self::Rsa2048 => 256,
            Self::Rsa2048Sha256 | Self::Sha256 => 32,
            Self::Rsa2048Sha1 | Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
            // ToBeSignedHash + EFI_TIME revocation time.
            Self::X509Sha256 => 32 + 16,
            Self::X509Sha384 => 48 + 16,
            Self::X509Sha512 => 64 + 16,
        })
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::X509 => "x509",
            Self::Rsa2048 => "rsa2048",
            Self::Rsa2048Sha256 => "rsa2048-sha256",
            Self::Rsa2048Sha1 => "rsa2048-sha1",
            Self::Sha1 => "sha1",
            Self::Sha224 => "sha224",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::X509Sha256 => "x509-sha256",
            Self::X509Sha384 => "x509-sha384",
            Self::X509Sha512 => "x509-sha512",
        }
    }
}

/// One `EFI_SIGNATURE_DATA` entry.
#[derive(Debug, Clone)]
pub struct SigEntry<'a> {
    pub sig_type: SigType,
    pub owner: Guid,
    pub data: &'a [u8],
}

/// One parsed `EFI_SIGNATURE_LIST`.
#[derive(Debug, Clone)]
pub struct SigList<'a> {
    pub offset: usize,
    pub size: usize,
    pub entries: Vec<SigEntry<'a>>,
}

const ESL_HEADER: usize = 28;

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

/// Parse one `EFI_SIGNATURE_LIST` at `offset`, validating every size field.
pub fn parse_sig_list(b: &[u8], offset: usize) -> Option<SigList<'_>> {
    let sig_type = SigType::from_guid(b.get(offset..offset + 16)?)?;
    let list_size = u32_at(b, offset + 16)? as usize;
    let header_size = u32_at(b, offset + 20)? as usize;
    let sig_size = u32_at(b, offset + 24)? as usize;
    if sig_size <= 16 || header_size > 4096 || list_size < ESL_HEADER + header_size + sig_size {
        return None;
    }
    let end = offset.checked_add(list_size)?;
    if end > b.len() {
        return None;
    }
    let body = list_size - ESL_HEADER - header_size;
    if !body.is_multiple_of(sig_size) {
        return None;
    }
    if let Some(n) = sig_type.fixed_data_size() {
        if sig_size != 16 + n {
            return None;
        }
    }
    let mut entries = Vec::new();
    let mut o = offset + ESL_HEADER + header_size;
    while o + sig_size <= end {
        let owner: Guid = b[o..o + 16].try_into().ok()?;
        let data = &b[o + 16..o + sig_size];
        if sig_type == SigType::X509 && x509_parser::parse_x509_certificate(data).is_err() {
            return None;
        }
        entries.push(SigEntry {
            sig_type,
            owner,
            data,
        });
        o += sig_size;
    }
    Some(SigList {
        offset,
        size: list_size,
        entries,
    })
}

/// Parse a whole signature database (a variable's data): consecutive lists.
/// Returns `None` unless the lists cover the buffer exactly.
pub fn parse_sig_db(b: &[u8]) -> Option<Vec<SigList<'_>>> {
    let mut out = Vec::new();
    let mut o = 0;
    while o < b.len() {
        let l = parse_sig_list(b, o)?;
        o += l.size;
        out.push(l);
    }
    Some(out)
}

/// Every signature list in a blob, found by its type GUID (non-overlapping).
pub fn find_sig_lists(b: &[u8]) -> Vec<SigList<'_>> {
    let mut hits: Vec<usize> = Vec::new();
    for g in [
        CERT_X509,
        CERT_RSA2048,
        CERT_RSA2048_SHA256,
        CERT_RSA2048_SHA1,
        CERT_SHA1,
        CERT_SHA224,
        CERT_SHA256,
        CERT_SHA384,
        CERT_SHA512,
        CERT_X509_SHA256,
        CERT_X509_SHA384,
        CERT_X509_SHA512,
    ] {
        hits.extend(memchr::memmem::find_iter(b, &g));
    }
    hits.sort_unstable();
    let mut out: Vec<SigList<'_>> = Vec::new();
    let mut covered = 0usize;
    for o in hits {
        if o < covered {
            continue;
        }
        if let Some(l) = parse_sig_list(b, o) {
            covered = o + l.size;
            out.push(l);
        }
    }
    out
}

/// Secure Boot variable names whose data is a signature database.
pub const SECURE_BOOT_VARS: &[&str] = &[
    "PK",
    "KEK",
    "db",
    "dbx",
    "dbt",
    "dbr",
    "PKDefault",
    "KEKDefault",
    "dbDefault",
    "dbxDefault",
    "dbtDefault",
    "dbrDefault",
];

/// Where a signature list sits relative to the NV variable store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarSlot {
    /// The data of a live Secure Boot variable.
    Live(&'static str),
    /// The data of a deleted / superseded copy (the store keeps old copies
    /// until it is reclaimed): not what the platform trusts.
    Deleted(&'static str),
    /// Not preceded by a variable name.
    None,
}

/// The NV variable holding a signature list at `offset`: the UTF-16 name
/// ends right before the data (variable headers store the name immediately
/// before it), and the header's state byte, when the header is found, says
/// whether the copy is live.
pub fn variable_at(b: &[u8], offset: usize) -> VarSlot {
    // Longest names first so "KEKDefault" is not read as "...Default".
    let mut names: Vec<&'static str> = SECURE_BOOT_VARS.to_vec();
    names.sort_by_key(|n| std::cmp::Reverse(n.len()));
    for name in names {
        let enc: Vec<u8> = name
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        let Some(start) = offset.checked_sub(enc.len()) else {
            continue;
        };
        if b.get(start..offset) != Some(enc.as_slice()) {
            continue;
        }
        return match header_state(b, start, enc.len()) {
            Some(state) if state != VAR_ADDED => VarSlot::Deleted(name),
            _ => VarSlot::Live(name),
        };
    }
    VarSlot::None
}

const VAR_START_ID: u16 = 0x55aa;
const VAR_ADDED: u8 = 0x3f;

/// State byte of the variable header whose name starts at `name_start`
/// (authenticated 60-byte header, else the 32-byte one), when present.
fn header_state(b: &[u8], name_start: usize, name_len: usize) -> Option<u8> {
    for (hdr, name_size_at) in [(60usize, 36usize), (32, 8)] {
        let Some(h) = name_start.checked_sub(hdr) else {
            continue;
        };
        if u16_at(b, h) == Some(VAR_START_ID)
            && u32_at(b, h + name_size_at) == Some(name_len as u32)
        {
            return b.get(h + 2).copied();
        }
    }
    None
}

/// `WIN_CERTIFICATE_UEFI_GUID` with an RSA2048/SHA-256 certificate block
/// (`EFI_CERT_BLOCK_RSA_2048_SHA256`): offset of each, found anywhere.
pub fn find_rsa2048_sha256_blocks(b: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    for g in memchr::memmem::find_iter(b, &CERT_TYPE_RSA2048_SHA256) {
        // dwLength u32, wRevision 0x0200, wCertificateType 0x0EF1, CertType.
        let Some(h) = g.checked_sub(8) else { continue };
        let len = u32_at(b, h).unwrap_or(0) as usize;
        if u16_at(b, h + 4) == Some(0x0200)
            && u16_at(b, h + 6) == Some(0x0ef1)
            && len >= 8 + 16 + 16 + 256 + 256
            && h + len <= b.len()
        {
            out.push(h);
        }
    }
    out
}

/// A GUID-defined section found in a blob: where it is, its encoding, and
/// its payload range.
pub struct SectionRef {
    pub offset: usize,
    pub kind: &'static str,
    pub payload: std::ops::Range<usize>,
}

fn section_size(b: &[u8], hdr: usize) -> Option<(usize, usize)> {
    let size = u32::from_le_bytes([*b.get(hdr)?, *b.get(hdr + 1)?, *b.get(hdr + 2)?, 0]) as usize;
    if size == 0x00ff_ffff {
        // Large section: EFI_COMMON_SECTION_HEADER2 carries ExtendedSize.
        Some((u32_at(b, hdr + 4)? as usize, 4))
    } else {
        Some((size, 0))
    }
}

/// Section types defined by PI volume 3 (EFI_SECTION_*).
fn known_section_type(t: u8) -> bool {
    matches!(t, 0x01..=0x03 | 0x10..=0x19 | 0x1b | 0x1c)
}

/// Whether `b` is a run of EFI sections (each 4-byte aligned) that ends at
/// the end of `b`: what a compression or GUID-defined section unpacks to.
pub fn is_section_chain(b: &[u8]) -> bool {
    let mut o = 0usize;
    let mut n = 0;
    while o + 4 <= b.len() {
        let Some((size, _)) = section_size(b, o) else {
            return false;
        };
        if size < 4 || !known_section_type(b[o + 3]) {
            return false;
        }
        o = match o.checked_add(size) {
            Some(e) if e <= b.len() => (e + 3) & !3,
            _ => return false,
        };
        n += 1;
    }
    n > 0 && o >= b.len()
}

/// GUID-defined sections (LZMA, LZMA+x86, Tiano, Brotli), found by their
/// GUID, and EFI_SECTION_COMPRESSION sections (EFI 1.1 or Tiano), found by
/// their header; all validated against their header and size fields.
pub fn find_sections(b: &[u8]) -> Vec<SectionRef> {
    let mut out = Vec::new();
    for (guid, kind) in [
        (SECTION_LZMA, "lzma-section"),
        (SECTION_LZMA_F86, "lzma-x86-section"),
        (SECTION_TIANO, "tiano-section"),
        (SECTION_BROTLI, "brotli-section"),
    ] {
        for g in memchr::memmem::find_iter(b, &guid) {
            // EFI_GUID_DEFINED_SECTION: common header (4, or 8 when large),
            // GUID, DataOffset u16, Attributes u16.
            for ext in [0usize, 4] {
                let Some(hdr) = g.checked_sub(4 + ext) else {
                    continue;
                };
                if b.get(hdr + 3) != Some(&0x02) {
                    continue;
                }
                let Some((size, e)) = section_size(b, hdr) else {
                    continue;
                };
                if e != ext {
                    continue;
                }
                let Some(data_off) = u16_at(b, g + 16).map(usize::from) else {
                    continue;
                };
                if data_off < 4 + e + 20 || size <= data_off || hdr + size > b.len() {
                    continue;
                }
                out.push(SectionRef {
                    offset: hdr,
                    kind,
                    payload: hdr + data_off..hdr + size,
                });
                break;
            }
        }
    }
    out.extend(find_compression_sections(b));
    out.sort_by_key(|e| e.offset);
    out
}

/// EFI_SECTION_COMPRESSION with CompressionType 1 (standard): common header
/// (4, or 8 when large), UncompressedLength u32, CompressionType u8, then an
/// EFI 1.1 / Tiano stream whose own header must agree (OrigSize equal to
/// UncompressedLength, CompSize filling the section up to alignment).
/// Type 0 (not compressed) needs no unpacking: its sections are in place.
fn find_compression_sections(b: &[u8]) -> Vec<SectionRef> {
    let mut out = Vec::new();
    if b.len() < 17 {
        return out;
    }
    for hdr in 0..b.len() - 17 {
        if b[hdr + 3] != 0x01 {
            continue;
        }
        let Some((size, e)) = section_size(b, hdr) else {
            continue;
        };
        let body = hdr + 4 + e;
        if b.get(body + 4) != Some(&1) {
            continue;
        }
        let Some(uncompressed) = u32_at(b, body) else {
            continue;
        };
        let stream = body + 5;
        let Some((comp, orig)) = b.get(stream..).and_then(tiano::header) else {
            continue;
        };
        let end = stream + 8 + comp;
        if orig != uncompressed as usize
            || orig == 0
            || comp == 0
            || hdr + size < end
            || hdr + size > end + 7
            || hdr + size > b.len()
        {
            continue;
        }
        out.push(SectionRef {
            offset: hdr,
            kind: "compression-section",
            payload: stream..end,
        });
    }
    out
}

/// Unpack a section's payload, capped at `cap` bytes. `None` when it does
/// not decode.
pub fn unpack_section(b: &[u8], s: &SectionRef, cap: usize) -> Option<Vec<u8>> {
    let payload = &b[s.payload.clone()];
    match s.kind {
        "lzma-section" => lzma::decompress_alone(payload, cap),
        "lzma-x86-section" => lzma::decompress_alone(payload, cap).map(|mut d| {
            lzma::x86_bcj_decode(&mut d);
            d
        }),
        "tiano-section" => tiano::decompress(payload, tiano::Variant::Tiano, cap),
        "compression-section" => tiano::decompress_any(payload, cap).map(|(_, d)| d),
        "brotli-section" => lzma::decompress_edk2_brotli(payload, cap),
        _ => None,
    }
}

/// Firmware volumes (`_FVH`): offset and file-system GUID label, validated
/// by header length, revision and checksum.
pub fn find_volumes(b: &[u8]) -> Vec<(usize, &'static str)> {
    let mut out = Vec::new();
    for sig in memchr::memmem::find_iter(b, b"_FVH") {
        let Some(h) = sig.checked_sub(40) else {
            continue;
        };
        let Some(len) = b.get(h + 32..h + 40) else {
            continue;
        };
        let len = u64::from_le_bytes(len.try_into().unwrap_or([0; 8]));
        let hdr_len = u16_at(b, h + 48).unwrap_or(0) as usize;
        if len < 0x48 || h as u64 + len > b.len() as u64 || !(0x48..=0x1000).contains(&hdr_len) {
            continue;
        }
        if b.get(h + 55) != Some(&2) {
            continue;
        }
        let Some(hdr) = b.get(h..h + hdr_len) else {
            continue;
        };
        let sum = hdr.chunks_exact(2).fold(0u16, |a, c| {
            a.wrapping_add(u16::from_le_bytes([c[0], c[1]]))
        });
        if sum != 0 {
            continue;
        }
        let fs = &b[h + 16..h + 32];
        let label = if fs == FFS2 {
            "ffs2"
        } else if fs == FFS3 {
            "ffs3"
        } else if fs == NVRAM_FV {
            "nvram"
        } else {
            "other"
        };
        out.push((h, label));
    }
    out
}

/// Intel flash descriptor signature at 0x10 (raw SPI image).
pub fn is_intel_flash_descriptor(b: &[u8]) -> bool {
    b.get(0x10..0x14) == Some(&[0x5a, 0xa5, 0xf0, 0x0f])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_bytes_match_the_uefi_spec_encoding() {
        // EFI_CERT_X509_GUID as it appears in a real db variable.
        assert_eq!(
            CERT_X509,
            [
                0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b,
                0xf0, 0x72
            ]
        );
        assert_eq!(
            guid_string(&IMAGE_SECURITY_DATABASE),
            "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
        );
    }

    #[test]
    fn hash_list_round_trip_and_bad_sizes_rejected() {
        let mut l = CERT_SHA256.to_vec();
        l.extend((28u32 + 2 * 48).to_le_bytes());
        l.extend(0u32.to_le_bytes());
        l.extend(48u32.to_le_bytes());
        for i in 0..2u8 {
            l.extend([i; 16]);
            l.extend([0xab; 32]);
        }
        let db = parse_sig_db(&l).expect("parses");
        assert_eq!(db.len(), 1);
        assert_eq!(db[0].entries.len(), 2);
        assert_eq!(db[0].entries[1].owner, [1u8; 16]);
        // A SHA-256 list claiming 40-byte entries is not a SHA-256 list.
        let mut bad = l.clone();
        bad[24..28].copy_from_slice(&40u32.to_le_bytes());
        assert!(parse_sig_list(&bad, 0).is_none());
        // Truncated.
        assert!(parse_sig_list(&l[..l.len() - 1], 0).is_none());
    }

    #[test]
    fn variable_name_and_deleted_state() {
        // Authenticated variable header (60 bytes) + "db\0" + data.
        let name: Vec<u8> = "db\0".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut v = vec![0u8; 60];
        v[0..2].copy_from_slice(&VAR_START_ID.to_le_bytes());
        v[2] = VAR_ADDED;
        v[36..40].copy_from_slice(&(name.len() as u32).to_le_bytes());
        v.extend(&name);
        let at = v.len();
        v.extend([0u8; 8]);
        assert_eq!(variable_at(&v, at), VarSlot::Live("db"));
        v[2] = 0x3c; // deleted
        assert_eq!(variable_at(&v, at), VarSlot::Deleted("db"));
        assert_eq!(variable_at(&v, at - 1), VarSlot::None);
    }
}
