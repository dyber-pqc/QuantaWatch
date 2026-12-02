//! .NET assembly metadata: the assembly's own identity, the assemblies it
//! references (AssemblyRef table) and the native modules it P/Invokes
//! (ModuleRef table — e.g. `libcrypto-3-x64`). Implements just enough of
//! ECMA-335 Partition II §22/§24 to reach those tables.

use object::read::pe::{ImageNtHeaders, PeFile};
use object::{pe, FileKind};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssemblyInfo {
    /// The assembly's own (name, version), when it has an Assembly row.
    pub name: Option<(String, String)>,
    /// Referenced assemblies (name, "major.minor.build.revision").
    pub refs: Vec<(String, String)>,
    /// Native modules referenced via P/Invoke.
    pub module_refs: Vec<String>,
}

/// Parse a managed PE; `None` for native PEs or non-PE input.
pub fn parse(data: &[u8]) -> Option<AssemblyInfo> {
    match FileKind::parse(data).ok()? {
        FileKind::Pe32 => parse_pe::<pe::ImageNtHeaders32>(data),
        FileKind::Pe64 => parse_pe::<pe::ImageNtHeaders64>(data),
        _ => None,
    }
}

fn parse_pe<H: ImageNtHeaders>(data: &[u8]) -> Option<AssemblyInfo> {
    let file = PeFile::<H>::parse(data).ok()?;
    let dir = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)?;
    let (rva, _) = dir.address_range();
    if rva == 0 {
        return None;
    }
    let sections = file.section_table();
    let cli = sections.pe_data_at(data, rva)?;
    let md_rva = u32le(cli, 8)?;
    let md = sections.pe_data_at(data, md_rva)?;
    parse_metadata(md)
}

fn u16le(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32le(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[derive(Clone, Copy)]
enum Col {
    Fixed(usize),
    Str,
    Guid,
    Blob,
    Table(usize),
    Coded(&'static [usize], u32),
}

const NONE: usize = usize::MAX;
const TYPE_DEF_OR_REF: &[usize] = &[0x02, 0x01, 0x1B];
const HAS_CONSTANT: &[usize] = &[0x04, 0x08, 0x17];
const HAS_CUSTOM_ATTRIBUTE: &[usize] = &[
    0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23,
    0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
];
const HAS_FIELD_MARSHAL: &[usize] = &[0x04, 0x08];
const HAS_DECL_SECURITY: &[usize] = &[0x02, 0x06, 0x20];
const MEMBER_REF_PARENT: &[usize] = &[0x02, 0x01, 0x1A, 0x06, 0x1B];
const HAS_SEMANTICS: &[usize] = &[0x14, 0x17];
const METHOD_DEF_OR_REF: &[usize] = &[0x06, 0x0A];
const MEMBER_FORWARDED: &[usize] = &[0x04, 0x06];
const CUSTOM_ATTRIBUTE_TYPE: &[usize] = &[NONE, NONE, 0x06, 0x0A, NONE];
const RESOLUTION_SCOPE: &[usize] = &[0x00, 0x1A, 0x23, 0x01];

/// Column layouts of tables 0x00..=0x23 (ECMA-335 II.22).
fn schema(t: usize) -> &'static [Col] {
    use Col::*;
    match t {
        0x00 => &[Fixed(2), Str, Guid, Guid, Guid],
        0x01 => &[Coded(RESOLUTION_SCOPE, 2), Str, Str],
        0x02 => &[
            Fixed(4),
            Str,
            Str,
            Coded(TYPE_DEF_OR_REF, 2),
            Table(0x04),
            Table(0x06),
        ],
        0x03 => &[Table(0x04)],
        0x04 => &[Fixed(2), Str, Blob],
        0x05 => &[Table(0x06)],
        0x06 => &[Fixed(4), Fixed(2), Fixed(2), Str, Blob, Table(0x08)],
        0x07 => &[Table(0x08)],
        0x08 => &[Fixed(2), Fixed(2), Str],
        0x09 => &[Table(0x02), Coded(TYPE_DEF_OR_REF, 2)],
        0x0A => &[Coded(MEMBER_REF_PARENT, 3), Str, Blob],
        0x0B => &[Fixed(2), Coded(HAS_CONSTANT, 2), Blob],
        0x0C => &[
            Coded(HAS_CUSTOM_ATTRIBUTE, 5),
            Coded(CUSTOM_ATTRIBUTE_TYPE, 3),
            Blob,
        ],
        0x0D => &[Coded(HAS_FIELD_MARSHAL, 1), Blob],
        0x0E => &[Fixed(2), Coded(HAS_DECL_SECURITY, 2), Blob],
        0x0F => &[Fixed(2), Fixed(4), Table(0x02)],
        0x10 => &[Fixed(4), Table(0x04)],
        0x11 => &[Blob],
        0x12 => &[Table(0x02), Table(0x14)],
        0x13 => &[Table(0x14)],
        0x14 => &[Fixed(2), Str, Coded(TYPE_DEF_OR_REF, 2)],
        0x15 => &[Table(0x02), Table(0x17)],
        0x16 => &[Table(0x17)],
        0x17 => &[Fixed(2), Str, Blob],
        0x18 => &[Fixed(2), Table(0x06), Coded(HAS_SEMANTICS, 1)],
        0x19 => &[
            Table(0x02),
            Coded(METHOD_DEF_OR_REF, 1),
            Coded(METHOD_DEF_OR_REF, 1),
        ],
        0x1A => &[Str],
        0x1B => &[Blob],
        0x1C => &[Fixed(2), Coded(MEMBER_FORWARDED, 1), Str, Table(0x1A)],
        0x1D => &[Fixed(4), Table(0x04)],
        0x1E => &[Fixed(4), Fixed(4)],
        0x1F => &[Fixed(4)],
        0x20 => &[Fixed(4), Fixed(8), Fixed(4), Blob, Str, Str],
        0x21 => &[Fixed(4)],
        0x22 => &[Fixed(12)],
        0x23 => &[Fixed(8), Fixed(4), Blob, Str, Str, Blob],
        _ => &[],
    }
}

fn parse_metadata(md: &[u8]) -> Option<AssemblyInfo> {
    if u32le(md, 0)? != 0x424A_5342 {
        return None;
    }
    let vlen = u32le(md, 12)? as usize;
    let mut p = 16 + vlen;
    let nstreams = u16le(md, p + 2)? as usize;
    p += 4;
    let (mut tables, mut strings) = (None, None);
    for _ in 0..nstreams {
        let off = u32le(md, p)? as usize;
        let size = u32le(md, p + 4)? as usize;
        let name_start = p + 8;
        let nul = md.get(name_start..)?.iter().position(|&b| b == 0)?;
        let name = &md[name_start..name_start + nul];
        let body = md.get(off..off.checked_add(size)?)?;
        match name {
            b"#~" | b"#-" => tables = Some(body),
            b"#Strings" => strings = Some(body),
            _ => {}
        }
        p = name_start + (nul + 4) / 4 * 4;
    }
    let (tbl, strings) = (tables?, strings?);
    let heap_sizes = *tbl.get(6)?;
    let valid = u64::from_le_bytes(tbl.get(8..16)?.try_into().ok()?);
    let mut rows = [0u32; 64];
    let mut q = 24;
    for (i, r) in rows.iter_mut().enumerate() {
        if valid & (1u64 << i) != 0 {
            *r = u32le(tbl, q)?;
            q += 4;
        }
    }
    if heap_sizes & 0x40 != 0 {
        q += 4;
    }
    let str_sz = if heap_sizes & 1 != 0 { 4 } else { 2 };
    let guid_sz = if heap_sizes & 2 != 0 { 4 } else { 2 };
    let blob_sz = if heap_sizes & 4 != 0 { 4 } else { 2 };
    let col_size = |c: Col| -> usize {
        match c {
            Col::Fixed(n) => n,
            Col::Str => str_sz,
            Col::Guid => guid_sz,
            Col::Blob => blob_sz,
            Col::Table(t) => {
                if rows[t] < 0x1_0000 {
                    2
                } else {
                    4
                }
            }
            Col::Coded(ts, bits) => {
                let max = ts
                    .iter()
                    .filter(|&&t| t != NONE)
                    .map(|&t| rows[t])
                    .max()
                    .unwrap_or(0);
                if max < (1u32 << (16 - bits)) {
                    2
                } else {
                    4
                }
            }
        }
    };
    let row_size = |t: usize| -> usize { schema(t).iter().map(|&c| col_size(c)).sum() };
    // Table start offsets up to AssemblyRef.
    let mut starts = [0usize; 0x24];
    let mut off = q;
    for (t, s) in starts.iter_mut().enumerate() {
        *s = off;
        off = off.checked_add(row_size(t).checked_mul(rows[t] as usize)?)?;
    }
    let read_idx = |at: usize, sz: usize| -> Option<usize> {
        if sz == 2 {
            u16le(tbl, at).map(|v| v as usize)
        } else {
            u32le(tbl, at).map(|v| v as usize)
        }
    };
    let string = |idx: usize| -> String {
        strings
            .get(idx..)
            .and_then(|s| s.iter().position(|&b| b == 0).map(|n| &s[..n]))
            .map(|s| String::from_utf8_lossy(s).to_string())
            .unwrap_or_default()
    };
    let version = |at: usize| -> Option<String> {
        Some(format!(
            "{}.{}.{}.{}",
            u16le(tbl, at)?,
            u16le(tbl, at + 2)?,
            u16le(tbl, at + 4)?,
            u16le(tbl, at + 6)?
        ))
    };
    let mut info = AssemblyInfo::default();
    if rows[0x20] > 0 {
        let at = starts[0x20];
        let v = version(at + 4)?;
        let name_at = at + 4 + 8 + 4 + blob_sz;
        info.name = Some((string(read_idx(name_at, str_sz)?), v));
    }
    let rs = row_size(0x23);
    for i in 0..(rows[0x23] as usize).min(4096) {
        let at = starts[0x23] + i * rs;
        let v = version(at)?;
        let name_at = at + 8 + 4 + blob_sz;
        info.refs.push((string(read_idx(name_at, str_sz)?), v));
    }
    for i in 0..(rows[0x1A] as usize).min(4096) {
        let at = starts[0x1A] + i * str_sz;
        info.module_refs.push(string(read_idx(at, str_sz)?));
    }
    Some(info)
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Build a metadata root with one Assembly row, the given AssemblyRefs
    /// and ModuleRefs (all heaps small, every other table empty).
    pub fn build_metadata(
        own: (&str, [u16; 4]),
        refs: &[(&str, [u16; 4])],
        modules: &[&str],
    ) -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut intern = |s: &str| -> u16 {
            let at = strings.len() as u16;
            strings.extend_from_slice(s.as_bytes());
            strings.push(0);
            at
        };
        let own_name = intern(own.0);
        let ref_names: Vec<u16> = refs.iter().map(|(n, _)| intern(n)).collect();
        let mod_names: Vec<u16> = modules.iter().map(|n| intern(n)).collect();
        while !strings.len().is_multiple_of(4) {
            strings.push(0);
        }

        let mut t = vec![0, 0, 0, 0, 2, 0, 0, 1];
        let valid: u64 = (1 << 0x1A) | (1 << 0x20) | (1 << 0x23);
        t.extend_from_slice(&valid.to_le_bytes());
        t.extend_from_slice(&0u64.to_le_bytes());
        t.extend_from_slice(&(modules.len() as u32).to_le_bytes());
        t.extend_from_slice(&1u32.to_le_bytes());
        t.extend_from_slice(&(refs.len() as u32).to_le_bytes());
        for m in &mod_names {
            t.extend_from_slice(&m.to_le_bytes());
        }
        // Assembly: HashAlgId, version, flags, PublicKey(blob), Name, Culture
        t.extend_from_slice(&0x8004u32.to_le_bytes());
        for v in own.1 {
            t.extend_from_slice(&v.to_le_bytes());
        }
        t.extend_from_slice(&0u32.to_le_bytes());
        t.extend_from_slice(&0u16.to_le_bytes());
        t.extend_from_slice(&own_name.to_le_bytes());
        t.extend_from_slice(&0u16.to_le_bytes());
        for ((_, v), n) in refs.iter().zip(&ref_names) {
            for x in v {
                t.extend_from_slice(&x.to_le_bytes());
            }
            t.extend_from_slice(&0u32.to_le_bytes());
            t.extend_from_slice(&0u16.to_le_bytes());
            t.extend_from_slice(&n.to_le_bytes());
            t.extend_from_slice(&0u16.to_le_bytes());
            t.extend_from_slice(&0u16.to_le_bytes());
        }
        while !t.len().is_multiple_of(4) {
            t.push(0);
        }

        let version = b"v4.0.30319\0\0";
        let mut md = Vec::new();
        md.extend_from_slice(&0x424A_5342u32.to_le_bytes());
        md.extend_from_slice(&[1, 0, 1, 0, 0, 0, 0, 0]);
        md.extend_from_slice(&(version.len() as u32).to_le_bytes());
        md.extend_from_slice(version);
        md.extend_from_slice(&[0, 0, 2, 0]);
        let hdr_len = md.len() + (8 + 4) + (8 + 12);
        let t_off = hdr_len;
        let s_off = t_off + t.len();
        md.extend_from_slice(&(t_off as u32).to_le_bytes());
        md.extend_from_slice(&(t.len() as u32).to_le_bytes());
        md.extend_from_slice(b"#~\0\0");
        md.extend_from_slice(&(s_off as u32).to_le_bytes());
        md.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        md.extend_from_slice(b"#Strings\0\0\0\0");
        md.extend_from_slice(&t);
        md.extend_from_slice(&strings);
        md
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_assembly_refs_and_module_refs() {
        let md = testutil::build_metadata(
            ("MyApp", [1, 2, 0, 0]),
            &[
                ("System.Runtime", [8, 0, 0, 0]),
                ("BouncyCastle.Cryptography", [2, 0, 0, 0]),
            ],
            &["libcrypto-3-x64"],
        );
        let info = parse_metadata(&md).unwrap();
        assert_eq!(info.name, Some(("MyApp".into(), "1.2.0.0".into())));
        assert_eq!(
            info.refs,
            vec![
                ("System.Runtime".into(), "8.0.0.0".into()),
                ("BouncyCastle.Cryptography".into(), "2.0.0.0".into())
            ]
        );
        assert_eq!(info.module_refs, vec!["libcrypto-3-x64".to_string()]);
    }

    #[test]
    fn rejects_non_metadata() {
        assert!(parse_metadata(b"BSJB").is_none());
        assert!(parse(b"MZ not really a PE").is_none());
    }
}
