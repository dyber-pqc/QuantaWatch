//! A minimal reader for Microsoft Cabinet (MS-CAB) archives, enough to unpack
//! Microsoft's `TrustedTpm.cab` (the TPM vendor root / intermediate CA bundle)
//! without shelling out to `expand.exe` or `cabextract`.
//!
//! Supported: a single, self-contained cabinet (no spanning), any number of
//! folders, the "reserve" areas (a signed cabinet, like `TrustedTpm.cab`,
//! reserves header space for its Authenticode signature), and the two
//! compression types `makecab` uses for it: none and MSZIP. Quantum and LZX
//! are rejected with an error. Layout per [MS-CAB] ("Cabinet File Format",
//! Microsoft Open Specifications), sections 2.1 (CFHEADER), 2.2 (CFFOLDER),
//! 2.3 (CFFILE), 2.4 (CFDATA) and [MS-MCI] for MSZIP.
//!
//! This only unpacks. It does not check the cabinet's Authenticode signature
//! or the per-block checksums: verify the download first (on Windows,
//! `Get-AuthenticodeSignature .\TrustedTpm.cab`), and note that every
//! certificate taken from it is still parsed and classified individually.

/// One file from a cabinet: its stored name (`\`-separated) and contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CabFile {
    pub name: String,
    pub data: Vec<u8>,
}

/// What [`read_cab`] found besides the files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CabInfo {
    pub folders: usize,
    /// Compression of each folder: "none" or "MSZIP".
    pub compression: Vec<&'static str>,
    pub files: Vec<CabFile>,
}

const SIGNATURE: &[u8; 4] = b"MSCF";
const FLAG_PREV_CABINET: u16 = 0x0001;
const FLAG_NEXT_CABINET: u16 = 0x0002;
const FLAG_RESERVE_PRESENT: u16 = 0x0004;
const COMP_MASK: u16 = 0x000F;
const COMP_NONE: u16 = 0;
const COMP_MSZIP: u16 = 1;
/// An MSZIP block never expands to more than 32 KiB.
const MSZIP_BLOCK: usize = 0x8000;
/// Refuse to unpack more than this (TrustedTpm.cab is a few MiB).
const MAX_UNCOMPRESSED: usize = 512 << 20;
const MAX_FILES: usize = 65_535;

/// Does `b` start like a cabinet?
pub fn is_cab(b: &[u8]) -> bool {
    b.len() >= 4 && &b[..4] == SIGNATURE
}

struct Rd<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Rd<'a> {
    fn at(b: &'a [u8], pos: usize) -> Self {
        Self { b, pos }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| format!("cabinet is truncated at offset {}", self.pos))?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        let s = self.take(2)?;
        Ok(u16::from_le_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, String> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    /// A NUL-terminated string of at most 255 bytes (+ NUL), per [MS-CAB].
    fn cstr(&mut self) -> Result<&'a [u8], String> {
        let rest = &self.b[self.pos.min(self.b.len())..];
        let n = rest
            .iter()
            .take(257)
            .position(|&c| c == 0)
            .ok_or_else(|| format!("unterminated name at offset {}", self.pos))?;
        let s = &rest[..n];
        self.pos += n + 1;
        Ok(s)
    }
}

struct Folder {
    data_start: usize,
    blocks: u16,
    compression: u16,
}

/// Unpack every file of a single-volume cabinet.
pub fn read_cab(b: &[u8]) -> Result<CabInfo, String> {
    if !is_cab(b) {
        return Err("not a cabinet (no MSCF signature)".into());
    }
    let mut r = Rd::at(b, 4);
    let _reserved1 = r.u32()?;
    let cb_cabinet = r.u32()? as usize;
    let _reserved2 = r.u32()?;
    let coff_files = r.u32()? as usize;
    let _reserved3 = r.u32()?;
    let minor = r.u8()?;
    let major = r.u8()?;
    let c_folders = r.u16()? as usize;
    let c_files = r.u16()? as usize;
    let flags = r.u16()?;
    let _set_id = r.u16()?;
    let _i_cabinet = r.u16()?;
    if (major, minor) != (1, 3) {
        return Err(format!(
            "unsupported cabinet format version {major}.{minor} (expected 1.3)"
        ));
    }
    if cb_cabinet > b.len() {
        return Err(format!(
            "cabinet is truncated: header says {cb_cabinet} bytes, file has {}",
            b.len()
        ));
    }
    if flags & (FLAG_PREV_CABINET | FLAG_NEXT_CABINET) != 0 {
        return Err("multi-volume (spanned) cabinets are not supported".into());
    }
    let (mut cb_folder_reserve, mut cb_data_reserve) = (0usize, 0usize);
    if flags & FLAG_RESERVE_PRESENT != 0 {
        let cb_header = r.u16()? as usize;
        cb_folder_reserve = r.u8()? as usize;
        cb_data_reserve = r.u8()? as usize;
        r.take(cb_header)?; // e.g. the Authenticode signature locator
    }
    if c_files > MAX_FILES {
        return Err(format!("cabinet lists {c_files} files"));
    }

    let mut folders = Vec::with_capacity(c_folders);
    for _ in 0..c_folders {
        let data_start = r.u32()? as usize;
        let blocks = r.u16()?;
        let compression = r.u16()?;
        r.take(cb_folder_reserve)?;
        folders.push(Folder {
            data_start,
            blocks,
            compression,
        });
    }

    struct Entry {
        name: String,
        size: usize,
        offset: usize,
        folder: usize,
    }
    let mut entries = Vec::with_capacity(c_files);
    let mut r = Rd::at(b, coff_files);
    for _ in 0..c_files {
        let size = r.u32()? as usize;
        let offset = r.u32()? as usize;
        let folder = r.u16()? as usize;
        let _date = r.u16()?;
        let _time = r.u16()?;
        let _attribs = r.u16()?;
        let raw = r.cstr()?;
        // _A_NAME_IS_UTF (0x80) marks UTF-8; otherwise the name is in the
        // creator's code page, which for these archives is ASCII.
        let name = String::from_utf8_lossy(raw).into_owned();
        if folder >= folders.len() {
            // 0xFFFD..0xFFFF: continued from / to another cabinet.
            return Err(format!(
                "'{name}' continues in another cabinet (folder index 0x{folder:04x})"
            ));
        }
        entries.push(Entry {
            name,
            size,
            offset,
            folder,
        });
    }

    let mut unpacked: Vec<Option<Vec<u8>>> = (0..folders.len()).map(|_| None).collect();
    let mut total = 0usize;
    let mut files = Vec::with_capacity(entries.len());
    for e in entries {
        if unpacked[e.folder].is_none() {
            let data = unpack_folder(b, &folders[e.folder], cb_data_reserve)?;
            total += data.len();
            if total > MAX_UNCOMPRESSED {
                return Err("cabinet expands to more than 512 MiB".into());
            }
            unpacked[e.folder] = Some(data);
        }
        let data = unpacked[e.folder].as_ref().expect("unpacked above");
        let end = e
            .offset
            .checked_add(e.size)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| {
                format!(
                    "'{}' lies outside its folder ({} + {} > {})",
                    e.name,
                    e.offset,
                    e.size,
                    data.len()
                )
            })?;
        files.push(CabFile {
            name: e.name,
            data: data[e.offset..end].to_vec(),
        });
    }
    Ok(CabInfo {
        folders: folders.len(),
        compression: folders
            .iter()
            .map(|f| match f.compression & COMP_MASK {
                COMP_NONE => "none",
                _ => "MSZIP",
            })
            .collect(),
        files,
    })
}

/// Concatenate a folder's CFDATA blocks, decompressing MSZIP.
fn unpack_folder(b: &[u8], f: &Folder, cb_data_reserve: usize) -> Result<Vec<u8>, String> {
    let kind = f.compression & COMP_MASK;
    match kind {
        COMP_NONE | COMP_MSZIP => {}
        2 => return Err("Quantum-compressed cabinets are not supported".into()),
        3 => {
            return Err(
                "LZX-compressed cabinets are not supported (TrustedTpm.cab uses MSZIP); \
                 extract it with `expand -F:* TrustedTpm.cab <dir>` or cabextract and import \
                 the directory"
                    .into(),
            )
        }
        other => return Err(format!("unknown cabinet compression type {other}")),
    }
    let mut out: Vec<u8> = Vec::new();
    let mut r = Rd::at(b, f.data_start);
    for i in 0..f.blocks {
        let _csum = r.u32()?;
        let cb_data = r.u16()? as usize;
        let cb_uncomp = r.u16()? as usize;
        r.take(cb_data_reserve)?;
        let data = r.take(cb_data)?;
        if out.len() + cb_uncomp > MAX_UNCOMPRESSED {
            return Err("cabinet folder expands to more than 512 MiB".into());
        }
        if kind == COMP_NONE {
            if cb_data != cb_uncomp {
                return Err(format!(
                    "uncompressed block {i} stores {cb_data} bytes but declares {cb_uncomp}"
                ));
            }
            out.extend_from_slice(data);
            continue;
        }
        mszip_block(&mut out, data, cb_uncomp).map_err(|e| format!("MSZIP block {i}: {e}"))?;
    }
    Ok(out)
}

/// Inflate one MSZIP block ("CK" + a raw deflate stream) onto `out`. Each
/// block is a complete deflate stream, but may refer back up to 32 KiB into
/// the output of the blocks before it, so `out` is the history window.
fn mszip_block(out: &mut Vec<u8>, data: &[u8], cb_uncomp: usize) -> Result<(), String> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;
    if data.len() < 2 || &data[..2] != b"CK" {
        return Err("missing the 'CK' signature".into());
    }
    if cb_uncomp > MSZIP_BLOCK {
        return Err(format!(
            "declares {cb_uncomp} bytes (an MSZIP block holds at most 32768)"
        ));
    }
    let start = out.len();
    out.resize(start + cb_uncomp, 0);
    let mut state = DecompressorOxide::new();
    let (status, _consumed, written) = decompress(
        &mut state,
        &data[2..],
        out.as_mut_slice(),
        start,
        inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
    );
    if status != TINFLStatus::Done {
        out.truncate(start);
        return Err(format!("deflate stream is corrupt ({status:?})"));
    }
    if written != cb_uncomp {
        out.truncate(start);
        return Err(format!(
            "inflated to {written} bytes but declares {cb_uncomp}"
        ));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build an uncompressed single-folder cabinet in memory (the layout
    /// `makecab /D CompressionType=NONE` writes), optionally with reserve
    /// areas, splitting the folder into blocks of `block` bytes.
    pub fn build_cab(
        files: &[(&str, &[u8])],
        reserve: Option<(u16, u8, u8)>,
        block: usize,
    ) -> Vec<u8> {
        let mut folder_data = Vec::new();
        let mut cffiles = Vec::new();
        for (name, data) in files {
            cffiles.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cffiles.extend_from_slice(&(folder_data.len() as u32).to_le_bytes());
            cffiles.extend_from_slice(&0u16.to_le_bytes()); // folder 0
            cffiles.extend_from_slice(&[0x21, 0x5b, 0x00, 0x60, 0x20, 0x00]); // date, time, attribs
            cffiles.extend_from_slice(name.as_bytes());
            cffiles.push(0);
            folder_data.extend_from_slice(data);
        }
        let (cb_header, cb_folder, cb_data) = reserve.unwrap_or((0, 0, 0));
        let header_len = 36
            + if reserve.is_some() {
                4 + cb_header as usize
            } else {
                0
            };
        let folder_len = 8 + cb_folder as usize;
        let coff_files = header_len + folder_len;
        let data_start = coff_files + cffiles.len();
        let mut blocks = Vec::new();
        let chunks: Vec<&[u8]> = if folder_data.is_empty() {
            Vec::new()
        } else {
            folder_data.chunks(block).collect()
        };
        for c in &chunks {
            blocks.extend_from_slice(&0u32.to_le_bytes());
            blocks.extend_from_slice(&(c.len() as u16).to_le_bytes());
            blocks.extend_from_slice(&(c.len() as u16).to_le_bytes());
            blocks.extend(std::iter::repeat_n(0xEEu8, cb_data as usize));
            blocks.extend_from_slice(c);
        }
        let total = data_start + blocks.len();
        let mut b = Vec::new();
        b.extend_from_slice(SIGNATURE);
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&(total as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&(coff_files as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&[3, 1]);
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&(files.len() as u16).to_le_bytes());
        b.extend_from_slice(
            &(if reserve.is_some() {
                FLAG_RESERVE_PRESENT
            } else {
                0
            })
            .to_le_bytes(),
        );
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        if reserve.is_some() {
            b.extend_from_slice(&cb_header.to_le_bytes());
            b.push(cb_folder);
            b.push(cb_data);
            b.extend(std::iter::repeat_n(0xAAu8, cb_header as usize));
        }
        b.extend_from_slice(&(data_start as u32).to_le_bytes());
        b.extend_from_slice(&(chunks.len() as u16).to_le_bytes());
        b.extend_from_slice(&COMP_NONE.to_le_bytes());
        b.extend(std::iter::repeat_n(0xBBu8, cb_folder as usize));
        b.extend_from_slice(&cffiles);
        b.extend_from_slice(&blocks);
        assert_eq!(b.len(), total);
        b
    }

    #[test]
    fn reads_uncompressed_cabinets_with_and_without_reserve() {
        let big: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let files: [(&str, &[u8]); 3] = [
            ("setup.cmd", b"@echo off\r\n"),
            ("Vendor\\RootCA\\root.crt", &big),
            ("Vendor\\IntermediateCA\\i.crt", b"xyz"),
        ];
        for reserve in [None, Some((20u16, 4u8, 8u8))] {
            let cab = build_cab(&files, reserve, 0x8000);
            let info = read_cab(&cab).unwrap();
            assert_eq!(info.folders, 1);
            assert_eq!(info.compression, vec!["none"]);
            assert_eq!(info.files.len(), 3);
            for (f, (name, data)) in info.files.iter().zip(files.iter()) {
                assert_eq!(&f.name, name);
                assert_eq!(&f.data, data);
            }
        }
    }

    #[test]
    fn rejects_damaged_or_unsupported_cabinets() {
        let files: [(&str, &[u8]); 1] = [("a.crt", b"hello world")];
        let cab = build_cab(&files, None, 0x8000);
        assert!(read_cab(b"MSCX").is_err());
        assert!(read_cab(&cab[..30]).is_err());
        assert!(read_cab(&cab[..cab.len() - 3]).is_err());
        // Spanned cabinet.
        let mut spanned = cab.clone();
        spanned[30] |= FLAG_NEXT_CABINET as u8;
        assert!(read_cab(&spanned).unwrap_err().contains("multi-volume"));
        // LZX folder.
        let mut lzx = cab.clone();
        lzx[36 + 6] = 3;
        assert!(read_cab(&lzx).unwrap_err().contains("LZX"));
        // Format version.
        let mut ver = cab.clone();
        ver[24] = 2;
        assert!(read_cab(&ver).unwrap_err().contains("version"));
        // MSZIP block without the CK signature.
        let mut zip = cab.clone();
        zip[36 + 6] = 1;
        assert!(read_cab(&zip).unwrap_err().contains("CK"));
        // A file offset beyond its folder.
        let mut far = cab;
        let coff = u32::from_le_bytes([far[16], far[17], far[18], far[19]]) as usize;
        far[coff + 4] = 0xFF;
        assert!(read_cab(&far).unwrap_err().contains("outside its folder"));
    }

    /// MSZIP blocks are independent deflate streams that share a 32 KiB
    /// history: a back-reference into the previous block must resolve.
    #[test]
    fn mszip_blocks_share_history() {
        // Block 1: stored (uncompressed) deflate block of 8 bytes.
        let mut out = Vec::new();
        let mut b1 = b"CK".to_vec();
        b1.extend_from_slice(&[0x01, 0x08, 0x00, 0xF7, 0xFF]);
        b1.extend_from_slice(b"abcdefgh");
        mszip_block(&mut out, &b1, 8).unwrap();
        assert_eq!(out, b"abcdefgh");
        // Block 2, hand-assembled fixed-Huffman deflate (RFC 1951 3.2.6):
        // BFINAL=1, BTYPE=01; length code 262 (length 8, 7-bit code
        // 0000110); distance code 5 (00101) + extra bit 1 = distance 8;
        // end of block (0000000). 23 bits, LSB first: 83 D1 00.
        let b2 = [b'C', b'K', 0x83, 0xD1, 0x00];
        mszip_block(&mut out, &b2, 8).unwrap();
        assert_eq!(out, b"abcdefghabcdefgh");
        // The same block without history fails.
        let mut fresh = Vec::new();
        assert!(mszip_block(&mut fresh, &b2, 8).is_err());
    }
}
