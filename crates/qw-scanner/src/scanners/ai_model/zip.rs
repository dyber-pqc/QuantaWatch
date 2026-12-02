//! Minimal seek-based ZIP reader: end-of-central-directory (incl. ZIP64),
//! central directory listing, and streaming one entry (stored or deflate).
//! Only the central directory and the entries asked for are ever read.

use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

const MAX_CD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 200_000;

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub method: u16,
    pub flags: u16,
    pub comp_size: u64,
    pub size: u64,
    pub local_offset: u64,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

pub fn read_at(f: &mut File, off: u64, n: usize) -> Option<Vec<u8>> {
    f.seek(SeekFrom::Start(off)).ok()?;
    let mut v = vec![0u8; n];
    f.read_exact(&mut v).ok()?;
    Some(v)
}

/// List the central directory. `None` if it is not a readable ZIP.
pub fn list(f: &mut File, len: u64) -> Option<Vec<Entry>> {
    if len < 22 {
        return None;
    }
    let tail_len = len.min(22 + 65_535);
    let tail_start = len - tail_len;
    let tail = read_at(f, tail_start, tail_len as usize)?;
    let pos = (0..=tail.len() - 22)
        .rev()
        .find(|&i| &tail[i..i + 4] == b"PK\x05\x06")?;
    let eocd = &tail[pos..];
    let mut entries = u64::from(u16_at(eocd, 10)?);
    let mut cd_size = u64::from(u32_at(eocd, 12)?);
    let mut cd_off = u64::from(u32_at(eocd, 16)?);
    if entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_off == 0xFFFF_FFFF {
        let eocd_abs = tail_start + pos as u64;
        let loc = read_at(f, eocd_abs.checked_sub(20)?, 20)?;
        if &loc[0..4] == b"PK\x06\x07" {
            let rec_off = u64_at(&loc, 8)?;
            if rec_off.checked_add(56)? <= len {
                let rec = read_at(f, rec_off, 56)?;
                if &rec[0..4] == b"PK\x06\x06" {
                    entries = u64_at(&rec, 32)?;
                    cd_size = u64_at(&rec, 40)?;
                    cd_off = u64_at(&rec, 48)?;
                }
            }
        }
    }
    if cd_size > MAX_CD_BYTES || cd_off.checked_add(cd_size)? > len {
        return None;
    }
    let cd = read_at(f, cd_off, cd_size as usize)?;
    let mut out = Vec::new();
    let mut p = 0usize;
    while out.len() < MAX_ENTRIES && (out.len() as u64) < entries {
        if cd.get(p..p + 4)? != b"PK\x01\x02" {
            break;
        }
        let flags = u16_at(&cd, p + 8)?;
        let method = u16_at(&cd, p + 10)?;
        let mut comp_size = u64::from(u32_at(&cd, p + 20)?);
        let mut size = u64::from(u32_at(&cd, p + 24)?);
        let nlen = usize::from(u16_at(&cd, p + 28)?);
        let xlen = usize::from(u16_at(&cd, p + 30)?);
        let clen = usize::from(u16_at(&cd, p + 32)?);
        let mut local_offset = u64::from(u32_at(&cd, p + 42)?);
        let name_start = p + 46;
        let name = String::from_utf8_lossy(cd.get(name_start..name_start + nlen)?).into_owned();
        let extra = cd.get(name_start + nlen..name_start + nlen + xlen)?;
        // ZIP64 extended information: present fields follow the order
        // uncompressed size, compressed size, local header offset.
        let mut x = 0usize;
        while x + 4 <= extra.len() {
            let id = u16_at(extra, x)?;
            let sz = usize::from(u16_at(extra, x + 2)?);
            let body = extra.get(x + 4..x + 4 + sz)?;
            if id == 0x0001 {
                let mut q = 0usize;
                if size == 0xFFFF_FFFF {
                    size = u64_at(body, q)?;
                    q += 8;
                }
                if comp_size == 0xFFFF_FFFF {
                    comp_size = u64_at(body, q)?;
                    q += 8;
                }
                if local_offset == 0xFFFF_FFFF {
                    local_offset = u64_at(body, q)?;
                }
            }
            x += 4 + sz;
        }
        out.push(Entry {
            name,
            method,
            flags,
            comp_size,
            size,
            local_offset,
        });
        p = name_start + nlen + xlen + clen;
    }
    Some(out)
}

/// Stream one entry's uncompressed bytes (at most `e.size`). Stored and
/// deflate only; encrypted entries are refused.
pub fn open_entry<'a>(f: &'a mut File, len: u64, e: &Entry) -> Option<Box<dyn BufRead + 'a>> {
    if e.flags & 1 != 0 {
        return None;
    }
    let hdr = read_at(f, e.local_offset, 30)?;
    if &hdr[0..4] != b"PK\x03\x04" {
        return None;
    }
    let nlen = u64::from(u16_at(&hdr, 26)?);
    let xlen = u64::from(u16_at(&hdr, 28)?);
    let data = e.local_offset.checked_add(30 + nlen + xlen)?;
    if data.checked_add(e.comp_size)? > len {
        return None;
    }
    f.seek(SeekFrom::Start(data)).ok()?;
    let raw = f.take(e.comp_size);
    match e.method {
        0 => Some(Box::new(BufReader::new(raw))),
        8 => Some(Box::new(BufReader::new(
            flate2::read::DeflateDecoder::new(raw).take(e.size),
        ))),
        _ => None,
    }
}

/// Read a whole (small) entry, refusing anything larger than `cap`.
pub fn read_entry(f: &mut File, len: u64, e: &Entry, cap: u64) -> Option<Vec<u8>> {
    if e.size > cap {
        return None;
    }
    let mut r = open_entry(f, len, e)?;
    let mut v = Vec::with_capacity(e.size as usize);
    r.read_to_end(&mut v).ok()?;
    Some(v)
}
