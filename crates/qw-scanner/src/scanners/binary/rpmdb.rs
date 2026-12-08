//! RPM package databases, read in pure Rust (no librpm, no SQLite or
//! Berkeley DB library). Three on-disk formats carry the same payload — one
//! RPM *header blob* per installed package:
//!
//! * **SQLite** `rpmdb.sqlite` (rpm >= 4.16: RHEL/UBI 9, Fedora 33+): table
//!   `Packages(hnum INTEGER PRIMARY KEY, blob BLOB)`. Read with a minimal
//!   table-B-tree walker (file format: <https://www.sqlite.org/fileformat2.html>).
//!   Only the main database file is read; frames still sitting in an
//!   un-checkpointed `-wal` file are not (rpm checkpoints when it closes the
//!   database, so images normally ship an empty WAL).
//! * **Berkeley DB hash** `Packages` (RHEL/UBI 7–8, CentOS, Amazon Linux 2):
//!   every hash page's value items; header blobs live on overflow-page chains
//!   (`H_OFFPAGE`), tiny records inline (`H_KEYDATA`). Either byte order.
//! * **NDB** `Packages.db` (rpm's own backend; SUSE / openSUSE 15.3+): a slot
//!   table pointing at length-prefixed blobs (rpm `lib/backend/ndb/rpmpkg.c`).
//!
//! The header blob (rpm `lib/header.c`, "header without lead/magic") is
//! `u32 il, u32 dl, il x {tag, type, offset, count}, dl bytes of data`, all
//! big-endian. We take NAME (1000), VERSION (1001), RELEASE (1002), EPOCH
//! (1003) and ARCH (1022).
//!
//! Every read is bounds-checked; malformed input yields fewer packages, never
//! a panic. Page walks are bounded by the file size and a visited set.

use std::collections::HashSet;

/// One installed package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpmPackage {
    pub name: String,
    pub epoch: Option<i32>,
    pub version: String,
    pub release: String,
    pub arch: Option<String>,
}

impl RpmPackage {
    /// `[epoch:]version-release`
    pub fn evr(&self) -> String {
        let e = self.epoch.map(|e| format!("{e}:")).unwrap_or_default();
        if self.release.is_empty() {
            format!("{e}{}", self.version)
        } else {
            format!("{e}{}-{}", self.version, self.release)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Sqlite,
    BerkeleyDb,
    Ndb,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Format::Sqlite => "sqlite",
            Format::BerkeleyDb => "bdb",
            Format::Ndb => "ndb",
        }
    }
}

/// rpm's own sanity limits (lib/header_internal.h).
const HEADER_TAGS_MAX: usize = 0xffff;
const HEADER_DATA_MAX: usize = 0x0fff_ffff;
/// Largest single record we reassemble from overflow pages.
const MAX_RECORD: usize = 64 * 1024 * 1024;

/// Sniff the format from the first bytes.
pub fn detect(data: &[u8]) -> Option<Format> {
    if data.starts_with(b"SQLite format 3\0") {
        return Some(Format::Sqlite);
    }
    if data.starts_with(b"RpmP") {
        return Some(Format::Ndb);
    }
    if bdb_order(data).is_some() {
        return Some(Format::BerkeleyDb);
    }
    None
}

/// Installed packages from an rpmdb file of any of the three formats.
pub fn parse(data: &[u8]) -> Option<(Format, Vec<RpmPackage>)> {
    let fmt = detect(data)?;
    let pkgs = match fmt {
        Format::Sqlite => headers(sqlite::packages_blobs(data)?.iter().map(Vec::as_slice)),
        Format::BerkeleyDb => headers(bdb_blobs(data)?.iter().map(Vec::as_slice)),
        Format::Ndb => headers(ndb_blobs(data)?.into_iter()),
    };
    Some((fmt, pkgs))
}

fn headers<'a>(blobs: impl Iterator<Item = &'a [u8]>) -> Vec<RpmPackage> {
    blobs.filter_map(parse_header).collect()
}

// ---- RPM header blob ---------------------------------------------------------

const TAG_NAME: u32 = 1000;
const TAG_VERSION: u32 = 1001;
const TAG_RELEASE: u32 = 1002;
const TAG_EPOCH: u32 = 1003;
const TAG_ARCH: u32 = 1022;
const TYPE_INT32: u32 = 4;
const TYPE_STRING: u32 = 6;
const TYPE_I18NSTRING: u32 = 9;

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse an installed-package header blob (no lead, no 8-byte magic).
pub fn parse_header(blob: &[u8]) -> Option<RpmPackage> {
    let il = be32(blob, 0)? as usize;
    let dl = be32(blob, 4)? as usize;
    if il == 0 || il > HEADER_TAGS_MAX || dl > HEADER_DATA_MAX {
        return None;
    }
    let data_start = 8 + il * 16;
    let data = blob.get(data_start..data_start.checked_add(dl)?)?;
    let (mut name, mut version, mut release, mut epoch, mut arch) = (None, None, None, None, None);
    for i in 0..il {
        let e = 8 + i * 16;
        let (tag, ty, off) = (be32(blob, e)?, be32(blob, e + 4)?, be32(blob, e + 8)?);
        let off = off as usize;
        let string = || -> Option<String> {
            if ty != TYPE_STRING && ty != TYPE_I18NSTRING {
                return None;
            }
            let tail = data.get(off..)?;
            let end = tail.iter().position(|&c| c == 0)?;
            Some(String::from_utf8_lossy(&tail[..end]).into_owned())
        };
        match tag {
            TAG_NAME => name = string(),
            TAG_VERSION => version = string(),
            TAG_RELEASE => release = string(),
            TAG_ARCH => arch = string(),
            TAG_EPOCH if ty == TYPE_INT32 => epoch = be32(data, off).map(|v| v as i32),
            _ => {}
        }
    }
    let name = name.filter(|n| !n.is_empty())?;
    Some(RpmPackage {
        name,
        epoch,
        version: version.unwrap_or_default(),
        release: release.unwrap_or_default(),
        arch: arch.filter(|a| !a.is_empty()),
    })
}

// ---- NDB ---------------------------------------------------------------------

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// rpm lib/backend/ndb/rpmpkg.c: 32-byte header ("RpmP", version 0,
/// generation, slot pages, next pkgidx), then 16-byte slots ("Slot", pkgidx,
/// block offset, block count) up to `slot pages * 4096`; blobs at
/// `block offset * 16` start with "BlbS", pkgidx, generation, length.
fn ndb_blobs(d: &[u8]) -> Option<Vec<&[u8]>> {
    const PAGE: usize = 4096;
    const HEADER: usize = 32;
    const SLOT: usize = 16;
    const BLK: usize = 16;
    if d.get(..4)? != b"RpmP" || le32(d, 4)? != 0 {
        return None;
    }
    let npages = le32(d, 12)? as usize;
    if npages == 0 || npages > 2048 {
        return None;
    }
    let end = (npages * PAGE).min(d.len());
    let mut out = Vec::new();
    let mut at = HEADER;
    while at + SLOT <= end {
        let slot = &d[at..at + SLOT];
        at += SLOT;
        if &slot[..4] != b"Slot" {
            continue;
        }
        let idx = le32(slot, 4)?;
        let blk = le32(slot, 8)? as usize;
        if idx == 0 {
            continue; // free slot
        }
        let Some(bo) = blk.checked_mul(BLK) else {
            continue;
        };
        let (Some(head), Some(bidx), Some(len)) =
            (d.get(bo..bo + 4), le32(d, bo + 4), le32(d, bo + 12))
        else {
            continue;
        };
        if head != b"BlbS" || bidx != idx {
            continue;
        }
        if let Some(blob) = d.get(bo + 16..(bo + 16).saturating_add(len as usize)) {
            out.push(blob);
        }
    }
    Some(out)
}

// ---- Berkeley DB hash ----------------------------------------------------------

const DB_HASHMAGIC: u32 = 0x0006_1561;
const P_HASH_UNSORTED: u8 = 2;
const P_OVERFLOW: u8 = 7;
const P_HASHMETA: u8 = 8;
const P_HASH: u8 = 13;
const H_KEYDATA: u8 = 1;
const H_OFFPAGE: u8 = 3;
const PAGE_HEADER: usize = 26;

#[derive(Clone, Copy)]
enum Order {
    Le,
    Be,
}

impl Order {
    fn u16(self, b: &[u8], at: usize) -> Option<u16> {
        let s = b.get(at..at.checked_add(2)?)?;
        Some(match self {
            Order::Le => u16::from_le_bytes([s[0], s[1]]),
            Order::Be => u16::from_be_bytes([s[0], s[1]]),
        })
    }
    fn u32(self, b: &[u8], at: usize) -> Option<u32> {
        match self {
            Order::Le => le32(b, at),
            Order::Be => be32(b, at),
        }
    }
}

/// Byte order of a Berkeley DB hash database (magic at offset 12 of the
/// metadata page), if this is one.
fn bdb_order(d: &[u8]) -> Option<Order> {
    let o = if le32(d, 12)? == DB_HASHMAGIC {
        Order::Le
    } else if be32(d, 12)? == DB_HASHMAGIC {
        Order::Be
    } else {
        return None;
    };
    (*d.get(25)? == P_HASHMETA).then_some(o)
}

/// Value items of every hash page (Berkeley DB `db_page.h`: page header is
/// lsn(8) pgno(4) prev(4) next(4) entries(2) hf_offset(2) level(1) type(1),
/// followed by the item offset index; items alternate key, value).
fn bdb_blobs(d: &[u8]) -> Option<Vec<Vec<u8>>> {
    let o = bdb_order(d)?;
    let psize = o.u32(d, 20)? as usize;
    if !(512..=65536).contains(&psize) || !psize.is_power_of_two() {
        return None;
    }
    let npages = d.len() / psize;
    let last = (o.u32(d, 32)? as usize).min(npages.saturating_sub(1));
    let page = |n: usize| d.get(n * psize..(n + 1) * psize);
    let mut out = Vec::new();
    for pg in 1..=last {
        let Some(p) = page(pg) else { break };
        if p[25] != P_HASH && p[25] != P_HASH_UNSORTED {
            continue;
        }
        let n = o.u16(p, 20)? as usize;
        let offs: Vec<usize> = (0..n)
            .map_while(|i| o.u16(p, PAGE_HEADER + 2 * i).map(usize::from))
            .collect();
        for i in (1..offs.len()).step_by(2) {
            let at = offs[i];
            match p.get(at) {
                Some(&H_OFFPAGE) => {
                    let (Some(first), Some(tlen)) = (o.u32(p, at + 4), o.u32(p, at + 8)) else {
                        continue;
                    };
                    let tlen = tlen as usize;
                    if tlen > MAX_RECORD {
                        continue;
                    }
                    let mut buf = Vec::with_capacity(tlen);
                    let mut next = first as usize;
                    let mut seen = HashSet::new();
                    while next != 0 && buf.len() < tlen && seen.insert(next) {
                        let Some(q) = page(next) else { break };
                        if q[25] != P_OVERFLOW {
                            break;
                        }
                        // On overflow pages hf_offset holds the data length.
                        let len = usize::from(o.u16(q, 22)?).min(psize - PAGE_HEADER);
                        buf.extend_from_slice(&q[PAGE_HEADER..PAGE_HEADER + len]);
                        next = o.u32(q, 16)? as usize;
                    }
                    if buf.len() >= tlen {
                        buf.truncate(tlen);
                        out.push(buf);
                    }
                }
                Some(&H_KEYDATA) => {
                    // Items are packed from the end of the page down: this
                    // item ends where the previous one starts.
                    let end = offs[i - 1];
                    if at < end {
                        if let Some(b) = p.get(at + 1..end) {
                            out.push(b.to_vec());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Some(out)
}

// ---- SQLite --------------------------------------------------------------------

mod sqlite {
    use super::MAX_RECORD;
    use std::collections::HashSet;

    struct Db<'a> {
        d: &'a [u8],
        page_size: usize,
        usable: usize,
    }

    /// SQLite varint: 1–9 bytes, big-endian 7-bit groups, 9th byte whole.
    fn varint(b: &[u8], at: usize) -> Option<(u64, usize)> {
        let mut v: u64 = 0;
        for i in 0..9 {
            let c = *b.get(at + i)?;
            if i == 8 {
                return Some(((v << 8) | u64::from(c), 9));
            }
            v = (v << 7) | u64::from(c & 0x7f);
            if c & 0x80 == 0 {
                return Some((v, i + 1));
            }
        }
        None
    }

    impl<'a> Db<'a> {
        fn open(d: &'a [u8]) -> Option<Self> {
            if !d.starts_with(b"SQLite format 3\0") || d.len() < 100 {
                return None;
            }
            let raw = u16::from_be_bytes([d[16], d[17]]) as usize;
            let page_size = if raw == 1 { 65536 } else { raw };
            if !(512..=65536).contains(&page_size) || !page_size.is_power_of_two() {
                return None;
            }
            let usable = page_size.checked_sub(d[20] as usize)?;
            if usable < 480 {
                return None;
            }
            Some(Self {
                d,
                page_size,
                usable,
            })
        }

        fn page(&self, n: usize) -> Option<&'a [u8]> {
            if n == 0 {
                return None;
            }
            self.d.get((n - 1) * self.page_size..n * self.page_size)
        }

        /// Full payload of a table-leaf cell, following overflow pages.
        fn payload(&self, p: &'a [u8], at: usize) -> Option<Vec<u8>> {
            let (len, n1) = varint(p, at)?;
            let (_rowid, n2) = varint(p, at + n1)?;
            let len = usize::try_from(len).ok()?;
            if len > MAX_RECORD {
                return None;
            }
            let start = at + n1 + n2;
            let u = self.usable;
            let x = u - 35;
            if len <= x {
                return p.get(start..start + len).map(<[u8]>::to_vec);
            }
            let m = ((u - 12) * 32 / 255) - 23;
            let k = m + ((len - m) % (u - 4));
            let local = if k <= x { k } else { m };
            let mut buf = Vec::with_capacity(len);
            buf.extend_from_slice(p.get(start..start + local)?);
            let mut next =
                u32::from_be_bytes(p.get(start + local..start + local + 4)?.try_into().ok()?)
                    as usize;
            let mut seen = HashSet::new();
            while buf.len() < len && next != 0 && seen.insert(next) {
                let q = self.page(next)?;
                let take = (len - buf.len()).min(u - 4);
                buf.extend_from_slice(q.get(4..4 + take)?);
                next = u32::from_be_bytes(q.get(..4)?.try_into().ok()?) as usize;
            }
            (buf.len() == len).then_some(buf)
        }

        /// Every record of the table B-tree rooted at `root`.
        fn table(&self, root: usize, out: &mut Vec<Vec<u8>>) {
            let mut stack = vec![root];
            let mut seen = HashSet::new();
            let max_pages = self.d.len() / self.page_size + 1;
            while let Some(n) = stack.pop() {
                if !seen.insert(n) || seen.len() > max_pages {
                    continue;
                }
                let Some(p) = self.page(n) else { continue };
                let h = if n == 1 { 100 } else { 0 };
                let Some(&kind) = p.get(h) else { continue };
                let Some(cells) = p.get(h + 3..h + 5) else {
                    continue;
                };
                let cells = u16::from_be_bytes([cells[0], cells[1]]) as usize;
                let ptrs = match kind {
                    0x0d => h + 8,
                    0x05 => h + 12,
                    _ => continue, // index pages and anything else
                };
                let cell_at = |i: usize| -> Option<usize> {
                    let b = p.get(ptrs + 2 * i..ptrs + 2 * i + 2)?;
                    Some(u16::from_be_bytes([b[0], b[1]]) as usize)
                };
                if kind == 0x05 {
                    if let Some(r) = p.get(h + 8..h + 12) {
                        stack.push(u32::from_be_bytes([r[0], r[1], r[2], r[3]]) as usize);
                    }
                    for i in 0..cells {
                        if let Some(c) = cell_at(i).and_then(|a| p.get(a..a + 4)) {
                            stack.push(u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as usize);
                        }
                    }
                } else {
                    for i in 0..cells {
                        if let Some(rec) = cell_at(i).and_then(|a| self.payload(p, a)) {
                            out.push(rec);
                        }
                    }
                }
            }
        }
    }

    /// A record's column values: (serial type, bytes).
    fn columns(rec: &[u8]) -> Option<Vec<(u64, &[u8])>> {
        let (hlen, mut at) = varint(rec, 0)?;
        let hlen = usize::try_from(hlen).ok()?;
        let mut body = hlen;
        let mut out = Vec::new();
        while at < hlen {
            let (t, n) = varint(rec, at)?;
            at += n;
            let size = match t {
                0 | 8 | 9 | 10 | 11 => 0,
                1 => 1,
                2 => 2,
                3 => 3,
                4 => 4,
                5 => 6,
                6 | 7 => 8,
                t => usize::try_from((t - 12) / 2).ok()?,
            };
            out.push((t, rec.get(body..body.checked_add(size)?)?));
            body += size;
        }
        Some(out)
    }

    fn text(c: &(u64, &[u8])) -> Option<String> {
        (c.0 >= 13 && !c.0.is_multiple_of(2)).then(|| String::from_utf8_lossy(c.1).into_owned())
    }

    fn int(c: &(u64, &[u8])) -> Option<i64> {
        let b = c.1;
        match c.0 {
            8 => Some(0),
            9 => Some(1),
            1..=6 => {
                let mut v: i64 = if b.first()? & 0x80 != 0 { -1 } else { 0 };
                for x in b {
                    v = (v << 8) | i64::from(*x);
                }
                Some(v)
            }
            _ => None,
        }
    }

    /// The blob column of every row of rpm's `Packages` table.
    pub fn packages_blobs(d: &[u8]) -> Option<Vec<Vec<u8>>> {
        let db = Db::open(d)?;
        let mut schema = Vec::new();
        db.table(1, &mut schema);
        let root = schema.iter().find_map(|r| {
            let c = columns(r)?;
            let (ty, name) = (text(c.first()?)?, text(c.get(1)?)?);
            (ty == "table" && name == "Packages")
                .then(|| int(c.get(3)?))
                .flatten()
        })?;
        let mut rows = Vec::new();
        db.table(usize::try_from(root).ok()?, &mut rows);
        Some(
            rows.iter()
                .filter_map(|r| {
                    let c = columns(r)?;
                    c.into_iter()
                        .find(|(t, _)| *t >= 12 && t.is_multiple_of(2))
                        .map(|(_, b)| b.to_vec())
                })
                .collect(),
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn varints() {
            assert_eq!(varint(&[0x05], 0), Some((5, 1)));
            assert_eq!(varint(&[0x81, 0x00], 0), Some((128, 2)));
            assert_eq!(varint(&[0xff; 9], 0), Some((u64::MAX, 9)));
            assert_eq!(varint(&[0x81], 0), None);
        }

        #[test]
        fn record_columns() {
            // header: len 4, NULL, 8-bit int, 3-byte blob (serial 18)
            let rec = [4u8, 0, 1, 18, 7, b'a', b'b', b'c'];
            let c = columns(&rec).unwrap();
            assert_eq!(c.len(), 3);
            assert_eq!(int(&c[1]), Some(7));
            assert_eq!(c[2].1, b"abc");
            assert!(columns(&[9u8, 0]).is_none());
        }
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Build an installed-package header blob (tests).
    pub fn header(
        name: &str,
        epoch: Option<i32>,
        version: &str,
        release: &str,
        arch: &str,
    ) -> Vec<u8> {
        let mut data = Vec::new();
        let mut index = Vec::new();
        let mut s = |tag: u32, v: &str, data: &mut Vec<u8>| {
            index.push((tag, 6u32, data.len() as u32, 1u32));
            data.extend_from_slice(v.as_bytes());
            data.push(0);
        };
        s(1000, name, &mut data);
        s(1001, version, &mut data);
        s(1002, release, &mut data);
        s(1022, arch, &mut data);
        if let Some(e) = epoch {
            while !data.len().is_multiple_of(4) {
                data.push(0);
            }
            index.push((1003, 4, data.len() as u32, 1));
            data.extend_from_slice(&e.to_be_bytes());
        }
        let mut out = Vec::new();
        out.extend((index.len() as u32).to_be_bytes());
        out.extend((data.len() as u32).to_be_bytes());
        for (t, ty, o, c) in index {
            for v in [t, ty, o, c] {
                out.extend(v.to_be_bytes());
            }
        }
        out.extend(data);
        out
    }

    /// A minimal NDB `Packages.db` holding `blobs`.
    pub fn ndb(blobs: &[Vec<u8>]) -> Vec<u8> {
        let mut d = vec![0u8; 4096];
        d[..4].copy_from_slice(b"RpmP");
        d[12..16].copy_from_slice(&1u32.to_le_bytes());
        for (i, b) in blobs.iter().enumerate() {
            let blk = d.len() / 16;
            let slot = 32 + i * 16;
            d[slot..slot + 4].copy_from_slice(b"Slot");
            d[slot + 4..slot + 8].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            d[slot + 8..slot + 12].copy_from_slice(&(blk as u32).to_le_bytes());
            d.extend_from_slice(b"BlbS");
            d.extend((i as u32 + 1).to_le_bytes());
            d.extend(0u32.to_le_bytes());
            d.extend((b.len() as u32).to_le_bytes());
            d.extend_from_slice(b);
            while !d.len().is_multiple_of(16) {
                d.push(0);
            }
        }
        d
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rpmdb")
            .join(name);
        let raw = std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
        let mut out = Vec::new();
        let mut dec = ruzstd::decoding::StreamingDecoder::new(raw.as_slice()).unwrap();
        std::io::Read::read_to_end(&mut dec, &mut out).unwrap();
        out
    }

    /// The whole package list must equal what the independent Python reader
    /// (tests/fixtures/rpmdb/rpmdb_ref.py) extracted from the same file.
    fn matches_reference(pk: &[RpmPackage], tsv: &str) {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rpmdb")
            .join(tsv);
        let text = std::fs::read_to_string(p).unwrap();
        let mut want: Vec<String> = text
            .lines()
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect();
        let mut got: Vec<String> = pk
            .iter()
            .map(|p| {
                format!(
                    "{}\t{}\t{}\t{}\t{}",
                    p.name,
                    p.epoch.map(|e| e.to_string()).unwrap_or_default(),
                    p.version,
                    p.release,
                    p.arch.as_deref().unwrap_or("None")
                )
            })
            .collect();
        want.sort();
        got.sort();
        assert_eq!(got, want);
    }

    fn find<'a>(pk: &'a [RpmPackage], name: &str) -> &'a RpmPackage {
        pk.iter()
            .find(|p| p.name == name)
            .unwrap_or_else(|| panic!("{name} not in {pk:#?}"))
    }

    #[test]
    fn header_blob_fields() {
        let h = testutil::header("openssl-libs", Some(1), "3.5.1", "2.el9", "x86_64");
        let p = parse_header(&h).unwrap();
        assert_eq!(p.name, "openssl-libs");
        assert_eq!(p.evr(), "1:3.5.1-2.el9");
        assert_eq!(p.arch.as_deref(), Some("x86_64"));
        // Truncated / hostile headers are rejected, not panicked on.
        assert!(parse_header(&h[..h.len() - 3]).is_none());
        assert!(parse_header(&[0xff; 8]).is_none());
        assert!(parse_header(&[]).is_none());
    }

    #[test]
    fn ndb_synthetic_round_trip() {
        let db = testutil::ndb(&[
            testutil::header("libopenssl3", None, "3.1.4", "150600.5.50.1", "x86_64"),
            testutil::header("bash", None, "4.4", "150400.27.3.2", "x86_64"),
        ]);
        let (f, pk) = parse(&db).unwrap();
        assert_eq!(f, Format::Ndb);
        assert_eq!(pk.len(), 2);
        assert_eq!(find(&pk, "libopenssl3").version, "3.1.4");
    }

    #[test]
    fn garbage_is_not_an_rpmdb() {
        assert!(parse(b"not a database").is_none());
        let mut fake = b"SQLite format 3\0".to_vec();
        fake.resize(4096, 0xff);
        assert!(parse(&fake).map(|(_, p)| p.is_empty()).unwrap_or(true));
    }

    /// RHEL/UBI 9: rpmdb.sqlite from registry.access.redhat.com/ubi9/ubi-minimal
    /// (trimmed with SQLite itself — see tests/fixtures/rpmdb/README.md).
    #[test]
    fn real_ubi9_sqlite() {
        let (f, pk) = parse(&fixture("ubi9-minimal.rpmdb.sqlite.zst")).unwrap();
        assert_eq!(f, Format::Sqlite);
        matches_reference(&pk, "ubi9-minimal.packages.tsv");
        let o = find(&pk, "openssl-libs");
        assert_eq!(
            (
                o.epoch,
                o.version.as_str(),
                o.release.as_str(),
                o.arch.as_deref()
            ),
            (Some(1), "3.5.9", "1.el9_9", Some("x86_64"))
        );
        assert_eq!(find(&pk, "gnutls").evr(), "3.8.10-9.el9_8");
        // gpg-pubkey pseudo-packages have no arch.
        assert!(pk
            .iter()
            .any(|p| p.name == "gpg-pubkey" && p.arch.is_none()));
    }

    /// RHEL/UBI 8: Berkeley DB hash `Packages` from ubi8/ubi-minimal (whole file).
    #[test]
    fn real_ubi8_bdb() {
        let (f, pk) = parse(&fixture("ubi8-minimal.Packages.zst")).unwrap();
        assert_eq!(f, Format::BerkeleyDb);
        assert_eq!(pk.len(), 103);
        matches_reference(&pk, "ubi8-minimal.packages.tsv");
        assert_eq!(find(&pk, "openssl-libs").evr(), "1:1.1.1k-19.el8_10");
        assert_eq!(find(&pk, "gnutls").evr(), "3.6.16-8.el8_10.6");
        assert_eq!(find(&pk, "libgcrypt").version, "1.8.5");
    }

    /// openSUSE Leap 15.6: NDB `Packages.db` from registry.opensuse.org (whole file).
    #[test]
    fn real_leap_ndb() {
        let (f, pk) = parse(&fixture("leap-15.6.Packages.db.zst")).unwrap();
        assert_eq!(f, Format::Ndb);
        assert_eq!(pk.len(), 141);
        matches_reference(&pk, "leap-15.6.packages.tsv");
        assert_eq!(find(&pk, "libopenssl3").evr(), "3.1.4-150600.5.50.1");
        assert_eq!(find(&pk, "libgcrypt20").version, "1.10.3");
    }

    /// Truncating any real database at any point never panics.
    #[test]
    fn truncation_is_safe() {
        for name in [
            "ubi9-minimal.rpmdb.sqlite.zst",
            "ubi8-minimal.Packages.zst",
            "leap-15.6.Packages.db.zst",
        ] {
            let d = fixture(name);
            for cut in [
                0,
                50,
                100,
                4096,
                8191,
                d.len() / 3,
                d.len() / 2,
                d.len() - 1,
            ] {
                let _ = parse(&d[..cut.min(d.len())]);
            }
            // Corrupted page headers, pointers and lengths: still no panic.
            for (i, at) in (0..d.len()).step_by(d.len() / 97 + 1).enumerate() {
                let mut bad = d.clone();
                for k in 0..8 {
                    if let Some(b) = bad.get_mut(at + k) {
                        *b = if i.is_multiple_of(2) { 0xff } else { 0x00 };
                    }
                }
                let _ = parse(&bad);
            }
        }
    }
}
