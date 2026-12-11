//! SquashFS 4.0 reader (little-endian, as Linux and OpenWrt build it):
//! superblock, metadata blocks, inode and directory tables, fragments and
//! data blocks, with gzip, xz, LZMA and zstd compression. LZO and LZ4
//! images, and the vendor-modified 3.x variants, are recognised but not
//! read. Every read is bounded: the walk stops at `cap` bytes of file data.

use super::lzma;
use std::io::Read;

const MAGIC: &[u8; 4] = b"hsqs";
const META: usize = 8192;
const NONE: u32 = u32::MAX;
const MAX_ENTRIES: usize = 200_000;
const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Dir,
    File(Vec<u8>),
    Symlink(String),
    /// Devices, FIFOs and sockets.
    Special,
}

#[derive(Debug, Clone)]
pub struct Entry {
    /// Path from the root, `/`-separated, without a leading slash.
    pub path: String,
    pub mode: u16,
    pub kind: Kind,
}

#[derive(Debug, Default)]
pub struct Image {
    pub compression: &'static str,
    pub block_size: u32,
    pub entries: Vec<Entry>,
    /// Set when the walk stopped early (budget, limits, damage).
    pub truncated: Option<String>,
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

/// Compression id (superblock offset 20) as a name.
pub fn compression_name(id: u16) -> &'static str {
    match id {
        1 => "gzip",
        2 => "lzma",
        3 => "lzo",
        4 => "xz",
        5 => "lz4",
        6 => "zstd",
        _ => "unknown",
    }
}

/// Whether `b` starts with a SquashFS 4.0 superblock that fits in `b`.
pub fn is_v4(b: &[u8]) -> bool {
    b.get(..4) == Some(MAGIC)
        && u16_at(b, 28) == Some(4)
        && u64_at(b, 40).is_some_and(|used| used >= 96 && used <= b.len() as u64)
}

/// Decompressed metadata and where each source block landed in it
/// (source offset, offset in the decompressed bytes).
type BlockMap = Vec<(u64, usize)>;

struct Fs<'a> {
    b: &'a [u8],
    comp: u16,
    block_size: usize,
    inodes: Vec<u8>,
    inode_map: Vec<(u64, usize)>,
    dirs: Vec<u8>,
    dir_map: Vec<(u64, usize)>,
    frags: Vec<(u64, u32)>,
}

impl<'a> Fs<'a> {
    fn decompress(&self, data: &[u8], cap: usize) -> Option<Vec<u8>> {
        match self.comp {
            1 => {
                let mut out = Vec::new();
                flate2::read::ZlibDecoder::new(data)
                    .take(cap as u64 + 1)
                    .read_to_end(&mut out)
                    .ok()?;
                (out.len() <= cap).then_some(out)
            }
            2 => lzma::decompress_alone(data, cap),
            4 => lzma::decompress_xz(data, cap),
            6 => {
                let mut out = Vec::new();
                ruzstd::decoding::StreamingDecoder::new(data)
                    .ok()?
                    .take(cap as u64 + 1)
                    .read_to_end(&mut out)
                    .ok()?;
                (out.len() <= cap).then_some(out)
            }
            _ => None,
        }
    }

    /// Metadata blocks from `start` up to `end`: the concatenated contents
    /// and a map from each block's offset (relative to `start`) to its
    /// position in the contents.
    fn meta_run(&self, start: u64, end: u64) -> Option<(Vec<u8>, BlockMap)> {
        let mut out = Vec::new();
        let mut map = Vec::new();
        let mut o = usize::try_from(start).ok()?;
        let end = usize::try_from(end).ok()?.min(self.b.len());
        while o + 2 <= end {
            let h = u16_at(self.b, o)?;
            let size = usize::from(h & 0x7fff);
            let data = self.b.get(o + 2..o + 2 + size)?;
            map.push(((o as u64) - start, out.len()));
            if h & 0x8000 != 0 {
                out.extend_from_slice(data);
            } else {
                out.extend(self.decompress(data, META)?);
            }
            o += 2 + size;
        }
        Some((out, map))
    }

    fn resolve(map: &[(u64, usize)], block: u64, offset: usize) -> Option<usize> {
        map.iter()
            .find(|(b, _)| *b == block)
            .map(|(_, p)| p + offset)
    }

    fn inode_at(&self, block: u64, offset: usize) -> Option<usize> {
        Self::resolve(&self.inode_map, block, offset)
    }

    /// File contents: full blocks, then the tail from a fragment.
    fn file_data(
        &self,
        start: u64,
        size: u64,
        frag: u32,
        frag_off: u32,
        sizes: &[u32],
        cap: usize,
    ) -> Option<Vec<u8>> {
        if size as usize > cap {
            return None;
        }
        let mut out = Vec::with_capacity(size as usize);
        let mut o = usize::try_from(start).ok()?;
        for &s in sizes {
            let len = (s & 0x00ff_ffff) as usize;
            let want = (size as usize - out.len()).min(self.block_size);
            if len == 0 {
                out.resize(out.len() + want, 0);
                continue;
            }
            let data = self.b.get(o..o + len)?;
            if s & (1 << 24) != 0 {
                out.extend_from_slice(&data[..want.min(data.len())]);
            } else {
                let d = self.decompress(data, self.block_size)?;
                out.extend_from_slice(&d[..want.min(d.len())]);
            }
            o += len;
        }
        if frag != NONE && (out.len() as u64) < size {
            let (fstart, fsize) = *self.frags.get(frag as usize)?;
            let len = (fsize & 0x00ff_ffff) as usize;
            let data = self.b.get(fstart as usize..fstart as usize + len)?;
            let block = if fsize & (1 << 24) != 0 {
                data.to_vec()
            } else {
                self.decompress(data, self.block_size)?
            };
            let want = size as usize - out.len();
            out.extend_from_slice(block.get(frag_off as usize..frag_off as usize + want)?);
        }
        (out.len() as u64 == size).then_some(out)
    }
}

/// Read a SquashFS 4.0 image: every entry, with file contents up to `cap`
/// bytes in total. `None` when `b` is not a readable SquashFS 4.0 image.
pub fn read(b: &[u8], cap: usize) -> Option<Image> {
    if !is_v4(b) {
        return None;
    }
    let comp = u16_at(b, 20)?;
    let block_size = u32_at(b, 12)?;
    if !(4096..=1 << 20).contains(&block_size) || !block_size.is_power_of_two() {
        return None;
    }
    let mut img = Image {
        compression: compression_name(comp),
        block_size,
        ..Default::default()
    };
    if !matches!(comp, 1 | 2 | 4 | 6) {
        img.truncated = Some(format!("{} compression is not supported", img.compression));
        return Some(img);
    }
    let used = u64_at(b, 40)?;
    let tables: Vec<u64> = [48usize, 56, 64, 72, 80, 88]
        .iter()
        .filter_map(|&o| u64_at(b, o))
        .collect();
    let (id_t, xattr_t, inode_t, dir_t, frag_t, export_t) = (
        tables[0], tables[1], tables[2], tables[3], tables[4], tables[5],
    );
    let dir_end = [frag_t, export_t, id_t, xattr_t, used]
        .into_iter()
        .filter(|&t| t != u64::MAX && t > dir_t)
        .min()?;
    let mut fs = Fs {
        b,
        comp,
        block_size: block_size as usize,
        inodes: Vec::new(),
        inode_map: Vec::new(),
        dirs: Vec::new(),
        dir_map: Vec::new(),
        frags: Vec::new(),
    };
    let (inodes, inode_map) = fs.meta_run(inode_t, dir_t)?;
    // The directory table runs up to the fragment entries' metadata blocks,
    // which the fragment lookup table points back into.
    let frag_count = u32_at(b, 16)? as usize;
    let mut dir_stop = dir_end;
    if frag_t != u64::MAX && frag_count > 0 {
        if let Some(first) = u64_at(b, frag_t as usize) {
            if first > dir_t {
                dir_stop = dir_stop.min(first);
            }
        }
    }
    let (dirs, dir_map) = fs.meta_run(dir_t, dir_stop)?;
    fs.inodes = inodes;
    fs.inode_map = inode_map;
    fs.dirs = dirs;
    fs.dir_map = dir_map;
    if frag_t != u64::MAX && frag_count > 0 {
        let blocks = frag_count.div_ceil(512);
        let mut raw = Vec::new();
        for i in 0..blocks {
            let p = u64_at(b, frag_t as usize + i * 8)?;
            raw.extend(fs.meta_one(p)?.0);
        }
        for e in raw.chunks_exact(16).take(frag_count) {
            fs.frags.push((u64_at(e, 0)?, u32_at(e, 8)?));
        }
    }
    let root = u64_at(b, 32)?;
    let mut budget = cap;
    walk(
        &fs,
        root >> 16,
        (root & 0xffff) as usize,
        "",
        0,
        &mut img,
        &mut budget,
    );
    Some(img)
}

impl Fs<'_> {
    /// One metadata block at absolute offset `o`.
    fn meta_one(&self, o: u64) -> Option<(Vec<u8>, usize)> {
        let o = usize::try_from(o).ok()?;
        let h = u16_at(self.b, o)?;
        let size = usize::from(h & 0x7fff);
        let data = self.b.get(o + 2..o + 2 + size)?;
        let d = if h & 0x8000 != 0 {
            data.to_vec()
        } else {
            self.decompress(data, META)?
        };
        Some((d, size + 2))
    }
}

fn walk(
    fs: &Fs<'_>,
    block: u64,
    offset: usize,
    path: &str,
    depth: usize,
    img: &mut Image,
    budget: &mut usize,
) {
    if img.truncated.is_some() {
        return;
    }
    if depth > MAX_DEPTH || img.entries.len() >= MAX_ENTRIES {
        img.truncated = Some("directory tree too deep or too large".into());
        return;
    }
    let Some(p) = fs.inode_at(block, offset) else {
        img.truncated = Some(format!("inode for '{path}' not found"));
        return;
    };
    let ino = &fs.inodes;
    let (Some(ty), Some(mode)) = (u16_at(ino, p), u16_at(ino, p + 2)) else {
        img.truncated = Some("inode table ends early".into());
        return;
    };
    let body = p + 16;
    match ty {
        1 | 8 => {
            let (dir_block, size, dir_off) = if ty == 1 {
                (
                    u32_at(ino, body),
                    u16_at(ino, body + 8).map(u32::from),
                    u16_at(ino, body + 10),
                )
            } else {
                (
                    u32_at(ino, body + 8),
                    u32_at(ino, body + 4),
                    u16_at(ino, body + 18),
                )
            };
            let (Some(dir_block), Some(size), Some(dir_off)) = (dir_block, size, dir_off) else {
                img.truncated = Some("directory inode ends early".into());
                return;
            };
            if !path.is_empty() {
                img.entries.push(Entry {
                    path: path.to_string(),
                    mode,
                    kind: Kind::Dir,
                });
            }
            let Some(start) = Fs::resolve(&fs.dir_map, u64::from(dir_block), usize::from(dir_off))
            else {
                img.truncated = Some(format!("directory '{path}' not found"));
                return;
            };
            let end = start + (size as usize).saturating_sub(3);
            let mut o = start;
            let mut children = Vec::new();
            while o + 12 <= end {
                let (Some(count), Some(iblock)) = (u32_at(&fs.dirs, o), u32_at(&fs.dirs, o + 4))
                else {
                    break;
                };
                o += 12;
                for _ in 0..=count {
                    let (Some(ioff), Some(nsize)) = (u16_at(&fs.dirs, o), u16_at(&fs.dirs, o + 6))
                    else {
                        img.truncated = Some("directory entry ends early".into());
                        return;
                    };
                    let name_len = usize::from(nsize) + 1;
                    let Some(name) = fs.dirs.get(o + 8..o + 8 + name_len) else {
                        img.truncated = Some("directory entry ends early".into());
                        return;
                    };
                    let name = String::from_utf8_lossy(name).replace('/', "_");
                    children.push((name, u64::from(iblock), usize::from(ioff)));
                    o += 8 + name_len;
                }
            }
            for (name, ib, io) in children {
                if name == "." || name == ".." {
                    continue;
                }
                let child = if path.is_empty() {
                    name
                } else {
                    format!("{path}/{name}")
                };
                walk(fs, ib, io, &child, depth + 1, img, budget);
            }
        }
        2 | 9 => {
            let fields = if ty == 2 {
                (
                    u32_at(ino, body).map(u64::from),
                    u32_at(ino, body + 4),
                    u32_at(ino, body + 8),
                    u32_at(ino, body + 12).map(u64::from),
                    body + 16,
                )
            } else {
                (
                    u64_at(ino, body),
                    u32_at(ino, body + 28),
                    u32_at(ino, body + 32),
                    u64_at(ino, body + 8),
                    body + 40,
                )
            };
            let (Some(start), Some(frag), Some(frag_off), Some(size), list) = fields else {
                img.truncated = Some("file inode ends early".into());
                return;
            };
            let bs = fs.block_size as u64;
            let nblocks = if frag == NONE {
                size.div_ceil(bs)
            } else {
                size / bs
            } as usize;
            let sizes: Option<Vec<u32>> = (0..nblocks).map(|i| u32_at(ino, list + i * 4)).collect();
            let data = sizes
                .filter(|_| size as usize <= *budget)
                .and_then(|s| fs.file_data(start, size, frag, frag_off, &s, *budget));
            match data {
                Some(d) => {
                    *budget -= d.len();
                    img.entries.push(Entry {
                        path: path.to_string(),
                        mode,
                        kind: Kind::File(d),
                    });
                }
                None if size as usize > *budget => {
                    img.truncated = Some(format!("byte budget reached at '{path}'"));
                }
                None => {
                    img.truncated = Some(format!("could not read '{path}'"));
                }
            }
        }
        3 | 10 => {
            let target = u32_at(ino, body + 4)
                .and_then(|n| ino.get(body + 8..body + 8 + n as usize))
                .map(|t| String::from_utf8_lossy(t).to_string());
            match target {
                Some(t) => img.entries.push(Entry {
                    path: path.to_string(),
                    mode,
                    kind: Kind::Symlink(t),
                }),
                None => img.truncated = Some("symlink inode ends early".into()),
            }
        }
        _ => img.entries.push(Entry {
            path: path.to_string(),
            mode,
            kind: Kind::Special,
        }),
    }
}

/// (path, file contents, symlink target); neither for a directory.
pub type TestEntry<'a> = (&'a str, Option<&'a [u8]>, Option<&'a str>);

/// A small uncompressed SquashFS 4.0 writer for test fixtures (here and in
/// the emulation crate): directories, files (full blocks plus a fragment
/// tail) and symlinks, all in one inode and one directory metadata block.
#[doc(hidden)]
pub fn build_test_image(entries: &[TestEntry<'_>]) -> Vec<u8> {
    use std::collections::BTreeMap;
    const BS: usize = 4096;
    #[derive(Default)]
    struct Node {
        children: BTreeMap<String, Node>,
        data: Option<Vec<u8>>,
        link: Option<String>,
        is_dir: bool,
    }
    let mut root = Node {
        is_dir: true,
        ..Default::default()
    };
    for (path, data, link) in entries {
        let mut n = &mut root;
        let parts: Vec<&str> = path.split('/').collect();
        for (i, p) in parts.iter().enumerate() {
            n = n.children.entry(p.to_string()).or_default();
            if i + 1 < parts.len() || (data.is_none() && link.is_none()) {
                n.is_dir = true;
            }
        }
        n.data = data.map(|d| d.to_vec());
        n.link = link.map(str::to_string);
    }
    let mut out = vec![0u8; 96];
    let mut frag = Vec::new();
    let mut inodes = Vec::new();
    let mut dirs = Vec::new();
    let mut next_ino = 1u32;
    // Returns (inode offset, inode number, basic type).
    fn emit(
        n: &Node,
        out: &mut Vec<u8>,
        frag: &mut Vec<u8>,
        inodes: &mut Vec<u8>,
        dirs: &mut Vec<u8>,
        next: &mut u32,
    ) -> (u16, u32, u16) {
        let hdr = |ty: u16, mode: u16, ino: u32| {
            let mut h = ty.to_le_bytes().to_vec();
            h.extend(mode.to_le_bytes());
            h.extend([0u8; 4]);
            h.extend(0u32.to_le_bytes());
            h.extend(ino.to_le_bytes());
            h
        };
        if n.is_dir {
            let kids: Vec<(String, (u16, u32, u16))> = n
                .children
                .iter()
                .map(|(k, c)| (k.clone(), emit(c, out, frag, inodes, dirs, next)))
                .collect();
            let listing_off = dirs.len();
            if !kids.is_empty() {
                dirs.extend((kids.len() as u32 - 1).to_le_bytes());
                dirs.extend(0u32.to_le_bytes());
                let first = kids[0].1 .1;
                dirs.extend(first.to_le_bytes());
                for (name, (off, ino, ty)) in &kids {
                    dirs.extend(off.to_le_bytes());
                    dirs.extend(((*ino as i32 - first as i32) as i16).to_le_bytes());
                    dirs.extend(ty.to_le_bytes());
                    dirs.extend((name.len() as u16 - 1).to_le_bytes());
                    dirs.extend(name.as_bytes());
                }
            }
            let size = dirs.len() - listing_off + 3;
            let ino = *next;
            *next += 1;
            let off = inodes.len() as u16;
            inodes.extend(hdr(1, 0o755, ino));
            inodes.extend(0u32.to_le_bytes());
            inodes.extend(2u32.to_le_bytes());
            inodes.extend((size as u16).to_le_bytes());
            inodes.extend((listing_off as u16).to_le_bytes());
            inodes.extend(0u32.to_le_bytes());
            (off, ino, 1)
        } else if let Some(t) = &n.link {
            let ino = *next;
            *next += 1;
            let off = inodes.len() as u16;
            inodes.extend(hdr(3, 0o777, ino));
            inodes.extend(1u32.to_le_bytes());
            inodes.extend((t.len() as u32).to_le_bytes());
            inodes.extend(t.as_bytes());
            (off, ino, 3)
        } else {
            let d = n.data.clone().unwrap_or_default();
            let start = out.len() as u32;
            let full = d.len() / BS;
            let mut sizes = Vec::new();
            for i in 0..full {
                out.extend(&d[i * BS..(i + 1) * BS]);
                sizes.push(BS as u32 | 1 << 24);
            }
            let tail = &d[full * BS..];
            let (fidx, foff) = if tail.is_empty() {
                (u32::MAX, 0)
            } else {
                let o = frag.len() as u32;
                frag.extend(tail);
                (0u32, o)
            };
            let ino = *next;
            *next += 1;
            let off = inodes.len() as u16;
            inodes.extend(hdr(2, 0o755, ino));
            inodes.extend(start.to_le_bytes());
            inodes.extend(fidx.to_le_bytes());
            inodes.extend(foff.to_le_bytes());
            inodes.extend((d.len() as u32).to_le_bytes());
            for s in sizes {
                inodes.extend(s.to_le_bytes());
            }
            (off, ino, 2)
        }
    }
    let (root_off, _, _) = emit(
        &root,
        &mut out,
        &mut frag,
        &mut inodes,
        &mut dirs,
        &mut next_ino,
    );
    let meta = |v: &[u8]| {
        let mut m = (0x8000u16 | v.len() as u16).to_le_bytes().to_vec();
        m.extend(v);
        m
    };
    let frag_start = out.len() as u64;
    out.extend(&frag);
    let inode_t = out.len() as u64;
    out.extend(meta(&inodes));
    let dir_t = out.len() as u64;
    out.extend(meta(&dirs));
    let frag_meta = out.len() as u64;
    let mut fe = frag_start.to_le_bytes().to_vec();
    fe.extend((frag.len() as u32 | 1 << 24).to_le_bytes());
    fe.extend(0u32.to_le_bytes());
    out.extend(meta(&fe));
    let frag_t = out.len() as u64;
    out.extend(frag_meta.to_le_bytes());
    let id_meta = out.len() as u64;
    out.extend(meta(&0u32.to_le_bytes()));
    let id_t = out.len() as u64;
    out.extend(id_meta.to_le_bytes());
    let used = out.len() as u64;
    let sb = &mut out[..96];
    sb[..4].copy_from_slice(MAGIC);
    sb[4..8].copy_from_slice(&(next_ino - 1).to_le_bytes());
    sb[12..16].copy_from_slice(&(BS as u32).to_le_bytes());
    sb[16..20].copy_from_slice(&u32::from(!frag.is_empty()).to_le_bytes());
    sb[20..22].copy_from_slice(&1u16.to_le_bytes());
    sb[22..24].copy_from_slice(&12u16.to_le_bytes());
    sb[24..26].copy_from_slice(&(0x0001u16 | 0x0002 | 0x0008 | 0x0200 | 0x0800).to_le_bytes());
    sb[26..28].copy_from_slice(&1u16.to_le_bytes());
    sb[28..30].copy_from_slice(&4u16.to_le_bytes());
    sb[32..40].copy_from_slice(&u64::from(root_off).to_le_bytes());
    sb[40..48].copy_from_slice(&used.to_le_bytes());
    sb[48..56].copy_from_slice(&id_t.to_le_bytes());
    sb[56..64].copy_from_slice(&u64::MAX.to_le_bytes());
    sb[64..72].copy_from_slice(&inode_t.to_le_bytes());
    sb[72..80].copy_from_slice(&dir_t.to_le_bytes());
    sb[80..88].copy_from_slice(&frag_t.to_le_bytes());
    sb[88..96].copy_from_slice(&u64::MAX.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_directories_files_fragments_and_symlinks() {
        let big: Vec<u8> = (0..10_000u32).map(|i| (i * 7) as u8).collect();
        let img = build_test_image(&[
            ("bin/busybox", Some(b"\x7fELF busybox"), None),
            ("bin/sh", None, Some("busybox")),
            (
                "etc/ssl/server.pem",
                Some(b"-----BEGIN CERTIFICATE-----"),
                None,
            ),
            ("lib/libbig.so", Some(&big), None),
            ("tmp", None, None),
        ]);
        let r = read(&img, 1 << 20).unwrap();
        assert!(r.truncated.is_none(), "{:?}", r.truncated);
        let get = |p: &str| {
            r.entries
                .iter()
                .find(|e| e.path == p)
                .map(|e| e.kind.clone())
        };
        assert_eq!(
            get("bin/busybox"),
            Some(Kind::File(b"\x7fELF busybox".to_vec()))
        );
        assert_eq!(get("bin/sh"), Some(Kind::Symlink("busybox".into())));
        assert_eq!(get("lib/libbig.so"), Some(Kind::File(big.clone())));
        assert_eq!(get("tmp"), Some(Kind::Dir));
        assert_eq!(get("etc/ssl"), Some(Kind::Dir));

        // The byte budget stops the walk and says so.
        let r = read(&img, 5000).unwrap();
        assert!(r.truncated.as_deref().is_some_and(|t| t.contains("budget")));
        // Damaged images do not panic.
        for cut in [100, 4000, img.len() - 30] {
            let mut d = img.clone();
            d.truncate(cut);
            let _ = read(&d, 1 << 20);
        }
        let mut d = img.clone();
        let n = d.len();
        d[n - 200..n - 100].fill(0xff);
        let _ = read(&d, 1 << 20);
    }
}
