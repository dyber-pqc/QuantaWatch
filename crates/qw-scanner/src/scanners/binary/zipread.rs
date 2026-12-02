//! Minimal read-only ZIP reader for jars, wheels and nupkgs.
//!
//! Only what artifact inspection needs: list entries from the central
//! directory and inflate a named entry (stored or deflate). Bounded: entries
//! larger than the caller's cap are skipped rather than inflated.

use std::io::Read;

pub struct ZipEntry {
    pub name: String,
    method: u16,
    compressed_size: u64,
    pub size: u64,
    local_offset: u64,
}

pub struct Zip<'a> {
    data: &'a [u8],
    pub entries: Vec<ZipEntry>,
}

fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn u64_at(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 8).map(|b| {
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        u64::from_le_bytes(a)
    })
}

/// True if the bytes start like a ZIP local file header.
pub fn is_zip(data: &[u8]) -> bool {
    data.starts_with(b"PK\x03\x04")
}

impl<'a> Zip<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 22 {
            return None;
        }
        // End of central directory: scan back over a possible comment.
        let min = data.len().saturating_sub(22 + 65_535);
        let mut eocd = None;
        let mut i = data.len() - 22;
        loop {
            if u32_at(data, i) == Some(0x0605_4b50) {
                eocd = Some(i);
                break;
            }
            if i == min {
                break;
            }
            i -= 1;
        }
        let eocd = eocd?;
        let mut count = u16_at(data, eocd + 10)? as u64;
        let mut cd_off = u32_at(data, eocd + 16)? as u64;
        // ZIP64 end-of-central-directory locator sits just before the EOCD.
        if (count == 0xFFFF || cd_off == 0xFFFF_FFFF) && eocd >= 20 {
            let loc = eocd - 20;
            if u32_at(data, loc) == Some(0x0706_4b50) {
                let z64 = u64_at(data, loc + 8)? as usize;
                if u32_at(data, z64) == Some(0x0606_4b50) {
                    count = u64_at(data, z64 + 32)?;
                    cd_off = u64_at(data, z64 + 48)?;
                }
            }
        }
        let mut entries = Vec::new();
        let mut p = cd_off as usize;
        for _ in 0..count.min(200_000) {
            if u32_at(data, p) != Some(0x0201_4b50) {
                break;
            }
            let method = u16_at(data, p + 10)?;
            let mut csize = u32_at(data, p + 20)? as u64;
            let mut usize_ = u32_at(data, p + 24)? as u64;
            let nlen = u16_at(data, p + 28)? as usize;
            let xlen = u16_at(data, p + 30)? as usize;
            let clen = u16_at(data, p + 32)? as usize;
            let mut off = u32_at(data, p + 42)? as u64;
            let name = String::from_utf8_lossy(data.get(p + 46..p + 46 + nlen)?).to_string();
            // ZIP64 extra field carries the real sizes/offset.
            let extra = data.get(p + 46 + nlen..p + 46 + nlen + xlen).unwrap_or(&[]);
            let mut x = 0;
            while x + 4 <= extra.len() {
                let id = u16_at(extra, x).unwrap_or(0);
                let sz = u16_at(extra, x + 2).unwrap_or(0) as usize;
                if id == 0x0001 {
                    let mut q = x + 4;
                    if usize_ == 0xFFFF_FFFF {
                        usize_ = u64_at(extra, q).unwrap_or(usize_);
                        q += 8;
                    }
                    if csize == 0xFFFF_FFFF {
                        csize = u64_at(extra, q).unwrap_or(csize);
                        q += 8;
                    }
                    if off == 0xFFFF_FFFF {
                        off = u64_at(extra, q).unwrap_or(off);
                    }
                }
                x += 4 + sz;
            }
            entries.push(ZipEntry {
                name,
                method,
                compressed_size: csize,
                size: usize_,
                local_offset: off,
            });
            p += 46 + nlen + xlen + clen;
        }
        Some(Self { data, entries })
    }

    /// Inflate an entry, refusing anything larger than `max`.
    pub fn read(&self, e: &ZipEntry, max: u64) -> Option<Vec<u8>> {
        if e.size > max {
            return None;
        }
        let lh = e.local_offset as usize;
        if u32_at(self.data, lh) != Some(0x0403_4b50) {
            return None;
        }
        let nlen = u16_at(self.data, lh + 26)? as usize;
        let xlen = u16_at(self.data, lh + 28)? as usize;
        let start = lh + 30 + nlen + xlen;
        let raw = self
            .data
            .get(start..start.checked_add(e.compressed_size as usize)?)?;
        match e.method {
            0 => Some(raw.to_vec()),
            8 => {
                let mut out = Vec::with_capacity(e.size as usize);
                flate2::read::DeflateDecoder::new(raw)
                    .take(max + 1)
                    .read_to_end(&mut out)
                    .ok()?;
                (out.len() as u64 <= max).then_some(out)
            }
            _ => None,
        }
    }

    pub fn find(&self, name: &str) -> Option<&ZipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    //! Build tiny ZIPs in tests (stored entries only).
    pub fn build_zip(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in files {
            let off = out.len() as u32;
            let crc = crc32(data);
            out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(data);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name.len() as u16).to_le_bytes());
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&off.to_le_bytes());
            central.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut c = 0xFFFF_FFFFu32;
        for &b in data {
            c ^= b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xEDB8_8320
                } else {
                    c >> 1
                };
            }
        }
        !c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_stored_entries() {
        let z = testutil::build_zip(&[("a.txt", b"hello"), ("dir/b.txt", b"world")]);
        assert!(is_zip(&z));
        let zip = Zip::parse(&z).unwrap();
        assert_eq!(zip.entries.len(), 2);
        let b = zip.find("dir/b.txt").unwrap();
        assert_eq!(zip.read(b, 100).unwrap(), b"world");
        assert!(zip.read(b, 2).is_none(), "cap enforced");
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(Zip::parse(b"not a zip at all, definitely not").is_none());
    }
}
