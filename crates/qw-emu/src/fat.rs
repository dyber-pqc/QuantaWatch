//! A FAT16 disk image (no partition table) holding the files a UEFI twin
//! boots: the firmware reads it as removable media and boots
//! `\EFI\BOOT\BOOT<arch>.EFI`. Names are 8.3, upper case.

use anyhow::{bail, Result};
use std::collections::BTreeMap;

const SECTOR: usize = 512;
const ROOT_ENTRIES: usize = 512;

#[derive(Default)]
struct Dir {
    dirs: BTreeMap<String, Dir>,
    files: BTreeMap<String, Vec<u8>>,
}

impl Dir {
    fn entries(&self) -> usize {
        self.dirs.len() + self.files.len()
    }
}

struct Fat {
    img: Vec<u8>,
    fat: Vec<u16>,
    data_start: usize,
    spc: usize,
    clusters: usize,
    next: usize,
}

impl Fat {
    fn cluster_bytes(&self) -> usize {
        self.spc * SECTOR
    }

    /// Allocate a contiguous chain for `len` bytes; 0 for an empty file.
    fn alloc(&mut self, len: usize) -> Result<u16> {
        if len == 0 {
            return Ok(0);
        }
        let n = len.div_ceil(self.cluster_bytes());
        if self.next + n > self.clusters + 2 {
            bail!("emulation disk full");
        }
        let first = self.next;
        for i in 0..n {
            let c = first + i;
            self.fat[c] = if i + 1 == n { 0xffff } else { (c + 1) as u16 };
        }
        self.next += n;
        Ok(first as u16)
    }

    fn put(&mut self, first: u16, data: &[u8]) {
        if first == 0 {
            return;
        }
        let off = (self.data_start + (usize::from(first) - 2) * self.spc) * SECTOR;
        self.img[off..off + data.len()].copy_from_slice(data);
    }

    fn emit(&mut self, d: &Dir, me: u16, parent: u16) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        if me != 0 {
            out.extend(entry(*b".          ", 0x10, me, 0));
            out.extend(entry(*b"..         ", 0x10, parent, 0));
        }
        for (name, data) in &d.files {
            let first = self.alloc(data.len())?;
            self.put(first, data);
            out.extend(entry(short_name(name)?, 0x20, first, data.len() as u32));
        }
        for (name, sub) in &d.dirs {
            let first = self.alloc((sub.entries() + 2) * 32)?;
            let body = self.emit(sub, first, me)?;
            self.put(first, &body);
            out.extend(entry(short_name(name)?, 0x10, first, 0));
        }
        Ok(out)
    }
}

fn entry(name: [u8; 11], attr: u8, first: u16, size: u32) -> Vec<u8> {
    let mut e = name.to_vec();
    e.push(attr);
    e.extend([0u8; 14]);
    e.extend(first.to_le_bytes());
    e.extend(size.to_le_bytes());
    e
}

/// Files by path (`EFI/BOOT/BOOTX64.EFI`); returns the image bytes.
pub fn image(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>> {
    let mut root = Dir::default();
    let mut total = 0usize;
    for (path, data) in files {
        let parts: Vec<String> = path.split('/').map(|p| p.to_ascii_uppercase()).collect();
        for p in &parts {
            short_name(p)?;
        }
        let mut d = &mut root;
        for p in &parts[..parts.len() - 1] {
            d = d.dirs.entry(p.clone()).or_default();
        }
        d.files.insert(parts[parts.len() - 1].clone(), data.clone());
        total += data.len();
    }
    if root.entries() > ROOT_ENTRIES {
        bail!("too many entries in the root directory");
    }
    let spc = if total > 100 << 20 { 16 } else { 4 };
    let clusters = ((total * 5 / 4 + (4 << 20)) / (spc * SECTOR)).max(4200);
    if clusters >= 65_525 {
        bail!("files too large for the emulation disk");
    }
    let fat_sectors = ((clusters + 2) * 2).div_ceil(SECTOR);
    let root_sectors = ROOT_ENTRIES * 32 / SECTOR;
    let data_start = 1 + 2 * fat_sectors + root_sectors;
    let total_sectors = data_start + clusters * spc;
    let mut f = Fat {
        img: vec![0u8; total_sectors * SECTOR],
        fat: vec![0u16; clusters + 2],
        data_start,
        spc,
        clusters,
        next: 2,
    };
    f.fat[0] = 0xfff8;
    f.fat[1] = 0xffff;
    let root_dir = f.emit(&root, 0, 0)?;
    let root_off = (1 + 2 * fat_sectors) * SECTOR;
    f.img[root_off..root_off + root_dir.len()].copy_from_slice(&root_dir);

    let b = &mut f.img[..SECTOR];
    b[..3].copy_from_slice(&[0xeb, 0x3c, 0x90]);
    b[3..11].copy_from_slice(b"QWTWIN  ");
    b[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    b[13] = spc as u8;
    b[14..16].copy_from_slice(&1u16.to_le_bytes());
    b[16] = 2;
    b[17..19].copy_from_slice(&(ROOT_ENTRIES as u16).to_le_bytes());
    if total_sectors < 0x10000 {
        b[19..21].copy_from_slice(&(total_sectors as u16).to_le_bytes());
    } else {
        b[32..36].copy_from_slice(&(total_sectors as u32).to_le_bytes());
    }
    b[21] = 0xf8;
    b[22..24].copy_from_slice(&(fat_sectors as u16).to_le_bytes());
    b[24..26].copy_from_slice(&32u16.to_le_bytes());
    b[26..28].copy_from_slice(&64u16.to_le_bytes());
    b[36] = 0x80;
    b[38] = 0x29;
    b[39..43].copy_from_slice(&0x5157_7457u32.to_le_bytes());
    b[43..54].copy_from_slice(b"QWTWIN     ");
    b[54..62].copy_from_slice(b"FAT16   ");
    b[510] = 0x55;
    b[511] = 0xaa;
    let fat_bytes: Vec<u8> = f.fat.iter().flat_map(|e| e.to_le_bytes()).collect();
    for i in 0..2 {
        let off = (1 + i * fat_sectors) * SECTOR;
        f.img[off..off + fat_bytes.len()].copy_from_slice(&fat_bytes);
    }
    Ok(f.img)
}

/// 8.3 directory-entry name.
pub fn short_name(name: &str) -> Result<[u8; 11]> {
    let (base, ext) = match name.rsplit_once('.') {
        Some((b, e)) => (b, e),
        None => (name, ""),
    };
    let ok = |s: &str, n: usize| {
        !s.is_empty()
            && s.len() <= n
            && s.bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
    };
    if !ok(base, 8) || !(ext.is_empty() || ok(ext, 3)) {
        bail!("'{name}' is not an upper-case 8.3 name");
    }
    let mut out = [b' '; 11];
    out[..base.len()].copy_from_slice(base.as_bytes());
    out[8..8 + ext.len()].copy_from_slice(ext.as_bytes());
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read a file back by walking the FAT, as firmware does.
    fn read(img: &[u8], path: &str) -> Option<Vec<u8>> {
        let u16_at = |o: usize| u16::from_le_bytes([img[o], img[o + 1]]) as usize;
        let spc = img[13] as usize;
        let fat_sectors = u16_at(22);
        let root_off = (1 + 2 * fat_sectors) * SECTOR;
        let data_start = 1 + 2 * fat_sectors + u16_at(17) * 32 / SECTOR;
        let chain = |first: usize| {
            let mut out = Vec::new();
            let mut c = first;
            while (2..0xfff8).contains(&c) {
                let off = (data_start + (c - 2) * spc) * SECTOR;
                out.extend(&img[off..off + spc * SECTOR]);
                c = u16_at(SECTOR + c * 2);
            }
            out
        };
        let mut dir = img[root_off..root_off + ROOT_ENTRIES * 32].to_vec();
        let parts: Vec<&str> = path.split('/').collect();
        for (i, p) in parts.iter().enumerate() {
            let want = short_name(p).ok()?;
            let e = dir.chunks_exact(32).find(|e| e[..11] == want)?;
            let first = u16::from_le_bytes([e[26], e[27]]) as usize;
            if i + 1 == parts.len() {
                let size = u32::from_le_bytes([e[28], e[29], e[30], e[31]]) as usize;
                let mut d = chain(first);
                d.truncate(size);
                return Some(d);
            }
            dir = chain(first);
        }
        None
    }

    #[test]
    fn files_in_nested_directories_read_back() {
        let big: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
        let files = vec![
            ("EFI/BOOT/BOOTX64.EFI".to_string(), b"MZ harness".to_vec()),
            (
                "QW/JOB.TXT".to_string(),
                b"VERIFY \\QW\\C000.EFI\n".to_vec(),
            ),
            ("QW/C000.EFI".to_string(), big.clone()),
        ];
        let img = image(&files).unwrap();
        assert_eq!(&img[510..512], &[0x55, 0xaa]);
        assert_eq!(read(&img, "EFI/BOOT/BOOTX64.EFI").unwrap(), b"MZ harness");
        assert_eq!(read(&img, "QW/C000.EFI").unwrap(), big);
        assert_eq!(
            read(&img, "QW/JOB.TXT").unwrap(),
            b"VERIFY \\QW\\C000.EFI\n"
        );
        assert!(image(&[("bad name.efi".into(), vec![1])]).is_err());
    }
}
