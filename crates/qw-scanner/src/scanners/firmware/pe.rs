//! PE/COFF images (EFI applications and drivers, option ROMs, Windows boot
//! managers): extent, subsystem and the Authenticode certificate table
//! (`IMAGE_DIRECTORY_ENTRY_SECURITY`, PE/COFF spec "The Attribute Certificate
//! Table").

#[derive(Debug, Clone)]
pub struct PeImage {
    pub offset: usize,
    /// Bytes from `offset` covered by headers, sections and the certificate
    /// table (the image's file size, as far as the headers tell).
    pub extent: usize,
    pub machine: u16,
    pub subsystem: u16,
    /// `WIN_CERTIFICATE` entries: (offset in blob, length, certificate type).
    pub certificates: Vec<(usize, usize, u16)>,
}

impl PeImage {
    pub fn is_efi(&self) -> bool {
        (10..=13).contains(&self.subsystem)
    }

    pub fn subsystem_label(&self) -> &'static str {
        match self.subsystem {
            10 => "EFI application",
            11 => "EFI boot-service driver",
            12 => "EFI runtime driver",
            13 => "EFI ROM",
            1 => "native",
            2 | 3 => "Windows",
            _ => "PE image",
        }
    }
}

pub const WIN_CERT_TYPE_PKCS_SIGNED_DATA: u16 = 0x0002;
pub const WIN_CERT_TYPE_EFI_GUID: u16 = 0x0ef1;

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Parse a PE image starting at `off` in `b`.
pub fn parse(b: &[u8], off: usize) -> Option<PeImage> {
    let img = b.get(off..)?;
    if img.get(..2)? != b"MZ" {
        return None;
    }
    let lfanew = u32_at(img, 0x3c)? as usize;
    if !(0x40..=0x1000).contains(&lfanew) || img.get(lfanew..lfanew + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = lfanew + 4;
    let machine = u16_at(img, coff)?;
    let nsect = u16_at(img, coff + 2)? as usize;
    let opt_size = u16_at(img, coff + 16)? as usize;
    let opt = coff + 20;
    let magic = u16_at(img, opt)?;
    let (subsystem_at, dd_count_at, dd_at) = match magic {
        0x10b => (opt + 68, opt + 92, opt + 96),
        0x20b => (opt + 68, opt + 108, opt + 112),
        _ => return None,
    };
    if nsect == 0 || nsect > 96 || opt_size < dd_at - opt {
        return None;
    }
    let subsystem = u16_at(img, subsystem_at)?;
    let dd_count = u32_at(img, dd_count_at)? as usize;
    let sect_table = opt + opt_size;
    let mut extent = sect_table + nsect * 40;
    for i in 0..nsect {
        let s = sect_table + i * 40;
        let raw_size = u32_at(img, s + 16)? as usize;
        let raw_ptr = u32_at(img, s + 20)? as usize;
        if raw_size > 0 {
            extent = extent.max(raw_ptr.checked_add(raw_size)?);
        }
    }
    let mut certificates = Vec::new();
    if dd_count > 4 {
        // The security directory holds a *file offset*, not an RVA.
        let cert_off = u32_at(img, dd_at + 4 * 8)? as usize;
        let cert_len = u32_at(img, dd_at + 4 * 8 + 4)? as usize;
        if cert_off > 0 && cert_len >= 8 {
            if let Some(end) = cert_off.checked_add(cert_len) {
                if end <= img.len() {
                    extent = extent.max(end);
                    let mut o = cert_off;
                    while o + 8 <= end {
                        let len = u32_at(img, o)? as usize;
                        let rev = u16_at(img, o + 4)?;
                        let ty = u16_at(img, o + 6)?;
                        if len < 8 || o + len > end || !(rev == 0x0200 || rev == 0x0100) {
                            break;
                        }
                        certificates.push((off + o + 8, len - 8, ty));
                        o += (len + 7) & !7;
                    }
                }
            }
        }
    }
    if extent > img.len() {
        // Truncated image: keep what is there.
        extent = img.len();
    }
    Some(PeImage {
        offset: off,
        extent,
        machine,
        subsystem,
        certificates,
    })
}

/// Every PE image in a blob (non-overlapping, by "MZ" and a valid header).
pub fn find_all(b: &[u8], max: usize) -> Vec<PeImage> {
    let mut out = Vec::new();
    let mut covered = 0usize;
    for o in memchr::memmem::find_iter(b, b"MZ") {
        if o < covered {
            continue;
        }
        if let Some(p) = parse(b, o) {
            covered = o + p.extent.max(2);
            out.push(p);
            if out.len() >= max {
                break;
            }
        }
    }
    out
}

#[cfg(test)]
pub fn build(subsystem: u16, signature: Option<&[u8]>) -> Vec<u8> {
    // DOS header + PE32+ headers with one section and an optional
    // certificate table.
    let mut b = vec![0u8; 0x200];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    let opt_size = 112 + 16 * 8;
    b[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let sect = opt + opt_size;
    b[sect..sect + 5].copy_from_slice(b".text");
    b[sect + 16..sect + 20].copy_from_slice(&0x100u32.to_le_bytes());
    b[sect + 20..sect + 24].copy_from_slice(&0x200u32.to_le_bytes());
    b.extend(vec![0xc3u8; 0x100]);
    if let Some(sig) = signature {
        let at = b.len();
        let len = 8 + sig.len();
        b.extend((len as u32).to_le_bytes());
        b.extend(0x0200u16.to_le_bytes());
        b.extend(WIN_CERT_TYPE_PKCS_SIGNED_DATA.to_le_bytes());
        b.extend(sig);
        while !b.len().is_multiple_of(8) {
            b.push(0);
        }
        let dd = opt + 112 + 4 * 8;
        b[dd..dd + 4].copy_from_slice(&(at as u32).to_le_bytes());
        let table_len = (b.len() - at) as u32;
        b[dd + 4..dd + 8].copy_from_slice(&table_len.to_le_bytes());
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn efi_image_with_certificate_table() {
        let sig = vec![0x30, 0x03, 0x02, 0x01, 0x01];
        let mut blob = vec![0x11u8; 7];
        let pe = build(10, Some(&sig));
        blob.extend(&pe);
        blob.extend([0u8; 13]);
        let all = find_all(&blob, 10);
        assert_eq!(all.len(), 1);
        let p = &all[0];
        assert_eq!(p.offset, 7);
        assert!(p.is_efi());
        assert_eq!(p.extent, pe.len());
        assert_eq!(p.certificates.len(), 1);
        let (o, l, t) = p.certificates[0];
        assert_eq!(t, WIN_CERT_TYPE_PKCS_SIGNED_DATA);
        assert_eq!(&blob[o..o + sig.len()], &sig[..]);
        assert!(l >= sig.len());
    }

    #[test]
    fn stray_mz_is_ignored() {
        let mut b = b"MZ".to_vec();
        b.extend([0xffu8; 200]);
        assert!(find_all(&b, 10).is_empty());
    }
}
