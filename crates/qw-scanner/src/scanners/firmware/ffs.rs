//! Firmware File System walk (PI specification volume 3): the files of
//! every firmware volume in an image, with their type and user-interface
//! name, and the executable each one carries, after unpacking compressed
//! and GUID-defined sections and descending into nested volumes. This is
//! what emulation needs: DXE drivers by name and architecture.

use super::{efi, tiano};

/// EFI_FV_FILETYPE_*.
pub fn file_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "raw",
        0x02 => "freeform",
        0x03 => "security-core",
        0x04 => "pei-core",
        0x05 => "dxe-core",
        0x06 => "peim",
        0x07 => "driver",
        0x08 => "combined-peim-driver",
        0x09 => "application",
        0x0a => "mm",
        0x0b => "firmware-volume-image",
        0x0c => "combined-mm-dxe",
        0x0d => "mm-core",
        0x0e => "mm-standalone",
        0x0f => "mm-core-standalone",
        0xf0 => "pad",
        _ => "other",
    }
}

#[derive(Debug, Clone)]
pub struct FfsFile {
    /// File name GUID, registry format.
    pub guid: String,
    pub file_type: u8,
    /// USER_INTERFACE section, when present.
    pub name: Option<String>,
    /// PE32 section (an executable image), when present.
    pub pe: Option<Vec<u8>>,
    /// The file's data (a RAW file, or a RAW section) when it is wholly
    /// EFI_SIGNATURE_LISTs: default Secure Boot keys stored as files.
    pub signature_lists: Option<Vec<u8>>,
}

const SIGNATURE_TYPES: [&str; 6] = [
    "a5c059a1-94e4-4aa7-87b5-ab155c2bf072", // X509
    "c1c41626-504c-4092-aca9-41f936934328", // SHA256
    "3c5766e8-269c-4e34-aa14-ed776e85b3b6", // RSA2048
    "3bd2a492-96c0-4079-b420-fcf98ef103ed", // X509_SHA256
    "7076876e-80c2-4ee6-aad2-28b349a6865b", // X509_SHA384
    "446dbf63-2502-4cda-bcfa-2465d2b0fe9d", // X509_SHA512
];

/// `b` is one or more EFI_SIGNATURE_LISTs (trailing erased bytes allowed).
pub fn is_signature_lists(b: &[u8]) -> bool {
    let mut o = 0usize;
    let mut lists = 0;
    while o + 28 <= b.len() {
        if b[o..].iter().all(|&x| x == 0xff || x == 0) {
            break;
        }
        if !SIGNATURE_TYPES.contains(&efi::guid_string(&b[o..o + 16]).as_str()) {
            return false;
        }
        let list = u32_at(b, o + 16).unwrap_or(0) as usize;
        let header = u32_at(b, o + 20).unwrap_or(0) as usize;
        let size = u32_at(b, o + 24).unwrap_or(0) as usize;
        if size <= 16
            || list < 28 + header + size
            || o + list > b.len()
            || !(list - 28 - header).is_multiple_of(size)
        {
            return false;
        }
        o += list;
        lists += 1;
    }
    lists > 0
}

impl FfsFile {
    /// IMAGE_FILE_MACHINE_* of the PE image.
    pub fn machine(&self) -> Option<u16> {
        let pe = self.pe.as_ref()?;
        let o = u32::from_le_bytes(pe.get(0x3c..0x40)?.try_into().ok()?) as usize;
        (pe.get(o..o + 4)? == b"PE\0\0").then(|| u16::from_le_bytes([pe[o + 4], pe[o + 5]]))
    }

    pub fn label(&self) -> String {
        self.name.clone().unwrap_or_else(|| self.guid.clone())
    }
}

const MAX_FILES: usize = 20_000;
const MAX_NEST: usize = 8;

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}

/// Every FFS file in every firmware volume of `image` (volumes inside
/// compressed sections included), unpacking at most `cap` bytes.
pub fn files(image: &[u8], cap: usize) -> Vec<FfsFile> {
    let mut w = Walk {
        out: Vec::new(),
        budget: cap,
        seen: std::collections::HashSet::new(),
    };
    w.volumes(image, 0);
    w.out
}

struct Walk {
    out: Vec<FfsFile>,
    budget: usize,
    seen: std::collections::HashSet<String>,
}

impl Walk {
    fn volumes(&mut self, b: &[u8], nest: usize) {
        if nest > MAX_NEST {
            return;
        }
        for (h, _) in efi::find_volumes(b) {
            let Some(len) = u64_at(b, h + 32).map(|l| l as usize) else {
                continue;
            };
            let Some(fv) = b.get(h..h + len) else {
                continue;
            };
            self.volume(fv, nest);
        }
    }

    fn volume(&mut self, fv: &[u8], nest: usize) {
        let polarity = u32_at(fv, 44).is_some_and(|a| a & 0x800 != 0);
        let hdr_len = u16_at(fv, 48).unwrap_or(0) as usize;
        let ext = u16_at(fv, 52).unwrap_or(0) as usize;
        let mut o = if ext != 0 {
            ext + u32_at(fv, ext + 16).unwrap_or(0) as usize
        } else {
            hdr_len
        };
        o = (o + 7) & !7;
        while o + 24 <= fv.len() && self.out.len() < MAX_FILES {
            let name = &fv[o..o + 16];
            // Free space is a whole header of erased bytes. A name alone of
            // erased bytes is not: GenFv leaves pad files' names unset
            // (ArmVirt volumes pad before every aligned SEC/PEI file).
            let header = &fv[o..o + 24];
            if header.iter().all(|&x| x == 0xff) || header.iter().all(|&x| x == 0) {
                break;
            }
            let ty = fv[o + 18];
            let attrs = fv[o + 19];
            let size3 = u32::from_le_bytes([fv[o + 20], fv[o + 21], fv[o + 22], 0]) as usize;
            let state = if polarity { !fv[o + 23] } else { fv[o + 23] };
            let (size, hlen) = if attrs & 0x01 != 0 {
                match u64_at(fv, o + 24) {
                    Some(s) => (s as usize, 32),
                    None => break,
                }
            } else {
                (size3, 24)
            };
            if size < hlen || o + size > fv.len() {
                break;
            }
            let valid = state & 0x04 != 0 && state & 0x30 == 0;
            if valid && ty != 0xf0 {
                let data = &fv[o + hlen..o + size];
                let mut f = FfsFile {
                    guid: efi::guid_string(name),
                    file_type: ty,
                    name: None,
                    pe: None,
                    signature_lists: None,
                };
                if ty == 0x01 && is_signature_lists(data) {
                    f.signature_lists = Some(data.to_vec());
                }
                if ty == 0x0b {
                    // A volume image file: its volumes are walked below.
                    self.sections(data, &mut f, nest + 1);
                } else if ty != 0x01 {
                    self.sections(data, &mut f, nest);
                }
                let key = format!(
                    "{}:{}:{}",
                    f.guid,
                    f.pe.as_ref().map_or(0, |p| p.len()),
                    f.signature_lists.as_ref().map_or(0, |p| p.len())
                );
                if ty != 0x0b && self.seen.insert(key) {
                    self.out.push(f);
                }
            }
            o = (o + size + 7) & !7;
        }
    }

    fn sections(&mut self, b: &[u8], f: &mut FfsFile, nest: usize) {
        if nest > MAX_NEST {
            return;
        }
        let mut o = 0usize;
        while o + 4 <= b.len() {
            let size3 = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], 0]) as usize;
            let ty = b[o + 3];
            let (size, h) = if size3 == 0x00ff_ffff {
                match u32_at(b, o + 4) {
                    Some(s) => (s as usize, 8),
                    None => return,
                }
            } else {
                (size3, 4)
            };
            if size < h || o + size > b.len() {
                return;
            }
            let body = &b[o + h..o + size];
            match ty {
                0x01 => {
                    // EFI_SECTION_COMPRESSION: UncompressedLength, type.
                    if body.len() >= 5 {
                        let inner = &body[5..];
                        match body[4] {
                            0 => self.sections(inner, f, nest + 1),
                            1 => {
                                if let Some((_, d)) = tiano::decompress_any(inner, self.budget) {
                                    self.budget -= d.len();
                                    self.sections(&d, f, nest + 1);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                0x02 => {
                    // GUID-defined: GUID, DataOffset (from the section start),
                    // Attributes.
                    let guid = body.get(..16).unwrap_or(&[]);
                    let data_off = u16_at(body, 16).unwrap_or(0) as usize;
                    let attrs = u16_at(body, 18).unwrap_or(0);
                    if data_off >= h + 20 && data_off <= size {
                        let r = efi::SectionRef {
                            offset: o,
                            kind: match guid {
                                g if g == efi::SECTION_LZMA => "lzma-section",
                                g if g == efi::SECTION_LZMA_F86 => "lzma-x86-section",
                                g if g == efi::SECTION_TIANO => "tiano-section",
                                g if g == efi::SECTION_BROTLI => "brotli-section",
                                _ => "",
                            },
                            payload: o + data_off..o + size,
                        };
                        if !r.kind.is_empty() {
                            if let Some(d) = efi::unpack_section(b, &r, self.budget) {
                                self.budget -= d.len();
                                self.sections(&d, f, nest + 1);
                            }
                        } else if attrs & 0x01 == 0 {
                            // Not processing-required (e.g. an authenticated
                            // section): the data is plain sections.
                            self.sections(&b[o + data_off..o + size], f, nest + 1);
                        }
                    }
                }
                0x10 if f.pe.is_none() => f.pe = Some(body.to_vec()),
                0x19 if f.signature_lists.is_none() && is_signature_lists(body) => {
                    f.signature_lists = Some(body.to_vec())
                }
                0x15 if f.name.is_none() => {
                    let units: Vec<u16> = body
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&u| u != 0)
                        .collect();
                    f.name = Some(String::from_utf16_lossy(&units));
                }
                0x17 => self.volumes(body, nest + 1),
                _ => {}
            }
            o = (o + size + 3) & !3;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(ty: u8, body: &[u8]) -> Vec<u8> {
        let mut s = ((4 + body.len()) as u32).to_le_bytes()[..3].to_vec();
        s.push(ty);
        s.extend(body);
        while !s.len().is_multiple_of(4) {
            s.push(0);
        }
        s
    }

    fn ffs_file(guid: u8, ty: u8, data: &[u8]) -> Vec<u8> {
        let mut f = vec![guid; 16];
        f.extend([0, 0, ty, 0]);
        f.extend(((24 + data.len()) as u32).to_le_bytes()[..3].to_vec());
        f.push(!0x07); // valid, with erase polarity 1
        f.extend(data);
        while !f.len().is_multiple_of(8) {
            f.push(0xff);
        }
        f
    }

    /// A firmware volume (FFS2, erase polarity 1) holding `files`.
    pub(crate) fn volume(files: &[Vec<u8>]) -> Vec<u8> {
        let mut body: Vec<u8> = files.concat();
        body.extend(vec![0xffu8; 64]);
        let hdr_len = 0x48usize;
        let len = hdr_len + body.len();
        let mut h = vec![0u8; 16];
        h.extend(efi::FFS2);
        h.extend((len as u64).to_le_bytes());
        h.extend(b"_FVH");
        h.extend(0x0004_0800u32.to_le_bytes());
        h.extend((hdr_len as u16).to_le_bytes());
        h.extend(0u16.to_le_bytes()); // checksum
        h.extend(0u16.to_le_bytes()); // ext header offset
        h.push(0);
        h.push(2); // revision
        h.extend(((len as u32) / 8).to_le_bytes());
        h.extend(8u32.to_le_bytes());
        h.extend([0u8; 8]);
        assert_eq!(h.len(), hdr_len);
        let sum = h.chunks_exact(2).fold(0u16, |a, c| {
            a.wrapping_add(u16::from_le_bytes([c[0], c[1]]))
        });
        let fix = 0u16.wrapping_sub(sum).to_le_bytes();
        h[50] = fix[0];
        h[51] = fix[1];
        h.extend(body);
        h
    }

    fn ui(name: &str) -> Vec<u8> {
        let mut u: Vec<u8> = name.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        u.extend([0, 0]);
        section(0x15, &u)
    }

    #[test]
    fn drivers_with_names_inside_compressed_sections_and_nested_volumes() {
        let pe = crate::scanners::firmware::pe::build(11, None);
        let mut chain = section(0x10, &pe);
        chain.extend(ui("CryptoDxe"));
        let mut comp = (chain.len() as u32).to_le_bytes().to_vec();
        comp.push(1);
        comp.extend(tiano::literal_stream(&chain, tiano::Variant::Efi));
        let driver = ffs_file(0x11, 0x07, &section(0x01, &comp));
        let peim = ffs_file(
            0x22,
            0x06,
            &[section(0x10, &pe), ui("PlatformPei")].concat(),
        );
        let inner_fv = volume(&[ffs_file(
            0x33,
            0x09,
            &[section(0x10, &pe), ui("Shell")].concat(),
        )]);
        let fv_file = ffs_file(0x44, 0x0b, &section(0x17, &inner_fv));
        let mut image = vec![0xffu8; 256];
        image.extend(volume(&[driver, peim, fv_file]));

        let files = files(&image, 1 << 20);
        let by = |n: &str| files.iter().find(|f| f.name.as_deref() == Some(n));
        let d = by("CryptoDxe").expect("driver");
        assert_eq!(file_type_name(d.file_type), "driver");
        assert!(d.pe.is_some());
        assert_eq!(d.machine(), Some(0x8664));
        assert_eq!(file_type_name(by("PlatformPei").unwrap().file_type), "peim");
        assert_eq!(
            file_type_name(by("Shell").unwrap().file_type),
            "application"
        );
    }

    #[test]
    fn pad_file_with_erased_name_does_not_end_the_volume() {
        // GenFv leaves a pad file's name GUID erased (all 0xff).
        let fv = volume(&[
            ffs_file(0x11, 0x06, &ui("Before")),
            ffs_file(0xff, 0xf0, &[0xff; 40]),
            ffs_file(0x22, 0x07, &ui("After")),
        ]);
        let names: Vec<_> = files(&fv, 1 << 20)
            .into_iter()
            .filter_map(|f| f.name)
            .collect();
        assert_eq!(names, ["Before", "After"]);
    }

    /// One EFI_SIGNATURE_LIST of SHA-256 entries.
    fn sha256_list(n: usize) -> Vec<u8> {
        let mut l = vec![
            0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93,
            0x43, 0x28,
        ];
        l.extend(((28 + n * 48) as u32).to_le_bytes());
        l.extend(0u32.to_le_bytes());
        l.extend(48u32.to_le_bytes());
        l.extend(vec![0x5a; n * 48]);
        l
    }

    #[test]
    fn default_keys_stored_as_files_are_kept() {
        let mut two = sha256_list(1);
        two.extend(sha256_list(2));
        assert!(is_signature_lists(&two));
        let mut padded = two.clone();
        padded.extend([0xff; 16]);
        assert!(is_signature_lists(&padded));
        assert!(!is_signature_lists(&two[..two.len() - 1]));
        assert!(!is_signature_lists(&[0x41; 64]));
        let mut freeform = section(0x19, &two);
        freeform.extend(ui("DbxDefault"));
        let fv = volume(&[
            ffs_file(0x11, 0x01, &two),
            ffs_file(0x22, 0x02, &freeform),
            ffs_file(0x33, 0x01, &[0x41; 64]),
        ]);
        let f = files(&fv, 1 << 20);
        let kept: Vec<bool> = f.iter().map(|x| x.signature_lists.is_some()).collect();
        assert_eq!(kept, [true, true, false]);
        assert_eq!(f[1].name.as_deref(), Some("DbxDefault"));
    }
}
