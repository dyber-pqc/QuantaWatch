//! Default Secure Boot keys kept in a vendor's own variable store rather
//! than in UEFI variables or firmware files. Phoenix SecureCore
//! Technology images (Lenovo ThinkPads among them) keep them as records
//! of a 12-byte header (tag 0xEF, checksum, size, index, attributes) and a
//! value of EFI_SIGNATURE_LISTs. Which variable a record is follows from
//! what it holds.

use qw_scanner::scanners::firmware::ffs::is_signature_lists;
use serde::Serialize;

const X509: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];
const SHA256: [u8; 16] = [
    0x26, 0x16, 0xc4, 0xc1, 0x4c, 0x50, 0x92, 0x40, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43, 0x28,
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRecord {
    pub offset: usize,
    #[serde(skip)]
    pub data: Vec<u8>,
    pub subjects: Vec<String>,
    pub hashes: usize,
    pub role: Option<&'static str>,
}

fn u16_at(b: &[u8], o: usize) -> usize {
    b.get(o..o + 2)
        .map_or(0, |x| u16::from_le_bytes([x[0], x[1]]) as usize)
}
fn u32_at(b: &[u8], o: usize) -> usize {
    b.get(o..o + 4)
        .map_or(0, |x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]) as usize)
}

/// Certificate subjects (CN, else the whole name) and the number of hash
/// entries in signature lists `b`.
pub fn contents(b: &[u8]) -> (Vec<String>, usize) {
    let mut subjects = Vec::new();
    let mut hashes = 0;
    let mut o = 0;
    while o + 28 <= b.len() {
        let list = u32_at(b, o + 16);
        let header = u32_at(b, o + 20);
        let size = u32_at(b, o + 24);
        if list < 28 + header || size == 0 || o + list > b.len() {
            break;
        }
        let mut e = o + 28 + header;
        while e + size <= o + list {
            if b[o..o + 16] == X509 {
                if let Ok((_, c)) = x509_parser::parse_x509_certificate(&b[e + 16..e + size]) {
                    let cn = c
                        .subject()
                        .iter_common_name()
                        .next()
                        .and_then(|a| a.as_str().ok().map(String::from))
                        .unwrap_or_else(|| c.subject().to_string());
                    subjects.push(cn);
                }
            } else {
                hashes += 1;
            }
            e += size;
        }
        o += list;
    }
    (subjects, hashes)
}

/// The Secure Boot variable signature lists are the default value of,
/// judged by what they hold.
pub fn role_by_content(
    subjects: &[String],
    hashes: usize,
    has_hash_list: bool,
) -> Option<&'static str> {
    let any = |s: &str| subjects.iter().any(|x| x.to_ascii_lowercase().contains(s));
    if hashes > 0 || has_hash_list {
        Some("dbx")
    } else if any("kek") {
        Some("KEK")
    } else if any("windows production pca") || any("uefi ca") || any("third party") {
        Some("db")
    } else if subjects.len() == 1 {
        Some("PK")
    } else {
        None
    }
}

/// Phoenix SCT variable-store records whose value is signature lists.
pub fn phoenix_records(image: &[u8]) -> Vec<KeyRecord> {
    let mut out = Vec::new();
    let mut o = 12;
    while o + 28 <= image.len() {
        let at = &image[o..o + 16];
        if (at == X509 || at == SHA256) && image[o - 12] == 0xef {
            let h = o - 12;
            let size = u16_at(image, h + 2);
            let attrs = u32_at(image, h + 8);
            let end = h + size;
            if size > 12 + 28 && end <= image.len() && attrs & 0x07 == 0x07 {
                let data = &image[o..end];
                if is_signature_lists(data) {
                    let (subjects, hashes) = contents(data);
                    let has_hash_list = data.windows(16).any(|w| w == SHA256);
                    out.push(KeyRecord {
                        offset: h,
                        data: data.to_vec(),
                        role: role_by_content(&subjects, hashes, has_hash_list),
                        subjects,
                        hashes,
                    });
                    o = end;
                    continue;
                }
            }
        }
        o += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_from_contents() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            role_by_content(&s(&["Lenovo Ltd. PK CA 2012"]), 0, false),
            Some("PK")
        );
        assert_eq!(
            role_by_content(
                &s(&[
                    "Lenovo Ltd. KEK CA 2012",
                    "Microsoft Corporation KEK CA 2011"
                ]),
                0,
                false
            ),
            Some("KEK")
        );
        assert_eq!(
            role_by_content(
                &s(&[
                    "ThinkPad Product CA 2012",
                    "Microsoft Windows Production PCA 2011"
                ]),
                0,
                false
            ),
            Some("db")
        );
        assert_eq!(
            role_by_content(&s(&["Cisco Virtual UEFI SubCA"]), 431, true),
            Some("dbx")
        );
        assert_eq!(role_by_content(&s(&["a", "b"]), 0, false), None);
    }

    #[test]
    fn finds_records_in_a_phoenix_store() {
        // Header: tag, checksum, size, 0, index, attributes; then one
        // SHA-256 list of two hashes.
        let mut list = SHA256.to_vec();
        list.extend(((28 + 2 * 48) as u32).to_le_bytes());
        list.extend(0u32.to_le_bytes());
        list.extend(48u32.to_le_bytes());
        list.extend([0x11; 96]);
        let mut rec = vec![0xef, 0x00];
        rec.extend(((12 + list.len()) as u16).to_le_bytes());
        rec.extend([0, 0, 3, 0]);
        rec.extend(0x27u32.to_le_bytes());
        rec.extend(&list);
        let mut image = vec![0xffu8; 100];
        image.extend(&rec);
        image.extend([0xff; 50]);
        let r = phoenix_records(&image);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].offset, r[0].hashes, r[0].role), (100, 2, Some("dbx")));
        assert_eq!(r[0].data, list);
    }
}
