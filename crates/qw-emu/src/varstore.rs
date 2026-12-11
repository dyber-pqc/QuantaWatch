//! EDK II variable store editing: enroll Secure Boot keys into the empty
//! NV-variable template that ships with the emulator's firmware (OVMF /
//! AAVMF `*-vars.fd`), the way distribution "secboot" variable files are
//! made. The store is a firmware volume whose body is a VARIABLE_STORE_HEADER
//! followed by variables; new ones are appended in the free space.

use anyhow::{anyhow, bail, Result};
use qw_scanner::scanners::firmware::efi::{self, Guid};

/// EFI_VARIABLE_NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS.
pub const NV_BS_RT: u32 = 0x07;
/// ... | TIME_BASED_AUTHENTICATED_WRITE_ACCESS: PK, KEK, db, dbx.
pub const NV_BS_RT_AT: u32 = 0x27;
pub const NV_BS: u32 = 0x03;

/// EFI_SECURE_BOOT_ENABLE_DISABLE (EDK II): `SecureBootEnable`.
pub const SECURE_BOOT_ENABLE: Guid = efi::guid(
    0xf0a30bc7,
    0xaf08,
    0x4556,
    [0x99, 0xc4, 0x00, 0x10, 0x09, 0xc9, 0x3a, 0x44],
);
/// EFI_CUSTOM_MODE_ENABLE (EDK II): `CustomMode`.
pub const CUSTOM_MODE: Guid = efi::guid(
    0xc076ec0c,
    0x7028,
    0x4399,
    [0xa0, 0x72, 0x71, 0xee, 0x5c, 0x44, 0x8b, 0x9f],
);

pub struct Var<'a> {
    pub name: &'a str,
    pub guid: Guid,
    pub attributes: u32,
    pub data: &'a [u8],
}

/// Append `vars` to the variable store in `template`; returns the new file.
pub fn enroll(template: &[u8], vars: &[Var<'_>]) -> Result<Vec<u8>> {
    let mut out = template.to_vec();
    let hdr_len = u16::from_le_bytes([
        *out.get(48).ok_or_else(|| anyhow!("not a variable store"))?,
        out[49],
    ]) as usize;
    if out.get(40..44) != Some(b"_FVH") || out.get(16..32) != Some(&efi::NVRAM_FV[..]) {
        bail!("variable template is not an NV-variable firmware volume");
    }
    let store = hdr_len;
    let sig = out
        .get(store..store + 16)
        .ok_or_else(|| anyhow!("truncated store"))?;
    let auth = if sig == efi::AUTH_VARIABLE_STORE {
        true
    } else if sig == efi::VARIABLE_STORE {
        false
    } else {
        bail!("unknown variable store format");
    };
    let size = u32::from_le_bytes(out[store + 16..store + 20].try_into()?) as usize;
    if out[store + 20] != 0x5a || out[store + 21] != 0xfe {
        bail!("variable store is not formatted");
    }
    let end = store + size;
    let hsize = if auth { 60 } else { 32 };
    // Walk past the variables already there.
    let mut o = (store + 28 + 3) & !3;
    while o + hsize <= end && out[o] == 0xaa && out[o + 1] == 0x55 {
        let (ns, ds) = if auth { (36, 40) } else { (8, 12) };
        let name = u32::from_le_bytes(out[o + ns..o + ns + 4].try_into()?) as usize;
        let data = u32::from_le_bytes(out[o + ds..o + ds + 4].try_into()?) as usize;
        o = (o + hsize + name + data + 3) & !3;
    }
    for v in vars {
        let name: Vec<u8> = v
            .name
            .encode_utf16()
            .chain([0])
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let mut h = Vec::with_capacity(hsize);
        h.extend(0x55aau16.to_le_bytes());
        h.push(0x3f); // VAR_ADDED
        h.push(0);
        h.extend(v.attributes.to_le_bytes());
        if auth {
            h.extend(0u64.to_le_bytes()); // MonotonicCount
                                          // EFI_TIME 2026-01-01 00:00:00 for time-based variables.
            if v.attributes & 0x20 != 0 {
                h.extend(2026u16.to_le_bytes());
                h.extend([1, 1, 0, 0, 0, 0]);
                h.extend(0u32.to_le_bytes());
                h.extend(0i16.to_le_bytes());
                h.extend([0, 0]);
            } else {
                h.extend([0u8; 16]);
            }
            h.extend(0u32.to_le_bytes()); // PubKeyIndex
        }
        h.extend((name.len() as u32).to_le_bytes());
        h.extend((v.data.len() as u32).to_le_bytes());
        h.extend(v.guid);
        let total = hsize + name.len() + v.data.len();
        if o + total > end {
            bail!("variable store is full");
        }
        out[o..o + hsize].copy_from_slice(&h);
        out[o + hsize..o + hsize + name.len()].copy_from_slice(&name);
        out[o + hsize + name.len()..o + total].copy_from_slice(v.data);
        o = (o + total + 3) & !3;
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) fn test_template() -> Vec<u8> {
    // FV header (0x48) + authenticated store of 0x8000 bytes, erased.
    let mut t = vec![0xffu8; 0x48 + 0x8000];
    t[..16].fill(0);
    t[16..32].copy_from_slice(&efi::NVRAM_FV);
    t[32..40].copy_from_slice(&((0x48 + 0x8000) as u64).to_le_bytes());
    t[40..44].copy_from_slice(b"_FVH");
    t[44..48].copy_from_slice(&0x0004_feffu32.to_le_bytes());
    t[48..50].copy_from_slice(&0x48u16.to_le_bytes());
    t[50..52].fill(0);
    t[52..56].copy_from_slice(&[0, 0, 0, 2]);
    t[56..72].fill(0);
    let s = 0x48;
    t[s..s + 16].copy_from_slice(&efi::AUTH_VARIABLE_STORE);
    t[s + 16..s + 20].copy_from_slice(&0x8000u32.to_le_bytes());
    t[s + 20] = 0x5a;
    t[s + 21] = 0xfe;
    t[s + 22..s + 28].fill(0);
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_scanner::scanners::firmware::{analyze, Limits};

    #[test]
    fn enrolled_keys_read_back_as_live_secure_boot_variables() {
        let s =
            crate::sign::Signer::generate(crate::sign::Algorithm::EcdsaP256, "twin PK").unwrap();
        let esl = crate::sign::x509_signature_list(&s.cert_der, &[7; 16]);
        let out = enroll(
            &test_template(),
            &[
                Var {
                    name: "PK",
                    guid: efi::GLOBAL_VARIABLE,
                    attributes: NV_BS_RT_AT,
                    data: &esl,
                },
                Var {
                    name: "db",
                    guid: efi::IMAGE_SECURITY_DATABASE,
                    attributes: NV_BS_RT_AT,
                    data: &esl,
                },
                Var {
                    name: "SecureBootEnable",
                    guid: SECURE_BOOT_ENABLE,
                    attributes: NV_BS,
                    data: &[1],
                },
            ],
        )
        .unwrap();
        // QuantaWatch's own firmware analysis reads them as live PK and db.
        let r = analyze(
            "vars.fd",
            &out,
            Limits {
                max_unpacked_bytes: 1 << 20,
                max_depth: 2,
            },
        );
        assert_eq!(r.secure_boot_data.get("PK").map(Vec::len), Some(esl.len()));
        assert_eq!(r.secure_boot_data.get("db").map(Vec::len), Some(esl.len()));
        // Appending again continues after the existing variables.
        let again = enroll(
            &out,
            &[Var {
                name: "dbx",
                guid: efi::IMAGE_SECURITY_DATABASE,
                attributes: NV_BS_RT_AT,
                data: &esl,
            }],
        )
        .unwrap();
        let r = analyze(
            "vars.fd",
            &again,
            Limits {
                max_unpacked_bytes: 1 << 20,
                max_depth: 2,
            },
        );
        assert!(r.secure_boot_data.contains_key("dbx") && r.secure_boot_data.contains_key("PK"));
        // A full store is refused.
        let huge = vec![0u8; 0x9000];
        assert!(enroll(
            &test_template(),
            &[Var {
                name: "db",
                guid: efi::IMAGE_SECURITY_DATABASE,
                attributes: NV_BS_RT_AT,
                data: &huge
            }]
        )
        .is_err());
    }
}
