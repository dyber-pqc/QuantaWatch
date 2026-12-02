//! PKCS#12 / PFX (RFC 7292).
//!
//! Two views:
//! * [`outline`] reads what is visible *without* a password — the protection
//!   schemes of each encrypted part, how many shrouded keys there are, and any
//!   certificates or (rarely) private keys stored in clear.
//! * [`open`] tries candidate passwords with `p12-keystore` to enumerate
//!   certificates and key types. Passwords are never logged or returned.

use super::der::{self, describe_pbe, expect, oid_to_string, KeyInfo, Protection};

const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const BAG_KEY: &str = "1.2.840.113549.1.12.10.1.1";
const BAG_SHROUDED_KEY: &str = "1.2.840.113549.1.12.10.1.2";
const BAG_CERT: &str = "1.2.840.113549.1.12.10.1.3";

/// What a PKCS#12 reveals without its password.
#[derive(Debug, Default)]
pub struct Outline {
    pub has_mac: bool,
    /// Protection of encrypted SafeContents (usually the certificates).
    pub content_protection: Vec<Protection>,
    /// Protection of each pkcs8ShroudedKeyBag.
    pub key_protection: Vec<Protection>,
    /// keyBag entries: private keys stored without any encryption.
    pub plaintext_keys: Vec<KeyInfo>,
    /// X.509 certificates in unencrypted SafeContents.
    pub clear_certs: Vec<Vec<u8>>,
}

/// True when `data` is structurally a PFX (version 3 + ContentInfo).
pub fn is_pfx(data: &[u8]) -> bool {
    pfx_parts(data).is_some()
}

fn pfx_parts(data: &[u8]) -> Option<(der::Tlv<'_>, bool)> {
    let (pfx, _) = expect(data, der::TAG_SEQUENCE)?;
    let (ver, rest) = expect(pfx.content, der::TAG_INTEGER)?;
    if ver.content != [3] {
        return None;
    }
    let (auth_safe, rest) = expect(rest, der::TAG_SEQUENCE)?;
    let (ct, _) = expect(auth_safe.content, der::TAG_OID)?;
    let ct = oid_to_string(ct.content)?;
    if ct != OID_DATA && ct != "1.2.840.113549.1.7.2" {
        return None;
    }
    Some((auth_safe, !rest.is_empty()))
}

/// ContentInfo → (contentType, [0] explicit content).
fn content_info(ci: &[u8]) -> Option<(String, &[u8])> {
    let (oid, rest) = expect(ci, der::TAG_OID)?;
    let (explicit, _) = expect(rest, 0xa0)?;
    Some((oid_to_string(oid.content)?, explicit.content))
}

pub fn outline(data: &[u8]) -> Option<Outline> {
    let (auth_safe, has_mac) = pfx_parts(data)?;
    let mut out = Outline {
        has_mac,
        ..Default::default()
    };
    let (ct, content) = content_info(auth_safe.content)?;
    if ct != OID_DATA {
        return Some(out);
    }
    let (octets, _) = expect(content, der::TAG_OCTET_STRING)?;
    let (safes, _) = expect(octets.content, der::TAG_SEQUENCE)?;
    for ci in der::children(safes.content) {
        let Some((ct, content)) = content_info(ci.content) else {
            continue;
        };
        match ct.as_str() {
            OID_DATA => {
                if let Some((o, _)) = expect(content, der::TAG_OCTET_STRING) {
                    walk_safe_contents(o.content, &mut out);
                }
            }
            OID_ENCRYPTED_DATA => {
                // EncryptedData ::= SEQ { version, EncryptedContentInfo SEQ {
                //   contentType, contentEncryptionAlgorithm, [0] content } }
                let prot = expect(content, der::TAG_SEQUENCE)
                    .and_then(|(ed, _)| expect(ed.content, der::TAG_INTEGER))
                    .and_then(|(_, r)| expect(r, der::TAG_SEQUENCE))
                    .and_then(|(eci, _)| expect(eci.content, der::TAG_OID))
                    .and_then(|(_, r)| expect(r, der::TAG_SEQUENCE))
                    .and_then(|(alg, _)| describe_pbe(alg.content));
                if let Some(p) = prot {
                    out.content_protection.push(p);
                }
            }
            _ => {}
        }
    }
    Some(out)
}

fn walk_safe_contents(sc: &[u8], out: &mut Outline) {
    let Some((seq, _)) = expect(sc, der::TAG_SEQUENCE) else {
        return;
    };
    for bag in der::children(seq.content) {
        let Some((oid, rest)) = expect(bag.content, der::TAG_OID) else {
            continue;
        };
        let Some((val, _)) = expect(rest, 0xa0) else {
            continue;
        };
        match oid_to_string(oid.content).as_deref() {
            Some(BAG_SHROUDED_KEY) => {
                if let Some(p) = der::parse_encrypted_pkcs8(val.content) {
                    out.key_protection.push(p);
                }
            }
            Some(BAG_KEY) => {
                if let Some(k) = der::parse_pkcs8(val.content) {
                    out.plaintext_keys.push(k);
                }
            }
            Some(BAG_CERT) => {
                // CertBag ::= SEQ { certId, [0] { OCTET STRING x509 } }
                let cert = expect(val.content, der::TAG_SEQUENCE)
                    .and_then(|(cb, _)| expect(cb.content, der::TAG_OID))
                    .and_then(|(_, r)| expect(r, 0xa0))
                    .and_then(|(e, _)| expect(e.content, der::TAG_OCTET_STRING));
                if let Some((c, _)) = cert {
                    out.clear_certs.push(c.content.to_vec());
                }
            }
            _ => {}
        }
    }
}

/// How a container was opened. Never carries the password itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenedWith {
    EmptyPassword,
    /// Opened with the value of this environment variable (name only).
    ConfiguredPassword(String),
}

/// Contents of an opened PKCS#12, reduced to metadata.
pub struct Opened {
    pub with: OpenedWith,
    /// (alias, key info, chain DER leaf-first)
    pub keys: Vec<(String, Option<KeyInfo>, Vec<Vec<u8>>)>,
    /// (alias, cert DER)
    pub certs: Vec<(String, Vec<u8>)>,
    /// (alias, secret type, bits)
    pub secrets: Vec<(String, String, u32)>,
}

fn try_open(data: &[u8], password: &str) -> Option<p12_keystore::KeyStore> {
    // Untrusted input: a parser panic must not take down the scan.
    std::panic::catch_unwind(|| p12_keystore::KeyStore::from_pkcs12(data, password).ok())
        .ok()
        .flatten()
}

/// Try the empty password, then each `(env var name, value)` candidate.
pub fn open(data: &[u8], candidates: &[(String, String)]) -> Option<Opened> {
    let mut attempts: Vec<(OpenedWith, &str)> = vec![(OpenedWith::EmptyPassword, "")];
    for (name, value) in candidates {
        attempts.push((OpenedWith::ConfiguredPassword(name.clone()), value.as_str()));
    }
    for (with, pw) in attempts {
        let Some(ks) = try_open(data, pw) else {
            continue;
        };
        let mut opened = Opened {
            with,
            keys: Vec::new(),
            certs: Vec::new(),
            secrets: Vec::new(),
        };
        for (alias, entry) in ks.entries() {
            match entry {
                p12_keystore::KeyStoreEntry::PrivateKeyChain(chain) => {
                    let info = der::parse_pkcs8(chain.key());
                    let certs = chain.chain().iter().map(|c| c.as_der().to_vec()).collect();
                    opened.keys.push((alias.clone(), info, certs));
                }
                p12_keystore::KeyStoreEntry::Certificate(c) => {
                    opened.certs.push((alias.clone(), c.as_der().to_vec()));
                }
                p12_keystore::KeyStoreEntry::Secret(s) => {
                    opened.secrets.push((
                        alias.clone(),
                        format!("{:?}", s.get_key_type()),
                        (s.get_key_len() * 8) as u32,
                    ));
                }
            }
        }
        return Some(opened);
    }
    None
}
