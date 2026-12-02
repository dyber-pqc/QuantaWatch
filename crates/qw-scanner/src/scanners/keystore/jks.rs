//! Java JKS / JCEKS keystore structure (sun.security.provider.JavaKeyStore,
//! com.sun.crypto.provider.JceKeyStore).
//!
//! Layout: magic u32, version u32, count u32, then entries of
//! `tag u32, alias (u16-length modified UTF-8), timestamp u64` followed by
//! tag 1 (private key): `u32 len, EncryptedPrivateKeyInfo, u32 chain, certs`;
//! tag 2 (trusted cert): `cert`; tag 3 (JCEKS secret key): a Java-serialized
//! SealedObject. Each cert is `[v2: UTF type] u32 len, DER`. Certificates are
//! in clear; key entries are password-protected and are not decrypted.

pub const JKS_MAGIC: u32 = 0xFEED_FEED;
pub const JCEKS_MAGIC: u32 = 0xCECE_CECE;

#[derive(Debug)]
pub enum Entry {
    /// A protected private key: its encryption AlgorithmIdentifier content
    /// (for describing the protection) and its certificate chain (DER, leaf
    /// first).
    PrivateKey {
        alias: String,
        protection_alg: Option<Vec<u8>>,
        chain: Vec<Vec<u8>>,
    },
    TrustedCert {
        alias: String,
        der: Vec<u8>,
    },
    /// JCEKS sealed secret key. Its Java serialization has no length prefix,
    /// so parsing stops here.
    SecretKey {
        alias: String,
    },
}

#[derive(Debug)]
pub struct Keystore {
    pub jceks: bool,
    pub version: u32,
    pub declared_entries: u32,
    pub entries: Vec<Entry>,
    /// Parsing stopped before the declared entry count (sealed secret key or
    /// truncation).
    pub incomplete: bool,
}

struct R<'a>(&'a [u8]);

impl<'a> R<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let b = self.0.get(..n)?;
        self.0 = &self.0[n..];
        Some(b)
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn utf(&mut self) -> Option<String> {
        let n = self.u16()? as usize;
        Some(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
    fn blob(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn cert(&mut self, version: u32) -> Option<Vec<u8>> {
        if version == 2 {
            let _ty = self.utf()?;
        }
        self.blob().map(<[u8]>::to_vec)
    }
}

pub fn magic(data: &[u8]) -> Option<u32> {
    data.get(..4)
        .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        .filter(|m| *m == JKS_MAGIC || *m == JCEKS_MAGIC)
}

pub fn parse(data: &[u8]) -> Option<Keystore> {
    let mut r = R(data);
    let m = r.u32()?;
    if m != JKS_MAGIC && m != JCEKS_MAGIC {
        return None;
    }
    let version = r.u32()?;
    if version != 1 && version != 2 {
        return None;
    }
    let count = r.u32()?;
    let mut ks = Keystore {
        jceks: m == JCEKS_MAGIC,
        version,
        declared_entries: count,
        entries: Vec::new(),
        incomplete: false,
    };
    for _ in 0..count.min(10_000) {
        let Some(tag) = r.u32() else {
            ks.incomplete = true;
            break;
        };
        let Some(alias) = r.utf() else {
            ks.incomplete = true;
            break;
        };
        if r.take(8).is_none() {
            ks.incomplete = true;
            break;
        }
        match tag {
            1 => {
                let Some(key) = r.blob() else {
                    ks.incomplete = true;
                    break;
                };
                let protection_alg = super::der::expect(key, super::der::TAG_SEQUENCE)
                    .and_then(|(s, _)| super::der::expect(s.content, super::der::TAG_SEQUENCE))
                    .map(|(a, _)| a.content.to_vec());
                let Some(n) = r.u32() else {
                    ks.incomplete = true;
                    break;
                };
                let mut chain = Vec::new();
                for _ in 0..n.min(64) {
                    match r.cert(version) {
                        Some(c) => chain.push(c),
                        None => {
                            ks.incomplete = true;
                            break;
                        }
                    }
                }
                ks.entries.push(Entry::PrivateKey {
                    alias,
                    protection_alg,
                    chain,
                });
            }
            2 => match r.cert(version) {
                Some(der) => ks.entries.push(Entry::TrustedCert { alias, der }),
                None => {
                    ks.incomplete = true;
                    break;
                }
            },
            3 => {
                ks.entries.push(Entry::SecretKey { alias });
                ks.incomplete = true;
                break;
            }
            _ => {
                ks.incomplete = true;
                break;
            }
        }
        if ks.incomplete {
            break;
        }
    }
    Some(ks)
}

/// (alias, protected key, certificate chain) for [`build`].
#[cfg(test)]
pub type TestKeyEntry<'a> = (&'a str, &'a [u8], &'a [&'a [u8]]);

/// Assemble a JKS/JCEKS file (test fixtures). The trailing integrity digest is
/// zero-filled — the scanner does not verify it.
#[cfg(test)]
pub fn build(magic: u32, trusted: &[(&str, &[u8])], keys: &[TestKeyEntry<'_>]) -> Vec<u8> {
    fn utf(v: &mut Vec<u8>, s: &str) {
        v.extend((s.len() as u16).to_be_bytes());
        v.extend(s.as_bytes());
    }
    let mut v = Vec::new();
    v.extend(magic.to_be_bytes());
    v.extend(2u32.to_be_bytes());
    v.extend(((trusted.len() + keys.len()) as u32).to_be_bytes());
    for (alias, key, chain) in keys {
        v.extend(1u32.to_be_bytes());
        utf(&mut v, alias);
        v.extend(0u64.to_be_bytes());
        v.extend((key.len() as u32).to_be_bytes());
        v.extend(*key);
        v.extend((chain.len() as u32).to_be_bytes());
        for c in *chain {
            utf(&mut v, "X.509");
            v.extend((c.len() as u32).to_be_bytes());
            v.extend(*c);
        }
    }
    for (alias, der) in trusted {
        v.extend(2u32.to_be_bytes());
        utf(&mut v, alias);
        v.extend(0u64.to_be_bytes());
        utf(&mut v, "X.509");
        v.extend((der.len() as u32).to_be_bytes());
        v.extend(*der);
    }
    v.extend([0u8; 20]);
    v
}
