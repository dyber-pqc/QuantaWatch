//! Java JKS / JCEKS keystore structure (sun.security.provider.JavaKeyStore,
//! com.sun.crypto.provider.JceKeyStore).
//!
//! Layout: magic u32, version u32, count u32, then entries of
//! `tag u32, alias (u16-length modified UTF-8), timestamp u64` followed by
//! tag 1 (private key): `u32 len, EncryptedPrivateKeyInfo, u32 chain, certs`;
//! tag 2 (trusted cert): `cert`; tag 3 (JCEKS secret key): a Java-serialized
//! SealedObject. Each cert is `[v2: UTF type] u32 len, DER`. The file ends in
//! a 20-byte integrity digest, SHA-1(UTF-16BE(store password) || "Mighty
//! Aphrodite" || every preceding byte).
//!
//! Certificates are in clear. Private-key entries are `EncryptedPrivateKeyInfo`
//! structures under one of two password-based protectors, both of which
//! [`recover_key`] reverses when a candidate password is configured:
//!
//! * JKS, `sun.security.provider.KeyProtector` (OID 1.3.6.1.4.1.42.2.17.1.1):
//!   `encryptedData = salt(20) || ciphertext || check(20)`; the keystream is
//!   `d_1 || d_2 || ...` with `d_i = SHA-1(UTF-16BE(pw) || d_{i-1})`, `d_0 =
//!   salt`; plaintext = ciphertext XOR keystream, and `check` must equal
//!   `SHA-1(UTF-16BE(pw) || plaintext)`.
//! * JCEKS, `PBEWithMD5AndTripleDES` (OID 1.3.6.1.4.1.42.2.19.1,
//!   `com.sun.crypto.provider.PBECipherCore`): params `{salt(8), iterations}`;
//!   password bytes are each UTF-16 unit `& 0x7f`; if both salt halves are
//!   equal the first half is reversed; each half `h` is iterated
//!   `h = MD5(h || pw)` and the two digests give the DES-EDE3 key (24 bytes)
//!   and CBC IV (8 bytes); PKCS#5 padding.
//!
//! Either way the plaintext is a PKCS#8 `PrivateKeyInfo`. Recovered plaintext is
//! held in a zeroizing buffer and never leaves the keystore module.

use md5::Md5;
use sha1::{Digest, Sha1};
use zeroize::{Zeroize, Zeroizing};

pub const JKS_MAGIC: u32 = 0xFEED_FEED;
pub const JCEKS_MAGIC: u32 = 0xCECE_CECE;
/// Sun JKS proprietary key protector.
pub const OID_JKS_KEY_PROTECTOR: &str = "1.3.6.1.4.1.42.2.17.1.1";
/// JCEKS PBEWithMD5AndTripleDES.
pub const OID_PBE_MD5_TDES: &str = "1.3.6.1.4.1.42.2.19.1";
/// Upper bound on PBEWithMD5AndTripleDES iterations (the JDK's own cap for
/// `jdk.jceks.iterationCount`), so a hostile file cannot stall the scan.
const MAX_JCEKS_ITERATIONS: u64 = 5_000_000;
const JKS_SALT_LEN: usize = 20;
const JKS_DIGEST_LEN: usize = 20;

#[derive(Debug)]
pub enum Entry {
    /// A protected private key: its encryption AlgorithmIdentifier content
    /// (for describing the protection) and its certificate chain (DER, leaf
    /// first).
    PrivateKey {
        alias: String,
        protection_alg: Option<Vec<u8>>,
        /// The whole `EncryptedPrivateKeyInfo` DER, for [`recover_key`].
        encrypted: Vec<u8>,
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
    /// Offset of the trailing integrity digest (end of the last entry), when
    /// every entry parsed and 20 bytes follow.
    pub digest_offset: Option<usize>,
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
        digest_offset: None,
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
                    encrypted: key.to_vec(),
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
    if !ks.incomplete && r.0.len() >= JKS_DIGEST_LEN {
        ks.digest_offset = Some(data.len() - r.0.len());
    }
    Some(ks)
}

/// Java `char[]` password as UTF-16BE bytes (JKS key protector, store digest).
fn utf16be(password: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(password.encode_utf16().flat_map(u16::to_be_bytes).collect())
}

/// Does `password` verify the store's trailing integrity digest? `None` when
/// the file has no complete digest to check.
pub fn verify_integrity(data: &[u8], ks: &Keystore, password: &str) -> Option<bool> {
    let off = ks.digest_offset?;
    let expected = data.get(off..off + JKS_DIGEST_LEN)?;
    let mut h = Sha1::new();
    h.update(utf16be(password).as_slice());
    h.update(b"Mighty Aphrodite");
    h.update(&data[..off]);
    Some(h.finalize().as_slice() == expected)
}

/// Why a key entry could not be recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoverError {
    /// The password is wrong (integrity check / padding failed).
    WrongPassword,
    /// A protection algorithm other than the two Sun key protectors.
    Unsupported,
    /// The structure is malformed or out of bounds.
    Malformed,
}

/// Decrypt a JKS/JCEKS private-key entry (`EncryptedPrivateKeyInfo` DER) to
/// its PKCS#8 `PrivateKeyInfo`. Dispatches on the protection OID, so either
/// store type may hold either kind of protected key.
pub fn recover_key(epki: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, RecoverError> {
    use super::der::{alg_id, expect, TAG_OCTET_STRING, TAG_SEQUENCE};
    let (seq, _) = expect(epki, TAG_SEQUENCE).ok_or(RecoverError::Malformed)?;
    let (alg, rest) = expect(seq.content, TAG_SEQUENCE).ok_or(RecoverError::Malformed)?;
    let (data, _) = expect(rest, TAG_OCTET_STRING).ok_or(RecoverError::Malformed)?;
    let (oid, params) = alg_id(alg.content).ok_or(RecoverError::Malformed)?;
    match oid.as_str() {
        OID_JKS_KEY_PROTECTOR => jks_recover(data.content, password),
        OID_PBE_MD5_TDES => {
            let p = params
                .filter(|p| p.tag == TAG_SEQUENCE)
                .ok_or(RecoverError::Malformed)?;
            let (salt, rest) =
                expect(p.content, TAG_OCTET_STRING).ok_or(RecoverError::Malformed)?;
            let (iters, _) =
                expect(rest, super::der::TAG_INTEGER).ok_or(RecoverError::Malformed)?;
            if iters.content.len() > 8 {
                return Err(RecoverError::Malformed);
            }
            let iterations = iters
                .content
                .iter()
                .fold(0u64, |a, b| (a << 8) | u64::from(*b));
            jceks_recover(data.content, salt.content, iterations, password)
        }
        _ => Err(RecoverError::Unsupported),
    }
}

/// `sun.security.provider.KeyProtector.recover`.
fn jks_recover(data: &[u8], password: &str) -> Result<Zeroizing<Vec<u8>>, RecoverError> {
    if data.len() <= JKS_SALT_LEN + JKS_DIGEST_LEN {
        return Err(RecoverError::Malformed);
    }
    let (salt, rest) = data.split_at(JKS_SALT_LEN);
    let (cipher, check) = rest.split_at(rest.len() - JKS_DIGEST_LEN);
    let pw = utf16be(password);
    let mut plain = Zeroizing::new(Vec::with_capacity(cipher.len()));
    let mut block: [u8; 20] = [0; 20];
    block.copy_from_slice(salt);
    for chunk in cipher.chunks(20) {
        let mut h = Sha1::new();
        h.update(pw.as_slice());
        h.update(block);
        block.copy_from_slice(&h.finalize());
        plain.extend(chunk.iter().zip(block.iter()).map(|(c, k)| c ^ k));
    }
    block.zeroize();
    let mut h = Sha1::new();
    h.update(pw.as_slice());
    h.update(plain.as_slice());
    if h.finalize().as_slice() != check {
        return Err(RecoverError::WrongPassword);
    }
    Ok(plain)
}

/// `com.sun.crypto.provider.PBECipherCore` key/IV derivation for
/// PBEWithMD5AndTripleDES: (DES-EDE3 key, IV).
fn jceks_derive(salt: &[u8], iterations: u64, password: &str) -> Zeroizing<[u8; 32]> {
    let pw: Zeroizing<Vec<u8>> =
        Zeroizing::new(password.encode_utf16().map(|c| (c & 0x7f) as u8).collect());
    let mut s = [0u8; 8];
    s.copy_from_slice(salt);
    if s[..4] == s[4..] {
        s[..4].reverse();
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..2 {
        // The first round hashes the 4-byte salt half, later ones the 16-byte
        // digest; both are followed by the password.
        let mut m = Md5::new();
        m.update(&s[i * 4..i * 4 + 4]);
        m.update(pw.as_slice());
        let mut h = m.finalize();
        for _ in 1..iterations {
            let mut m = Md5::new();
            m.update(h);
            m.update(pw.as_slice());
            h = m.finalize();
        }
        out[i * 16..i * 16 + 16].copy_from_slice(&h);
        h.as_mut_slice().zeroize();
    }
    out
}

/// `com.sun.crypto.provider.KeyProtector.recover` (PBEWithMD5AndTripleDES).
fn jceks_recover(
    data: &[u8],
    salt: &[u8],
    iterations: u64,
    password: &str,
) -> Result<Zeroizing<Vec<u8>>, RecoverError> {
    use cbc::cipher::{block_padding::Pkcs7, BlockDecryptMut, KeyIvInit};
    if salt.len() != 8
        || iterations == 0
        || iterations > MAX_JCEKS_ITERATIONS
        || data.is_empty()
        || !data.len().is_multiple_of(8)
    {
        return Err(RecoverError::Malformed);
    }
    let derived = jceks_derive(salt, iterations, password);
    let dec = cbc::Decryptor::<des::TdesEde3>::new_from_slices(&derived[..24], &derived[24..])
        .map_err(|_| RecoverError::Malformed)?;
    let mut buf = Zeroizing::new(data.to_vec());
    let n = dec
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| RecoverError::WrongPassword)?
        .len();
    buf.truncate(n);
    Ok(buf)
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

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Vector computed independently with Python's hashlib:
    /// salt = 0x11 * 20, password "pw", plaintext below.
    const JKS_VECTOR: &str = "1111111111111111111111111111111111111111\
        66fedc53173d161bee388902c56ba89ad8ed2ee78830ab9efae410577baa14d2331c\
        1d580c267b5808e5c1add72bae716c56c270acdb";

    #[test]
    fn jks_key_protector_vector() {
        let data = hex(JKS_VECTOR);
        let plain = jks_recover(&data, "pw").unwrap();
        assert_eq!(plain.as_slice(), b"QuantaWatch JKS vector, 34 bytes!!");
        assert_eq!(
            jks_recover(&data, "pW").unwrap_err(),
            RecoverError::WrongPassword
        );
        // A flipped ciphertext bit fails the SHA-1 check digest.
        let mut bad = data.clone();
        bad[25] ^= 1;
        assert_eq!(
            jks_recover(&bad, "pw").unwrap_err(),
            RecoverError::WrongPassword
        );
        assert_eq!(
            jks_recover(&data[..40], "pw").unwrap_err(),
            RecoverError::Malformed
        );
    }

    #[test]
    fn jceks_key_derivation_vector() {
        // Equal salt halves: the first half is reversed before hashing.
        // Python: 3 rounds of h = md5(h + b"pw") per half.
        let d = jceks_derive(&hex("0102030401020304"), 3, "pw");
        assert_eq!(
            d.as_slice(),
            hex("8bed4b0f046be4a877e45b8937a9005c636e374cbfe58eec102a5af1c2e043cb").as_slice()
        );
    }

    #[test]
    fn jceks_rejects_hostile_parameters() {
        let ct = [0u8; 16];
        let salt = [1u8; 8];
        assert_eq!(
            jceks_recover(&ct, &salt, MAX_JCEKS_ITERATIONS + 1, "x").unwrap_err(),
            RecoverError::Malformed
        );
        assert_eq!(
            jceks_recover(&ct[..15], &salt, 1, "x").unwrap_err(),
            RecoverError::Malformed
        );
        assert_eq!(
            jceks_recover(&ct, &salt[..7], 1, "x").unwrap_err(),
            RecoverError::Malformed
        );
        assert_eq!(
            recover_key(b"\x30\x00", "x").unwrap_err(),
            RecoverError::Malformed
        );
    }
}
