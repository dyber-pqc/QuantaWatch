//! Minimal DER reader and key-structure classification.
//!
//! Only what is needed to *identify* keys: the algorithm, the key size and a
//! public-key fingerprint. Private scalars are skipped over, never copied out,
//! and never hashed — a fingerprint is only produced from public material
//! (an SPKI, or a public key that the private-key encoding carries in clear).

use sha2::{Digest, Sha256};

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;

/// One DER TLV: tag byte, content, and the full encoding (header + content).
#[derive(Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub raw: &'a [u8],
}

/// Read one TLV from the front of `input`, returning it and the remainder.
/// Low-tag-number form only (every structure we read uses it); definite
/// lengths up to 4 length bytes.
pub fn read_tlv(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let tag = *input.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let first = *input.get(1)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2usize)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *input.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((
        Tlv {
            tag,
            content: &input[hdr..end],
            raw: &input[..end],
        },
        &input[end..],
    ))
}

/// Read a TLV that must carry `tag`.
pub fn expect(input: &[u8], tag: u8) -> Option<(Tlv<'_>, &[u8])> {
    let (t, rest) = read_tlv(input)?;
    (t.tag == tag).then_some((t, rest))
}

/// All TLVs inside a constructed value.
pub fn children(content: &[u8]) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    let mut rest = content;
    while !rest.is_empty() {
        match read_tlv(rest) {
            Some((t, r)) => {
                out.push(t);
                rest = r;
            }
            None => break,
        }
    }
    out
}

/// Decode OID content bytes to dotted form.
pub fn oid_to_string(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut val: u64 = 0;
    for (i, b) in bytes.iter().enumerate() {
        val = val.checked_mul(128)? | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let (a, b) = match val {
                    0..=39 => (0, val),
                    40..=79 => (1, val - 40),
                    _ => (2, val - 80),
                };
                arcs.push(a);
                arcs.push(b);
            } else {
                arcs.push(val);
            }
            val = 0;
        } else if i == bytes.len() - 1 {
            return None;
        }
    }
    Some(
        arcs.iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// Bit length of a big-endian unsigned integer (DER INTEGER content).
pub fn bit_len(int_content: &[u8]) -> u32 {
    let mut i = 0;
    while i < int_content.len() && int_content[i] == 0 {
        i += 1;
    }
    if i == int_content.len() {
        return 0;
    }
    let lead = int_content[i];
    ((int_content.len() - i - 1) * 8) as u32 + (8 - lead.leading_zeros())
}

/// Encode a DER length.
fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        let mut v = vec![0x80 | bytes.len() as u8];
        v.extend(bytes);
        v
    }
}

/// Wrap `content` in a TLV.
pub fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend(der_len(content.len()));
    v.extend_from_slice(content);
    v
}

/// Lowercase hex SHA-256.
pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// --- Algorithm identification -------------------------------------------

pub const OID_RSA: &str = "1.2.840.113549.1.1.1";
pub const OID_EC: &str = "1.2.840.10045.2.1";
pub const OID_DSA: &str = "1.2.840.10040.4.1";
pub const OID_X25519: &str = "1.3.101.110";
pub const OID_X448: &str = "1.3.101.111";
pub const OID_ED25519: &str = "1.3.101.112";
pub const OID_ED448: &str = "1.3.101.113";

/// The broad key family — drives the PQC classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Rsa,
    Ec,
    Dsa,
    Ed25519,
    Ed448,
    X25519,
    X448,
    MlDsa,
    MlKem,
    SlhDsa,
    Unknown,
}

impl Family {
    /// Key-establishment (KEM / DH) keys rather than signature keys.
    pub fn is_kem(self) -> bool {
        matches!(self, Family::X25519 | Family::X448 | Family::MlKem)
    }
    pub fn is_pqc(self) -> bool {
        matches!(self, Family::MlDsa | Family::MlKem | Family::SlhDsa)
    }
}

/// Identified key: algorithm label, family, size, and (public) fingerprint.
#[derive(Debug, Clone)]
pub struct KeyInfo {
    pub family: Family,
    /// Normalized label: "RSA-2048", "ECDSA-P256", "Ed25519", "ML-DSA-65".
    pub algorithm: String,
    pub bits: Option<u32>,
    pub curve: Option<String>,
    /// SHA-256 (hex) of the SubjectPublicKeyInfo DER, when derivable from
    /// public material only.
    pub fingerprint: Option<String>,
}

/// Map a named-curve OID to (label, field bits).
pub fn curve_name(oid: &str) -> Option<(&'static str, u32)> {
    Some(match oid {
        "1.2.840.10045.3.1.1" => ("P192", 192),
        "1.3.132.0.33" => ("P224", 224),
        "1.2.840.10045.3.1.7" => ("P256", 256),
        "1.3.132.0.34" => ("P384", 384),
        "1.3.132.0.35" => ("P521", 521),
        "1.3.132.0.10" => ("secp256k1", 256),
        "1.3.36.3.3.2.8.1.1.7" => ("brainpoolP256r1", 256),
        "1.3.36.3.3.2.8.1.1.11" => ("brainpoolP384r1", 384),
        "1.3.36.3.3.2.8.1.1.13" => ("brainpoolP512r1", 512),
        _ => return None,
    })
}

/// Classify by algorithm OID alone (no size information).
pub fn family_of(oid: &str) -> (Family, String) {
    match oid {
        OID_RSA | "1.2.840.113549.1.1.10" => (Family::Rsa, "RSA".into()),
        OID_EC => (Family::Ec, "ECDSA".into()),
        OID_DSA => (Family::Dsa, "DSA".into()),
        OID_ED25519 => (Family::Ed25519, "Ed25519".into()),
        OID_ED448 => (Family::Ed448, "Ed448".into()),
        OID_X25519 => (Family::X25519, "X25519".into()),
        OID_X448 => (Family::X448, "X448".into()),
        "2.16.840.1.101.3.4.3.17" => (Family::MlDsa, "ML-DSA-44".into()),
        "2.16.840.1.101.3.4.3.18" => (Family::MlDsa, "ML-DSA-65".into()),
        "2.16.840.1.101.3.4.3.19" => (Family::MlDsa, "ML-DSA-87".into()),
        "2.16.840.1.101.3.4.4.1" => (Family::MlKem, "ML-KEM-512".into()),
        "2.16.840.1.101.3.4.4.2" => (Family::MlKem, "ML-KEM-768".into()),
        "2.16.840.1.101.3.4.4.3" => (Family::MlKem, "ML-KEM-1024".into()),
        o => {
            // SLH-DSA parameter sets: 2.16.840.1.101.3.4.3.20 ..= .31 (FIPS 205).
            if let Some(n) = o.strip_prefix("2.16.840.1.101.3.4.3.") {
                if let Ok(n) = n.parse::<u32>() {
                    if (20..=31).contains(&n) {
                        return (Family::SlhDsa, "SLH-DSA".into());
                    }
                }
            }
            (Family::Unknown, crate::algorithms::resolve(o))
        }
    }
}

/// Nominal size for fixed-size families.
fn fixed_bits(family: Family) -> Option<u32> {
    match family {
        Family::Ed25519 | Family::X25519 => Some(256),
        Family::Ed448 => Some(456),
        Family::X448 => Some(448),
        _ => None,
    }
}

fn label(family: Family, base: &str, bits: Option<u32>, curve: Option<&str>) -> String {
    match family {
        Family::Rsa | Family::Dsa => match bits {
            Some(b) => format!("{base}-{b}"),
            None => base.to_string(),
        },
        Family::Ec => match curve {
            Some(c) => format!("ECDSA-{c}"),
            None => "ECDSA".to_string(),
        },
        _ => base.to_string(),
    }
}

/// Parse an AlgorithmIdentifier: (oid, parameters TLV if any).
pub fn alg_id(seq_content: &[u8]) -> Option<(String, Option<Tlv<'_>>)> {
    let (oid, rest) = expect(seq_content, TAG_OID)?;
    let params = read_tlv(rest).map(|(t, _)| t);
    Some((oid_to_string(oid.content)?, params))
}

fn ec_curve(params: Option<Tlv<'_>>) -> (Option<String>, Option<u32>) {
    match params {
        Some(p) if p.tag == TAG_OID => {
            let oid = oid_to_string(p.content).unwrap_or_default();
            match curve_name(&oid) {
                Some((n, b)) => (Some(n.to_string()), Some(b)),
                None => (Some(crate::algorithms::resolve(&oid)), None),
            }
        }
        _ => (None, None),
    }
}

/// Build the SPKI for an RSA public key from the DER INTEGER encodings of n
/// and e (taken verbatim, so the bytes match what OpenSSL would emit).
fn rsa_spki(n_raw: &[u8], e_raw: &[u8]) -> Vec<u8> {
    let alg = der_wrap(
        TAG_SEQUENCE,
        &[
            der_wrap(
                TAG_OID,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            ),
            vec![TAG_NULL, 0],
        ]
        .concat(),
    );
    let rsapub = der_wrap(TAG_SEQUENCE, &[n_raw, e_raw].concat());
    let mut bits = vec![0u8];
    bits.extend(rsapub);
    der_wrap(
        TAG_SEQUENCE,
        &[alg, der_wrap(TAG_BIT_STRING, &bits)].concat(),
    )
}

/// SubjectPublicKeyInfo DER → KeyInfo (fingerprint = SHA-256 of the SPKI).
pub fn parse_spki(der: &[u8]) -> Option<KeyInfo> {
    let (spki, _) = expect(der, TAG_SEQUENCE)?;
    let (alg, rest) = expect(spki.content, TAG_SEQUENCE)?;
    let (bitstr, _) = expect(rest, TAG_BIT_STRING)?;
    let (oid, params) = alg_id(alg.content)?;
    let (family, base) = family_of(&oid);
    let key_bytes = bitstr.content.get(1..).unwrap_or(&[]);
    let (bits, curve) = match family {
        Family::Rsa => {
            let bits = expect(key_bytes, TAG_SEQUENCE)
                .and_then(|(s, _)| expect(s.content, TAG_INTEGER))
                .map(|(n, _)| bit_len(n.content));
            (bits, None)
        }
        Family::Ec => {
            let (c, b) = ec_curve(params);
            (b, c)
        }
        Family::Dsa => {
            let bits = params
                .filter(|p| p.tag == TAG_SEQUENCE)
                .and_then(|p| expect(p.content, TAG_INTEGER))
                .map(|(p, _)| bit_len(p.content));
            (bits, None)
        }
        f => (fixed_bits(f), None),
    };
    Some(KeyInfo {
        family,
        algorithm: label(family, &base, bits, curve.as_deref()),
        bits,
        curve,
        fingerprint: Some(sha256_hex(spki.raw)),
    })
}

/// PKCS#1 RSAPublicKey (SEQUENCE { n, e }).
pub fn parse_pkcs1_public(der: &[u8]) -> Option<KeyInfo> {
    let (seq, _) = expect(der, TAG_SEQUENCE)?;
    let (n, rest) = expect(seq.content, TAG_INTEGER)?;
    let (e, _) = expect(rest, TAG_INTEGER)?;
    let bits = bit_len(n.content);
    Some(KeyInfo {
        family: Family::Rsa,
        algorithm: format!("RSA-{bits}"),
        bits: Some(bits),
        curve: None,
        fingerprint: Some(sha256_hex(&rsa_spki(n.raw, e.raw))),
    })
}

/// PKCS#1 RSAPrivateKey: SEQUENCE { version, n, e, d, ... }. Only n and e
/// (public) are read.
pub fn parse_pkcs1_private(der: &[u8]) -> Option<KeyInfo> {
    let (seq, _) = expect(der, TAG_SEQUENCE)?;
    let (_ver, rest) = expect(seq.content, TAG_INTEGER)?;
    let (n, rest) = expect(rest, TAG_INTEGER)?;
    let (e, rest) = expect(rest, TAG_INTEGER)?;
    // A real RSAPrivateKey has 6 more INTEGERs; requiring the next one keeps
    // an RSAPublicKey / random SEQUENCE from being mistaken for a private key.
    expect(rest, TAG_INTEGER)?;
    let bits = bit_len(n.content);
    Some(KeyInfo {
        family: Family::Rsa,
        algorithm: format!("RSA-{bits}"),
        bits: Some(bits),
        curve: None,
        fingerprint: Some(sha256_hex(&rsa_spki(n.raw, e.raw))),
    })
}

/// SEC1 ECPrivateKey: SEQUENCE { 1, OCTET priv, [0] curve?, [1] BIT STRING pub? }.
/// `outer_curve` is the curve from an enclosing PKCS#8 AlgorithmIdentifier.
pub fn parse_sec1(der: &[u8], outer_curve: Option<&str>) -> Option<KeyInfo> {
    let (seq, _) = expect(der, TAG_SEQUENCE)?;
    let (ver, rest) = expect(seq.content, TAG_INTEGER)?;
    if ver.content != [1] {
        return None;
    }
    let (_priv, rest) = expect(rest, TAG_OCTET_STRING)?;
    let mut curve_oid = outer_curve.map(str::to_string);
    let mut pubkey: Option<&[u8]> = None;
    for t in children(rest) {
        match t.tag {
            0xa0 => {
                if let Some((o, _)) = expect(t.content, TAG_OID) {
                    curve_oid = oid_to_string(o.content);
                }
            }
            0xa1 => {
                if let Some((b, _)) = expect(t.content, TAG_BIT_STRING) {
                    pubkey = Some(b.content);
                }
            }
            _ => {}
        }
    }
    let (curve, bits) = match curve_oid.as_deref() {
        Some(o) => match curve_name(o) {
            Some((n, b)) => (Some(n.to_string()), Some(b)),
            None => (Some(crate::algorithms::resolve(o)), None),
        },
        None => (None, None),
    };
    let fingerprint = match (pubkey, curve_oid.as_deref()) {
        (Some(pk), Some(c)) => {
            let curve_der = oid_from_dotted(c)?;
            let alg = der_wrap(
                TAG_SEQUENCE,
                &[
                    der_wrap(TAG_OID, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                    der_wrap(TAG_OID, &curve_der),
                ]
                .concat(),
            );
            let spki = der_wrap(TAG_SEQUENCE, &[alg, der_wrap(TAG_BIT_STRING, pk)].concat());
            Some(sha256_hex(&spki))
        }
        _ => None,
    };
    Some(KeyInfo {
        family: Family::Ec,
        algorithm: label(Family::Ec, "ECDSA", bits, curve.as_deref()),
        bits,
        curve,
        fingerprint,
    })
}

/// Traditional OpenSSL DSAPrivateKey: SEQUENCE { 0, p, q, g, y, x }.
pub fn parse_dsa_private(der: &[u8]) -> Option<KeyInfo> {
    let (seq, _) = expect(der, TAG_SEQUENCE)?;
    let (_ver, rest) = expect(seq.content, TAG_INTEGER)?;
    let (p, _) = expect(rest, TAG_INTEGER)?;
    let bits = bit_len(p.content);
    Some(KeyInfo {
        family: Family::Dsa,
        algorithm: format!("DSA-{bits}"),
        bits: Some(bits),
        curve: None,
        fingerprint: None,
    })
}

/// Encode a dotted OID to DER content bytes.
pub fn oid_from_dotted(s: &str) -> Option<Vec<u8>> {
    let arcs: Vec<u64> = s
        .split('.')
        .map(|a| a.parse().ok())
        .collect::<Option<_>>()?;
    if arcs.len() < 2 {
        return None;
    }
    let mut out = Vec::new();
    let mut push = |mut v: u64| {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(0x80 | (v & 0x7f) as u8);
            v >>= 7;
        }
        tmp.reverse();
        out.extend(tmp);
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    Some(out)
}

/// PKCS#8 PrivateKeyInfo / OneAsymmetricKey.
pub fn parse_pkcs8(der: &[u8]) -> Option<KeyInfo> {
    let (seq, _) = expect(der, TAG_SEQUENCE)?;
    let (ver, rest) = expect(seq.content, TAG_INTEGER)?;
    if ver.content != [0] && ver.content != [1] {
        return None;
    }
    let (alg, rest) = expect(rest, TAG_SEQUENCE)?;
    let (pk, rest) = expect(rest, TAG_OCTET_STRING)?;
    let (oid, params) = alg_id(alg.content)?;
    let (family, base) = family_of(&oid);
    match family {
        Family::Rsa => parse_pkcs1_private(pk.content),
        Family::Ec => {
            let curve = params
                .filter(|p| p.tag == TAG_OID)
                .and_then(|p| oid_to_string(p.content));
            parse_sec1(pk.content, curve.as_deref()).or_else(|| {
                let (c, b) = ec_curve(params);
                Some(KeyInfo {
                    family,
                    algorithm: label(family, &base, b, c.as_deref()),
                    bits: b,
                    curve: c,
                    fingerprint: None,
                })
            })
        }
        Family::Dsa => {
            let bits = params
                .filter(|p| p.tag == TAG_SEQUENCE)
                .and_then(|p| expect(p.content, TAG_INTEGER))
                .map(|(p, _)| bit_len(p.content));
            Some(KeyInfo {
                family,
                algorithm: label(family, &base, bits, None),
                bits,
                curve: None,
                fingerprint: None,
            })
        }
        _ => {
            // OneAsymmetricKey v2 may carry [1] publicKey in clear.
            let fingerprint = children(rest)
                .into_iter()
                .find(|t| t.tag == 0x81 || t.tag == 0xa1)
                .map(|t| {
                    let bits = if t.tag == 0x81 {
                        t.content.to_vec()
                    } else {
                        expect(t.content, TAG_BIT_STRING)
                            .map(|(b, _)| b.content.to_vec())
                            .unwrap_or_default()
                    };
                    let spki = der_wrap(
                        TAG_SEQUENCE,
                        &[alg.raw.to_vec(), der_wrap(TAG_BIT_STRING, &bits)].concat(),
                    );
                    sha256_hex(&spki)
                });
            let bits = fixed_bits(family);
            Some(KeyInfo {
                family,
                algorithm: label(family, &base, bits, None),
                bits,
                curve: None,
                fingerprint,
            })
        }
    }
}

/// Protection of a PKCS#8 EncryptedPrivateKeyInfo (or any PBE AlgorithmIdentifier).
#[derive(Debug, Clone, Default)]
pub struct Protection {
    /// Human-readable scheme, e.g. "PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC)".
    pub scheme: String,
    pub kdf: Option<String>,
    pub cipher: Option<String>,
    pub iterations: Option<u64>,
    /// DES / RC2 / RC4 / MD5-based PBE — breakable or below current guidance.
    pub weak: bool,
}

fn cipher_name(oid: &str) -> (String, bool) {
    let (n, weak) = match oid {
        "2.16.840.1.101.3.4.1.2" => ("AES-128-CBC", false),
        "2.16.840.1.101.3.4.1.22" => ("AES-192-CBC", false),
        "2.16.840.1.101.3.4.1.42" => ("AES-256-CBC", false),
        "2.16.840.1.101.3.4.1.6" => ("AES-128-GCM", false),
        "2.16.840.1.101.3.4.1.46" => ("AES-256-GCM", false),
        "1.2.840.113549.3.7" => ("DES-EDE3-CBC", true),
        "1.3.14.3.2.7" => ("DES-CBC", true),
        "1.2.840.113549.3.2" => ("RC2-CBC", true),
        o => return (crate::algorithms::resolve(o), false),
    };
    (n.to_string(), weak)
}

fn prf_name(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.2.7" => "HMAC-SHA1",
        "1.2.840.113549.2.8" => "HMAC-SHA224",
        "1.2.840.113549.2.9" => "HMAC-SHA256",
        "1.2.840.113549.2.10" => "HMAC-SHA384",
        "1.2.840.113549.2.11" => "HMAC-SHA512",
        _ => "HMAC-?",
    }
}

/// Describe a password-based-encryption AlgorithmIdentifier (content bytes).
pub fn describe_pbe(alg_content: &[u8]) -> Option<Protection> {
    let (oid, params) = alg_id(alg_content)?;
    let legacy = |name: &str, weak: bool| Protection {
        scheme: name.to_string(),
        kdf: Some("PKCS#5/PKCS#12 legacy KDF".to_string()),
        cipher: Some(name.to_string()),
        iterations: params
            .filter(|p| p.tag == TAG_SEQUENCE)
            .and_then(|p| expect(p.content, TAG_OCTET_STRING))
            .and_then(|(_, r)| expect(r, TAG_INTEGER))
            .map(|(i, _)| int_u64(i.content)),
        weak,
    };
    Some(match oid.as_str() {
        "1.2.840.113549.1.5.13" => {
            // PBES2-params ::= SEQUENCE { keyDerivationFunc, encryptionScheme }
            let p = params.filter(|p| p.tag == TAG_SEQUENCE)?;
            let (kdf, rest) = expect(p.content, TAG_SEQUENCE)?;
            let (enc, _) = expect(rest, TAG_SEQUENCE)?;
            let (kdf_oid, kdf_params) = alg_id(kdf.content)?;
            let (enc_oid, _) = alg_id(enc.content)?;
            let (cipher, weak) = cipher_name(&enc_oid);
            let (kdf_name, iterations) = match kdf_oid.as_str() {
                "1.2.840.113549.1.5.12" => {
                    let kp = kdf_params.filter(|p| p.tag == TAG_SEQUENCE);
                    let fields = kp.map(|p| children(p.content)).unwrap_or_default();
                    let iters = fields
                        .iter()
                        .find(|t| t.tag == TAG_INTEGER)
                        .map(|t| int_u64(t.content));
                    let prf = fields
                        .iter()
                        .find(|t| t.tag == TAG_SEQUENCE)
                        .and_then(|t| alg_id(t.content))
                        .map(|(o, _)| prf_name(&o))
                        .unwrap_or("HMAC-SHA1");
                    (format!("PBKDF2-{prf}"), iters)
                }
                "1.3.6.1.4.1.11591.4.11" => ("scrypt".to_string(), None),
                o => (crate::algorithms::resolve(o), None),
            };
            Protection {
                scheme: format!("PBES2 ({kdf_name}, {cipher})"),
                kdf: Some(kdf_name),
                cipher: Some(cipher),
                iterations,
                weak,
            }
        }
        "1.2.840.113549.1.5.3" => legacy("pbeWithMD5AndDES-CBC", true),
        "1.2.840.113549.1.5.10" => legacy("pbeWithSHA1AndDES-CBC", true),
        "1.2.840.113549.1.5.6" => legacy("pbeWithMD5AndRC2-CBC", true),
        "1.2.840.113549.1.12.1.1" => legacy("pbeWithSHAAnd128BitRC4", true),
        "1.2.840.113549.1.12.1.2" => legacy("pbeWithSHAAnd40BitRC4", true),
        "1.2.840.113549.1.12.1.3" => legacy("pbeWithSHAAnd3-KeyTripleDES-CBC", true),
        "1.2.840.113549.1.12.1.4" => legacy("pbeWithSHAAnd2-KeyTripleDES-CBC", true),
        "1.2.840.113549.1.12.1.5" => legacy("pbeWithSHAAnd128BitRC2-CBC", true),
        "1.2.840.113549.1.12.1.6" => legacy("pbeWithSHAAnd40BitRC2-CBC", true),
        // Sun JKS proprietary key protector (SHA-1 keystream XOR).
        "1.3.6.1.4.1.42.2.17.1.1" => Protection {
            scheme: "JKS proprietary key protection (SHA-1 keystream)".to_string(),
            kdf: Some("SHA-1".to_string()),
            cipher: Some("SHA-1 XOR keystream".to_string()),
            iterations: None,
            weak: true,
        },
        // JCEKS PBEWithMD5AndTripleDES.
        "1.3.6.1.4.1.42.2.19.1" => legacy("PBEWithMD5AndTripleDES (JCEKS)", true),
        o => Protection {
            scheme: crate::algorithms::resolve(o),
            ..Default::default()
        },
    })
}

/// EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm, encryptedData }.
pub fn parse_encrypted_pkcs8(der: &[u8]) -> Option<Protection> {
    let (seq, _) = expect(der, TAG_SEQUENCE)?;
    let (alg, rest) = expect(seq.content, TAG_SEQUENCE)?;
    expect(rest, TAG_OCTET_STRING)?;
    describe_pbe(alg.content)
}

fn int_u64(c: &[u8]) -> u64 {
    c.iter()
        .rev()
        .take(8)
        .rev()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_roundtrip() {
        for o in [
            "1.2.840.113549.1.1.1",
            "2.16.840.1.101.3.4.3.18",
            "1.3.101.112",
            "1.3.6.1.4.1.42.2.17.1.1",
        ] {
            let enc = oid_from_dotted(o).unwrap();
            assert_eq!(oid_to_string(&enc).unwrap(), o);
        }
    }

    #[test]
    fn bit_len_counts_significant_bits() {
        assert_eq!(bit_len(&[0x00, 0x80]), 8);
        assert_eq!(bit_len(&[0x01, 0x00]), 9);
        assert_eq!(bit_len(&[0x00]), 0);
    }

    #[test]
    fn truncated_input_is_rejected() {
        assert!(read_tlv(&[0x30, 0x05, 0x02]).is_none());
        assert!(read_tlv(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(parse_pkcs8(&[0x30, 0x03, 0x02, 0x01, 0x00]).is_none());
    }

    #[test]
    fn families_resolve() {
        assert_eq!(family_of("2.16.840.1.101.3.4.4.2").1, "ML-KEM-768");
        assert_eq!(family_of("2.16.840.1.101.3.4.3.20").0, Family::SlhDsa);
        assert_eq!(family_of("1.3.101.110").0, Family::X25519);
    }
}
