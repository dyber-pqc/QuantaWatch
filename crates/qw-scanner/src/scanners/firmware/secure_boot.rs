//! Secure Boot key stores read from a running platform (the host agents send
//! the raw `PK`, `KEK`, `db` and `dbx` variables): what each holds, with the
//! algorithms measured from the certificates rather than assumed.

use super::efi::{self, SigType};
use crate::scanners::keystore::der;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SecureBootCert {
    pub subject: String,
    pub issuer: String,
    /// "RSA-2048", "ECDSA-P384", "ML-DSA-65"...
    pub key_algorithm: String,
    pub key_bits: Option<u32>,
    pub signature_algorithm: String,
    pub not_after: String,
    pub sha256: String,
    /// Subject or issuer marks it as a test key ("DO NOT TRUST" / "DO NOT
    /// SHIP"), as in PKfail (CVE-2024-8105).
    pub test_key: bool,
    pub microsoft: bool,
    pub pqc: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SecureBootVariable {
    pub name: String,
    /// The data parsed as a signature database (false = unreadable layout).
    pub parsed: bool,
    pub size: usize,
    pub certificates: Vec<SecureBootCert>,
    /// Bare RSA-2048 public keys (`EFI_CERT_RSA2048`).
    pub rsa2048_keys: usize,
    /// Hash entries (allowed or revoked image / certificate digests).
    pub hashes: usize,
    pub hash_types: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct SecureBootInventory {
    pub variables: Vec<SecureBootVariable>,
    /// A test key is enrolled in PK, KEK or db.
    pub test_platform_key: bool,
    pub microsoft_ca_2011: bool,
    pub microsoft_ca_2023: bool,
    /// Algorithms of the keys enrolled in PK, KEK and db (sorted, unique).
    pub anchor_algorithms: Vec<String>,
    pub classical_anchor: bool,
    pub pqc_anchor: bool,
}

fn cert_info(data: &[u8]) -> Option<SecureBootCert> {
    let (_, x) = x509_parser::parse_x509_certificate(data).ok()?;
    let summary = crate::certinfo::classify_cert(data)?;
    let key = der::parse_spki(x.tbs_certificate.subject_pki.raw);
    let subject = summary.subject.clone();
    let issuer = summary.issuer.clone();
    let up = format!("{subject} {issuer}").to_ascii_uppercase();
    Some(SecureBootCert {
        key_algorithm: key
            .as_ref()
            .map(|k| k.algorithm.clone())
            .unwrap_or_else(|| "unknown".into()),
        key_bits: key.as_ref().and_then(|k| k.bits).or(summary.rsa_bits),
        signature_algorithm: summary.algorithm.clone(),
        not_after: summary.not_after.format("%Y-%m-%d").to_string(),
        sha256: der::sha256_hex(data),
        test_key: up.contains("DO NOT TRUST") || up.contains("DO NOT SHIP"),
        microsoft: subject.contains("O=Microsoft Corporation"),
        pqc: key.as_ref().is_some_and(|k| k.family.is_pqc()),
        subject,
        issuer,
    })
}

/// One variable's data. Linux efivarfs prefixes a 4-byte attribute word;
/// it is skipped when the data does not parse without it.
pub fn parse_variable(name: &str, data: &[u8]) -> SecureBootVariable {
    let mut v = SecureBootVariable {
        name: name.to_string(),
        size: data.len(),
        ..Default::default()
    };
    // Empty, or (efivarfs) only the attribute word: nothing enrolled.
    if data.is_empty() || data.len() == 4 {
        v.parsed = true;
        return v;
    }
    let lists = efi::parse_sig_db(data).or_else(|| {
        (data.len() > 4)
            .then(|| efi::parse_sig_db(&data[4..]))
            .flatten()
    });
    let Some(lists) = lists else {
        return v;
    };
    v.parsed = true;
    for l in lists {
        for e in l.entries {
            match e.sig_type {
                SigType::X509 => {
                    if let Some(c) = cert_info(e.data) {
                        v.certificates.push(c);
                    }
                }
                SigType::Rsa2048 => v.rsa2048_keys += 1,
                t => {
                    v.hashes += 1;
                    let l = t.label().to_string();
                    if !v.hash_types.contains(&l) {
                        v.hash_types.push(l);
                    }
                }
            }
        }
    }
    v
}

/// Summarize the platform's key stores. `vars` are (name, raw data) pairs,
/// names as in UEFI ("PK", "KEK", "db", "dbx"; case-insensitive).
pub fn inventory(vars: &[(&str, &[u8])]) -> SecureBootInventory {
    let mut inv = SecureBootInventory::default();
    let mut algs = std::collections::BTreeSet::new();
    for (name, data) in vars {
        let canon = match name.to_ascii_lowercase().as_str() {
            "pk" => "PK",
            "kek" => "KEK",
            "db" => "db",
            "dbx" => "dbx",
            "dbt" => "dbt",
            "dbr" => "dbr",
            _ => continue,
        };
        let v = parse_variable(canon, data);
        let anchor = matches!(canon, "PK" | "KEK" | "db");
        for c in &v.certificates {
            if c.subject.contains("2011") && c.microsoft {
                inv.microsoft_ca_2011 = true;
            }
            if c.subject.contains("2023") && c.microsoft {
                inv.microsoft_ca_2023 = true;
            }
            if anchor {
                inv.test_platform_key |= c.test_key;
                algs.insert(c.key_algorithm.clone());
                if c.pqc {
                    inv.pqc_anchor = true;
                } else {
                    inv.classical_anchor = true;
                }
            }
        }
        if anchor && v.rsa2048_keys > 0 {
            algs.insert("RSA-2048".into());
            inv.classical_anchor = true;
        }
        inv.variables.push(v);
    }
    inv.anchor_algorithms = algs.into_iter().collect();
    inv
}
