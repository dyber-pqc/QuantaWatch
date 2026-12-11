//! Keys and keystores at rest.
//!
//! Walks a file or directory for PEM/DER keys and certificates, PKCS#12
//! (.p12/.pfx), Java JKS/JCEKS keystores and OpenSSH keys, and inventories each
//! key: algorithm, size, whether it is encrypted, and a fingerprint of its
//! *public* half. Private key material, base64 bodies and passwords are never
//! copied into findings, metadata or logs; a fingerprint is only emitted when
//! it can be computed from public material.
//!
//! Candidate passwords come only from configuration: the values of the
//! environment variables named in `keystore.password_env` and the first line
//! of each file in `keystore.password_files`. PKCS#12 containers are opened
//! with the empty password and then with each candidate; JKS / JCEKS
//! private-key entries are decrypted (Sun's SHA-1 keystream protector and
//! PBEWithMD5AndTripleDES, see [`jks`]) only with configured candidates, so
//! without one they are inventoried from their certificate chain as before. A
//! finding records only *how* a key was opened (`empty_password` or
//! `configured_password`, plus the env var's name or the password file's
//! path), never the value.

pub(crate) mod der;
mod jks;
mod openssh;
pub(crate) mod pem;
mod pkcs12;

use crate::registry::{Scanner, ScannerError};
use crate::types::*;
use async_trait::async_trait;
use chrono::{Duration, Utc};
use der::{Family, KeyInfo, Protection};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_DEPTH: usize = 16;
const MAX_FILES_VISITED: usize = 50_000;
const MAX_FINDINGS: usize = 5_000;
const SNIFF_BYTES: usize = 4096;
const SKIP_DIRS: &[&str] = &["target", "node_modules", ".git", "__pycache__", ".venv"];
/// Candidate names with this prefix came from `password_files` (the rest of
/// the name is the file's path); other names are env var names.
const PASSWORD_FILE_PREFIX: &str = "file:";
/// Password files larger than this are ignored.
const MAX_PASSWORD_FILE_BYTES: u64 = 64 * 1024;

/// Extensions that name a key/cert/keystore container outright.
const KEY_EXTS: &[&str] = &[
    "pem",
    "crt",
    "cer",
    "der",
    "key",
    "p8",
    "pk8",
    "pub",
    "p12",
    "pfx",
    "jks",
    "jceks",
    "keystore",
    "ks",
    "truststore",
    "ts",
    "p7b",
    "csr",
];
/// File names (or prefixes) used for keys without an extension.
const KEY_NAMES: &[&str] = &["authorized_keys", "authorized_keys2", "known_hosts"];
const KEY_NAME_PREFIXES: &[&str] = &["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "ssh_host_"];

pub struct KeystoreScanner {
    config: KeystoreScannerConfig,
}

impl KeystoreScanner {
    pub fn new(config: KeystoreScannerConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Scanner for KeystoreScanner {
    fn id(&self) -> &str {
        "keystore"
    }
    fn display_name(&self) -> &str {
        "Keys & Keystores at Rest"
    }
    fn categories(&self) -> Vec<FindingCategory> {
        vec![
            FindingCategory::HardcodedKey,
            FindingCategory::ShortKeyLength,
            FindingCategory::WeakAlgorithm,
            FindingCategory::MissingPqc,
            FindingCategory::PqcReady,
            FindingCategory::ClassicalCrypto,
            FindingCategory::ExpiredCertificate,
            FindingCategory::ExpiringCertificate,
        ]
    }
    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::KeystorePath)
    }

    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let started_at = Utc::now();
        let root = PathBuf::from(&target.address);
        if !root.exists() {
            return Err(ScannerError::Other(format!(
                "keystore path not found: {}",
                target.address
            )));
        }
        let env_names = self.config.password_env.clone();
        let files = self.config.password_files.clone();
        let findings = tokio::task::spawn_blocking(move || {
            // Read candidate passwords at scan time; they live only on this
            // stack, are wiped afterwards, and are never logged or stored.
            let mut candidates = password_candidates(&env_names, &files);
            let findings = scan_root(&root, &candidates);
            for (_, v) in &mut candidates {
                zeroize::Zeroize::zeroize(v);
            }
            findings
        })
        .await
        .map_err(|e| ScannerError::Other(format!("keystore scan task failed: {e}")))?;

        Ok(ScanResult {
            scanner_id: "keystore".to_string(),
            target_id: target.id.clone(),
            started_at,
            completed_at: Utc::now(),
            findings,
            status: ScanStatus::Completed,
            error: None,
        })
    }
}

/// Candidate passwords as (provenance name, value): env var names as-is,
/// password files as `file:<path>`. Empty values are skipped; a password file
/// contributes its first line without the line ending.
fn password_candidates(env_names: &[String], files: &[String]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = env_names
        .iter()
        .filter_map(|n| {
            std::env::var(n)
                .ok()
                .filter(|v| !v.is_empty())
                .map(|v| (n.clone(), v))
        })
        .collect();
    for f in files {
        let p = Path::new(f);
        if std::fs::metadata(p).map_or(true, |m| m.len() > MAX_PASSWORD_FILE_BYTES) {
            tracing::debug!(path = %f, "keystore: password file missing or oversized");
            continue;
        }
        let Ok(mut text) = std::fs::read_to_string(p) else {
            tracing::debug!(path = %f, "keystore: password file unreadable");
            continue;
        };
        let line = text.lines().next().unwrap_or("").to_string();
        zeroize::Zeroize::zeroize(&mut text);
        if !line.is_empty() {
            out.push((format!("{PASSWORD_FILE_PREFIX}{f}"), line));
        }
    }
    out
}

/// Record where a configured password came from (never its value).
fn set_password_source(m: &mut Meta, name: &str) {
    match name.strip_prefix(PASSWORD_FILE_PREFIX) {
        Some(path) => m.set("password_file", path),
        None => m.set("password_env", name),
    }
}

/// Scan a file or directory tree.
fn scan_root(root: &Path, candidates: &[(String, String)]) -> Vec<Finding> {
    let mut sink = Sink::default();
    if root.is_file() {
        if let Some(bytes) = read_capped(root) {
            scan_bytes(&path_str(root), root, &bytes, candidates, &mut sink, true);
        }
    } else {
        let mut visited = 0usize;
        walk(root, 0, &mut visited, candidates, &mut sink);
    }
    sink.findings
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().to_string()
}

fn read_capped(p: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(p).ok()?;
    if meta.len() > MAX_FILE_BYTES {
        tracing::debug!(path = %p.display(), "keystore: skipping oversized file");
        return None;
    }
    std::fs::read(p).ok()
}

fn walk(
    dir: &Path,
    depth: usize,
    visited: &mut usize,
    candidates: &[(String, String)],
    sink: &mut Sink,
) {
    if depth > MAX_DEPTH || sink.full() {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    // Sorted for deterministic output across filesystems.
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        if *visited >= MAX_FILES_VISITED || sink.full() {
            return;
        }
        let Ok(ft) = e.file_type() else { continue };
        let path = e.path();
        if ft.is_dir() {
            let name = e.file_name().to_string_lossy().to_string();
            if !SKIP_DIRS.contains(&name.as_str()) {
                walk(&path, depth + 1, visited, candidates, sink);
            }
        } else if ft.is_file() {
            *visited += 1;
            if is_candidate(&path) {
                if let Some(bytes) = read_capped(&path) {
                    scan_bytes(&path_str(&path), &path, &bytes, candidates, sink, false);
                }
            }
        }
    }
}

fn ext_of(p: &Path) -> String {
    p.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn name_of(p: &Path) -> String {
    p.file_name()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Worth reading in full: a key-ish name/extension, or a sniffed PEM / JKS header.
fn is_candidate(p: &Path) -> bool {
    let ext = ext_of(p);
    let name = name_of(p);
    if KEY_EXTS.contains(&ext.as_str())
        || KEY_NAMES.iter().any(|n| name.starts_with(n))
        || KEY_NAME_PREFIXES.iter().any(|n| name.starts_with(n))
    {
        return true;
    }
    let Ok(meta) = std::fs::metadata(p) else {
        return false;
    };
    if meta.len() > MAX_FILE_BYTES || meta.len() < 4 {
        return false;
    }
    let mut buf = vec![0u8; SNIFF_BYTES];
    let n = std::fs::File::open(p)
        .and_then(|mut f| f.read(&mut buf))
        .unwrap_or(0);
    let head = &buf[..n];
    jks::magic(head).is_some() || memchr::memmem::find(head, b"-----BEGIN ").is_some()
}

/// Dispatch one file's bytes to the matching parser(s).
fn scan_bytes(
    path: &str,
    p: &Path,
    bytes: &[u8],
    candidates: &[(String, String)],
    sink: &mut Sink,
    explicit: bool,
) {
    let ext = ext_of(p);
    let name = name_of(p);

    if let Some(m) = jks::magic(bytes) {
        scan_jks(path, bytes, m == jks::JCEKS_MAGIC, candidates, sink);
        return;
    }
    if pkcs12::is_pfx(bytes) {
        scan_pkcs12(path, bytes, candidates, sink);
        return;
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        if text.contains("-----BEGIN ") {
            let before = sink.findings.len();
            scan_pem(path, text, sink);
            if sink.findings.len() > before {
                return;
            }
        }
        let ssh_named = ext == "pub"
            || KEY_NAMES.iter().any(|n| name.starts_with(n))
            || KEY_NAME_PREFIXES.iter().any(|n| name.starts_with(n));
        if ssh_named || explicit {
            for k in dedupe_ssh(openssh::parse_public_lines(text)) {
                let mut meta = Meta::new("openssh-public");
                meta.set("fingerprint_ssh", &k.fingerprint);
                meta.set("key_type", &k.key_type);
                sink.key(path, &k.info, KeyKind::Public, None, meta);
            }
            return;
        }
    }
    if matches!(
        ext.as_str(),
        "der" | "cer" | "crt" | "key" | "p8" | "pk8" | "pub"
    ) || explicit
    {
        scan_der(path, bytes, sink);
    }
}

fn dedupe_ssh(keys: Vec<openssh::SshKey>) -> Vec<openssh::SshKey> {
    let mut seen = std::collections::HashSet::new();
    keys.into_iter()
        .filter(|k| seen.insert(k.fingerprint.clone()))
        .collect()
}

fn scan_der(path: &str, der: &[u8], sink: &mut Sink) {
    if x509_parser::parse_x509_certificate(der).is_ok() {
        sink.cert(path, der, Meta::new("der-x509"));
    } else if let Some(k) = der::parse_pkcs8(der) {
        sink.private_key(path, &k, Meta::new("der-pkcs8"), None, None);
    } else if let Some(p) = der::parse_encrypted_pkcs8(der) {
        sink.encrypted_unknown(path, Meta::new("der-pkcs8-encrypted"), &p, None);
    } else if let Some(k) = der::parse_spki(der) {
        sink.key(path, &k, KeyKind::Public, None, Meta::new("der-spki"));
    } else if let Some(k) = der::parse_pkcs1_private(der) {
        sink.private_key(path, &k, Meta::new("der-pkcs1"), None, None);
    } else if let Some(k) = der::parse_sec1(der, None) {
        sink.private_key(path, &k, Meta::new("der-sec1"), None, None);
    }
}

fn scan_pem(path: &str, text: &str, sink: &mut Sink) {
    for b in pem::parse_blocks(text) {
        if sink.full() {
            return;
        }
        let legacy_encrypted = b
            .header("Proc-Type")
            .is_some_and(|v| v.to_ascii_uppercase().contains("ENCRYPTED"));
        match b.label.as_str() {
            "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
                sink.cert(path, &b.der, Meta::new("pem-x509"));
            }
            "PRIVATE KEY" => match der::parse_pkcs8(&b.der) {
                Some(k) => sink.private_key(path, &k, Meta::new("pem-pkcs8"), None, None),
                None => sink.unparsed(path, "pem-pkcs8"),
            },
            "ENCRYPTED PRIVATE KEY" => {
                let p = der::parse_encrypted_pkcs8(&b.der).unwrap_or_else(|| Protection {
                    scheme: "unknown".to_string(),
                    ..Default::default()
                });
                sink.encrypted_unknown(path, Meta::new("pem-pkcs8-encrypted"), &p, None);
            }
            "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" => {
                let format = match b.label.as_str() {
                    "RSA PRIVATE KEY" => "pem-pkcs1",
                    "EC PRIVATE KEY" => "pem-sec1",
                    _ => "pem-dsa",
                };
                if legacy_encrypted {
                    // Legacy OpenSSL PEM encryption: EVP_BytesToKey (MD5, one
                    // iteration) — the key family is known from the label but
                    // not its size.
                    let cipher = b
                        .header("DEK-Info")
                        .and_then(|v| v.split(',').next())
                        .unwrap_or("unknown")
                        .to_string();
                    let (family, alg) = match format {
                        "pem-pkcs1" => (Family::Rsa, "RSA"),
                        "pem-sec1" => (Family::Ec, "ECDSA"),
                        _ => (Family::Dsa, "DSA"),
                    };
                    let info = KeyInfo {
                        family,
                        algorithm: alg.to_string(),
                        bits: None,
                        curve: None,
                        fingerprint: None,
                    };
                    let prot = Protection {
                        scheme: format!("legacy PEM encryption ({cipher}, MD5 EVP_BytesToKey)"),
                        kdf: Some("EVP_BytesToKey-MD5".to_string()),
                        cipher: Some(cipher),
                        iterations: Some(1),
                        weak: true,
                    };
                    sink.private_key(path, &info, Meta::new(format), Some(&prot), None);
                } else {
                    let k = match format {
                        "pem-pkcs1" => der::parse_pkcs1_private(&b.der),
                        "pem-sec1" => der::parse_sec1(&b.der, None),
                        _ => der::parse_dsa_private(&b.der),
                    };
                    match k {
                        Some(k) => sink.private_key(path, &k, Meta::new(format), None, None),
                        None => sink.unparsed(path, format),
                    }
                }
            }
            "PUBLIC KEY" => {
                if let Some(k) = der::parse_spki(&b.der) {
                    sink.key(path, &k, KeyKind::Public, None, Meta::new("pem-spki"));
                }
            }
            "RSA PUBLIC KEY" => {
                if let Some(k) = der::parse_pkcs1_public(&b.der) {
                    sink.key(
                        path,
                        &k,
                        KeyKind::Public,
                        None,
                        Meta::new("pem-pkcs1-public"),
                    );
                }
            }
            "OPENSSH PRIVATE KEY" => match openssh::parse_private(&b.der) {
                Some(sk) => {
                    let prot = sk.encrypted().then(|| Protection {
                        scheme: format!("openssh ({}, {})", sk.kdf, sk.cipher),
                        kdf: Some(sk.kdf.clone()),
                        cipher: Some(sk.cipher.clone()),
                        iterations: sk.kdf_rounds.map(u64::from),
                        weak: false,
                    });
                    for k in &sk.keys {
                        let mut meta = Meta::new("openssh");
                        meta.set("fingerprint_ssh", &k.fingerprint);
                        meta.set("key_type", &k.key_type);
                        sink.private_key(path, &k.info, meta, prot.as_ref(), None);
                    }
                }
                None => sink.unparsed(path, "openssh"),
            },
            _ => {}
        }
    }
}

fn scan_pkcs12(path: &str, bytes: &[u8], candidates: &[(String, String)], sink: &mut Sink) {
    let outline = pkcs12::outline(bytes).unwrap_or_default();
    let key_prot = outline.key_protection.first().cloned();
    let content_prot = outline.content_protection.first().cloned();
    let scheme_meta = |m: &mut Meta| {
        if let Some(p) = &key_prot {
            m.set("key_protection", &p.scheme);
        }
        if let Some(p) = &content_prot {
            m.set("content_protection", &p.scheme);
        }
        m.set(
            "integrity_mac",
            if outline.has_mac { "true" } else { "false" },
        );
    };

    // keyBag: a private key stored with no encryption at all, whatever the
    // container password.
    for k in &outline.plaintext_keys {
        let mut m = Meta::new("pkcs12");
        scheme_meta(&mut m);
        m.set("bag", "keyBag (unencrypted)");
        sink.private_key(path, k, m, None, None);
    }

    match pkcs12::open(bytes, candidates) {
        Some(opened) => {
            let (opened_with, env_name) = match &opened.with {
                pkcs12::OpenedWith::EmptyPassword => ("empty_password", None),
                pkcs12::OpenedWith::ConfiguredPassword(n) => ("configured_password", Some(n)),
            };
            let base = |alias: &str| {
                let mut m = Meta::new("pkcs12");
                scheme_meta(&mut m);
                m.set("opened_with", opened_with);
                if let Some(n) = env_name {
                    set_password_source(&mut m, n);
                }
                m.set("alias", alias);
                m.set("entry", &format!("{path}#{alias}"));
                m
            };
            for (alias, info, chain) in &opened.keys {
                // An empty password is no protection: treat as unencrypted.
                let prot = if opened.with == pkcs12::OpenedWith::EmptyPassword {
                    None
                } else {
                    Some(key_prot.clone().unwrap_or_else(|| Protection {
                        scheme: "PKCS#12 password".to_string(),
                        ..Default::default()
                    }))
                };
                let info = info
                    .clone()
                    .or_else(|| chain.first().and_then(|c| leaf_key(c)));
                match info {
                    Some(k) => sink.private_key(path, &k, base(alias), prot.as_ref(), Some(alias)),
                    None => sink.unparsed(path, "pkcs12-key"),
                }
                for c in chain {
                    sink.cert(path, c, base(alias));
                }
            }
            for (alias, c) in &opened.certs {
                sink.cert(path, c, base(alias));
            }
            for (alias, ty, bits) in &opened.secrets {
                sink.secret(path, ty, *bits, base(alias));
            }
        }
        None => {
            // Not openable with any configured password: inventory what is
            // visible without it.
            let mut m = Meta::new("pkcs12");
            scheme_meta(&mut m);
            m.set("shrouded_keys", &outline.key_protection.len().to_string());
            let prot = key_prot
                .clone()
                .or(content_prot.clone())
                .unwrap_or_else(|| Protection {
                    scheme: "PKCS#12 password".to_string(),
                    ..Default::default()
                });
            sink.encrypted_unknown(path, m, &prot, None);
            for c in &outline.clear_certs {
                let mut m = Meta::new("pkcs12");
                m.set("bag", "certBag (unencrypted)");
                sink.cert(path, c, m);
            }
        }
    }
}

/// Public-key info of a certificate.
fn leaf_key(cert_der: &[u8]) -> Option<KeyInfo> {
    let (_, c) = x509_parser::parse_x509_certificate(cert_der).ok()?;
    der::parse_spki(c.tbs_certificate.subject_pki.raw)
}

fn scan_jks(
    path: &str,
    bytes: &[u8],
    jceks: bool,
    candidates: &[(String, String)],
    sink: &mut Sink,
) {
    let format = if jceks { "jceks" } else { "jks" };
    let Some(ks) = jks::parse(bytes) else {
        sink.unparsed(path, format);
        return;
    };
    // Store integrity: does any configured password verify the trailing
    // SHA-1 digest? Only reported with candidates and a complete parse.
    let mut integrity = None;
    for (_, pw) in candidates {
        match jks::verify_integrity(bytes, &ks, pw) {
            Some(true) => {
                integrity = Some("verified");
                break;
            }
            Some(false) => integrity = Some("not_verified"),
            None => {}
        }
    }
    for e in &ks.entries {
        match e {
            jks::Entry::PrivateKey {
                alias,
                protection_alg,
                encrypted,
                chain,
            } => {
                let mut m = Meta::new(format);
                m.set("alias", alias);
                m.set("entry", &format!("{path}#{alias}"));
                m.set("entry_type", "protected private key entry");
                let prot = protection_alg
                    .as_deref()
                    .and_then(der::describe_pbe)
                    .unwrap_or_else(|| Protection {
                        scheme: format!("{format} key protection"),
                        weak: true,
                        ..Default::default()
                    });
                let leaf = chain.first().and_then(|c| leaf_key(c));
                match open_jks_key(encrypted, candidates) {
                    Some((k, source)) => {
                        m.set("key_source", "decrypted");
                        m.set("opened_with", "configured_password");
                        set_password_source(&mut m, source);
                        if let Some(s) = integrity {
                            m.set("store_integrity", s);
                        }
                        if let (Some(a), Some(b)) = (
                            k.fingerprint.as_ref(),
                            leaf.as_ref().and_then(|l| l.fingerprint.as_ref()),
                        ) {
                            m.set("matches_certificate", if a == b { "true" } else { "false" });
                        }
                        sink.private_key(path, &k, m, Some(&prot), Some(alias));
                    }
                    None => match leaf {
                        Some(k) => {
                            m.set("key_source", "certificate_chain");
                            sink.private_key(path, &k, m, Some(&prot), Some(alias))
                        }
                        None => sink.encrypted_unknown(path, m, &prot, Some(alias)),
                    },
                }
                for c in chain {
                    let mut m = Meta::new(format);
                    m.set("alias", alias);
                    m.set("entry", &format!("{path}#{alias}"));
                    m.set("entry_type", "key entry certificate chain");
                    sink.cert(path, c, m);
                }
            }
            jks::Entry::TrustedCert { alias, der } => {
                let mut m = Meta::new(format);
                m.set("alias", alias);
                m.set("entry", &format!("{path}#{alias}"));
                m.set("entry_type", "trusted certificate entry");
                sink.cert(path, der, m);
            }
            jks::Entry::SecretKey { alias } => {
                let mut m = Meta::new(format);
                m.set("alias", alias);
                m.set("entry", &format!("{path}#{alias}"));
                m.set("entry_type", "sealed secret key entry");
                if ks.incomplete {
                    m.set("note", "entries after a sealed secret key are not parsed");
                }
                sink.secret(path, "sealed (JCEKS)", 0, m);
            }
        }
    }
    // The format itself: JKS key protection is a proprietary SHA-1 keystream,
    // and the integrity check is a bare SHA-1 digest.
    if !ks.entries.is_empty()
        && (!ks.jceks
            || ks
                .entries
                .iter()
                .any(|e| matches!(e, jks::Entry::PrivateKey { .. })))
    {
        sink.legacy_keystore(path, format, &ks, integrity);
    }
}

/// Try each configured password on a JKS/JCEKS key entry; on success return
/// the decrypted key's description and the password's provenance name. The
/// PKCS#8 plaintext is parsed here and wiped when it goes out of scope.
fn open_jks_key<'a>(
    encrypted: &[u8],
    candidates: &'a [(String, String)],
) -> Option<(KeyInfo, &'a str)> {
    for (name, pw) in candidates {
        match jks::recover_key(encrypted, pw) {
            Ok(plain) => {
                // A JCEKS padding check passes by chance about 1 time in 256;
                // the PKCS#8 parse is the real confirmation.
                if let Some(k) = der::parse_pkcs8(&plain) {
                    return Some((k, name.as_str()));
                }
            }
            Err(jks::RecoverError::Unsupported | jks::RecoverError::Malformed) => return None,
            Err(jks::RecoverError::WrongPassword) => {}
        }
    }
    None
}

// --- Finding construction --------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    Private,
    Public,
}

/// Finding metadata under construction.
struct Meta(HashMap<String, String>);

impl Meta {
    fn new(format: &str) -> Self {
        let mut m = HashMap::new();
        m.insert("format".to_string(), format.to_string());
        m.insert("source".to_string(), "keystore".to_string());
        Self(m)
    }
    fn set(&mut self, k: &str, v: &str) {
        self.0.insert(k.to_string(), v.to_string());
    }
}

fn pqc_target(family: Family) -> &'static str {
    if family.is_kem() {
        "ML-KEM-768 (FIPS 203), e.g. as an X25519MLKEM768 hybrid"
    } else {
        "ML-DSA-65 (FIPS 204)"
    }
}

/// (category, severity, pqc status, title fragment, remediation)
fn classify(
    k: &KeyInfo,
    kind: KeyKind,
) -> (
    FindingCategory,
    FindingSeverity,
    PqcStatus,
    String,
    Option<String>,
) {
    let what = if kind == KeyKind::Private {
        "private"
    } else {
        "public"
    };
    let pqc_sev = if kind == KeyKind::Private {
        FindingSeverity::Medium
    } else {
        FindingSeverity::Low
    };
    match k.family {
        f if f.is_pqc() => (
            FindingCategory::PqcReady,
            FindingSeverity::Info,
            PqcStatus::PqcReady,
            format!("Post-quantum {what} key at rest: {}", k.algorithm),
            None,
        ),
        Family::Rsa if k.bits.is_some_and(|b| b < 2048) => (
            FindingCategory::ShortKeyLength,
            FindingSeverity::High,
            PqcStatus::ClassicalWeak,
            format!("Short {} {what} key at rest", k.algorithm),
            Some(format!(
                "Retire this {}-bit RSA key; issue a replacement on {} (RSA-3072 only as an interim).",
                k.bits.unwrap_or(0),
                pqc_target(k.family)
            )),
        ),
        Family::Ec if k.bits.is_some_and(|b| b < 224) => (
            FindingCategory::ShortKeyLength,
            FindingSeverity::High,
            PqcStatus::ClassicalWeak,
            format!("Weak-curve {} {what} key at rest", k.algorithm),
            Some(format!("Replace with {}.", pqc_target(k.family))),
        ),
        Family::Dsa => (
            FindingCategory::WeakAlgorithm,
            FindingSeverity::High,
            PqcStatus::ClassicalWeak,
            format!("Deprecated DSA {what} key at rest ({})", k.algorithm),
            Some(format!(
                "DSA is withdrawn for signature generation (FIPS 186-5); replace with {}.",
                pqc_target(k.family)
            )),
        ),
        Family::Unknown => (
            FindingCategory::ClassicalCrypto,
            FindingSeverity::Low,
            PqcStatus::Unknown,
            format!("Unrecognized {what} key algorithm at rest: {}", k.algorithm),
            None,
        ),
        _ => (
            FindingCategory::MissingPqc,
            pqc_sev,
            PqcStatus::ClassicalSecure,
            format!("Quantum-vulnerable {what} key at rest: {}", k.algorithm),
            Some(format!(
                "{} is breakable by a cryptographically relevant quantum computer; plan migration to {}.",
                k.algorithm,
                pqc_target(k.family)
            )),
        ),
    }
}

#[derive(Default)]
struct Sink {
    findings: Vec<Finding>,
}

impl Sink {
    fn full(&self) -> bool {
        self.findings.len() >= MAX_FINDINGS
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        path: &str,
        category: FindingCategory,
        severity: FindingSeverity,
        pqc_status: PqcStatus,
        title: String,
        description: String,
        asset_type: CryptoAssetType,
        name: String,
        algorithm: Option<String>,
        key_length: Option<u32>,
        remediation: Option<String>,
        meta: HashMap<String, String>,
    ) {
        if self.full() {
            return;
        }
        self.findings.push(Finding {
            id: uuid::Uuid::new_v4().to_string(),
            category,
            severity,
            title,
            description,
            asset: CryptoAsset {
                id: uuid::Uuid::new_v4().to_string(),
                asset_type,
                name,
                algorithm,
                key_length,
                protocol_version: None,
                location: AssetLocation {
                    source_type: "keystore".to_string(),
                    path: path.to_string(),
                    line: None,
                },
                discovered_by: "keystore".to_string(),
                discovered_at: Utc::now(),
            },
            remediation,
            pqc_status,
            metadata: meta,
        });
    }

    fn asset_name(k: &KeyInfo, kind: KeyKind, alias: Option<&str>, meta: &Meta) -> String {
        let what = if kind == KeyKind::Private {
            "private key"
        } else {
            "public key"
        };
        let tag = alias
            .map(str::to_string)
            .or_else(|| {
                k.fingerprint
                    .as_ref()
                    .map(|f| f[..16.min(f.len())].to_string())
            })
            .or_else(|| {
                meta.0
                    .get("fingerprint_ssh")
                    .map(|f| f.chars().take(20).collect())
            });
        match tag {
            Some(t) => format!("{} {what} ({t})", k.algorithm),
            None => format!("{} {what}", k.algorithm),
        }
    }

    /// Inventory finding for a key.
    fn key(&mut self, path: &str, k: &KeyInfo, kind: KeyKind, alias: Option<&str>, mut meta: Meta) {
        let (category, severity, status, title, remediation) = classify(k, kind);
        if let Some(fp) = &k.fingerprint {
            meta.set("fingerprint_sha256", fp);
        }
        if let Some(c) = &k.curve {
            meta.set("curve", c);
        }
        meta.set(
            "key_kind",
            if kind == KeyKind::Private {
                "private"
            } else {
                "public"
            },
        );
        let asset_type = if k.family.is_kem() {
            CryptoAssetType::EncryptionKey
        } else {
            CryptoAssetType::SigningKey
        };
        let name = Self::asset_name(k, kind, alias, &meta);
        let description = format!(
            "{title} in {path}{} ({} format{}).",
            alias.map(|a| format!(" (alias '{a}')")).unwrap_or_default(),
            meta.0.get("format").map(String::as_str).unwrap_or("?"),
            match meta.0.get("encrypted").map(String::as_str) {
                Some("true") => ", encrypted",
                Some("false") => ", NOT encrypted",
                _ => "",
            }
        );
        self.push(
            path,
            category,
            severity,
            status,
            title,
            description,
            asset_type,
            name,
            Some(k.algorithm.clone()),
            k.bits,
            remediation,
            meta.0,
        );
    }

    /// A private key: inventory finding, plus an "unencrypted" or "weakly
    /// encrypted" finding for its protection.
    fn private_key(
        &mut self,
        path: &str,
        k: &KeyInfo,
        mut meta: Meta,
        protection: Option<&Protection>,
        alias: Option<&str>,
    ) {
        meta.set(
            "encrypted",
            if protection.is_some() {
                "true"
            } else {
                "false"
            },
        );
        if let Some(p) = protection {
            apply_protection(&mut meta, p);
        }
        let snapshot = meta.0.clone();
        self.key(path, k, KeyKind::Private, alias, meta);
        let (_, _, status, _, _) = classify(k, KeyKind::Private);
        let asset_type = if k.family.is_kem() {
            CryptoAssetType::EncryptionKey
        } else {
            CryptoAssetType::SigningKey
        };
        let name = Self::asset_name(k, KeyKind::Private, alias, &Meta(snapshot.clone()));
        match protection {
            None => {
                let opened_empty =
                    snapshot.get("opened_with").map(String::as_str) == Some("empty_password");
                self.push(
                    path,
                    FindingCategory::HardcodedKey,
                    FindingSeverity::High,
                    status,
                    "Unencrypted private key at rest".to_string(),
                    format!(
                        "{} private key stored without encryption in {path}{}{}.",
                        k.algorithm,
                        alias.map(|a| format!(" (alias '{a}')")).unwrap_or_default(),
                        if opened_empty {
                            " — the container opens with an empty password"
                        } else {
                            ""
                        }
                    ),
                    asset_type,
                    name,
                    Some(k.algorithm.clone()),
                    k.bits,
                    Some(
                        "Encrypt the key (openssl pkcs8 -topk8 -v2 aes-256-cbc, ssh-keygen -p, \
                         or a PKCS#12 with a strong password and PBES2), or move it into an \
                         HSM/KMS/secret manager; restrict file permissions and rotate it if \
                         the file may have been exposed."
                            .to_string(),
                    ),
                    snapshot,
                );
            }
            Some(p) if p.weak => {
                self.push(
                    path,
                    FindingCategory::WeakAlgorithm,
                    FindingSeverity::Medium,
                    PqcStatus::ClassicalWeak,
                    format!("Weak private-key encryption: {}", p.scheme),
                    format!(
                        "{} private key in {path}{} is protected with {}, which is brute-forceable or uses a broken cipher.",
                        k.algorithm,
                        alias.map(|a| format!(" (alias '{a}')")).unwrap_or_default(),
                        p.scheme
                    ),
                    asset_type,
                    name,
                    Some(k.algorithm.clone()),
                    k.bits,
                    Some(
                        "Re-encrypt with PBES2 (PBKDF2-HMAC-SHA256 or scrypt, AES-256) — e.g. \
                         keytool -importkeystore -deststoretype PKCS12 for JKS/JCEKS, or \
                         openssl pkcs8 -topk8 -v2 aes-256-cbc for PEM."
                            .to_string(),
                    ),
                    snapshot,
                );
            }
            Some(_) => {}
        }
    }

    /// An encrypted key or container whose key algorithm is not visible.
    fn encrypted_unknown(
        &mut self,
        path: &str,
        mut meta: Meta,
        p: &Protection,
        alias: Option<&str>,
    ) {
        meta.set("encrypted", "true");
        apply_protection(&mut meta, p);
        if let Some(a) = alias {
            meta.set("alias", a);
        }
        let label = alias.map(|a| format!(" ({a})")).unwrap_or_default();
        let snapshot = meta.0.clone();
        self.push(
            path,
            FindingCategory::ClassicalCrypto,
            FindingSeverity::Low,
            PqcStatus::Unknown,
            "Encrypted key container at rest (contents not visible)".to_string(),
            format!(
                "Encrypted private key material in {path}{label}, protected with {}; the key algorithm \
                 cannot be determined without its password. Add the password's env var to \
                 keystore.password_env (or a file to keystore.password_files) to inventory it.",
                p.scheme
            ),
            CryptoAssetType::SigningKey,
            format!("encrypted key{label}"),
            None,
            None,
            None,
            meta.0,
        );
        if p.weak {
            self.push(
                path,
                FindingCategory::WeakAlgorithm,
                FindingSeverity::Medium,
                PqcStatus::ClassicalWeak,
                format!("Weak private-key encryption: {}", p.scheme),
                format!(
                    "Key material in {path}{label} is protected with {}, which is brute-forceable or uses a broken cipher.",
                    p.scheme
                ),
                CryptoAssetType::SigningKey,
                format!("encrypted key{label}"),
                None,
                None,
                Some("Re-encrypt with PBES2 (PBKDF2-HMAC-SHA256 or scrypt, AES-256).".to_string()),
                snapshot,
            );
        }
    }

    fn cert(&mut self, path: &str, der: &[u8], mut meta: Meta) {
        let Some(summary) = crate::certinfo::classify_cert(der) else {
            return;
        };
        let key = leaf_key(der);
        meta.set("subject", &summary.subject);
        meta.set("issuer", &summary.issuer);
        meta.set("not_after", &summary.not_after.to_rfc3339());
        meta.set("signature_algorithm", &summary.algorithm);
        meta.set("cert_sha256", &der::sha256_hex(der));
        if let Some(k) = &key {
            if let Some(fp) = &k.fingerprint {
                meta.set("fingerprint_sha256", fp);
            }
        }
        let now = Utc::now();
        let alg = key
            .as_ref()
            .map(|k| k.algorithm.clone())
            .unwrap_or_else(|| summary.algorithm.clone());
        let bits = key.as_ref().and_then(|k| k.bits).or(summary.rsa_bits);
        let key_weak = key
            .as_ref()
            .is_some_and(|k| matches!(classify(k, KeyKind::Public).2, PqcStatus::ClassicalWeak));
        let key_pqc = key.as_ref().is_some_and(|k| k.family.is_pqc());
        let (category, severity, status, title, remediation) = if summary.not_after < now {
            (
                FindingCategory::ExpiredCertificate,
                FindingSeverity::High,
                summary.pqc_status,
                format!("Expired certificate at rest: {}", summary.subject),
                Some("Remove or renew the expired certificate.".to_string()),
            )
        } else if key_weak || summary.pqc_status == PqcStatus::ClassicalWeak {
            (
                if key_weak {
                    FindingCategory::ShortKeyLength
                } else {
                    FindingCategory::WeakAlgorithm
                },
                FindingSeverity::High,
                PqcStatus::ClassicalWeak,
                format!(
                    "Weak certificate at rest: {} ({alg}, {})",
                    summary.subject, summary.algorithm
                ),
                Some(
                    "Reissue with a strong key and SHA-2 signature; plan ML-DSA (FIPS 204)."
                        .to_string(),
                ),
            )
        } else if summary.not_after < now + Duration::days(30) {
            (
                FindingCategory::ExpiringCertificate,
                FindingSeverity::Medium,
                summary.pqc_status,
                format!("Certificate expiring within 30 days: {}", summary.subject),
                Some("Renew the certificate; consider an ML-DSA or hybrid chain.".to_string()),
            )
        } else if key_pqc || summary.pqc_status == PqcStatus::PqcReady {
            (
                FindingCategory::PqcReady,
                FindingSeverity::Info,
                PqcStatus::PqcReady,
                format!("Post-quantum certificate at rest: {}", summary.subject),
                None,
            )
        } else {
            (
                FindingCategory::MissingPqc,
                FindingSeverity::Medium,
                PqcStatus::ClassicalSecure,
                format!(
                    "Quantum-vulnerable certificate at rest: {} ({alg})",
                    summary.subject
                ),
                Some(
                    "Plan reissuance on ML-DSA-65 (FIPS 204) or a composite/hybrid chain."
                        .to_string(),
                ),
            )
        };
        let description = format!(
            "Certificate {} (issuer {}) in {path}: key {alg}, signature {}, expires {}.",
            summary.subject,
            summary.issuer,
            summary.algorithm,
            summary.not_after.format("%Y-%m-%d")
        );
        let name = format!("Certificate: {}", summary.subject);
        self.push(
            path,
            category,
            severity,
            status,
            title,
            description,
            CryptoAssetType::Certificate,
            name,
            Some(alg),
            bits,
            remediation,
            meta.0,
        );
    }

    fn secret(&mut self, path: &str, ty: &str, bits: u32, mut meta: Meta) {
        meta.set("entry_type", "secret key entry");
        let weak = ["Des", "Rc2", "Rc4", "Blowfish", "HmacSha1"]
            .iter()
            .any(|w| ty.starts_with(w));
        let alias = meta.0.get("alias").cloned().unwrap_or_default();
        self.push(
            path,
            if weak {
                FindingCategory::WeakAlgorithm
            } else {
                FindingCategory::ClassicalCrypto
            },
            if weak {
                FindingSeverity::Medium
            } else {
                FindingSeverity::Info
            },
            if weak {
                PqcStatus::ClassicalWeak
            } else {
                PqcStatus::ClassicalSecure
            },
            format!("Symmetric secret key in keystore: {ty}"),
            format!("Secret key entry '{alias}' ({ty}) in {path}."),
            CryptoAssetType::EncryptionKey,
            format!("secret key ({alias})"),
            Some(ty.to_string()),
            (bits > 0).then_some(bits),
            weak.then(|| "Replace with AES-256 / HMAC-SHA-256 or stronger.".to_string()),
            meta.0,
        );
    }

    fn legacy_keystore(
        &mut self,
        path: &str,
        format: &str,
        ks: &jks::Keystore,
        integrity: Option<&str>,
    ) {
        let mut meta = Meta::new(format);
        if let Some(i) = integrity {
            meta.set("store_integrity", i);
        }
        meta.set("entries", &ks.entries.len().to_string());
        meta.set("declared_entries", &ks.declared_entries.to_string());
        meta.set("store_version", &ks.version.to_string());
        self.push(
            path,
            FindingCategory::WeakAlgorithm,
            FindingSeverity::Low,
            PqcStatus::ClassicalWeak,
            format!("Legacy {} keystore format", format.to_uppercase()),
            format!(
                "{path} is a {} keystore: key entries use proprietary password-based protection \
                 and the file integrity check is a bare SHA-1 digest.",
                format.to_uppercase()
            ),
            CryptoAssetType::EncryptionKey,
            format!("{} keystore", format.to_uppercase()),
            Some(format.to_uppercase()),
            None,
            Some(
                "Convert to PKCS#12 with PBES2: keytool -importkeystore -srckeystore <file> \
                 -destkeystore <file>.p12 -deststoretype PKCS12."
                    .to_string(),
            ),
            meta.0,
        );
    }

    fn unparsed(&mut self, path: &str, format: &str) {
        tracing::debug!(path, format, "keystore: could not parse key structure");
    }
}

fn apply_protection(meta: &mut Meta, p: &Protection) {
    meta.set("protection", &p.scheme);
    if let Some(k) = &p.kdf {
        meta.set("kdf", k);
    }
    if let Some(c) = &p.cipher {
        meta.set("cipher", c);
    }
    if let Some(i) = p.iterations {
        meta.set("kdf_iterations", &i.to_string());
    }
}

#[cfg(test)]
mod tests;
