//! OpenSSF model-signing / Sigstore bundles next to a model.
//!
//! Inventory only: the bundle is parsed to learn *what* signed the model (the
//! signing certificate's key algorithm and identity) and which file digests it
//! lists. The signature itself is NOT verified — no Fulcio chain, Rekor
//! inclusion proof or DSSE signature check is performed.

use base64::Engine;
use std::path::{Path, PathBuf};

const MAX_BUNDLE: u64 = 8 * 1024 * 1024;
const MAX_BUNDLES_PER_DIR: usize = 64;
const MAX_DIGESTS: usize = 100_000;
const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle";

#[derive(Debug, Clone, Default)]
pub struct Bundle {
    pub file: PathBuf,
    /// Signing key algorithm, e.g. `ECDSA-P256`, `RSA-3072`, `ML-DSA-65`.
    pub algorithm: Option<String>,
    pub key_bits: Option<u32>,
    /// SAN email / URI, else subject CN.
    pub identity: Option<String>,
    /// `verificationMaterial.publicKey.hint` when no certificate is present.
    pub key_hint: Option<String>,
    /// `(name, lowercase hex sha256)` from the in-toto statement.
    pub digests: Vec<(String, String)>,
    /// `messageSignature.messageDigest` (blob signatures), lowercase hex.
    pub message_digest: Option<String>,
}

/// Signature material found in one directory.
#[derive(Debug, Default)]
pub struct DirSigs {
    pub bundles: Vec<Bundle>,
    /// Signature-named files that are not Sigstore bundles (GPG, raw cosign...).
    pub others: Vec<PathBuf>,
}

fn is_sig_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.ends_with(".sig") || n.ends_with(".sigstore") || n.ends_with(".sigstore.json")
}

/// Strip a signature suffix: `model.safetensors.sig` -> `model.safetensors`.
pub fn signed_stem(name: &str) -> &str {
    let lower = name.to_ascii_lowercase();
    for suf in [".sigstore.json", ".sigstore", ".sig"] {
        if lower.ends_with(suf) {
            return &name[..name.len() - suf.len()];
        }
    }
    name
}

pub fn load_dir(dir: &Path) -> DirSigs {
    let mut out = DirSigs::default();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        if out.bundles.len() + out.others.len() >= MAX_BUNDLES_PER_DIR {
            break;
        }
        let name = e.file_name().to_string_lossy().to_string();
        if !is_sig_name(&name) {
            continue;
        }
        let path = e.path();
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let parsed = (meta.len() <= MAX_BUNDLE)
            .then(|| std::fs::read(&path).ok())
            .flatten()
            .and_then(|b| parse_bundle(&b));
        match parsed {
            Some(mut b) => {
                b.file = path;
                out.bundles.push(b);
            }
            None => out.others.push(path),
        }
    }
    out
}

fn b64(s: &str) -> Option<Vec<u8>> {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&t))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&t))
        .ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Normalise a SHA-256 digest given as hex, `sha256:<hex>` or base64.
pub fn norm_digest(s: &str) -> Option<String> {
    let t = s.trim();
    let t = t.strip_prefix("sha256:").unwrap_or(t);
    if t.len() == 64 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return Some(t.to_ascii_lowercase());
    }
    b64(t).filter(|b| b.len() == 32).map(|b| hex(&b))
}

/// Parse a Sigstore bundle; `None` when the JSON is not one.
pub fn parse_bundle(bytes: &[u8]) -> Option<Bundle> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let mt = v.get("mediaType")?.as_str()?;
    if !mt.starts_with(BUNDLE_MEDIA_TYPE) {
        return None;
    }
    let mut b = Bundle::default();
    let vm = v.get("verificationMaterial");
    let raw = vm
        .and_then(|m| m.pointer("/certificate/rawBytes"))
        .or_else(|| vm.and_then(|m| m.pointer("/x509CertificateChain/certificates/0/rawBytes")))
        .and_then(|r| r.as_str())
        .and_then(b64);
    if let Some(der) = raw {
        if let Some((alg, bits, id)) = cert_info(&der) {
            b.algorithm = Some(alg);
            b.key_bits = bits;
            b.identity = id;
        }
    }
    b.key_hint = vm
        .and_then(|m| m.pointer("/publicKey/hint"))
        .and_then(|h| h.as_str())
        .filter(|h| !h.is_empty())
        .map(str::to_string);

    if let Some(payload) = v
        .pointer("/dsseEnvelope/payload")
        .and_then(|p| p.as_str())
        .and_then(b64)
    {
        if let Ok(stmt) = serde_json::from_slice::<serde_json::Value>(&payload) {
            collect_digests(&stmt, &mut b.digests);
        }
    }
    let md = v.pointer("/messageSignature/messageDigest");
    let md_alg = md
        .and_then(|m| m.get("algorithm"))
        .and_then(|a| a.as_str())
        .unwrap_or("SHA2_256");
    if md_alg.to_ascii_uppercase().contains("256") {
        b.message_digest = md
            .and_then(|m| m.get("digest"))
            .and_then(|d| d.as_str())
            .and_then(norm_digest);
    }
    Some(b)
}

/// `predicate.resources[]` (OpenSSF model-signing) and `subject[]` digests.
fn collect_digests(stmt: &serde_json::Value, out: &mut Vec<(String, String)>) {
    if let Some(res) = stmt
        .pointer("/predicate/resources")
        .and_then(|r| r.as_array())
    {
        for r in res.iter().take(MAX_DIGESTS) {
            let alg = r
                .get("algorithm")
                .and_then(|a| a.as_str())
                .unwrap_or("sha256")
                .to_ascii_lowercase();
            if !(alg.contains("sha256") || alg.contains("sha2_256") || alg.contains("sha-256")) {
                continue;
            }
            let name = r.get("name").and_then(|n| n.as_str());
            let digest = r.get("digest").and_then(|d| match d {
                serde_json::Value::String(s) => Some(s.as_str()),
                serde_json::Value::Object(o) => o.get("sha256").and_then(|s| s.as_str()),
                _ => None,
            });
            if let (Some(n), Some(d)) = (name, digest.and_then(norm_digest)) {
                out.push((n.replace('\\', "/"), d));
            }
        }
    }
    if let Some(subj) = stmt.get("subject").and_then(|s| s.as_array()) {
        for s in subj.iter().take(MAX_DIGESTS) {
            let name = s.get("name").and_then(|n| n.as_str());
            let digest = s.pointer("/digest/sha256").and_then(|d| d.as_str());
            if let (Some(n), Some(d)) = (name, digest.and_then(norm_digest)) {
                out.push((n.replace('\\', "/"), d));
            }
        }
    }
}

/// Is this algorithm name post-quantum (or stateful hash-based)?
pub fn is_pqc(alg: &str) -> bool {
    let a = alg.to_ascii_uppercase();
    a.starts_with("ML-DSA")
        || a.starts_with("SLH-DSA")
        || a.starts_with("HSS-LMS")
        || a.starts_with("LMS")
        || a.starts_with("XMSS")
}

/// (key algorithm, key bits, identity) of a DER certificate.
pub fn cert_info(der: &[u8]) -> Option<(String, Option<u32>, Option<String>)> {
    use x509_parser::public_key::PublicKey;

    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    let spki = c.public_key();
    let oid = spki.algorithm.algorithm.to_string();
    let (alg, bits): (String, Option<u32>) = match oid.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let bits = match spki.parsed() {
                Ok(PublicKey::RSA(r)) => Some(r.key_size() as u32),
                _ => None,
            };
            (
                bits.map_or_else(|| "RSA".to_string(), |b| format!("RSA-{b}")),
                bits,
            )
        }
        "1.2.840.10045.2.1" => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_string());
            match curve.as_deref() {
                Some("1.2.840.10045.3.1.7") => ("ECDSA-P256".into(), Some(256)),
                Some("1.3.132.0.34") => ("ECDSA-P384".into(), Some(384)),
                Some("1.3.132.0.35") => ("ECDSA-P521".into(), Some(521)),
                Some("1.3.132.0.10") => ("ECDSA-secp256k1".into(), Some(256)),
                _ => ("ECDSA".into(), None),
            }
        }
        "1.3.101.112" => ("Ed25519".into(), Some(256)),
        "1.3.101.113" => ("Ed448".into(), Some(456)),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44".into(), None),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65".into(), None),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87".into(), None),
        o if o.starts_with("2.16.840.1.101.3.4.3.") => {
            let n: u32 = o.rsplit('.').next()?.parse().ok()?;
            let name = match n {
                20 => "SLH-DSA-SHA2-128s",
                21 => "SLH-DSA-SHA2-128f",
                22 => "SLH-DSA-SHA2-192s",
                23 => "SLH-DSA-SHA2-192f",
                24 => "SLH-DSA-SHA2-256s",
                25 => "SLH-DSA-SHA2-256f",
                26 => "SLH-DSA-SHAKE-128s",
                27 => "SLH-DSA-SHAKE-128f",
                28 => "SLH-DSA-SHAKE-192s",
                29 => "SLH-DSA-SHAKE-192f",
                30 => "SLH-DSA-SHAKE-256s",
                31 => "SLH-DSA-SHAKE-256f",
                _ => return Some((crate::algorithms::resolve(o), None, identity(&c))),
            };
            (name.into(), None)
        }
        "1.2.840.113549.1.9.16.3.17" => ("HSS-LMS".into(), None),
        "1.3.6.1.5.5.7.6.34" => ("XMSS".into(), None),
        "1.3.6.1.5.5.7.6.35" => ("XMSS^MT".into(), None),
        o => (crate::algorithms::resolve(o), None),
    };
    Some((alg, bits, identity(&c)))
}

fn identity(c: &x509_parser::certificate::X509Certificate<'_>) -> Option<String> {
    use x509_parser::extensions::GeneralName;
    let mut email = None;
    let mut uri = None;
    if let Ok(Some(san)) = c.subject_alternative_name() {
        for gn in &san.value.general_names {
            match gn {
                GeneralName::RFC822Name(e) if email.is_none() => email = Some(e.to_string()),
                GeneralName::URI(u) if uri.is_none() => uri = Some(u.to_string()),
                _ => {}
            }
        }
    }
    email.or(uri).or_else(|| {
        c.subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_string)
    })
}
