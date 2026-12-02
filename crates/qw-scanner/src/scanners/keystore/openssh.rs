//! OpenSSH key formats: `openssh-key-v1` private keys and public-key lines
//! (`*.pub`, `authorized_keys`, `known_hosts`). Only the public blob — which
//! the private-key container stores in clear — is ever decoded.

use super::der::{bit_len, Family, KeyInfo};
use base64::Engine;
use sha2::{Digest, Sha256};

const MAGIC: &[u8] = b"openssh-key-v1\0";

/// Big-endian SSH wire reader.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn u32(&mut self) -> Option<u32> {
        let b = self.0.get(..4)?;
        self.0 = &self.0[4..];
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let s = self.0.get(..n)?;
        self.0 = &self.0[n..];
        Some(s)
    }
}

/// An identified OpenSSH key (public half).
#[derive(Debug, Clone)]
pub struct SshKey {
    pub key_type: String,
    pub info: KeyInfo,
    /// `SHA256:<base64 no padding>` exactly as `ssh-keygen -l` prints it.
    pub fingerprint: String,
}

/// Decoded `openssh-key-v1` header.
#[derive(Debug, Clone)]
pub struct SshPrivateKey {
    pub cipher: String,
    pub kdf: String,
    pub kdf_rounds: Option<u32>,
    pub keys: Vec<SshKey>,
}

impl SshPrivateKey {
    pub fn encrypted(&self) -> bool {
        self.cipher != "none"
    }
}

/// `ssh-keygen`-style fingerprint of a public key blob.
pub fn fingerprint(blob: &[u8]) -> String {
    format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(blob))
    )
}

/// Identify a public key blob (`string type, ...`).
pub fn parse_public_blob(blob: &[u8]) -> Option<SshKey> {
    let mut r = Reader(blob);
    let key_type = std::str::from_utf8(r.string()?).ok()?.to_string();
    let base = key_type.trim_end_matches("-cert-v01@openssh.com");
    let (family, algorithm, bits, curve) = match base {
        "ssh-rsa" => {
            let _e = r.string()?;
            let n = r.string()?;
            let b = bit_len(n);
            (Family::Rsa, format!("RSA-{b}"), Some(b), None)
        }
        "ssh-dss" => {
            let p = r.string()?;
            let b = bit_len(p);
            (Family::Dsa, format!("DSA-{b}"), Some(b), None)
        }
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => {
            (Family::Ed25519, "Ed25519".to_string(), Some(256), None)
        }
        "ssh-ed448" => (Family::Ed448, "Ed448".to_string(), Some(456), None),
        t if t.starts_with("ecdsa-sha2-") || t.starts_with("sk-ecdsa-sha2-") => {
            let curve_id = std::str::from_utf8(r.string()?).ok()?.to_string();
            let (c, b) = match curve_id.as_str() {
                "nistp256" => ("P256", 256),
                "nistp384" => ("P384", 384),
                "nistp521" => ("P521", 521),
                _ => ("unknown", 0),
            };
            (
                Family::Ec,
                format!("ECDSA-{c}"),
                (b > 0).then_some(b),
                Some(c.to_string()),
            )
        }
        _ => (Family::Unknown, key_type.clone(), None, None),
    };
    Some(SshKey {
        key_type,
        info: KeyInfo {
            family,
            algorithm,
            bits,
            curve,
            fingerprint: None,
        },
        fingerprint: fingerprint(blob),
    })
}

/// Decode the body (already base64-decoded) of an `OPENSSH PRIVATE KEY` block.
/// Reads only the clear header and public keys; the private section (which is
/// the encrypted part when a passphrase is set) is not parsed.
pub fn parse_private(der: &[u8]) -> Option<SshPrivateKey> {
    let rest = der.strip_prefix(MAGIC)?;
    let mut r = Reader(rest);
    let cipher = std::str::from_utf8(r.string()?).ok()?.to_string();
    let kdf = std::str::from_utf8(r.string()?).ok()?.to_string();
    let kdf_opts = r.string()?;
    let kdf_rounds = if kdf == "bcrypt" {
        let mut o = Reader(kdf_opts);
        o.string().and_then(|_salt| o.u32())
    } else {
        None
    };
    let n = r.u32()?;
    if n > 64 {
        return None;
    }
    let mut keys = Vec::new();
    for _ in 0..n {
        if let Some(k) = parse_public_blob(r.string()?) {
            keys.push(k);
        }
    }
    Some(SshPrivateKey {
        cipher,
        kdf,
        kdf_rounds,
        keys,
    })
}

fn looks_like_key_type(t: &str) -> bool {
    matches!(t, "ssh-rsa" | "ssh-dss" | "ssh-ed25519" | "ssh-ed448")
        || t.starts_with("ecdsa-sha2-")
        || t.starts_with("sk-")
        || t.ends_with("-cert-v01@openssh.com")
}

/// Public keys in a text file of OpenSSH key lines (`.pub`, authorized_keys
/// with options, known_hosts with host patterns). A line counts only when the
/// base64 blob decodes and its embedded type matches the declared type.
pub fn parse_public_lines(text: &str) -> Vec<SshKey> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        for i in 0..toks.len().saturating_sub(1) {
            if !looks_like_key_type(toks[i]) {
                continue;
            }
            let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(toks[i + 1]) else {
                continue;
            };
            if let Some(k) = parse_public_blob(&blob) {
                if k.key_type == toks[i] {
                    out.push(k);
                    break;
                }
            }
        }
    }
    out
}
