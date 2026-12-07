//! Signer-key pinning for the offline verifiers.
//!
//! Evidence packs and CBOM attestations carry the ML-DSA-65 public key that
//! signed them. Checking a signature against that embedded key only proves the
//! document is unmodified and self-consistent: anyone can re-sign an edited
//! document with a key of their own and embed that key instead. Proving *who*
//! signed it needs a trust anchor obtained out of band: the gateway's public
//! key file (`keys/gateway_public.key`) or its SHA3-256 fingerprint (shown by
//! `GET /api/config` as `identity.fingerprint` and in the gateway's startup log).

use std::path::Path;

/// The signer key a verifier must see, as its SHA3-256 fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPin {
    /// Lowercase hex SHA3-256 of the ML-DSA-65 verifying key.
    pub fingerprint: String,
    /// Where the pin came from, for the report.
    pub source: String,
}

/// Outcome of comparing a document's signer key with the pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinResult {
    /// No `--public-key` / `--fingerprint` given: origin not established.
    NotPinned,
    /// The signer key is the pinned key.
    Match,
    /// The signer key is some other key.
    Mismatch { expected: String },
}

impl PinResult {
    pub fn ok(&self) -> bool {
        !matches!(self, PinResult::Mismatch { .. })
    }
    pub fn pinned(&self) -> bool {
        matches!(self, PinResult::Match)
    }
}

/// ML-DSA-65 verifying key length in bytes (FIPS 204).
const ML_DSA_65_PK_LEN: usize = 1952;

/// Decode a public key file: hex text (as `qw sign --pubkey-out` and the
/// release key write it) or raw bytes (as the gateway's `gateway_public.key`).
pub fn decode_public_key(raw: &[u8]) -> Vec<u8> {
    match hex::decode(String::from_utf8_lossy(raw).trim()) {
        Ok(b) if b.len() == ML_DSA_65_PK_LEN => b,
        _ => raw.to_vec(),
    }
}

/// Normalise a fingerprint: drop whitespace and `:` separators, lowercase, and
/// require 64 hex digits (SHA3-256).
pub fn normalize_fingerprint(fp: &str) -> anyhow::Result<String> {
    let s: String = fp
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>()
        .to_ascii_lowercase();
    if s.len() != 64 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("--fingerprint must be a 64-hex-digit SHA3-256 key fingerprint");
    }
    Ok(s)
}

/// Build the pin from `--public-key` and/or `--fingerprint`. When both are
/// given they must name the same key.
pub fn load(
    public_key: Option<&Path>,
    fingerprint: Option<&str>,
) -> anyhow::Result<Option<KeyPin>> {
    let from_file = match public_key {
        Some(p) => {
            let raw = std::fs::read(p)
                .map_err(|e| anyhow::anyhow!("--public-key {}: {e}", p.display()))?;
            let key = decode_public_key(&raw);
            if key.len() != ML_DSA_65_PK_LEN {
                anyhow::bail!(
                    "--public-key {}: not an ML-DSA-65 public key ({} bytes, expected {ML_DSA_65_PK_LEN})",
                    p.display(),
                    key.len()
                );
            }
            Some(KeyPin {
                fingerprint: qw_crypto::sha3_256_hex(&key),
                source: p.display().to_string(),
            })
        }
        None => None,
    };
    let from_fp = match fingerprint {
        Some(f) => Some(KeyPin {
            fingerprint: normalize_fingerprint(f)?,
            source: "--fingerprint".to_string(),
        }),
        None => None,
    };
    match (from_file, from_fp) {
        (Some(a), Some(b)) if a.fingerprint != b.fingerprint => anyhow::bail!(
            "--public-key {} has fingerprint {}, which is not the --fingerprint given ({})",
            a.source,
            a.fingerprint,
            b.fingerprint
        ),
        (Some(a), _) => Ok(Some(a)),
        (None, b) => Ok(b),
    }
}

/// Compare the fingerprint of the key that produced the signature with the pin.
pub fn check(pin: Option<&KeyPin>, signer_fingerprint: &str) -> PinResult {
    match pin {
        None => PinResult::NotPinned,
        Some(p) if p.fingerprint == signer_fingerprint => PinResult::Match,
        Some(p) => PinResult::Mismatch {
            expected: p.fingerprint.clone(),
        },
    }
}

/// The report line for the pin check.
pub fn describe(result: &PinResult, pin: Option<&KeyPin>) -> String {
    match result {
        PinResult::Match => format!(
            "PINNED — matches {}",
            pin.map(|p| p.source.as_str()).unwrap_or("?")
        ),
        PinResult::Mismatch { expected } => format!("NOT THE PINNED KEY — expected {expected}"),
        PinResult::NotPinned => {
            "not pinned (pass --public-key or --fingerprint to prove who signed it)".to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> (Vec<u8>, String) {
        let id = qw_crypto::GatewayIdentity::from_seed(&[7u8; 32]).unwrap();
        let pk = id.public_key_bytes();
        let fp = qw_crypto::sha3_256_hex(&pk);
        assert_eq!(fp, id.fingerprint);
        (pk, fp)
    }

    #[test]
    fn public_key_file_raw_or_hex_pins_the_same_fingerprint() {
        let (pk, fp) = key();
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("raw.key");
        let hexf = dir.path().join("hex.pub");
        std::fs::write(&raw, &pk).unwrap();
        std::fs::write(&hexf, format!("{}\n", hex::encode(&pk))).unwrap();
        assert_eq!(
            load(Some(raw.as_path()), None)
                .unwrap()
                .unwrap()
                .fingerprint,
            fp
        );
        assert_eq!(
            load(Some(hexf.as_path()), None)
                .unwrap()
                .unwrap()
                .fingerprint,
            fp
        );
    }

    #[test]
    fn fingerprint_is_normalised() {
        let (_, fp) = key();
        let spaced = fp
            .to_uppercase()
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(load(None, Some(&spaced)).unwrap().unwrap().fingerprint, fp);
        assert!(load(None, Some("abc")).is_err());
        assert!(load(None, Some(&"g".repeat(64))).is_err());
    }

    #[test]
    fn key_and_fingerprint_must_agree() {
        let (pk, fp) = key();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        std::fs::write(&p, &pk).unwrap();
        assert!(load(Some(p.as_path()), Some(&fp)).is_ok());
        assert!(load(Some(p.as_path()), Some(&"0".repeat(64))).is_err());
    }

    #[test]
    fn wrong_size_key_file_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("k");
        std::fs::write(&p, b"not a key").unwrap();
        assert!(load(Some(p.as_path()), None).is_err());
    }

    #[test]
    fn check_reports_match_mismatch_and_unpinned() {
        let (_, fp) = key();
        let pin = KeyPin {
            fingerprint: fp.clone(),
            source: "x".into(),
        };
        assert_eq!(check(None, &fp), PinResult::NotPinned);
        assert!(check(None, &fp).ok());
        assert_eq!(check(Some(&pin), &fp), PinResult::Match);
        let other = check(Some(&pin), &"0".repeat(64));
        assert!(!other.ok());
        assert!(!other.pinned());
    }
}
