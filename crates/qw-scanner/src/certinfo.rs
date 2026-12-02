//! Reusable X.509 certificate classification.
//!
//! The certificate *scanner* reads certs from disk, but the same
//! algorithm/PQC/expiry classification is needed anywhere a cert turns up —
//! e.g. a Kubernetes TLS secret pulled over the API. This module is that shared
//! core: bytes in, a classified summary out, with algorithm OIDs resolved to
//! human-readable names.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use crate::algorithms;
use crate::types::PqcStatus;

/// A classified certificate.
#[derive(Debug, Clone)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    /// Signature algorithm, OID-resolved (e.g. "ECDSA-SHA256").
    pub algorithm: String,
    pub pqc_status: PqcStatus,
    pub not_after: DateTime<Utc>,
    pub rsa_bits: Option<u32>,
}

/// Classify a certificate's PQC status from its signature algorithm + key size.
pub fn classify_signature(sig_alg_lower: &str, rsa_bits: Option<u32>) -> PqcStatus {
    if sig_alg_lower.contains("ml-dsa") || sig_alg_lower.contains("dilithium") {
        PqcStatus::PqcReady
    } else if sig_alg_lower.contains("ecdsa")
        || sig_alg_lower.contains("ed25519")
        || sig_alg_lower.contains("ed448")
    {
        PqcStatus::ClassicalSecure
    } else if sig_alg_lower.contains("rsa") {
        match rsa_bits {
            Some(bits) if bits < 2048 => PqcStatus::ClassicalWeak,
            _ => PqcStatus::ClassicalSecure,
        }
    } else if sig_alg_lower.contains("dsa") || sig_alg_lower.contains("sha1") {
        PqcStatus::ClassicalWeak
    } else {
        PqcStatus::Unknown
    }
}

/// Classify a PEM- or DER-encoded certificate. Returns `None` if it does not
/// parse as an X.509 certificate.
pub fn classify_cert(bytes: &[u8]) -> Option<CertSummary> {
    let der: Vec<u8> = if bytes.starts_with(b"-----BEGIN") {
        let (_, pem) = x509_parser::pem::parse_x509_pem(bytes).ok()?;
        pem.contents
    } else {
        bytes.to_vec()
    };

    let (_, parsed) = x509_parser::parse_x509_certificate(&der).ok()?;
    let algorithm = algorithms::resolve(&parsed.signature_algorithm.algorithm.to_string());
    let rsa_bits = match parsed.public_key().parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => Some(rsa.key_size() as u32),
        _ => None,
    };
    let pqc_status = classify_signature(&algorithm.to_lowercase(), rsa_bits);
    let na = parsed.validity().not_after.to_datetime();
    let not_after = DateTime::<Utc>::from_timestamp(na.unix_timestamp(), na.nanosecond())
        .unwrap_or_else(Utc::now);

    Some(CertSummary {
        subject: parsed.subject().to_string(),
        issuer: parsed.issuer().to_string(),
        algorithm,
        pqc_status,
        not_after,
        rsa_bits,
    })
}

/// Finding-metadata keys that identify a certificate / key, so the CBOM can
/// correlate the same asset seen through different sources (TLS endpoint,
/// Kubernetes secret, cloud certificate manager, keystore, host agent).
/// Connectors that meet certificates should emit these too.
pub mod meta {
    /// Lowercase hex SHA-256 of the certificate DER.
    pub const CERT_SHA256: &str = "cert_sha256";
    /// Lowercase hex SHA-256 of the DER SubjectPublicKeyInfo.
    pub const SPKI_SHA256: &str = "spki_sha256";
    pub const SUBJECT: &str = "subject";
    pub const ISSUER: &str = "issuer";
    pub const SERIAL: &str = "serial";
    /// RFC 3339.
    pub const NOT_BEFORE: &str = "not_before";
    /// RFC 3339.
    pub const NOT_AFTER: &str = "not_after";
    /// OID-resolved, curve-qualified for EC keys (e.g. `ECDSA P-256`).
    pub const PUBLIC_KEY_ALGORITHM: &str = "public_key_algorithm";
    pub const PUBLIC_KEY_BITS: &str = "public_key_bits";
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Identity and descriptive metadata for a PEM- or DER-encoded certificate,
/// under the [`meta`] keys. Empty if it does not parse.
pub fn cert_metadata(bytes: &[u8]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    let der: Vec<u8> = if bytes.starts_with(b"-----BEGIN") {
        match x509_parser::pem::parse_x509_pem(bytes) {
            Ok((_, pem)) => pem.contents,
            Err(_) => return m,
        }
    } else {
        bytes.to_vec()
    };
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(&der) else {
        return m;
    };
    let spki = parsed.public_key();
    m.insert(meta::CERT_SHA256.into(), sha256_hex(&der));
    m.insert(meta::SPKI_SHA256.into(), sha256_hex(spki.raw));
    m.insert(meta::SUBJECT.into(), parsed.subject().to_string());
    m.insert(meta::ISSUER.into(), parsed.issuer().to_string());
    m.insert(meta::SERIAL.into(), parsed.raw_serial_as_string());
    let ts = |t: x509_parser::time::ASN1Time| {
        let t = t.to_datetime();
        DateTime::<Utc>::from_timestamp(t.unix_timestamp(), 0).map(|d| d.to_rfc3339())
    };
    if let Some(v) = ts(parsed.validity().not_before) {
        m.insert(meta::NOT_BEFORE.into(), v);
    }
    if let Some(v) = ts(parsed.validity().not_after) {
        m.insert(meta::NOT_AFTER.into(), v);
    }
    // EC keys are identified by their curve (id-ecPublicKey + namedCurve).
    let alg_oid = spki.algorithm.algorithm.to_string();
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| algorithms::resolve(&o.to_string()))
        .filter(|n| !n.starts_with("unknown"));
    let key_alg = match curve {
        Some(c) if alg_oid == "1.2.840.10045.2.1" => c,
        _ => algorithms::resolve(&alg_oid),
    };
    m.insert(meta::PUBLIC_KEY_ALGORITHM.into(), key_alg);
    if let Ok(x509_parser::public_key::PublicKey::RSA(rsa)) = spki.parsed() {
        m.insert(meta::PUBLIC_KEY_BITS.into(), rsa.key_size().to_string());
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_signature_maps_families() {
        assert_eq!(
            classify_signature("ecdsa-sha256", None),
            PqcStatus::ClassicalSecure
        );
        assert_eq!(classify_signature("ml-dsa-65", None), PqcStatus::PqcReady);
        assert_eq!(
            classify_signature("rsa-sha256", Some(4096)),
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            classify_signature("rsa-sha1", Some(1024)),
            PqcStatus::ClassicalWeak
        );
        assert_eq!(
            classify_signature("dsa-sha1", None),
            PqcStatus::ClassicalWeak
        );
        assert_eq!(classify_signature("mystery", None), PqcStatus::Unknown);
    }

    #[test]
    fn cert_metadata_fingerprints_certificate_and_key() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["api.example.com".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = cert.der().to_vec();
        let m = cert_metadata(&der);
        assert_eq!(m[meta::CERT_SHA256], sha256_hex(&der));
        assert_eq!(m[meta::CERT_SHA256].len(), 64);
        assert_eq!(m[meta::SPKI_SHA256].len(), 64);
        assert_eq!(m[meta::PUBLIC_KEY_ALGORITHM], "ECDSA P-256");
        assert!(m.contains_key(meta::NOT_AFTER));
        // PEM and DER of the same certificate agree.
        assert_eq!(cert_metadata(cert.pem().as_bytes()), m);
        // A second certificate over the same key shares the SPKI fingerprint.
        let again = rcgen::CertificateParams::new(vec!["other.example.com".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let m2 = cert_metadata(again.der());
        assert_ne!(m2[meta::CERT_SHA256], m[meta::CERT_SHA256]);
        assert_eq!(m2[meta::SPKI_SHA256], m[meta::SPKI_SHA256]);
        assert!(cert_metadata(b"junk").is_empty());
    }

    #[test]
    fn garbage_bytes_do_not_parse() {
        assert!(classify_cert(b"not a certificate").is_none());
        assert!(
            classify_cert(b"-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----")
                .is_none()
        );
    }
}
