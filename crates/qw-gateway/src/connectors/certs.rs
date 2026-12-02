//! Certificate / key facts shared by the passive-TLS, Vault PKI and
//! cert-manager connectors, and their PQC classification.

use chrono::{DateTime, Utc};
use qw_scanner::PqcStatus;
use serde::{Deserialize, Serialize};

/// What we know about one certificate. Every field is optional except the
/// algorithms' display strings, because sources differ in what they log
/// (Zeek's x509.log has key/sig algorithms; Suricata's default TLS event has
/// only subject/issuer/validity unless the certificate itself is logged).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CertFacts {
    pub subject: String,
    pub issuer: String,
    /// Signature algorithm (e.g. "RSA-SHA256", "ecdsa-with-SHA256", "ML-DSA-65").
    pub sig_alg: String,
    /// Subject public-key algorithm (e.g. "RSA", "ECDSA", "Ed25519", "ML-DSA-65").
    pub key_alg: String,
    pub key_bits: Option<u32>,
    /// Named curve for EC keys (e.g. "P-256").
    pub curve: Option<String>,
    pub not_after: Option<DateTime<Utc>>,
    pub serial: Option<String>,
    pub is_ca: bool,
}

impl CertFacts {
    /// PQC status: the worse of the key algorithm and the signature algorithm
    /// (a PQ key under a classical signature is still forgeable, and vice versa).
    pub fn pqc_status(&self) -> PqcStatus {
        worst(
            classify_key(&self.key_alg, self.key_bits),
            classify_signature(&self.sig_alg),
        )
    }

    /// "RSA-2048", "ECDSA P-256", "ML-DSA-65"…
    pub fn key_label(&self) -> String {
        let mut s = if self.key_alg.is_empty() {
            "unknown".to_string()
        } else {
            self.key_alg.clone()
        };
        if let Some(c) = &self.curve {
            s.push(' ');
            s.push_str(c);
        } else if let Some(b) = self.key_bits {
            if !key_family_is_sized(&s) {
                s.push_str(&format!("-{b}"));
            }
        }
        s
    }
}

fn key_family_is_sized(alg: &str) -> bool {
    let a = alg.to_ascii_lowercase();
    a.contains("ml-dsa") || a.contains("ed25519") || a.contains("ed448") || a.contains("ml-kem")
}

/// Rank for "worst wins" combination. Unknown never wins over a real verdict.
fn rank(s: PqcStatus) -> u8 {
    match s {
        PqcStatus::ClassicalWeak => 0,
        PqcStatus::ClassicalSecure => 1,
        PqcStatus::Hybrid => 2,
        PqcStatus::PqcReady => 3,
        PqcStatus::Unknown => 4,
    }
}

/// The worse of two statuses, ignoring `Unknown` unless both are unknown.
pub fn worst(a: PqcStatus, b: PqcStatus) -> PqcStatus {
    if rank(a) <= rank(b) {
        a
    } else {
        b
    }
}

/// Parse a PQC status string as stored on asset rows.
pub fn parse_status(s: &str) -> PqcStatus {
    match s {
        "pqc_ready" => PqcStatus::PqcReady,
        "hybrid" => PqcStatus::Hybrid,
        "classical_secure" => PqcStatus::ClassicalSecure,
        "classical_weak" => PqcStatus::ClassicalWeak,
        _ => PqcStatus::Unknown,
    }
}

fn norm(s: &str) -> String {
    s.to_ascii_lowercase().replace(['_', ' '], "-")
}

fn is_pq_name(a: &str) -> bool {
    a.contains("ml-dsa")
        || a.contains("mldsa")
        || a.contains("dilithium")
        || a.contains("slh-dsa")
        || a.contains("sphincs")
        || a.contains("falcon")
        || a.contains("fn-dsa")
        || a.contains("ml-kem")
        || a.contains("mlkem")
        || a.contains("kyber")
}

fn is_classical_name(a: &str) -> bool {
    a.contains("rsa")
        || a.contains("ec")
        || a.contains("ed25519")
        || a.contains("ed448")
        || a.contains("p-256")
        || a.contains("p-384")
        || a.contains("secp")
        || a.contains("prime256")
}

/// Classify a public-key algorithm (+ size). Accepts the spellings the
/// sources use: Zeek (`rsa`, `ecdsa`, `rsaEncryption`, `id-ecPublicKey`),
/// Vault (`rsa`, `ec`, `ed25519`, `any`), cert-manager (`RSA`, `ECDSA`,
/// `Ed25519`) and x509-parser-resolved names.
pub fn classify_key(alg: &str, bits: Option<u32>) -> PqcStatus {
    let a = norm(alg);
    if a.is_empty() || a == "unknown" || a == "any" {
        return PqcStatus::Unknown;
    }
    if is_pq_name(&a) {
        // Composite / hybrid keys pair a PQ algorithm with a classical one.
        return if is_classical_name(&a.replace("mldsa", "").replace("ml-dsa", "")) {
            PqcStatus::Hybrid
        } else {
            PqcStatus::PqcReady
        };
    }
    if a.contains("rsa") {
        return match bits {
            Some(b) if b < 2048 => PqcStatus::ClassicalWeak,
            _ => PqcStatus::ClassicalSecure,
        };
    }
    if a.contains("ed25519") || a.contains("ed448") {
        return PqcStatus::ClassicalSecure;
    }
    if a == "ec" || a.contains("ecdsa") || a.contains("ecpublickey") || a.starts_with("ec-") {
        return match bits {
            Some(b) if b < 224 => PqcStatus::ClassicalWeak,
            _ => PqcStatus::ClassicalSecure,
        };
    }
    if a.contains("dsa") {
        // Finite-field DSA: withdrawn by FIPS 186-5 for signing.
        return PqcStatus::ClassicalWeak;
    }
    PqcStatus::Unknown
}

/// Classify a certificate signature algorithm string (any spelling).
pub fn classify_signature(sig: &str) -> PqcStatus {
    let a = norm(sig);
    if a.is_empty() {
        return PqcStatus::Unknown;
    }
    if a.contains("md5") || a.contains("sha1") || a.contains("sha-1") || a.contains("md2") {
        return PqcStatus::ClassicalWeak;
    }
    if is_pq_name(&a) {
        return if is_classical_name(&a.replace("mldsa", "").replace("ml-dsa", "")) {
            PqcStatus::Hybrid
        } else {
            PqcStatus::PqcReady
        };
    }
    if a.contains("rsa")
        || a.contains("ecdsa")
        || a.contains("ed25519")
        || a.contains("ed448")
        || a.contains("pss")
    {
        return PqcStatus::ClassicalSecure;
    }
    if a.contains("dsa") {
        return PqcStatus::ClassicalWeak;
    }
    PqcStatus::Unknown
}

fn curve_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        "1.3.132.0.35" => "P-521",
        "1.3.132.0.10" => "secp256k1",
        "1.2.840.10045.3.1.1" => "P-192",
        "1.3.132.0.33" => "P-224",
        "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1",
        "1.3.36.3.3.2.8.1.1.11" => "brainpoolP384r1",
        "1.3.36.3.3.2.8.1.1.13" => "brainpoolP512r1",
        _ => return None,
    })
}

fn curve_bits(curve: &str) -> Option<u32> {
    Some(match curve {
        "P-192" => 192,
        "P-224" => 224,
        "P-256" | "secp256k1" | "brainpoolP256r1" => 256,
        "P-384" | "brainpoolP384r1" => 384,
        "P-521" => 521,
        "brainpoolP512r1" => 512,
        _ => return None,
    })
}

/// Parse one certificate (PEM or DER) into [`CertFacts`].
pub fn parse_cert(bytes: &[u8]) -> Option<CertFacts> {
    let trimmed = trim_ascii_start(bytes);
    let der: Vec<u8> = if trimmed.starts_with(b"-----BEGIN") {
        let (_, pem) = x509_parser::pem::parse_x509_pem(trimmed).ok()?;
        pem.contents
    } else {
        bytes.to_vec()
    };
    let (_, cert) = x509_parser::parse_x509_certificate(&der).ok()?;

    let sig_alg = qw_scanner::resolve_algorithm(&cert.signature_algorithm.algorithm.to_string());
    let spki = cert.public_key();
    let key_oid = spki.algorithm.algorithm.to_string();
    let mut key_alg = qw_scanner::resolve_algorithm(&key_oid);
    let mut curve = None;
    let mut key_bits = None;
    match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => {
            key_alg = "RSA".into();
            key_bits = Some(rsa.key_size() as u32);
        }
        Ok(x509_parser::public_key::PublicKey::EC(_)) => {
            key_alg = "ECDSA".into();
            let c = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .and_then(|oid| curve_name(&oid.to_string()));
            key_bits = c.and_then(curve_bits);
            curve = c.map(str::to_string);
        }
        Ok(x509_parser::public_key::PublicKey::DSA(_)) => key_alg = "DSA".into(),
        _ => {}
    }
    let na = cert.validity().not_after.to_datetime();
    let not_after = DateTime::<Utc>::from_timestamp(na.unix_timestamp(), 0);
    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|bc| bc.value.ca)
        .unwrap_or(false);
    Some(CertFacts {
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        sig_alg,
        key_alg,
        key_bits,
        curve,
        not_after,
        serial: Some(cert.raw_serial_as_string()),
        is_ca,
    })
}

/// Parse every certificate in a PEM bundle.
pub fn parse_pem_bundle(pem: &str) -> Vec<CertFacts> {
    let mut out = Vec::new();
    for block in pem.split_inclusive("-----END CERTIFICATE-----") {
        if let Some(start) = block.find("-----BEGIN CERTIFICATE-----") {
            if let Some(f) = parse_cert(&block.as_bytes()[start..]) {
                out.push(f);
            }
        }
    }
    out
}

fn trim_ascii_start(b: &[u8]) -> &[u8] {
    let n = b.iter().take_while(|c| c.is_ascii_whitespace()).count();
    &b[n..]
}

/// Days until `not_after` (negative when expired).
pub fn days_left(not_after: Option<DateTime<Utc>>, now: DateTime<Utc>) -> Option<i64> {
    not_after.map(|na| (na - now).num_days())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A real self-signed RSA-2048 CA (CN=Test Cluster CA), valid 2026-2036.
    pub const RSA_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIDFTCCAf2gAwIBAgIUD1HRMBH5R1xtTQH47JRyk8ByGpkwDQYJKoZIhvcNAQEL\n\
BQAwGjEYMBYGA1UEAwwPVGVzdCBDbHVzdGVyIENBMB4XDTI2MDcxOTExMzU1OFoX\n\
DTM2MDcxNjExMzU1OFowGjEYMBYGA1UEAwwPVGVzdCBDbHVzdGVyIENBMIIBIjAN\n\
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyOnlSQiFIK6DYVbyEa4TjojX0akE\n\
z2KrdDyjhn36XWShO+C6gl/ttO/JODMzXiGh4tZJur0l48776eqwjw+YoABLfACn\n\
lkrJZGqoqNFPCW+b9LX4tzileXlFqV1BhJw2wj2vaphpptrj8hJDUKHdFMG6eq8i\n\
5UZkO26/aq6xvhDJjZPy4vBeaKLZ7C1AfAGVJx7esoP4eelwhNKaJLK3h6cQj4QG\n\
gtKAjUJPEKn1fyM5/u4SjdKD4ZliyGDG3XfRxGHZBjxObXRVHDHwJMWOvqwjYROL\n\
sSevEEdMvNjGTrNUlFWUGaGhMt7wGqPj7HF0wFD1ZdlLrf/EYVkXjwUbBwIDAQAB\n\
o1MwUTAdBgNVHQ4EFgQUjTokHADF9rW2Ar8EP7SoFs79C10wHwYDVR0jBBgwFoAU\n\
jTokHADF9rW2Ar8EP7SoFs79C10wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0B\n\
AQsFAAOCAQEATomN+Gebo6XeOHbcjL4YpgzjN2H1MXA4Xn8mSvJl70//dE4Dgqjk\n\
dPYaj6L3EXxKacoKvbv/y3OJT2JCMyj5/ThMuDTeg+5wIUQZ6q9tE5Bh4k5sCiGh\n\
2OrYvB749o5bp+Ety8BYXVHhdLF1O53LTYq06SVSVN4plx2U0gPZFc+osvU5ZLEE\n\
WeFl4vVkY7CSuRM73x81akfRkvcs1Ip4lngMKaAK1eDIQqQ/tM5wCnYo4wu5br3o\n\
sJLSvYeWo4wsir4nrbyDCrhgfE5W3dGCC5enlCZxaUvZsZjFr92m99LoLJOCjfWT\n\
O91JZXXhjXF9iyUT7C1fJoyohb8sKcEcpA==\n\
-----END CERTIFICATE-----\n";

    #[test]
    fn parses_a_real_rsa_ca() {
        let f = parse_cert(RSA_CA_PEM.as_bytes()).expect("parses");
        assert_eq!(f.key_alg, "RSA");
        assert_eq!(f.key_bits, Some(2048));
        assert_eq!(f.sig_alg, "RSA-SHA256");
        assert!(f.is_ca);
        assert!(f.subject.contains("Test Cluster CA"));
        assert_eq!(f.key_label(), "RSA-2048");
        assert_eq!(f.pqc_status(), PqcStatus::ClassicalSecure);
        assert_eq!(
            parse_pem_bundle(&format!("{RSA_CA_PEM}{RSA_CA_PEM}")).len(),
            2
        );
    }

    #[test]
    fn generated_ecdsa_cert_reports_curve() {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["svc.internal".into()])
            .unwrap()
            .self_signed(&kp)
            .unwrap();
        let f = parse_cert(cert.pem().as_bytes()).unwrap();
        assert_eq!(f.key_alg, "ECDSA");
        assert_eq!(f.curve.as_deref(), Some("P-384"));
        assert_eq!(f.key_bits, Some(384));
        assert_eq!(f.sig_alg, "ECDSA-SHA384");
        assert_eq!(f.key_label(), "ECDSA P-384");
        assert!(!f.is_ca);
    }

    #[test]
    fn key_classification_across_source_spellings() {
        assert_eq!(classify_key("rsa", Some(1024)), PqcStatus::ClassicalWeak);
        assert_eq!(
            classify_key("rsaEncryption", Some(4096)),
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            classify_key("id-ecPublicKey", Some(256)),
            PqcStatus::ClassicalSecure
        );
        assert_eq!(classify_key("ec", Some(256)), PqcStatus::ClassicalSecure);
        assert_eq!(classify_key("Ed25519", None), PqcStatus::ClassicalSecure);
        assert_eq!(classify_key("ML-DSA-65", None), PqcStatus::PqcReady);
        assert_eq!(classify_key("ml-dsa", None), PqcStatus::PqcReady);
        assert_eq!(
            classify_key("MLDSA65-ECDSA-P256-SHA512", None),
            PqcStatus::Hybrid
        );
        assert_eq!(classify_key("dsa", Some(2048)), PqcStatus::ClassicalWeak);
        assert_eq!(classify_key("any", None), PqcStatus::Unknown);
        assert_eq!(classify_key("", None), PqcStatus::Unknown);
    }

    #[test]
    fn signature_classification() {
        assert_eq!(
            classify_signature("sha256WithRSAEncryption"),
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            classify_signature("ecdsa-with-SHA384"),
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            classify_signature("sha1WithRSAEncryption"),
            PqcStatus::ClassicalWeak
        );
        assert_eq!(classify_signature("ML-DSA-87"), PqcStatus::PqcReady);
        assert_eq!(classify_signature(""), PqcStatus::Unknown);
    }

    #[test]
    fn worst_ignores_unknown() {
        assert_eq!(
            worst(PqcStatus::Unknown, PqcStatus::Hybrid),
            PqcStatus::Hybrid
        );
        assert_eq!(
            worst(PqcStatus::PqcReady, PqcStatus::ClassicalWeak),
            PqcStatus::ClassicalWeak
        );
        assert_eq!(
            worst(PqcStatus::Unknown, PqcStatus::Unknown),
            PqcStatus::Unknown
        );
    }
}
