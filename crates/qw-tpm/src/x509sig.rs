//! X.509 certificate signature checks for EK chains.
//!
//! `x509-parser`'s own `verify_signature` handles RSA, Ed25519 and ECDSA on
//! P-256 / P-384 only. TPM vendors' ECC roots are commonly ECDSA P-521 with
//! SHA-512 (STMicro STSAFE ECC Root CA 02, Infineon OPTIGA ECC Root CA 2/3,
//! Nuvoton NPCTxxx ECC521, Nations Technologies, Qualcomm), so ECDSA is
//! verified here for every NIST curve the TPM profile uses (P-256, P-384,
//! P-521) with any of SHA-256 / SHA-384 / SHA-512, and everything else is
//! handed to `x509-parser`.

use p256::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_parser::prelude::*;
use x509_parser::x509::SubjectPublicKeyInfo;

const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const P256: &str = "1.2.840.10045.3.1.7";
const P384: &str = "1.3.132.0.34";
const P521: &str = "1.3.132.0.35";

/// Whether `cert`'s signature verifies under `issuer` (the issuer's subject
/// public key info), or under its own key when `issuer` is `None`.
pub fn verify_cert_signature(
    cert: &X509Certificate<'_>,
    issuer: Option<&SubjectPublicKeyInfo<'_>>,
) -> bool {
    let spki = issuer.unwrap_or_else(|| cert.public_key());
    let sig_alg = cert.signature_algorithm.algorithm.to_id_string();
    let digest = match sig_alg.as_str() {
        ECDSA_SHA256 => Sha256::digest(cert.tbs_certificate.as_ref()).to_vec(),
        ECDSA_SHA384 => Sha384::digest(cert.tbs_certificate.as_ref()).to_vec(),
        ECDSA_SHA512 => Sha512::digest(cert.tbs_certificate.as_ref()).to_vec(),
        _ => return cert.verify_signature(issuer).is_ok(),
    };
    verify_ecdsa(spki, &digest, &cert.signature_value.data)
}

/// ECDSA verification of a precomputed digest with the key in `spki`.
fn verify_ecdsa(spki: &SubjectPublicKeyInfo<'_>, digest: &[u8], sig_der: &[u8]) -> bool {
    if spki.algorithm.algorithm.to_id_string() != EC_PUBLIC_KEY {
        return false;
    }
    let Some(curve) = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string())
    else {
        return false;
    };
    let point: &[u8] = &spki.subject_public_key.data;
    match curve.as_str() {
        P256 => {
            let (Ok(k), Ok(s)) = (
                p256::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p256::ecdsa::Signature::from_der(sig_der),
            ) else {
                return false;
            };
            k.verify_prehash(&fit(digest, 32), &s).is_ok()
        }
        P384 => {
            let (Ok(k), Ok(s)) = (
                p384::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p384::ecdsa::Signature::from_der(sig_der),
            ) else {
                return false;
            };
            k.verify_prehash(&fit(digest, 48), &s).is_ok()
        }
        P521 => {
            let (Ok(k), Ok(s)) = (
                p521::ecdsa::VerifyingKey::from_sec1_bytes(point),
                p521::ecdsa::Signature::from_der(sig_der),
            ) else {
                return false;
            };
            k.verify_prehash(&fit(digest, 66), &s).is_ok()
        }
        _ => false,
    }
}

/// A digest shorter than the curve's field is the same integer left-padded
/// with zeros (FIPS 186-5 6.4.2); `ecdsa` rejects digests under half the
/// field size (e.g. SHA-256 on P-521), so pad those. Longer digests are
/// truncated to the leftmost bits by `ecdsa` itself.
fn fit(digest: &[u8], field_bytes: usize) -> Vec<u8> {
    if digest.len() >= field_bytes {
        return digest.to_vec();
    }
    let mut v = vec![0u8; field_bytes - digest.len()];
    v.extend_from_slice(digest);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(der: &[u8]) -> X509Certificate<'_> {
        X509Certificate::from_der(der).unwrap().1
    }

    /// STMicroelectronics "STSAFE ECC Root CA 02": self-signed ECDSA P-521
    /// with SHA-512, from Microsoft's TrustedTpm.cab.
    #[test]
    fn p521_sha512_self_signed_root_verifies() {
        let der = include_bytes!("../testdata/vendor-certs/stsafe-ecc-root-ca-02.der");
        let c = parse(der);
        assert!(
            c.verify_signature(None).is_err(),
            "x509-parser gained P-521; drop this module?"
        );
        assert!(verify_cert_signature(&c, None));
    }

    #[test]
    fn tampered_p521_signature_fails() {
        let mut der = include_bytes!("../testdata/vendor-certs/stsafe-ecc-root-ca-02.der").to_vec();
        // Flip a byte inside the subject (part of the signed TBS).
        let pos = der.windows(7).position(|w| w == b"STSAFE ").unwrap();
        der[pos] ^= 0x20;
        let c = parse(&der);
        assert!(!verify_cert_signature(&c, None));
    }

    /// A P-384 intermediate signed with SHA-384 by the P-521 root (a digest
    /// shorter than the curve's field), and not by an unrelated key.
    #[test]
    fn p384_intermediate_verifies_under_p521_root() {
        let root_der = include_bytes!("../testdata/vendor-certs/stsafe-ecc-root-ca-02.der");
        let int_der =
            include_bytes!("../testdata/vendor-certs/stsafe-tpm-ecc-intermediate-ca-10.der");
        let (root, int) = (parse(root_der), parse(int_der));
        assert!(verify_cert_signature(&int, Some(root.public_key())));
        assert!(!verify_cert_signature(&int, None));
        assert!(!verify_cert_signature(&root, Some(int.public_key())));
    }

    #[test]
    fn short_digests_are_left_padded() {
        assert_eq!(fit(&[1, 2], 4), vec![0, 0, 1, 2]);
        assert_eq!(fit(&[1, 2, 3, 4, 5], 4), vec![1, 2, 3, 4, 5]);
    }
}
