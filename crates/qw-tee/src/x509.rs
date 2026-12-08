//! The small amount of X.509 path validation the TEE verifiers need, done
//! with pure-Rust RustCrypto primitives (`p256`, `p384`, `rsa`) rather than
//! `x509-parser`'s `verify` feature, which cannot check RSASSA-PSS (the
//! algorithm AMD's ARK and ASK sign with).
//!
//! Supported certificate signature algorithms:
//!
//! * `ecdsa-with-SHA384` by a P-384 issuer key (the AWS Nitro PKI);
//! * `ecdsa-with-SHA256` by a P-256 issuer key (the Intel SGX / TDX PCK PKI);
//! * `RSASSA-PSS` with SHA-384, MGF1-SHA-384 by an RSA issuer key of at least
//!   2048 bits (the AMD ARK / ASK / ASVK and the VCEK / VLEK they issue).
//!
//! Anything else is rejected rather than skipped. The same algorithms verify
//! CRL signatures ([`verify_signature`] over a TBSCertList): Intel's PCK and
//! root CA CRLs are ECDSA P-256 / SHA-256, AMD's KDS CRLs RSASSA-PSS /
//! SHA-384.

use sha2::{Digest, Sha256, Sha384};
use x509_parser::der_parser::der::parse_der_sequence;
use x509_parser::prelude::*;
use x509_parser::signature_algorithm::SignatureAlgorithm;
use x509_parser::x509::AlgorithmIdentifier;

const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_RSASSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_MGF1: &str = "1.2.840.113549.1.1.8";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP384R1: &str = "1.3.132.0.34";
const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";

/// Minimum RSA modulus accepted for a certificate-issuing key.
const MIN_RSA_BITS: usize = 2048;

pub(crate) fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// Parse one DER certificate, rejecting trailing bytes.
pub(crate) fn parse(der: &[u8]) -> Result<X509Certificate<'_>, String> {
    match X509Certificate::from_der(der) {
        Ok(([], c)) => Ok(c),
        Ok(_) => Err("trailing bytes after DER certificate".into()),
        Err(e) => Err(format!("malformed X.509 certificate: {e}")),
    }
}

/// Short human-readable subject (the CN when there is one).
pub(crate) fn subject_cn(c: &X509Certificate) -> String {
    c.subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| c.subject().to_string())
}

/// The certificate's validity period must contain `at` (UNIX seconds).
pub(crate) fn check_validity(c: &X509Certificate, at: i64, what: &str) -> Result<(), String> {
    let nb = c.validity().not_before.timestamp();
    let na = c.validity().not_after.timestamp();
    if at < nb {
        return Err(format!(
            "{what} ('{}') is not yet valid at {at} (notBefore {nb})",
            subject_cn(c)
        ));
    }
    if at > na {
        return Err(format!(
            "{what} ('{}') expired before {at} (notAfter {na})",
            subject_cn(c)
        ));
    }
    Ok(())
}

/// An issuing certificate must be a CA (basicConstraints cA = TRUE) and, when
/// it carries keyUsage, be allowed to sign certificates.
pub(crate) fn require_ca(c: &X509Certificate, what: &str) -> Result<(), String> {
    let bc = c
        .basic_constraints()
        .map_err(|e| format!("{what}: bad basicConstraints: {e}"))?;
    if !bc.map(|b| b.value.ca).unwrap_or(false) {
        return Err(format!(
            "{what} ('{}') is not a CA certificate",
            subject_cn(c)
        ));
    }
    if let Ok(Some(ku)) = c.key_usage() {
        if !ku.value.key_cert_sign() {
            return Err(format!(
                "{what} ('{}') may not sign certificates (keyUsage)",
                subject_cn(c)
            ));
        }
    }
    Ok(())
}

/// The SEC1 point of an EC public key on the named curve `curve_oid`.
fn ec_point<'a>(c: &'a X509Certificate, curve_oid: &str, curve: &str) -> Result<&'a [u8], String> {
    let spki = c.public_key();
    if spki.algorithm.algorithm.to_id_string() != OID_EC_PUBLIC_KEY {
        return Err(format!(
            "'{}' does not carry an EC public key",
            subject_cn(c)
        ));
    }
    let named = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.as_oid().ok())
        .map(|o| o.to_id_string());
    if named.as_deref() != Some(curve_oid) {
        return Err(format!(
            "'{}' public key is not on NIST {curve}",
            subject_cn(c)
        ));
    }
    Ok(&spki.subject_public_key.data)
}

/// The P-384 ECDSA public key in a certificate's SubjectPublicKeyInfo.
pub(crate) fn p384_key(c: &X509Certificate) -> Result<p384::ecdsa::VerifyingKey, String> {
    p384::ecdsa::VerifyingKey::from_sec1_bytes(ec_point(c, OID_SECP384R1, "P-384")?)
        .map_err(|_| format!("'{}' has an invalid P-384 public key", subject_cn(c)))
}

/// The P-256 ECDSA public key in a certificate's SubjectPublicKeyInfo.
pub(crate) fn p256_key(c: &X509Certificate) -> Result<p256::ecdsa::VerifyingKey, String> {
    p256::ecdsa::VerifyingKey::from_sec1_bytes(ec_point(c, OID_PRIME256V1, "P-256")?)
        .map_err(|_| format!("'{}' has an invalid P-256 public key", subject_cn(c)))
}

fn rsa_key(c: &X509Certificate) -> Result<rsa::RsaPublicKey, String> {
    let raw = &c.public_key().subject_public_key.data;
    let err = || format!("'{}' does not carry an RSA public key", subject_cn(c));
    let (_, seq) = parse_der_sequence(raw).map_err(|_| err())?;
    let items = seq.as_sequence().map_err(|_| err())?;
    if items.len() != 2 {
        return Err(err());
    }
    let n = items[0].as_slice().map_err(|_| err())?;
    let e = items[1].as_slice().map_err(|_| err())?;
    let key = rsa::RsaPublicKey::new(
        rsa::BigUint::from_bytes_be(n),
        rsa::BigUint::from_bytes_be(e),
    )
    .map_err(|e| format!("'{}': invalid RSA key: {e}", subject_cn(c)))?;
    use rsa::traits::PublicKeyParts;
    if key.n().bits() < MIN_RSA_BITS {
        return Err(format!(
            "'{}': RSA key shorter than {MIN_RSA_BITS} bits",
            subject_cn(c)
        ));
    }
    Ok(key)
}

/// Verify that `child` was issued by `issuer`: the issuer name matches and the
/// signature over the TBSCertificate verifies under the issuer's key.
pub(crate) fn verify_issued_by(
    child: &X509Certificate,
    issuer: &X509Certificate,
) -> Result<(), String> {
    if child.issuer().as_raw() != issuer.subject().as_raw() {
        return Err(format!(
            "'{}' was not issued by '{}' (issuer name mismatch)",
            subject_cn(child),
            subject_cn(issuer)
        ));
    }
    // The outer and inner (TBS) signature algorithm identifiers must agree.
    if child.signature_algorithm != child.tbs_certificate.signature {
        return Err(format!(
            "'{}': signature algorithm mismatch between TBS and certificate",
            subject_cn(child)
        ));
    }
    verify_signature(
        child.tbs_certificate.as_ref(),
        &child.signature_algorithm,
        child.signature_value.data.as_ref(),
        issuer,
        &format!("'{}'", subject_cn(child)),
    )
}

/// Verify `sig` over `tbs` (a TBSCertificate or a TBSCertList) with algorithm
/// `alg` under `issuer`'s public key. `what` names the signed object in
/// errors.
pub(crate) fn verify_signature(
    tbs: &[u8],
    alg: &AlgorithmIdentifier,
    sig: &[u8],
    issuer: &X509Certificate,
    what: &str,
) -> Result<(), String> {
    let bad = || {
        format!(
            "signature on {what} does not verify under '{}'",
            subject_cn(issuer)
        )
    };
    match alg.algorithm.to_id_string().as_str() {
        OID_ECDSA_SHA256 => {
            use p256::ecdsa::signature::Verifier;
            let key = p256_key(issuer)?;
            let sig = p256::ecdsa::Signature::from_der(sig).map_err(|_| bad())?;
            key.verify(tbs, &sig).map_err(|_| bad())
        }
        OID_ECDSA_SHA384 => {
            use p384::ecdsa::signature::Verifier;
            let key = p384_key(issuer)?;
            let sig = p384::ecdsa::Signature::from_der(sig).map_err(|_| bad())?;
            key.verify(tbs, &sig).map_err(|_| bad())
        }
        OID_RSASSA_PSS => {
            let params = match SignatureAlgorithm::try_from(alg) {
                Ok(SignatureAlgorithm::RSASSA_PSS(p)) => p,
                _ => return Err(format!("{what}: bad RSASSA-PSS parameters")),
            };
            if params.hash_algorithm_oid().to_id_string() != OID_SHA384 {
                return Err(format!("{what}: RSASSA-PSS hash is not SHA-384"));
            }
            let mgf = params
                .mask_gen_algorithm()
                .map_err(|_| format!("{what}: bad PSS mask generation"))?;
            if mgf.mgf.to_id_string() != OID_MGF1 || mgf.hash.to_id_string() != OID_SHA384 {
                return Err(format!(
                    "{what}: RSASSA-PSS mask generation is not MGF1-SHA-384"
                ));
            }
            if params.trailer_field() != 1 {
                return Err(format!("{what}: bad PSS trailer field"));
            }
            let key = rsa_key(issuer)?;
            use rsa::signature::Verifier;
            let vk = rsa::pss::VerifyingKey::<Sha384>::new_with_salt_len(
                key,
                params.salt_length() as usize,
            );
            let sig = rsa::pss::Signature::try_from(sig).map_err(|_| bad())?;
            vk.verify(tbs, &sig).map_err(|_| bad())
        }
        other => Err(format!("{what}: unsupported signature algorithm {other}")),
    }
}

/// A certificate's serial number: big-endian bytes without leading zeros.
pub(crate) fn serial(c: &X509Certificate) -> Vec<u8> {
    strip_zeros(c.tbs_certificate.raw_serial())
}

pub(crate) fn strip_zeros(b: &[u8]) -> Vec<u8> {
    let s = b.iter().position(|x| *x != 0).unwrap_or(b.len());
    b[s..].to_vec()
}
