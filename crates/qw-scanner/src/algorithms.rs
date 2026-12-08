//! Algorithm identifier resolution.
//!
//! X.509 parsing yields bare OIDs (`1.2.840.10045.4.3.2`). Surfacing those in a
//! CBOM, a finding, or a migration plan is useless to the human who has to act
//! on it — and it makes downstream classification match on OID *prefixes*,
//! which is fragile. Resolve them once, at the point of discovery.
//!
//! Unknown identifiers pass through unchanged: an unrecognised OID is reported
//! honestly rather than guessed at.

/// (OID, human-readable name)
const OIDS: &[(&str, &str)] = &[
    // --- RSA / PKCS#1 (1.2.840.113549.1.1.x) ---
    ("1.2.840.113549.1.1.1", "RSA"),
    ("1.2.840.113549.1.1.4", "RSA-MD5"),
    ("1.2.840.113549.1.1.5", "RSA-SHA1"),
    ("1.2.840.113549.1.1.10", "RSASSA-PSS"),
    ("1.2.840.113549.1.1.11", "RSA-SHA256"),
    ("1.2.840.113549.1.1.12", "RSA-SHA384"),
    ("1.2.840.113549.1.1.13", "RSA-SHA512"),
    ("1.2.840.113549.1.1.14", "RSA-SHA224"),
    // --- ECDSA (1.2.840.10045.x) ---
    ("1.2.840.10045.2.1", "ECDSA"),
    ("1.2.840.10045.4.1", "ECDSA-SHA1"),
    ("1.2.840.10045.4.3.1", "ECDSA-SHA224"),
    ("1.2.840.10045.4.3.2", "ECDSA-SHA256"),
    ("1.2.840.10045.4.3.3", "ECDSA-SHA384"),
    ("1.2.840.10045.4.3.4", "ECDSA-SHA512"),
    // --- Named curves ---
    ("1.2.840.10045.3.1.7", "ECDSA P-256"),
    ("1.3.132.0.34", "ECDSA P-384"),
    ("1.3.132.0.35", "ECDSA P-521"),
    ("1.3.132.0.10", "ECDSA secp256k1"),
    // --- EdDSA / X25519 (RFC 8410) ---
    ("1.3.101.110", "X25519"),
    ("1.3.101.111", "X448"),
    ("1.3.101.112", "Ed25519"),
    ("1.3.101.113", "Ed448"),
    // --- DSA ---
    ("1.2.840.10040.4.1", "DSA"),
    ("1.2.840.10040.4.3", "DSA-SHA1"),
    // --- Post-quantum signatures (NIST CSOR, FIPS 204) ---
    ("2.16.840.1.101.3.4.3.17", "ML-DSA-44"),
    ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
    ("2.16.840.1.101.3.4.3.19", "ML-DSA-87"),
    // --- Post-quantum KEM (NIST CSOR, FIPS 203) ---
    ("2.16.840.1.101.3.4.4.1", "ML-KEM-512"),
    ("2.16.840.1.101.3.4.4.2", "ML-KEM-768"),
    ("2.16.840.1.101.3.4.4.3", "ML-KEM-1024"),
    // --- Hashes ---
    ("1.3.14.3.2.26", "SHA-1"),
    ("1.2.840.113549.2.5", "MD5"),
    ("2.16.840.1.101.3.4.2.1", "SHA-256"),
    ("2.16.840.1.101.3.4.2.2", "SHA-384"),
    ("2.16.840.1.101.3.4.2.3", "SHA-512"),
    ("2.16.840.1.101.3.4.2.4", "SHA-224"),
    ("2.16.840.1.101.3.4.2.8", "SHA3-256"),
    ("2.16.840.1.101.3.4.2.9", "SHA3-384"),
    ("2.16.840.1.101.3.4.2.10", "SHA3-512"),
];

/// Resolve an algorithm identifier to a human-readable name.
///
/// Exact OID matches resolve to a canonical name. Anything already
/// human-readable (a cipher suite, a library name) is returned untouched, as is
/// an OID we don't recognise — reported as-is rather than guessed.
pub fn resolve(raw: &str) -> String {
    let t = raw.trim();
    if let Some((_, name)) = OIDS.iter().find(|(oid, _)| *oid == t) {
        return (*name).to_string();
    }
    // Unrecognised OID: mark it so a human reading a report knows it's an
    // unresolved identifier and not an algorithm name we invented.
    if is_oid(t) {
        return format!("unknown ({t})");
    }
    t.to_string()
}

/// What a JOSE algorithm identifier does (RFC 7518 sections 3-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JoseUse {
    /// JWS `alg`: a digital signature.
    Signature,
    /// JWS `alg`: a MAC (HS256 ...).
    Mac,
    /// JWE `alg`: key management (key transport, agreement, wrapping).
    KeyManagement,
    /// JWE `enc`: content encryption.
    ContentEncryption,
    /// `none`: an unsecured JWS (RFC 7515 section 6, RFC 7518 3.6).
    Unsecured,
}

/// A JOSE algorithm identifier (`alg` / `enc`) resolved to the canonical
/// algorithm name the CBOM catalog (`qw_cbom::catalog`) uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoseAlgorithm {
    /// The JOSE identifier as registered (`RS256`, `ES256`, `ML-DSA-65`).
    pub jose: &'static str,
    /// Canonical catalog name (`SHA256withRSA`, `ECDSA-P256`, ...); `none`
    /// for the unsecured JWS.
    pub canonical: &'static str,
    pub usage: JoseUse,
    /// Family, for key-size rules: `rsa`, `ec`, `eddsa`, `hmac`, `aes`,
    /// `pbes2`, `ml-dsa`, `ml-kem`, `none`.
    pub family: &'static str,
}

/// IANA "JSON Web Signature and Encryption Algorithms" (RFC 7518, RFC 8037,
/// RFC 8812), plus the post-quantum identifiers of the IETF drafts:
/// `ML-DSA-44/65/87` (draft-ietf-cose-dilithium, JOSE and COSE) and the
/// ML-KEM key-management identifiers of draft-ietf-jose-pqc-kem.
const JOSE: &[JoseAlgorithm] = &[
    // --- JWS signatures ---
    ja("RS256", "SHA256withRSA", JoseUse::Signature, "rsa"),
    ja("RS384", "SHA384withRSA", JoseUse::Signature, "rsa"),
    ja("RS512", "SHA512withRSA", JoseUse::Signature, "rsa"),
    ja("PS256", "RSASSA-PSS", JoseUse::Signature, "rsa"),
    ja("PS384", "RSASSA-PSS", JoseUse::Signature, "rsa"),
    ja("PS512", "RSASSA-PSS", JoseUse::Signature, "rsa"),
    ja("ES256", "ECDSA-P256", JoseUse::Signature, "ec"),
    ja("ES384", "ECDSA-P384", JoseUse::Signature, "ec"),
    ja("ES512", "ECDSA-P521", JoseUse::Signature, "ec"),
    ja("ES256K", "ECDSA-secp256k1", JoseUse::Signature, "ec"),
    ja("EdDSA", "Ed25519", JoseUse::Signature, "eddsa"),
    ja("Ed25519", "Ed25519", JoseUse::Signature, "eddsa"),
    ja("Ed448", "Ed448", JoseUse::Signature, "eddsa"),
    ja("ML-DSA-44", "ML-DSA-44", JoseUse::Signature, "ml-dsa"),
    ja("ML-DSA-65", "ML-DSA-65", JoseUse::Signature, "ml-dsa"),
    ja("ML-DSA-87", "ML-DSA-87", JoseUse::Signature, "ml-dsa"),
    // --- JWS MACs ---
    ja("HS256", "HMAC-SHA256", JoseUse::Mac, "hmac"),
    ja("HS384", "HMAC-SHA384", JoseUse::Mac, "hmac"),
    ja("HS512", "HMAC-SHA512", JoseUse::Mac, "hmac"),
    // --- Unsecured ---
    ja("none", "none", JoseUse::Unsecured, "none"),
    // --- JWE key management ---
    ja("RSA1_5", "RSAES-PKCS1-v1_5", JoseUse::KeyManagement, "rsa"),
    ja("RSA-OAEP", "RSAES-OAEP", JoseUse::KeyManagement, "rsa"),
    ja("RSA-OAEP-256", "RSAES-OAEP", JoseUse::KeyManagement, "rsa"),
    ja("RSA-OAEP-384", "RSAES-OAEP", JoseUse::KeyManagement, "rsa"),
    ja("RSA-OAEP-512", "RSAES-OAEP", JoseUse::KeyManagement, "rsa"),
    ja("ECDH-ES", "ECDH", JoseUse::KeyManagement, "ec"),
    ja("ECDH-ES+A128KW", "ECDH", JoseUse::KeyManagement, "ec"),
    ja("ECDH-ES+A192KW", "ECDH", JoseUse::KeyManagement, "ec"),
    ja("ECDH-ES+A256KW", "ECDH", JoseUse::KeyManagement, "ec"),
    ja("A128KW", "AES-128-KW", JoseUse::KeyManagement, "aes"),
    ja("A192KW", "AES-192-KW", JoseUse::KeyManagement, "aes"),
    ja("A256KW", "AES-256-KW", JoseUse::KeyManagement, "aes"),
    ja("A128GCMKW", "AES-128-GCM", JoseUse::KeyManagement, "aes"),
    ja("A192GCMKW", "AES-192-GCM", JoseUse::KeyManagement, "aes"),
    ja("A256GCMKW", "AES-256-GCM", JoseUse::KeyManagement, "aes"),
    ja(
        "PBES2-HS256+A128KW",
        "PBKDF2-HMAC-SHA256",
        JoseUse::KeyManagement,
        "pbes2",
    ),
    ja(
        "PBES2-HS384+A192KW",
        "PBKDF2-HMAC-SHA256",
        JoseUse::KeyManagement,
        "pbes2",
    ),
    ja(
        "PBES2-HS512+A256KW",
        "PBKDF2-HMAC-SHA256",
        JoseUse::KeyManagement,
        "pbes2",
    ),
    ja("ML-KEM-512", "ML-KEM-512", JoseUse::KeyManagement, "ml-kem"),
    ja("ML-KEM-768", "ML-KEM-768", JoseUse::KeyManagement, "ml-kem"),
    ja(
        "ML-KEM-1024",
        "ML-KEM-1024",
        JoseUse::KeyManagement,
        "ml-kem",
    ),
    // --- JWE content encryption ---
    ja("A128GCM", "AES-128-GCM", JoseUse::ContentEncryption, "aes"),
    ja("A192GCM", "AES-192-GCM", JoseUse::ContentEncryption, "aes"),
    ja("A256GCM", "AES-256-GCM", JoseUse::ContentEncryption, "aes"),
    ja(
        "A128CBC-HS256",
        "AES-128-CBC",
        JoseUse::ContentEncryption,
        "aes",
    ),
    ja(
        "A192CBC-HS384",
        "AES-192-CBC",
        JoseUse::ContentEncryption,
        "aes",
    ),
    ja(
        "A256CBC-HS512",
        "AES-256-CBC",
        JoseUse::ContentEncryption,
        "aes",
    ),
];

const fn ja(
    jose: &'static str,
    canonical: &'static str,
    usage: JoseUse,
    family: &'static str,
) -> JoseAlgorithm {
    JoseAlgorithm {
        jose,
        canonical,
        usage,
        family,
    }
}

/// Every JOSE identifier QuantaWatch resolves.
pub fn jose_algorithms() -> &'static [JoseAlgorithm] {
    JOSE
}

/// Resolve a JOSE `alg` / `enc` identifier. JOSE identifiers are
/// case-sensitive; the lookup tolerates case and `_` for `-` (library
/// constants such as `RSA_OAEP_256` or `ML_DSA_65`). Unknown identifiers
/// are `None`, never guessed.
pub fn jose(id: &str) -> Option<&'static JoseAlgorithm> {
    let t = id.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(a) = JOSE.iter().find(|a| a.jose == t) {
        return Some(a);
    }
    let norm = |s: &str| s.to_ascii_uppercase().replace('_', "-");
    let n = norm(t);
    JOSE.iter().find(|a| norm(a.jose) == n)
}

/// True if the string looks like a dotted OID.
///
/// Requires at least 4 arcs: every real cryptographic OID has many, and the
/// extra arc keeps version-like strings ("3.0", "1.1") from being mistaken for
/// unresolved OIDs and mangled in reports.
fn is_oid(s: &str) -> bool {
    let arcs: Vec<&str> = s.split('.').collect();
    arcs.len() >= 4
        && arcs
            .iter()
            .all(|a| !a.is_empty() && a.chars().all(|c| c.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_the_oids_our_own_scan_produced() {
        // These are the exact identifiers the onboarding scan of github.com /
        // cloudflare.com surfaced as raw OIDs.
        assert_eq!(resolve("1.2.840.10045.4.3.2"), "ECDSA-SHA256");
        assert_eq!(resolve("1.2.840.10045.4.3.3"), "ECDSA-SHA384");
    }

    #[test]
    fn resolves_rsa_and_pqc_families() {
        assert_eq!(resolve("1.2.840.113549.1.1.11"), "RSA-SHA256");
        assert_eq!(resolve("1.2.840.113549.1.1.1"), "RSA");
        assert_eq!(resolve("2.16.840.1.101.3.4.3.18"), "ML-DSA-65");
        assert_eq!(resolve("2.16.840.1.101.3.4.4.2"), "ML-KEM-768");
        assert_eq!(resolve("1.3.101.112"), "Ed25519");
    }

    #[test]
    fn resolved_names_still_classify_downstream() {
        // The migration planner matches on substrings like RSA / ECDSA / SHA1;
        // resolution must not break that contract.
        assert!(resolve("1.2.840.10045.4.3.2")
            .to_uppercase()
            .contains("ECDSA"));
        assert!(resolve("1.2.840.113549.1.1.11")
            .to_uppercase()
            .contains("RSA"));
        assert!(resolve("1.2.840.113549.1.1.5")
            .to_uppercase()
            .contains("SHA1"));
    }

    #[test]
    fn passes_through_human_readable_identifiers() {
        // Cipher suites and library names are already readable — don't touch them.
        assert_eq!(
            resolve("TLS13_AES_256_GCM_SHA384"),
            "TLS13_AES_256_GCM_SHA384"
        );
        assert_eq!(resolve("openssl"), "openssl");
        assert_eq!(resolve("ML-DSA-65"), "ML-DSA-65");
    }

    #[test]
    fn unknown_oids_are_flagged_not_guessed() {
        let out = resolve("1.2.3.4.5.6.7.8");
        assert_eq!(out, "unknown (1.2.3.4.5.6.7.8)");
        assert!(out.contains("1.2.3.4.5.6.7.8"), "the raw OID is preserved");
    }

    #[test]
    fn jose_identifiers_resolve() {
        assert_eq!(jose("RS256").unwrap().canonical, "SHA256withRSA");
        assert_eq!(jose("ES512").unwrap().canonical, "ECDSA-P521");
        assert_eq!(jose("EdDSA").unwrap().family, "eddsa");
        assert_eq!(jose("none").unwrap().usage, JoseUse::Unsecured);
        assert_eq!(jose("ML-DSA-65").unwrap().usage, JoseUse::Signature);
        // Library constant spellings.
        assert_eq!(jose("RSA_OAEP_256").unwrap().jose, "RSA-OAEP-256");
        assert_eq!(jose("ml_dsa_44").unwrap().jose, "ML-DSA-44");
        assert_eq!(jose("A256CBC_HS512").unwrap().canonical, "AES-256-CBC");
        assert!(jose("RS1").is_none());
        assert!(jose("").is_none());
        // Identifiers are unique.
        let mut ids: Vec<&str> = jose_algorithms().iter().map(|a| a.jose).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), jose_algorithms().len());
    }

    #[test]
    fn oid_detection_is_conservative() {
        assert!(is_oid("1.2.840.113549.1.1.11"));
        assert!(!is_oid("1.2.840.")); // trailing dot
        assert!(!is_oid(".1.2"));
        assert!(!is_oid("TLS13_AES_256_GCM_SHA384"));
        assert!(!is_oid("3.0")); // version-like, but still an OID shape
        assert!(!is_oid(""));
    }
}
