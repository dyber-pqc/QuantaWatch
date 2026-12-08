//! Cryptographic algorithm knowledge for CycloneDX `algorithmProperties`.
//!
//! Scanners report algorithms the way they meet them — an X.509 OID resolved
//! to `ECDSA-SHA256`, a rustls cipher-suite name, a crate called `p256`. A CBOM
//! needs each one as a *normalized* asset: one canonical name, its primitive,
//! parameter set, curve, mode, padding, OID, the functions it performs, and its
//! classical and NIST post-quantum security levels. This module is that table,
//! plus the two decompositions the builder needs: a cipher suite into its
//! algorithms, and a crypto library into the algorithms it provides.
//!
//! Unknown names are never guessed at: [`lookup`] returns `None` and the
//! builder records the algorithm with primitive `unknown`.

use qw_scanner::PqcStatus;

/// One algorithm (or parameterized algorithm instance).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmInfo {
    /// Canonical display name, also the stable `bom-ref` suffix.
    pub name: &'static str,
    /// CycloneDX primitive.
    pub primitive: &'static str,
    pub parameter_set: Option<&'static str>,
    pub curve: Option<&'static str>,
    pub mode: Option<&'static str>,
    pub padding: Option<&'static str>,
    pub oid: Option<&'static str>,
    pub functions: &'static [&'static str],
    /// Classical security strength in bits.
    pub classical_bits: Option<u32>,
    /// NIST PQC security category (0 = broken by a CRQC, 1-5 per FIPS 203/204).
    pub nist_level: u8,
    pub pqc: PqcStatus,
    /// Normalized alternative spellings (lowercase alphanumerics only).
    aliases: &'static [&'static str],
}

use PqcStatus::{ClassicalSecure as CS, ClassicalWeak as CW, Hybrid as HY, PqcReady as PQ};

const SIG: &[&str] = &["sign", "verify"];
const SIG_KEYGEN: &[&str] = &["keygen", "sign", "verify"];
const KEM: &[&str] = &["keygen", "encapsulate", "decapsulate"];
const KA: &[&str] = &["keygen", "keyderive"];
const ENC: &[&str] = &["encrypt", "decrypt"];
const AE: &[&str] = &["encrypt", "decrypt", "tag"];
const DIGEST: &[&str] = &["digest"];
const TAG: &[&str] = &["tag"];
const KDF: &[&str] = &["keyderive"];

#[allow(clippy::too_many_arguments)]
const fn alg(
    name: &'static str,
    primitive: &'static str,
    parameter_set: Option<&'static str>,
    curve: Option<&'static str>,
    mode: Option<&'static str>,
    padding: Option<&'static str>,
    oid: Option<&'static str>,
    functions: &'static [&'static str],
    classical_bits: Option<u32>,
    nist_level: u8,
    pqc: PqcStatus,
    aliases: &'static [&'static str],
) -> AlgorithmInfo {
    AlgorithmInfo {
        name,
        primitive,
        parameter_set,
        curve,
        mode,
        padding,
        oid,
        functions,
        classical_bits,
        nist_level,
        pqc,
        aliases,
    }
}

/// The catalog, one entry per line. Order matters only for readability.
#[rustfmt::skip]
pub const ALGORITHMS: &[AlgorithmInfo] = &[
    // ---- Post-quantum signatures (FIPS 204 / 205) ----
    alg("ML-DSA-44", "signature", Some("44"), None, None, None, Some("2.16.840.1.101.3.4.3.17"), SIG_KEYGEN, Some(128), 2, PQ, &["mldsa44", "dilithium2"]),
    alg("ML-DSA-65", "signature", Some("65"), None, None, None, Some("2.16.840.1.101.3.4.3.18"), SIG_KEYGEN, Some(192), 3, PQ, &["mldsa65", "dilithium3"]),
    alg("ML-DSA-87", "signature", Some("87"), None, None, None, Some("2.16.840.1.101.3.4.3.19"), SIG_KEYGEN, Some(256), 5, PQ, &["mldsa87", "dilithium5"]),
    alg("SLH-DSA-SHA2-128s", "signature", Some("128s"), None, None, None, Some("2.16.840.1.101.3.4.3.20"), SIG_KEYGEN, Some(128), 1, PQ, &["slhdsasha2128s", "slhdsa", "sphincs"]),
    alg("FN-DSA-512", "signature", Some("512"), None, None, None, None, SIG_KEYGEN, Some(128), 1, PQ, &["fndsa512", "falcon512", "falcon"]),
    // ---- Post-quantum / hybrid KEMs (FIPS 203) ----
    alg("ML-KEM-512", "kem", Some("512"), None, None, None, Some("2.16.840.1.101.3.4.4.1"), KEM, Some(128), 1, PQ, &["mlkem512", "kyber512"]),
    alg("ML-KEM-768", "kem", Some("768"), None, None, None, Some("2.16.840.1.101.3.4.4.2"), KEM, Some(192), 3, PQ, &["mlkem768", "kyber768"]),
    alg("ML-KEM-1024", "kem", Some("1024"), None, None, None, Some("2.16.840.1.101.3.4.4.3"), KEM, Some(256), 5, PQ, &["mlkem1024", "kyber1024"]),
    alg("X25519MLKEM768", "kem", Some("768"), Some("Curve25519"), None, None, None, KEM, Some(192), 3, HY, &["x25519mlkem768", "x25519kyber768", "x25519kyber768draft00", "x25519mlkem", "mlkem768x25519sha256"]),
    alg("SecP256r1MLKEM768", "kem", Some("768"), Some("secp256r1"), None, None, None, KEM, Some(192), 3, HY, &["secp256r1mlkem768", "p256mlkem768"]),
    // ---- Classical signatures ----
    alg("Ed25519", "signature", None, Some("Edwards25519"), None, None, Some("1.3.101.112"), SIG_KEYGEN, Some(128), 0, CS, &["ed25519", "eddsa", "sshed25519"]),
    alg("Ed448", "signature", None, Some("Edwards448"), None, None, Some("1.3.101.113"), SIG_KEYGEN, Some(224), 0, CS, &["ed448"]),
    alg("ECDSA", "signature", None, None, None, None, Some("1.2.840.10045.2.1"), SIG_KEYGEN, None, 0, CS, &["ecdsa", "ec", "ecpublickey", "idecpublickey"]),
    alg("ECDSA-P256", "signature", None, Some("secp256r1"), None, None, Some("1.2.840.10045.2.1"), SIG_KEYGEN, Some(128), 0, CS, &["ecdsap256", "ecdsasecp256r1", "p256", "es256", "prime256v1", "ecprime256v1", "eccnistp256", "ecsignp256sha256"]),
    alg("ECDSA-P384", "signature", None, Some("secp384r1"), None, None, Some("1.2.840.10045.2.1"), SIG_KEYGEN, Some(192), 0, CS, &["ecdsap384", "ecdsasecp384r1", "p384", "es384", "ecsecp384r1", "eccnistp384", "ecsignp384sha384"]),
    alg("ECDSA-P521", "signature", None, Some("secp521r1"), None, None, Some("1.2.840.10045.2.1"), SIG_KEYGEN, Some(256), 0, CS, &["ecdsap521", "ecdsasecp521r1", "p521", "es512"]),
    alg("ECDSA-secp256k1", "signature", None, Some("secp256k1"), None, None, Some("1.2.840.10045.2.1"), SIG_KEYGEN, Some(128), 0, CS, &["ecdsasecp256k1", "secp256k1", "es256k"]),
    alg("SHA256withECDSA", "signature", None, None, None, None, Some("1.2.840.10045.4.3.2"), SIG, Some(128), 0, CS, &["sha256withecdsa", "ecdsasha256", "ecdsawithsha256"]),
    alg("SHA384withECDSA", "signature", None, None, None, None, Some("1.2.840.10045.4.3.3"), SIG, Some(192), 0, CS, &["sha384withecdsa", "ecdsasha384", "ecdsawithsha384"]),
    alg("SHA512withECDSA", "signature", None, None, None, None, Some("1.2.840.10045.4.3.4"), SIG, Some(256), 0, CS, &["sha512withecdsa", "ecdsasha512", "ecdsawithsha512"]),
    alg("SHA1withECDSA", "signature", None, None, None, None, Some("1.2.840.10045.4.1"), SIG, Some(63), 0, CW, &["sha1withecdsa", "ecdsasha1", "ecdsawithsha1"]),
    alg("RSA", "pke", None, None, None, None, Some("1.2.840.113549.1.1.1"), &["keygen", "encrypt", "decrypt", "sign", "verify"], None, 0, CS, &["rsa", "rsaencryption"]),
    alg("RSA-1024", "pke", Some("1024"), None, None, None, Some("1.2.840.113549.1.1.1"), &["keygen", "encrypt", "decrypt", "sign", "verify"], Some(80), 0, CW, &["rsa1024"]),
    alg("RSA-2048", "pke", Some("2048"), None, None, None, Some("1.2.840.113549.1.1.1"), &["keygen", "encrypt", "decrypt", "sign", "verify"], Some(112), 0, CS, &["rsa2048"]),
    alg("RSA-3072", "pke", Some("3072"), None, None, None, Some("1.2.840.113549.1.1.1"), &["keygen", "encrypt", "decrypt", "sign", "verify"], Some(128), 0, CS, &["rsa3072"]),
    alg("RSA-4096", "pke", Some("4096"), None, None, None, Some("1.2.840.113549.1.1.1"), &["keygen", "encrypt", "decrypt", "sign", "verify"], Some(152), 0, CS, &["rsa4096"]),
    alg("SHA256withRSA", "signature", None, None, None, Some("pkcs1v15"), Some("1.2.840.113549.1.1.11"), SIG, Some(112), 0, CS, &["sha256withrsa", "sha256withrsaencryption", "rsasha256", "rs256"]),
    alg("SHA384withRSA", "signature", None, None, None, Some("pkcs1v15"), Some("1.2.840.113549.1.1.12"), SIG, Some(112), 0, CS, &["sha384withrsa", "sha384withrsaencryption", "rsasha384", "rs384"]),
    alg("SHA512withRSA", "signature", None, None, None, Some("pkcs1v15"), Some("1.2.840.113549.1.1.13"), SIG, Some(112), 0, CS, &["sha512withrsa", "sha512withrsaencryption", "rsasha512", "rs512"]),
    alg("SHA1withRSA", "signature", None, None, None, Some("pkcs1v15"), Some("1.2.840.113549.1.1.5"), SIG, Some(63), 0, CW, &["sha1withrsa", "sha1withrsaencryption", "rsasha1"]),
    alg("MD5withRSA", "signature", None, None, None, Some("pkcs1v15"), Some("1.2.840.113549.1.1.4"), SIG, Some(18), 0, CW, &["md5withrsa", "md5withrsaencryption", "rsamd5"]),
    alg("RSASSA-PSS", "signature", None, None, None, Some("other"), Some("1.2.840.113549.1.1.10"), SIG, Some(112), 0, CS, &["rsassapss", "rsapss", "ps256", "ps384", "ps512"]),
    alg("RSAES-OAEP", "pke", None, None, None, Some("oaep"), Some("1.2.840.113549.1.1.7"), ENC, Some(112), 0, CS, &["rsaesoaep", "rsaoaep", "rsaoaep256", "rsaoaep384", "rsaoaep512"]),
    alg("RSAES-PKCS1-v1_5", "pke", None, None, None, Some("pkcs1v15"), Some("1.2.840.113549.1.1.1"), ENC, Some(112), 0, CW, &["rsaespkcs1v15", "rsa15", "rsapkcs1v15"]),
    alg("DSA", "signature", None, None, None, None, Some("1.2.840.10040.4.1"), SIG_KEYGEN, Some(80), 0, CW, &["dsa", "dsasha1"]),
    // ---- Classical key agreement ----
    alg("X25519", "key-agree", None, Some("Curve25519"), None, None, Some("1.3.101.110"), KA, Some(128), 0, CS, &["x25519", "ecdhx25519", "curve25519", "curve25519sha256", "curve25519sha256libsshorg"]),
    alg("X448", "key-agree", None, Some("Curve448"), None, None, Some("1.3.101.111"), KA, Some(224), 0, CS, &["x448"]),
    alg("ECDH", "key-agree", None, None, None, None, Some("1.3.132.1.12"), KA, None, 0, CS, &["ecdh", "ecdhe"]),
    alg("ECDH-P256", "key-agree", None, Some("secp256r1"), None, None, Some("1.3.132.1.12"), KA, Some(128), 0, CS, &["ecdhp256", "ecdhsecp256r1", "secp256r1"]),
    alg("ECDH-P384", "key-agree", None, Some("secp384r1"), None, None, Some("1.3.132.1.12"), KA, Some(192), 0, CS, &["ecdhp384", "ecdhsecp384r1", "secp384r1"]),
    alg("FFDH", "key-agree", None, None, None, None, Some("1.2.840.113549.1.3.1"), KA, Some(112), 0, CS, &["ffdh", "dh", "dhe", "ffdhe2048", "diffiehellman"]),
    // ---- Symmetric ciphers ----
    alg("AES-128-GCM", "ae", Some("128"), None, Some("gcm"), None, Some("2.16.840.1.101.3.4.1.6"), AE, Some(128), 1, CS, &["aes128gcm", "aesgcm128"]),
    alg("AES-192-GCM", "ae", Some("192"), None, Some("gcm"), None, Some("2.16.840.1.101.3.4.1.26"), AE, Some(192), 3, CS, &["aes192gcm"]),
    alg("AES-256-GCM", "ae", Some("256"), None, Some("gcm"), None, Some("2.16.840.1.101.3.4.1.46"), AE, Some(256), 5, CS, &["aes256gcm", "aesgcm256", "symmetricdefault", "googlesymmetricencryption"]),
    alg("AES-128-CCM", "ae", Some("128"), None, Some("ccm"), None, Some("2.16.840.1.101.3.4.1.7"), AE, Some(128), 1, CS, &["aes128ccm", "aes128ccm8"]),
    alg("AES-128-CBC", "block-cipher", Some("128"), None, Some("cbc"), Some("pkcs7"), Some("2.16.840.1.101.3.4.1.2"), ENC, Some(128), 1, CS, &["aes128cbc"]),
    alg("AES-256-CBC", "block-cipher", Some("256"), None, Some("cbc"), Some("pkcs7"), Some("2.16.840.1.101.3.4.1.42"), ENC, Some(256), 5, CS, &["aes256cbc"]),
    alg("AES-192-CBC", "block-cipher", Some("192"), None, Some("cbc"), Some("pkcs7"), Some("2.16.840.1.101.3.4.1.22"), ENC, Some(192), 3, CS, &["aes192cbc"]),
    alg("AES-128-KW", "block-cipher", Some("128"), None, Some("other"), None, Some("2.16.840.1.101.3.4.1.5"), ENC, Some(128), 1, CS, &["aes128kw", "aeskw128", "a128kw"]),
    alg("AES-192-KW", "block-cipher", Some("192"), None, Some("other"), None, Some("2.16.840.1.101.3.4.1.25"), ENC, Some(192), 3, CS, &["aes192kw", "a192kw"]),
    alg("AES-256-KW", "block-cipher", Some("256"), None, Some("other"), None, Some("2.16.840.1.101.3.4.1.45"), ENC, Some(256), 5, CS, &["aes256kw", "aeskw256", "a256kw"]),
    alg("AES-256-CTR", "block-cipher", Some("256"), None, Some("ctr"), None, None, ENC, Some(256), 5, CS, &["aes256ctr", "aesctr"]),
    alg("AES-128-ECB", "block-cipher", Some("128"), None, Some("ecb"), None, Some("2.16.840.1.101.3.4.1.1"), ENC, Some(128), 1, CW, &["aes128ecb", "aesecb"]),
    alg("ChaCha20-Poly1305", "ae", Some("256"), None, None, None, Some("1.2.840.113549.1.9.16.3.18"), AE, Some(256), 5, CS, &["chacha20poly1305", "chacha20", "xchacha20poly1305"]),
    alg("XSalsa20-Poly1305", "ae", Some("256"), None, None, None, None, AE, Some(256), 5, CS, &["xsalsa20poly1305", "secretbox"]),
    alg("3DES-EDE-CBC", "block-cipher", Some("168"), None, Some("cbc"), None, Some("1.2.840.113549.3.7"), ENC, Some(112), 0, CW, &["3desedecbc", "desedecbc", "3des", "tripledes", "desede", "tdea"]),
    alg("DES-CBC", "block-cipher", Some("56"), None, Some("cbc"), None, Some("1.3.14.3.2.7"), ENC, Some(56), 0, CW, &["descbc", "des"]),
    alg("RC4", "stream-cipher", None, None, None, None, Some("1.2.840.113549.3.4"), ENC, Some(0), 0, CW, &["rc4", "arcfour", "rc4128"]),
    // ---- Hashes / XOFs ----
    alg("SHA-1", "hash", Some("160"), None, None, None, Some("1.3.14.3.2.26"), DIGEST, Some(63), 0, CW, &["sha1", "sha"]),
    alg("MD5", "hash", Some("128"), None, None, None, Some("1.2.840.113549.2.5"), DIGEST, Some(18), 0, CW, &["md5"]),
    alg("SHA-224", "hash", Some("224"), None, None, None, Some("2.16.840.1.101.3.4.2.4"), DIGEST, Some(112), 1, CS, &["sha224"]),
    alg("SHA-256", "hash", Some("256"), None, None, None, Some("2.16.840.1.101.3.4.2.1"), DIGEST, Some(128), 2, CS, &["sha256"]),
    alg("SHA-384", "hash", Some("384"), None, None, None, Some("2.16.840.1.101.3.4.2.2"), DIGEST, Some(192), 4, CS, &["sha384"]),
    alg("SHA-512", "hash", Some("512"), None, None, None, Some("2.16.840.1.101.3.4.2.3"), DIGEST, Some(256), 5, CS, &["sha512"]),
    alg("SHA3-256", "hash", Some("256"), None, None, None, Some("2.16.840.1.101.3.4.2.8"), DIGEST, Some(128), 2, CS, &["sha3256"]),
    alg("SHA3-384", "hash", Some("384"), None, None, None, Some("2.16.840.1.101.3.4.2.9"), DIGEST, Some(192), 4, CS, &["sha3384"]),
    alg("SHA3-512", "hash", Some("512"), None, None, None, Some("2.16.840.1.101.3.4.2.10"), DIGEST, Some(256), 5, CS, &["sha3512"]),
    alg("SHAKE256", "xof", Some("256"), None, None, None, Some("2.16.840.1.101.3.4.2.12"), DIGEST, Some(256), 5, CS, &["shake256"]),
    alg("BLAKE2b-512", "hash", Some("512"), None, None, None, Some("1.3.6.1.4.1.1722.12.2.1.16"), DIGEST, Some(256), 5, CS, &["blake2b512", "blake2b"]),
    alg("BLAKE3", "hash", Some("256"), None, None, None, None, DIGEST, Some(128), 2, CS, &["blake3"]),
    // ---- MACs ----
    alg("HMAC-SHA256", "mac", Some("256"), None, None, None, Some("1.2.840.113549.2.9"), TAG, Some(256), 5, CS, &["hmacsha256", "hs256"]),
    alg("HMAC-SHA384", "mac", Some("384"), None, None, None, Some("1.2.840.113549.2.10"), TAG, Some(384), 5, CS, &["hmacsha384", "hs384"]),
    alg("HMAC-SHA512", "mac", Some("512"), None, None, None, Some("1.2.840.113549.2.11"), TAG, Some(512), 5, CS, &["hmacsha512", "hs512"]),
    alg("HMAC-SHA1", "mac", Some("160"), None, None, None, Some("1.2.840.113549.2.7"), TAG, Some(160), 1, CS, &["hmacsha1"]),
    alg("Poly1305", "mac", None, None, None, None, None, TAG, Some(128), 1, CS, &["poly1305"]),
    // ---- KDFs / password hashing ----
    alg("HKDF-SHA256", "kdf", None, None, None, None, Some("1.2.840.113549.1.9.16.3.28"), KDF, Some(256), 5, CS, &["hkdfsha256"]),
    alg("PBKDF2-HMAC-SHA256", "kdf", None, None, None, None, Some("1.2.840.113549.1.5.12"), KDF, Some(128), 1, CS, &["pbkdf2hmacsha256", "pbkdf2"]),
    alg("Argon2id", "kdf", None, None, None, None, None, KDF, Some(128), 1, CS, &["argon2id", "argon2"]),
    alg("scrypt", "kdf", None, None, None, None, Some("1.3.6.1.4.1.11591.4.11"), KDF, Some(128), 1, CS, &["scrypt"]),
    alg("bcrypt", "kdf", None, None, None, None, None, KDF, Some(128), 1, CS, &["bcrypt"]),
];

/// Lowercase alphanumerics only: `ECDSA-SHA256`, `ecdsa_sha256` and
/// `EcdsaSha256` all normalize to `ecdsasha256`.
pub fn normalize(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Find an algorithm by canonical name, alias, or OID.
pub fn lookup(name: &str) -> Option<&'static AlgorithmInfo> {
    let t = name.trim();
    if t.is_empty() {
        return None;
    }
    // A dotted OID: exact match against the catalog's OIDs (first entry wins
    // for shared key-type OIDs such as id-ecPublicKey / rsaEncryption).
    if t.split('.').count() >= 4 && t.split('.').all(|a| a.chars().all(|c| c.is_ascii_digit())) {
        return ALGORITHMS.iter().find(|a| a.oid == Some(t));
    }
    let n = normalize(t);
    ALGORITHMS
        .iter()
        .find(|a| normalize(a.name) == n)
        .or_else(|| ALGORITHMS.iter().find(|a| a.aliases.contains(&n.as_str())))
        .or_else(|| {
            // Scanner spellings such as "ECDSA P-256" / "RSA 2048 bits".
            let n = n.trim_end_matches("bits");
            ALGORITHMS.iter().find(|a| a.aliases.contains(&n))
        })
}

/// Classify a key algorithm plus size into a catalog entry: `("RSA", 1024)`
/// -> `RSA-1024`, `("EC", None)` with curve name `P-384` -> `ECDSA-P384`.
pub fn key_algorithm(alg: &str, bits: Option<u32>) -> Option<&'static AlgorithmInfo> {
    let n = normalize(alg);
    if n.starts_with("rsa") || n == "rsaencryption" {
        // Cloud key specs carry the size in the name: RSA_2048, RSA-4096.
        let bits = bits.or_else(|| {
            let d: String = n
                .trim_start_matches("rsa")
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            d.parse().ok().filter(|b| *b >= 512)
        });
        return match bits {
            Some(b) if b < 2048 => lookup("RSA-1024"),
            Some(b) if b < 3072 => lookup("RSA-2048"),
            Some(b) if b < 4096 => lookup("RSA-3072"),
            Some(_) => lookup("RSA-4096"),
            None => lookup("RSA"),
        };
    }
    lookup(alg)
}

/// Algorithms a crypto library provides, by package name (the same names the
/// dependency scanner classifies). Used for library `provides` relationships.
pub fn library_algorithms(package: &str) -> &'static [&'static str] {
    let n = package.to_lowercase().replace('_', "-");
    // Ecosystem prefixes: "github.com/cloudflare/circl" / "@noble/hashes".
    let n = n.rsplit('/').next().unwrap_or(&n).to_string();
    match n.as_str() {
        "ml-dsa" | "crystals-dilithium" | "dilithium" => &["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        "ml-kem" | "crystals-kyber" | "kyber" => &["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
        "pqcrypto" | "oqs" | "liboqs" | "liboqs-python" | "pqc" | "circl" => &[
            "ML-KEM-512",
            "ML-KEM-768",
            "ML-KEM-1024",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
            "SLH-DSA-SHA2-128s",
        ],
        "openssl" | "boring" | "boringssl" | "aws-lc-rs" | "mbedtls" | "cryptography" => &[
            "AES-128-GCM",
            "AES-256-GCM",
            "ChaCha20-Poly1305",
            "RSA-2048",
            "ECDSA-P256",
            "ECDSA-P384",
            "Ed25519",
            "X25519",
            "ECDH-P256",
            "SHA-256",
            "SHA-384",
            "HMAC-SHA256",
        ],
        "ring" => &[
            "AES-128-GCM",
            "AES-256-GCM",
            "ChaCha20-Poly1305",
            "RSA-2048",
            "ECDSA-P256",
            "ECDSA-P384",
            "Ed25519",
            "X25519",
            "ECDH-P256",
            "SHA-256",
            "SHA-384",
            "SHA-512",
            "HMAC-SHA256",
            "HKDF-SHA256",
        ],
        "rustls" => &[
            "AES-128-GCM",
            "AES-256-GCM",
            "ChaCha20-Poly1305",
            "ECDSA-P256",
            "Ed25519",
            "RSASSA-PSS",
            "X25519",
            "ECDH-P256",
            "SHA-256",
            "SHA-384",
        ],
        "libsodium" | "sodiumoxide" | "pynacl" | "nacl" | "tweetnacl" => &[
            "X25519",
            "Ed25519",
            "XSalsa20-Poly1305",
            "ChaCha20-Poly1305",
            "BLAKE2b-512",
            "Poly1305",
        ],
        "bcrypt" => &["bcrypt"],
        "argon2" => &["Argon2id"],
        "scrypt" => &["scrypt"],
        "aes-gcm" => &["AES-128-GCM", "AES-256-GCM"],
        "chacha20poly1305" => &["ChaCha20-Poly1305"],
        "ed25519-dalek" => &["Ed25519"],
        "x25519-dalek" => &["X25519"],
        "p256" => &["ECDSA-P256", "ECDH-P256"],
        "p384" => &["ECDSA-P384", "ECDH-P384"],
        "crypto-js" => &["AES-256-CBC", "SHA-256", "HMAC-SHA256", "SHA-1", "MD5"],
        "node-forge" => &["RSA-2048", "AES-128-CBC", "SHA-256", "SHA-1", "MD5"],
        "jose" | "jsonwebtoken" | "pyjwt" => {
            &["SHA256withRSA", "SHA256withECDSA", "Ed25519", "HMAC-SHA256"]
        }
        "sha3" => &["SHA3-256", "SHA3-512"],
        "sha2" => &["SHA-256", "SHA-384", "SHA-512"],
        "hmac" => &["HMAC-SHA256"],
        "hkdf" => &["HKDF-SHA256"],
        "pycrypto" | "pycryptodome" => &["AES-128-CBC", "DES-CBC", "3DES-EDE-CBC", "SHA-1", "MD5"],
        "pydes" | "des" => &["DES-CBC", "3DES-EDE-CBC"],
        "rc4" => &["RC4"],
        _ => &[],
    }
}

/// A cipher suite decomposed into catalog algorithms plus its IANA code point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteDecomposition {
    /// IANA name (`TLS_AES_256_GCM_SHA384`).
    pub name: String,
    pub algorithms: Vec<&'static str>,
    /// IANA identifier, e.g. `0x13,0x02`.
    pub identifier: Option<&'static str>,
}

/// IANA TLS cipher suite code points for the suites QuantaWatch meets.
const SUITE_IDS: &[(&str, &str)] = &[
    ("TLS_AES_128_GCM_SHA256", "0x13,0x01"),
    ("TLS_AES_256_GCM_SHA384", "0x13,0x02"),
    ("TLS_CHACHA20_POLY1305_SHA256", "0x13,0x03"),
    ("TLS_AES_128_CCM_SHA256", "0x13,0x04"),
    ("TLS_AES_128_CCM_8_SHA256", "0x13,0x05"),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "0xC0,0x2B"),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "0xC0,0x2C"),
    ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "0xC0,0x2F"),
    ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "0xC0,0x30"),
    ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "0xCC,0xA8"),
    ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "0xCC,0xA9"),
    ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "0xC0,0x13"),
    ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "0xC0,0x14"),
    ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "0xC0,0x27"),
    ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "0xC0,0x28"),
    ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "0x00,0x9E"),
    ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "0x00,0x9F"),
    ("TLS_RSA_WITH_AES_128_GCM_SHA256", "0x00,0x9C"),
    ("TLS_RSA_WITH_AES_256_GCM_SHA384", "0x00,0x9D"),
    ("TLS_RSA_WITH_AES_128_CBC_SHA", "0x00,0x2F"),
    ("TLS_RSA_WITH_AES_256_CBC_SHA", "0x00,0x35"),
    ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "0x00,0x0A"),
    ("TLS_RSA_WITH_RC4_128_SHA", "0x00,0x05"),
];

/// Decompose a TLS cipher suite (IANA or rustls spelling, e.g.
/// `TLS13_AES_256_GCM_SHA384`) into its algorithms. Returns `None` for names
/// that are not TLS cipher suites.
pub fn decompose_tls_suite(raw: &str) -> Option<SuiteDecomposition> {
    let up = raw.trim().to_uppercase().replace('-', "_");
    // rustls Debug spelling: TLS13_AES_256_GCM_SHA384 -> TLS_AES_256_GCM_SHA384.
    let name = if let Some(rest) = up.strip_prefix("TLS13_") {
        format!("TLS_{rest}")
    } else {
        up
    };
    let body = name.strip_prefix("TLS_")?;
    let mut algs: Vec<&'static str> = Vec::new();
    let mut push = |n: &str| {
        if let Some(a) = lookup(n) {
            if !algs.contains(&a.name) {
                algs.push(a.name);
            }
        }
    };

    let (kx_auth, cipher_mac) = match body.split_once("_WITH_") {
        Some((k, c)) => (Some(k), c),
        None => (None, body), // TLS 1.3: key exchange negotiated separately
    };
    if let Some(k) = kx_auth {
        let parts: Vec<&str> = k.split('_').collect();
        match parts.as_slice() {
            ["ECDHE", "ECDSA"] => {
                push("ECDH");
                push("ECDSA");
            }
            ["ECDHE", "RSA"] => {
                push("ECDH");
                push("RSA");
            }
            ["DHE", "RSA"] => {
                push("FFDH");
                push("RSA");
            }
            ["RSA"] => push("RSA"),
            _ => {}
        }
    }
    let c = cipher_mac;
    let cipher = if c.starts_with("AES_128_GCM") {
        Some("AES-128-GCM")
    } else if c.starts_with("AES_256_GCM") {
        Some("AES-256-GCM")
    } else if c.starts_with("AES_128_CCM") {
        Some("AES-128-CCM")
    } else if c.starts_with("AES_128_CBC") {
        Some("AES-128-CBC")
    } else if c.starts_with("AES_256_CBC") {
        Some("AES-256-CBC")
    } else if c.starts_with("CHACHA20_POLY1305") {
        Some("ChaCha20-Poly1305")
    } else if c.starts_with("3DES_EDE_CBC") {
        Some("3DES-EDE-CBC")
    } else if c.starts_with("RC4_128") {
        Some("RC4")
    } else {
        None
    };
    if let Some(ci) = cipher {
        push(ci);
    }
    // PRF / MAC hash: the trailing SHA token.
    let cbc_or_stream = matches!(cipher, Some(x) if x.contains("CBC") || x == "RC4");
    if c.ends_with("_SHA384") {
        push(if cbc_or_stream {
            "HMAC-SHA384"
        } else {
            "SHA-384"
        });
    } else if c.ends_with("_SHA256") {
        push(if cbc_or_stream {
            "HMAC-SHA256"
        } else {
            "SHA-256"
        });
    } else if c.ends_with("_SHA") {
        push("HMAC-SHA1");
    }
    // Some scanners append the negotiated PQC group to the suite name.
    for (needle, alg) in [
        ("X25519MLKEM768", "X25519MLKEM768"),
        ("X25519_KYBER768", "X25519MLKEM768"),
        ("MLKEM768", "ML-KEM-768"),
        ("ML_KEM_768", "ML-KEM-768"),
        ("KYBER768", "ML-KEM-768"),
    ] {
        if name.contains(needle) {
            push(alg);
            break;
        }
    }
    if algs.is_empty() {
        return None;
    }
    let canonical = SUITE_IDS
        .iter()
        .find(|(n, _)| {
            name.starts_with(n) && (name.len() == n.len() || name[n.len()..].starts_with('_'))
        })
        .map(|(n, id)| (n.to_string(), Some(*id)));
    let (name, identifier) = canonical.unwrap_or((name, None));
    Some(SuiteDecomposition {
        name,
        algorithms: algs,
        identifier,
    })
}

/// The NIST PQC status of the weakest algorithm in a set.
pub fn worst_status(statuses: impl IntoIterator<Item = PqcStatus>) -> PqcStatus {
    statuses
        .into_iter()
        .min_by(|a, b| {
            crate::PostureEngine::score_pqc_status(a)
                .partial_cmp(&crate::PostureEngine::score_pqc_status(b))
                .unwrap_or(std::cmp::Ordering::Equal)
        })
        .unwrap_or(PqcStatus::Unknown)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_resolves_scanner_spellings_and_oids() {
        assert_eq!(lookup("ECDSA-SHA256").unwrap().name, "SHA256withECDSA");
        assert_eq!(lookup("RSA-SHA256").unwrap().name, "SHA256withRSA");
        assert_eq!(lookup("ECDSA P-256").unwrap().name, "ECDSA-P256");
        assert_eq!(lookup("ml-dsa-65").unwrap().name, "ML-DSA-65");
        assert_eq!(lookup("Kyber768").unwrap().name, "ML-KEM-768");
        assert_eq!(lookup("2.16.840.1.101.3.4.3.18").unwrap().name, "ML-DSA-65");
        assert_eq!(
            lookup("1.2.840.10045.4.3.2").unwrap().name,
            "SHA256withECDSA"
        );
        assert!(lookup("mystery-cipher").is_none());
        assert!(lookup("").is_none());
    }

    /// The JWS / JWT discovery source names algorithms by canonical catalog
    /// name: each must resolve, to the same quantum-safety the scanner
    /// classifies it with, and a JOSE identifier resolves to it too.
    #[test]
    fn every_jose_identifier_resolves_in_the_catalog() {
        use qw_scanner::algorithms::{jose_algorithms, JoseUse};
        use qw_scanner::scanners::jose::base_pqc;
        for a in jose_algorithms() {
            if a.usage == JoseUse::Unsecured {
                assert!(lookup(a.canonical).is_none(), "`none` is not an algorithm");
                continue;
            }
            let e = lookup(a.canonical)
                .unwrap_or_else(|| panic!("{} -> {} not in the catalog", a.jose, a.canonical));
            assert_eq!(e.name, a.canonical, "{} is not canonical", a.canonical);
            assert_eq!(e.pqc, base_pqc(a), "{}: pqc disagrees", a.jose);
        }
        for (jose, canonical) in [
            ("RS256", "SHA256withRSA"),
            ("ES384", "ECDSA-P384"),
            ("EdDSA", "Ed25519"),
            ("PS256", "RSASSA-PSS"),
            ("HS512", "HMAC-SHA512"),
            ("RSA-OAEP-256", "RSAES-OAEP"),
            ("ML-DSA-65", "ML-DSA-65"),
        ] {
            assert_eq!(lookup(jose).map(|e| e.name), Some(canonical), "{jose}");
        }
    }

    #[test]
    fn every_entry_uses_cyclonedx_enums() {
        const PRIMS: &[&str] = &[
            "drbg",
            "mac",
            "block-cipher",
            "stream-cipher",
            "signature",
            "hash",
            "pke",
            "xof",
            "kdf",
            "key-agree",
            "kem",
            "ae",
            "combiner",
            "other",
            "unknown",
        ];
        const FUNCS: &[&str] = &[
            "generate",
            "keygen",
            "encrypt",
            "decrypt",
            "digest",
            "tag",
            "keyderive",
            "sign",
            "verify",
            "encapsulate",
            "decapsulate",
            "other",
            "unknown",
        ];
        for a in ALGORITHMS {
            assert!(PRIMS.contains(&a.primitive), "{}: {}", a.name, a.primitive);
            assert!(a.functions.iter().all(|f| FUNCS.contains(f)), "{}", a.name);
            assert!(a.nist_level <= 6, "{}", a.name);
            if let Some(m) = a.mode {
                assert!(
                    ["cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"]
                        .contains(&m)
                );
            }
            if let Some(p) = a.padding {
                assert!(
                    ["pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown"].contains(&p)
                );
            }
            // Canonical names are unique.
            assert_eq!(
                ALGORITHMS.iter().filter(|b| b.name == a.name).count(),
                1,
                "{}",
                a.name
            );
        }
    }

    #[test]
    fn library_capabilities_resolve_in_the_catalog() {
        for lib in [
            "ml-dsa",
            "ml-kem",
            "ring",
            "rustls",
            "openssl",
            "libsodium",
            "jsonwebtoken",
            "sha3",
            "pycrypto",
            "crypto-js",
            "node-forge",
            "argon2",
        ] {
            let algs = library_algorithms(lib);
            assert!(!algs.is_empty(), "{lib}");
            for a in algs {
                assert!(lookup(a).is_some(), "{lib} -> {a} not in catalog");
            }
        }
        assert!(library_algorithms("left-pad").is_empty());
    }

    #[test]
    fn decomposes_tls13_and_tls12_suites() {
        let d = decompose_tls_suite("TLS13_AES_256_GCM_SHA384").unwrap();
        assert_eq!(d.name, "TLS_AES_256_GCM_SHA384");
        assert_eq!(d.identifier, Some("0x13,0x02"));
        assert_eq!(d.algorithms, vec!["AES-256-GCM", "SHA-384"]);

        let d = decompose_tls_suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").unwrap();
        assert_eq!(d.identifier, Some("0xC0,0x2F"));
        assert_eq!(d.algorithms, vec!["ECDH", "RSA", "AES-128-GCM", "SHA-256"]);

        let d = decompose_tls_suite("TLS_RSA_WITH_3DES_EDE_CBC_SHA").unwrap();
        assert_eq!(d.algorithms, vec!["RSA", "3DES-EDE-CBC", "HMAC-SHA1"]);

        let d = decompose_tls_suite("TLS_AES_256_GCM_SHA384_MLKEM768").unwrap();
        assert!(d.algorithms.contains(&"ML-KEM-768"));
        assert!(decompose_tls_suite("unknown").is_none());
    }

    #[test]
    fn key_algorithm_buckets_rsa_by_size() {
        assert_eq!(key_algorithm("RSA", Some(1024)).unwrap().name, "RSA-1024");
        assert_eq!(key_algorithm("RSA", Some(2048)).unwrap().name, "RSA-2048");
        assert_eq!(
            key_algorithm("rsaEncryption", Some(4096)).unwrap().name,
            "RSA-4096"
        );
        assert_eq!(key_algorithm("Ed25519", None).unwrap().name, "Ed25519");
        assert_eq!(key_algorithm("RSA_3072", None).unwrap().name, "RSA-3072");
        assert_eq!(key_algorithm("RSA", None).unwrap().name, "RSA");
        assert_eq!(
            key_algorithm("ECC_NIST_P256", None).unwrap().name,
            "ECDSA-P256"
        );
        assert_eq!(
            key_algorithm("SYMMETRIC_DEFAULT", None).unwrap().name,
            "AES-256-GCM"
        );
    }
}
