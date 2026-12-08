//! JWS / JWT discovery: the signing and encryption algorithms of JSON Web
//! Tokens, recorded as crypto assets.
//!
//! **Static** (a [`TargetType::CodeDirectory`]):
//! * JWKS / JWK files: one key per JWK (`kty`, `crv`, RSA modulus size,
//!   `alg`, `use`, RFC 7638 thumbprint); private members (`d`, `k`) are a
//!   hard-coded key finding and are never echoed.
//! * OIDC discovery documents saved in a repository: every
//!   `*_alg_values_supported` / `*_enc_values_supported` value.
//! * JWT library configuration in code and config: explicit
//!   `algorithm=` / `algorithms=[...]` / `alg:` settings and the library
//!   constants of jsonwebtoken (Node / Rust), jose (panva), PyJWT,
//!   java-jwt, jjwt, Nimbus JOSE+JWT, golang-jwt and
//!   Microsoft.IdentityModel (`SecurityAlgorithms.*`). Files must mention a
//!   JWT / JOSE / OIDC library or term before any setting is read.
//! * Literal compact JWS / JWE strings: only the protected **header** is
//!   decoded (`alg`, `enc`, `typ`, `kid`); the payload is never decoded,
//!   logged or stored, and the token itself is never echoed.
//!
//! **Network** (a [`TargetType::OidcIssuer`]): `<issuer>/.well-known/
//! openid-configuration` and its `jwks_uri`, fetched anonymously over
//! HTTPS. Every advertised algorithm and every published key is recorded
//! (metadata `source = oidc-issuer`, location = the issuer), which the CBOM
//! turns into one OIDC / JOSE interface record per issuer.
//!
//! Each algorithm is resolved with [`crate::algorithms::jose`] to the
//! canonical name of the CBOM algorithm catalog and classified here:
//! RS* / PS* by RSA modulus size (when a key shows it), ES* / EdDSA as
//! quantum-vulnerable, HS* as symmetric (by secret length when known),
//! `none` as an unsecured JWS, and the ML-DSA identifiers of
//! draft-ietf-cose-dilithium as post-quantum.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use async_trait::async_trait;
use base64::Engine;
use chrono::Utc;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::algorithms::{self, JoseAlgorithm, JoseUse};
use crate::registry::{Scanner, ScannerError};
use crate::types::*;

const MAX_FILES: usize = 5000;
const MAX_FILE_SIZE: u64 = 1_048_576;
const MAX_FINDINGS: usize = 1000;
/// Largest discovery document / JWKS fetched.
const MAX_BODY: usize = 1_048_576;

const SKIP_DIRS: &[&str] = &["target", "node_modules", ".git", "dist", "build", "vendor"];

/// Files read: source code, configuration and JSON.
const EXTENSIONS: &[&str] = &[
    "rs",
    "py",
    "js",
    "ts",
    "jsx",
    "tsx",
    "mjs",
    "cjs",
    "mts",
    "cts",
    "go",
    "java",
    "kt",
    "kts",
    "scala",
    "cs",
    "rb",
    "php",
    "swift",
    "json",
    "jwk",
    "jwks",
    "yaml",
    "yml",
    "toml",
    "properties",
    "env",
    "conf",
    "cfg",
    "ini",
    "xml",
    "config",
    "tf",
    "hcl",
];

/// Exact file names read regardless of extension.
const NAMES: &[&str] = &[".env", "openid-configuration", "jwks", "jwks.json"];

/// The JWT / JOSE / OIDC libraries recognized, by a marker in the file.
const LIBRARIES: &[(&str, &str)] = &[
    ("com.auth0.jwt", "java-jwt"),
    ("io.jsonwebtoken", "jjwt"),
    ("com.nimbusds.jose", "nimbus-jose-jwt"),
    ("com.nimbusds.jwt", "nimbus-jose-jwt"),
    ("github.com/golang-jwt/jwt", "golang-jwt"),
    ("github.com/dgrijalva/jwt-go", "jwt-go"),
    ("Microsoft.IdentityModel", "Microsoft.IdentityModel"),
    ("System.IdentityModel.Tokens.Jwt", "Microsoft.IdentityModel"),
    ("jsonwebtoken", "jsonwebtoken"),
    ("from jose import", "python-jose"),
    ("from 'jose'", "jose"),
    ("from \"jose\"", "jose"),
    ("require('jose')", "jose"),
    ("require(\"jose\")", "jose"),
    ("from jwt import", "PyJWT"),
    ("import jwt", "PyJWT"),
    ("authlib.jose", "authlib"),
    ("josekit", "josekit"),
    ("firebase/php-jwt", "php-jwt"),
    ("Firebase\\JWT", "php-jwt"),
    ("ruby-jwt", "ruby-jwt"),
    ("JWT.encode", "ruby-jwt"),
];

/// A JWT / JOSE / OIDC term somewhere in the file: settings are only read
/// from files that have one.
fn has_jose_context(text: &str) -> bool {
    static_re(r"(?i)\b(jwt|jws|jwe|jwk|jwks|jose|jsonwebtoken|jjwt|nimbus|identitymodel|id_token|openid|oidc)")
        .is_match(text)
}

fn static_re(p: &str) -> Regex {
    Regex::new(p).expect("static regex")
}

/// How an algorithm (or key) is classified.
#[derive(Debug, Clone, PartialEq)]
pub struct JoseClass {
    pub category: FindingCategory,
    pub severity: FindingSeverity,
    pub pqc: PqcStatus,
    pub verdict: String,
    pub remediation: Option<String>,
}

const MLDSA_TARGET: &str = "Plan the move to ML-DSA (FIPS 204; JOSE `ML-DSA-65`, draft-ietf-cose-dilithium) once your JOSE library and every token verifier support it; until then keep the algorithm configurable (jwks with `alg`, an allow-list of algorithms) so issuers can rotate without code changes.";

/// The status the CBOM catalog gives each canonical algorithm, before key
/// sizes are considered (checked against `qw_cbom::catalog` by a test there).
pub fn base_pqc(a: &JoseAlgorithm) -> PqcStatus {
    match a.family {
        "ml-dsa" | "ml-kem" => PqcStatus::PqcReady,
        "none" => PqcStatus::ClassicalWeak,
        _ if a.canonical == "RSAES-PKCS1-v1_5" => PqcStatus::ClassicalWeak,
        _ => PqcStatus::ClassicalSecure,
    }
}

/// Classify a JOSE algorithm, using the key size when known (RSA modulus
/// bits; HMAC secret bits).
pub fn classify(a: &JoseAlgorithm, key_bits: Option<u32>) -> JoseClass {
    use FindingCategory as C;
    use FindingSeverity as S;
    let c = |category, severity, pqc, verdict: String, remediation: Option<&str>| JoseClass {
        category,
        severity,
        pqc,
        verdict,
        remediation: remediation.map(str::to_string),
    };
    match (a.usage, a.family) {
        (JoseUse::Unsecured, _) => c(
            C::WeakAlgorithm,
            S::High,
            PqcStatus::ClassicalWeak,
            "unsecured JWS: alg `none` carries no signature, so any token is accepted as authentic".into(),
            Some("Reject `none`: pin the accepted algorithms (an explicit allow-list on every verify call) and never accept unsigned tokens."),
        ),
        (_, "ml-dsa") | (_, "ml-kem") => c(
            C::PqcReady,
            S::Info,
            PqcStatus::PqcReady,
            format!("{} is post-quantum (FIPS 203 / 204)", a.jose),
            None,
        ),
        (_, "rsa") if a.canonical == "RSAES-PKCS1-v1_5" => c(
            C::WeakAlgorithm,
            S::Medium,
            PqcStatus::ClassicalWeak,
            "RSA1_5 key transport (RSAES-PKCS1-v1_5) is padding-oracle prone and deprecated for JWE".into(),
            Some("Use RSA-OAEP-256 now, and plan ML-KEM key management (draft-ietf-jose-pqc-kem) for JWE."),
        ),
        (_, "rsa") if key_bits.is_some_and(|b| b < 2048) => c(
            C::ShortKeyLength,
            S::High,
            PqcStatus::ClassicalWeak,
            format!(
                "{} with a {}-bit RSA key is below the 2048-bit minimum (NIST SP 800-131A)",
                a.jose,
                key_bits.unwrap_or_default()
            ),
            Some("Re-key with RSA-3072 or larger now (rotate the JWKS), then migrate to ML-DSA."),
        ),
        (_, "rsa") | (_, "ec") | (_, "eddsa") => c(
            C::MissingPqc,
            S::Medium,
            PqcStatus::ClassicalSecure,
            format!(
                "{}{} is quantum-vulnerable (Shor): a CRQC could forge tokens",
                a.jose,
                key_bits
                    .filter(|_| a.family == "rsa")
                    .map(|b| format!(" (RSA-{b})"))
                    .unwrap_or_default()
            ),
            Some(MLDSA_TARGET),
        ),
        (_, "hmac") => {
            let need = a.jose.trim_start_matches("HS").parse::<u32>().unwrap_or(256);
            match key_bits {
                Some(b) if b < need => c(
                    C::ShortKeyLength,
                    S::Medium,
                    PqcStatus::ClassicalWeak,
                    format!("{} with a {b}-bit secret: RFC 7518 3.2 requires at least {need} bits", a.jose),
                    Some("Use a random secret at least as long as the hash output (256 bits for HS256), or move to asymmetric signatures so verifiers hold no signing secret."),
                ),
                _ => c(
                    C::ClassicalCrypto,
                    S::Info,
                    PqcStatus::ClassicalSecure,
                    format!("{} is a symmetric MAC: not broken by Shor; every verifier holds the signing secret", a.jose),
                    None,
                ),
            }
        }
        _ => c(
            C::ClassicalCrypto,
            S::Info,
            PqcStatus::ClassicalSecure,
            format!("{} is symmetric ({})", a.jose, a.canonical),
            None,
        ),
    }
}

/// `use` of an algorithm for metadata.
fn usage_label(u: JoseUse) -> &'static str {
    match u {
        JoseUse::Signature => "signature",
        JoseUse::Mac => "mac",
        JoseUse::KeyManagement => "key-management",
        JoseUse::ContentEncryption => "content-encryption",
        JoseUse::Unsecured => "unsecured",
    }
}

fn b64url(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('=').as_bytes())
        .ok()
}

/// Bit length of a big-endian unsigned integer (an RSA modulus).
fn bit_len(b: &[u8]) -> u32 {
    let b: &[u8] = {
        let i = b.iter().position(|x| *x != 0).unwrap_or(b.len());
        &b[i..]
    };
    match b.first() {
        None => 0,
        Some(f) => (b.len() as u32 - 1) * 8 + (8 - f.leading_zeros()),
    }
}

/// A JWK, described (never its private members).
#[derive(Debug, Clone, PartialEq)]
pub struct JwkInfo {
    pub kty: String,
    pub kid: Option<String>,
    pub alg: Option<String>,
    pub key_use: Option<String>,
    /// Key algorithm in catalog spelling: `RSA-2048`, `ECDSA-P256`,
    /// `Ed25519`, `X25519`, `ML-DSA-65`, `secret`.
    pub key_algorithm: String,
    pub bits: Option<u32>,
    /// Carries private material (`d`, or an `oct` key's `k`).
    pub private: bool,
    /// RFC 7638 thumbprint (SHA-256, base64url) of a public key.
    pub thumbprint: Option<String>,
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|x| !x.is_empty())
}

/// Describe one JWK. `None` if it is not a JWK object.
pub fn describe_jwk(k: &Value) -> Option<JwkInfo> {
    let kty = s(k, "kty")?;
    let crv = s(k, "crv");
    let (key_algorithm, bits) = match kty.as_str() {
        "RSA" => {
            let bits = s(k, "n").and_then(|n| b64url(&n)).map(|n| bit_len(&n));
            (
                bits.map(|b| format!("RSA-{b}"))
                    .unwrap_or_else(|| "RSA".into()),
                bits,
            )
        }
        "EC" => match crv.as_deref() {
            Some("P-256") => ("ECDSA-P256".into(), Some(256)),
            Some("P-384") => ("ECDSA-P384".into(), Some(384)),
            Some("P-521") => ("ECDSA-P521".into(), Some(521)),
            Some("secp256k1") => ("ECDSA-secp256k1".into(), Some(256)),
            Some(c) => (format!("EC {c}"), None),
            None => ("ECDSA".into(), None),
        },
        "OKP" => match crv.as_deref() {
            Some("Ed25519") => ("Ed25519".into(), Some(256)),
            Some("Ed448") => ("Ed448".into(), Some(456)),
            Some("X25519") => ("X25519".into(), Some(256)),
            Some("X448") => ("X448".into(), Some(448)),
            Some(c) => (format!("OKP {c}"), None),
            None => ("OKP".into(), None),
        },
        // draft-ietf-cose-dilithium: "Algorithm Key Pair" keys name the
        // algorithm in `alg`.
        "AKP" | "ML-DSA" => match s(k, "alg").and_then(|a| algorithms::jose(&a)) {
            Some(a) => (a.canonical.to_string(), None),
            None => ("AKP".into(), None),
        },
        "oct" => {
            let bits = s(k, "k")
                .and_then(|x| b64url(&x))
                .map(|b| b.len() as u32 * 8);
            ("secret".into(), bits)
        }
        _ => (kty.clone(), None),
    };
    let private = k.get("d").is_some() || (kty == "oct" && k.get("k").is_some());
    // RFC 7638: the required public members, lexicographic, no whitespace.
    let members: Option<Vec<(&str, String)>> = match kty.as_str() {
        "RSA" => Some(vec![
            ("e", s(k, "e")?),
            ("kty", kty.clone()),
            ("n", s(k, "n")?),
        ]),
        "EC" => Some(vec![
            ("crv", crv.clone()?),
            ("kty", kty.clone()),
            ("x", s(k, "x")?),
            ("y", s(k, "y")?),
        ]),
        "OKP" => Some(vec![
            ("crv", crv.clone()?),
            ("kty", kty.clone()),
            ("x", s(k, "x")?),
        ]),
        "AKP" => Some(vec![
            ("alg", s(k, "alg")?),
            ("kty", kty.clone()),
            ("pub", s(k, "pub")?),
        ]),
        // A thumbprint of a symmetric key would publish a hash of the secret.
        _ => None,
    };
    let thumbprint = members.map(|m| {
        let json = format!(
            "{{{}}}",
            m.iter()
                .map(|(k, v)| format!("{}:{}", Value::from(*k), Value::from(v.as_str())))
                .collect::<Vec<_>>()
                .join(",")
        );
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(json.as_bytes()))
    });
    Some(JwkInfo {
        kty,
        kid: s(k, "kid"),
        alg: s(k, "alg"),
        key_use: s(k, "use"),
        key_algorithm,
        bits,
        private,
        thumbprint,
    })
}

/// The JWKs of a JWKS (`{"keys": [...]}`) or a single JWK.
pub fn jwks_keys(v: &Value) -> Vec<JwkInfo> {
    match v.get("keys").and_then(Value::as_array) {
        Some(keys) => keys.iter().filter_map(describe_jwk).collect(),
        None if v.get("kty").is_some() => describe_jwk(v).into_iter().collect(),
        None => Vec::new(),
    }
}

/// The algorithm lists of an OIDC / OAuth discovery document:
/// `(alg, [fields that advertise it])`, in first-seen order.
pub fn discovery_algorithms(doc: &Value) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let Some(obj) = doc.as_object() else {
        return out;
    };
    let mut fields: Vec<&String> = obj
        .keys()
        .filter(|k| k.ends_with("_alg_values_supported") || k.ends_with("_enc_values_supported"))
        .collect();
    // The ID token signing list first: it is the one OIDC requires.
    fields.sort_by_key(|f| {
        (
            f.as_str() != "id_token_signing_alg_values_supported",
            (*f).clone(),
        )
    });
    for f in fields {
        for a in obj[f]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            match out.iter_mut().find(|(x, _)| x == a) {
                Some((_, fs)) => fs.push(f.clone()),
                None => out.push((a.to_string(), vec![f.clone()])),
            }
        }
    }
    out
}

/// True for a JSON document that looks like OIDC / OAuth server metadata.
fn is_discovery_doc(v: &Value) -> bool {
    v.get("issuer").and_then(Value::as_str).is_some()
        && v.as_object().is_some_and(|o| {
            o.contains_key("jwks_uri") || o.keys().any(|k| k.ends_with("_alg_values_supported"))
        })
}

/// The protected header of a compact JWS / JWE. Only the first segment is
/// decoded: the payload is never touched.
#[derive(Debug, Clone, PartialEq)]
pub struct CompactHeader {
    pub alg: String,
    pub enc: Option<String>,
    pub typ: Option<String>,
    pub kid: Option<String>,
    /// `jws` (3 segments) or `jwe` (5 segments).
    pub form: &'static str,
}

/// Parse the header of a compact JWS / JWE string.
pub fn compact_header(token: &str) -> Option<CompactHeader> {
    let segments = token.split('.').count();
    let form = match segments {
        3 => "jws",
        5 => "jwe",
        _ => return None,
    };
    let head = token.split('.').next()?;
    let h: Value = serde_json::from_slice(&b64url(head)?).ok()?;
    Some(CompactHeader {
        alg: s(&h, "alg")?,
        enc: s(&h, "enc"),
        typ: s(&h, "typ"),
        kid: s(&h, "kid"),
        form,
    })
}

/// One algorithm sighting before it becomes a finding.
#[derive(Debug, Clone)]
struct AlgHit {
    alg: String,
    line: Option<u32>,
    /// `jwks`, `oidc-discovery`, `library-config`, `jwt-literal`, `oidc-issuer`.
    context: &'static str,
    detail: String,
    key_bits: Option<u32>,
    extra: Vec<(String, String)>,
}

/// Library constant spellings -> JOSE identifiers.
fn constant_alg(prefix: &str, name: &str) -> Option<String> {
    let m = match prefix {
        // auth0 java-jwt: Algorithm.HMAC256(secret), Algorithm.RSA256(..),
        // Algorithm.ECDSA256(..), Algorithm.none().
        "java-jwt" => match name {
            "HMAC256" => "HS256",
            "HMAC384" => "HS384",
            "HMAC512" => "HS512",
            "RSA256" => "RS256",
            "RSA384" => "RS384",
            "RSA512" => "RS512",
            "ECDSA256" => "ES256",
            "ECDSA384" => "ES384",
            "ECDSA512" => "ES512",
            "ECDSA256K" => "ES256K",
            "none" => "none",
            _ => return None,
        },
        // Microsoft.IdentityModel.Tokens.SecurityAlgorithms.
        "SecurityAlgorithms" => match name.trim_end_matches("Signature") {
            "HmacSha256" => "HS256",
            "HmacSha384" => "HS384",
            "HmacSha512" => "HS512",
            "RsaSha256" => "RS256",
            "RsaSha384" => "RS384",
            "RsaSha512" => "RS512",
            "EcdsaSha256" => "ES256",
            "EcdsaSha384" => "ES384",
            "EcdsaSha512" => "ES512",
            "RsaSsaPssSha256" => "PS256",
            "RsaSsaPssSha384" => "PS384",
            "RsaSsaPssSha512" => "PS512",
            "RsaOAEP" | "RsaOaepKeyWrap" => "RSA-OAEP",
            "RsaPKCS1" | "RsaV15KeyWrap" => "RSA1_5",
            "Aes128KW" | "Aes128KeyWrap" => "A128KW",
            "Aes192KW" | "Aes192KeyWrap" => "A192KW",
            "Aes256KW" | "Aes256KeyWrap" => "A256KW",
            "Aes128Gcm" => "A128GCM",
            "Aes192Gcm" => "A192GCM",
            "Aes256Gcm" => "A256GCM",
            "Aes128CbcHmacSha256" => "A128CBC-HS256",
            "Aes192CbcHmacSha384" => "A192CBC-HS384",
            "Aes256CbcHmacSha512" => "A256CBC-HS512",
            "EcdhEs" => "ECDH-ES",
            "EcdhEsA128kw" => "ECDH-ES+A128KW",
            "EcdhEsA192kw" => "ECDH-ES+A192KW",
            "EcdhEsA256kw" => "ECDH-ES+A256KW",
            "None" => "none",
            _ => return None,
        },
        // golang-jwt: jwt.SigningMethodRS256, jwt.SigningMethodNone.
        "golang-jwt" => {
            if name == "None" {
                "none"
            } else {
                return algorithms::jose(name).map(|a| a.jose.to_string());
            }
        }
        // Rust jsonwebtoken Algorithm::X, jjwt SignatureAlgorithm.X /
        // Jwts.SIG.X / Jwts.KEY.X / Jwts.ENC.X, Nimbus JWSAlgorithm.X /
        // JWEAlgorithm.X / EncryptionMethod.X: JOSE names with `_` for `-`.
        _ => return algorithms::jose(name).map(|a| a.jose.to_string()),
    };
    Some(m.to_string())
}

/// Library-constant patterns: `(regex, label)`; group 1 is the constant.
fn constant_patterns() -> Vec<(Regex, &'static str)> {
    vec![
        (
            static_re(
                r"\bAlgorithm\.(HMAC256|HMAC384|HMAC512|RSA256|RSA384|RSA512|ECDSA256K|ECDSA256|ECDSA384|ECDSA512|none)\s*\(",
            ),
            "java-jwt",
        ),
        (
            static_re(r"\bSecurityAlgorithms\.([A-Za-z0-9]+)\b"),
            "SecurityAlgorithms",
        ),
        (
            static_re(
                r"\bjwt\.SigningMethod(HS256|HS384|HS512|RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512|EdDSA|Ed25519|None)\b",
            ),
            "golang-jwt",
        ),
        (
            static_re(r"\bjwt\.(UnsafeAllowNoneSignatureType)\b"),
            "golang-jwt-none",
        ),
        (
            static_re(r"\bAlgorithm::([A-Z][A-Za-z0-9_]*)\b"),
            "jsonwebtoken (Rust)",
        ),
        (
            static_re(r"\bSignatureAlgorithm\.([A-Z][A-Za-z0-9_]*)\b"),
            "jjwt",
        ),
        (
            static_re(r"\bJwts\.(?:SIG|KEY|ENC)\.([A-Za-z][A-Za-z0-9_]*)\b"),
            "jjwt",
        ),
        (
            static_re(r"\bJWSAlgorithm\.([A-Za-z][A-Za-z0-9_]*)\b"),
            "nimbus-jose-jwt",
        ),
        (
            static_re(r"\bJWEAlgorithm\.([A-Za-z][A-Za-z0-9_]*)\b"),
            "nimbus-jose-jwt",
        ),
        (
            static_re(r"\bEncryptionMethod\.([A-Za-z][A-Za-z0-9_]*)\b"),
            "nimbus-jose-jwt",
        ),
        // panva/jose key import / generation take the algorithm.
        (
            static_re(
                r#"\b(?:importPKCS8|importSPKI|importX509|importJWK|generateKeyPair|generateSecret)\s*\([^)]*?["']([A-Za-z0-9_+\-]{2,20})["']"#,
            ),
            "jose",
        ),
    ]
}

/// The setting patterns: a key ending in `alg` / `algs` / `algorithm(s)`
/// assigned a value (`algorithm="RS256"`, `algorithms: ['ES256']`,
/// `JWT_ALGORITHM=HS256`, `ValidAlgorithms = new[] { "RS256" }`,
/// `jws-algorithms=RS512`, `WithValidMethods([]string{"RS256"})`).
fn setting_pattern() -> Regex {
    static_re(
        r#"(?i)([A-Za-z0-9_.\-]*(?:alg|algs|algorithm|algorithms|validmethods))["']?\s*(?:[:=]|=>|\()\s*(.+)$"#,
    )
}

/// The JOSE identifiers in a setting's value: quoted tokens if any (case
/// tolerant: libraries have accepted `"None"`), else bare tokens of a config
/// value, which must be spelled exactly as registered (`RS256`, not an
/// identifier such as Python's `None`).
fn setting_values(value: &str) -> Vec<String> {
    let quoted = static_re(r#""([A-Za-z0-9_+\-]{2,24})"|'([A-Za-z0-9_+\-]{2,24})'"#);
    let q: Vec<String> = quoted
        .captures_iter(value)
        .filter_map(|c| c.get(1).or_else(|| c.get(2)))
        .filter_map(|m| algorithms::jose(m.as_str()).map(|a| a.jose.to_string()))
        .collect();
    if !q.is_empty() {
        return q;
    }
    value
        .split(|c: char| c.is_whitespace() || ",[]{}();#".contains(c))
        .filter(|t| !t.is_empty())
        .take(8)
        .filter_map(|t| {
            algorithms::jose_algorithms()
                .iter()
                .find(|a| a.jose == t)
                .map(|a| a.jose.to_string())
        })
        .collect()
}

/// Algorithm settings and constants in a source / config file with JOSE
/// context.
fn library_hits(text: &str) -> Vec<AlgHit> {
    if !has_jose_context(text) {
        return Vec::new();
    }
    let library = LIBRARIES
        .iter()
        .find(|(m, _)| text.contains(m))
        .map(|(_, l)| *l);
    let consts = constant_patterns();
    let setting = setting_pattern();
    let none_context = static_re(r"(?i)jwt|jws|jose|token|sign|verify|decode|encode");
    let mut seen: BTreeSet<(u32, String)> = BTreeSet::new();
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i as u32 + 1;
        let mut push = |alg: String, how: &str| {
            if seen.insert((n, alg.clone())) {
                let mut extra = vec![("jose_detected_by".to_string(), how.to_string())];
                if let Some(l) = library {
                    extra.push(("jose_library".into(), l.into()));
                }
                out.push(AlgHit {
                    alg,
                    line: Some(n),
                    context: "library-config",
                    detail: snippet(line),
                    key_bits: None,
                    extra,
                });
            }
        };
        for (re, label) in &consts {
            for c in re.captures_iter(line) {
                let alg = if *label == "golang-jwt-none" {
                    Some("none".to_string())
                } else {
                    constant_alg(label, &c[1])
                };
                if let Some(a) = alg {
                    push(a, label);
                }
            }
        }
        if let Some(c) = setting.captures(line) {
            let key = c[1].to_string();
            for a in setting_values(&c[2]) {
                // `none` is a common word: only in a token / signing context.
                if a == "none" && !none_context.is_match(line) {
                    continue;
                }
                push(a, &format!("setting {key}"));
            }
        }
    }
    out
}

/// A trimmed, length-capped source line with any compact JWS / JWE removed.
fn snippet(line: &str) -> String {
    let cleaned = jwt_literal_re().replace_all(line.trim(), "<jwt redacted>");
    let t: String = cleaned.chars().take(160).collect();
    if cleaned.chars().count() > 160 {
        format!("{t}...")
    } else {
        t
    }
}

fn jwt_literal_re() -> Regex {
    static_re(r"eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*){2,4}")
}

/// Compact JWS / JWE literals: header only.
fn literal_hits(text: &str) -> Vec<AlgHit> {
    let re = jwt_literal_re();
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for m in re.find_iter(line) {
            let Some(h) = compact_header(m.as_str()) else {
                continue;
            };
            let mut extra = vec![("jose_form".to_string(), h.form.to_string())];
            if let Some(t) = &h.typ {
                extra.push(("jose_typ".into(), t.clone()));
            }
            if let Some(k) = &h.kid {
                extra.push(("jose_kid".into(), k.chars().take(80).collect()));
            }
            let detail = format!(
                "compact {} with header alg={}{}{}; payload not decoded",
                h.form.to_uppercase(),
                h.alg,
                h.enc
                    .as_deref()
                    .map(|e| format!(", enc={e}"))
                    .unwrap_or_default(),
                h.typ
                    .as_deref()
                    .map(|t| format!(", typ={t}"))
                    .unwrap_or_default(),
            );
            out.push(AlgHit {
                alg: h.alg.clone(),
                line: Some(i as u32 + 1),
                context: "jwt-literal",
                detail: detail.clone(),
                key_bits: None,
                extra: extra.clone(),
            });
            if let Some(enc) = h.enc {
                out.push(AlgHit {
                    alg: enc,
                    line: Some(i as u32 + 1),
                    context: "jwt-literal",
                    detail,
                    key_bits: None,
                    extra,
                });
            }
        }
    }
    out
}

/// Context for building findings at one location.
struct Site<'a> {
    path: &'a str,
    source_type: &'static str,
    /// `metadata.source` (network observations only).
    source: Option<&'static str>,
    issuer: Option<&'a str>,
}

fn algorithm_finding(h: &AlgHit, site: &Site) -> Finding {
    let resolved = algorithms::jose(&h.alg);
    let (class, canonical, usage) = match resolved {
        Some(a) => (
            classify(a, h.key_bits),
            Some(a.canonical.to_string()),
            usage_label(a.usage),
        ),
        None => (
            JoseClass {
                category: FindingCategory::ClassicalCrypto,
                severity: FindingSeverity::Low,
                pqc: PqcStatus::Unknown,
                verdict: format!("`{}` is not a registered JOSE algorithm identifier", h.alg),
                remediation: None,
            },
            None,
            "unknown",
        ),
    };
    let literal = h.context == "jwt-literal";
    let (category, severity) = if literal && class.category != FindingCategory::WeakAlgorithm {
        // A token in source is a credential first.
        (FindingCategory::HardcodedKey, FindingSeverity::Medium)
    } else {
        (class.category.clone(), class.severity)
    };
    let what = match h.context {
        "jwks" => "JWKS",
        "oidc-discovery" => "OIDC discovery document",
        "oidc-issuer" => "OIDC issuer",
        "jwt-literal" => "Hardcoded JWT",
        _ => "JWT library configuration",
    };
    let label = match (&class.category, class.pqc) {
        (_, PqcStatus::Unknown) => "unrecognized",
        (FindingCategory::WeakAlgorithm, _) => "weak",
        (FindingCategory::ShortKeyLength, _) => "short key",
        (FindingCategory::MissingPqc, _) => "quantum-vulnerable",
        (FindingCategory::PqcReady, _) => "post-quantum",
        _ => "symmetric",
    };
    let title = if literal {
        format!("Hardcoded JWT ({}, {label})", h.alg)
    } else {
        format!("{what}: {} ({label})", h.alg)
    };
    let mut metadata: HashMap<String, String> = HashMap::from([
        ("jose_alg".into(), h.alg.clone()),
        ("jose_use".into(), usage.into()),
        ("jose_context".into(), h.context.into()),
        ("analysis".into(), "jose".into()),
    ]);
    if let Some(src) = site.source {
        metadata.insert("source".into(), src.into());
    }
    if let Some(i) = site.issuer {
        metadata.insert("issuer".into(), i.into());
    }
    if let Some(b) = h.key_bits {
        metadata.insert("key_size".into(), b.to_string());
    }
    for (k, v) in &h.extra {
        metadata.insert(k.clone(), v.clone());
    }
    let loc = match h.line {
        Some(l) => format!("{}:{l}", site.path),
        None => site.path.to_string(),
    };
    let remediation = if literal {
        Some(
            "Remove the token from source / config and revoke it if it was ever valid; load tokens at runtime."
                .to_string(),
        )
        .map(|r| match &class.remediation {
            Some(x) => format!("{r} {x}"),
            None => r,
        })
    } else {
        class.remediation.clone()
    };
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category,
        severity,
        title: title.clone(),
        description: format!("{title} at {loc}: {}. {}", h.detail, class.verdict),
        asset: CryptoAsset {
            id: uuid::Uuid::new_v4().to_string(),
            asset_type: CryptoAssetType::CryptoLibrary,
            name: title,
            algorithm: canonical.or_else(|| Some(h.alg.clone())),
            key_length: h.key_bits,
            protocol_version: None,
            location: AssetLocation {
                source_type: site.source_type.into(),
                path: site.path.into(),
                line: h.line,
            },
            discovered_by: "jose".into(),
            discovered_at: Utc::now(),
        },
        remediation,
        pqc_status: class.pqc,
        metadata,
    }
}

/// One finding per JWK (a signing / encryption key), plus a hard-coded key
/// finding when private members are present.
fn key_findings(
    k: &JwkInfo,
    index: usize,
    site: &Site,
    extra: &[(String, String)],
) -> Vec<Finding> {
    let alg = k.alg.as_deref().and_then(algorithms::jose);
    let enc = k.key_use.as_deref() == Some("enc")
        || alg.is_some_and(|a| matches!(a.usage, JoseUse::KeyManagement));
    let pqc = match (k.kty.as_str(), alg) {
        (_, Some(a)) => classify(a, k.bits).pqc,
        ("RSA", None) if k.bits.is_some_and(|b| b < 2048) => PqcStatus::ClassicalWeak,
        ("RSA" | "EC" | "OKP", None) => PqcStatus::ClassicalSecure,
        ("AKP", None) if k.key_algorithm.starts_with("ML-") => PqcStatus::PqcReady,
        _ => PqcStatus::Unknown,
    };
    let short = (k.kty == "RSA" && k.bits.is_some_and(|b| b < 2048))
        || alg.is_some_and(|a| classify(a, k.bits).category == FindingCategory::ShortKeyLength);
    let (category, severity) = match pqc {
        _ if short => (FindingCategory::ShortKeyLength, FindingSeverity::High),
        PqcStatus::PqcReady => (FindingCategory::PqcReady, FindingSeverity::Info),
        PqcStatus::ClassicalSecure if k.kty == "oct" => {
            (FindingCategory::ClassicalCrypto, FindingSeverity::Info)
        }
        PqcStatus::ClassicalSecure => (FindingCategory::MissingPqc, FindingSeverity::Medium),
        PqcStatus::ClassicalWeak => (FindingCategory::WeakAlgorithm, FindingSeverity::Medium),
        _ => (FindingCategory::ClassicalCrypto, FindingSeverity::Low),
    };
    let label = k
        .kid
        .as_deref()
        .map(|x| format!("kid={}", x.chars().take(64).collect::<String>()))
        .or_else(|| k.thumbprint.as_ref().map(|t| format!("jkt={t}")))
        .unwrap_or_else(|| format!("#{index}"));
    let title = format!(
        "JWK {label}: {}{}",
        k.key_algorithm,
        k.alg
            .as_deref()
            .map(|a| format!(" ({a})"))
            .unwrap_or_default()
    );
    let key_algorithm = if k.kty == "oct" {
        // A symmetric JWK is the key of its `alg` (HS256 -> HMAC-SHA256).
        alg.map(|a| a.canonical.to_string())
            .unwrap_or_else(|| "secret".into())
    } else {
        k.key_algorithm.clone()
    };
    let key_id = match &k.thumbprint {
        Some(t) => format!("jwk-thumbprint:{t}"),
        None => format!(
            "jwk:{}#{}",
            site.path,
            k.kid.clone().unwrap_or_else(|| index.to_string())
        ),
    };
    let material = if k.kty == "oct" {
        "secret-key"
    } else if k.private {
        "private-key"
    } else {
        "public-key"
    };
    let mut metadata: HashMap<String, String> = HashMap::from([
        ("jose_kty".into(), k.kty.clone()),
        ("jose_context".into(), "jwks".into()),
        ("analysis".into(), "jose".into()),
        ("key_id".into(), key_id),
        ("key_type".into(), material.into()),
    ]);
    if let Some(a) = &k.alg {
        metadata.insert("jose_alg".into(), a.clone());
    }
    if let Some(u) = &k.key_use {
        metadata.insert("jose_key_use".into(), u.clone());
    }
    if let Some(kid) = &k.kid {
        metadata.insert("jose_kid".into(), kid.chars().take(80).collect());
    }
    if let Some(t) = &k.thumbprint {
        metadata.insert("jwk_thumbprint".into(), t.clone());
    }
    if let Some(b) = k.bits.filter(|_| k.kty != "oct") {
        metadata.insert("key_size".into(), b.to_string());
    }
    if let Some(src) = site.source {
        metadata.insert("source".into(), src.into());
    }
    if let Some(i) = site.issuer {
        metadata.insert("issuer".into(), i.into());
    }
    for (a, b) in extra {
        metadata.insert(a.clone(), b.clone());
    }
    let asset = |name: String, at: CryptoAssetType| CryptoAsset {
        id: uuid::Uuid::new_v4().to_string(),
        asset_type: at,
        name,
        algorithm: Some(key_algorithm.clone()),
        key_length: k.bits,
        protocol_version: None,
        location: AssetLocation {
            source_type: site.source_type.into(),
            path: site.path.into(),
            line: None,
        },
        discovered_by: "jose".into(),
        discovered_at: Utc::now(),
    };
    let mut out = vec![Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category: category.clone(),
        severity,
        title: title.clone(),
        description: format!(
            "{title} at {}{}",
            site.path,
            if enc {
                " (encryption key)"
            } else {
                " (signing key)"
            }
        ),
        asset: asset(
            title.clone(),
            if enc {
                CryptoAssetType::EncryptionKey
            } else {
                CryptoAssetType::SigningKey
            },
        ),
        remediation: matches!(
            category,
            FindingCategory::MissingPqc | FindingCategory::ShortKeyLength
        )
        .then(|| MLDSA_TARGET.to_string()),
        pqc_status: pqc,
        metadata: metadata.clone(),
    }];
    if k.private {
        let t = format!("Private JWK {label} in a file ({})", k.key_algorithm);
        out.push(Finding {
            id: uuid::Uuid::new_v4().to_string(),
            category: FindingCategory::HardcodedKey,
            severity: FindingSeverity::High,
            title: t.clone(),
            description: format!(
                "{t} at {}: the JWK carries private key material (values not recorded)",
                site.path
            ),
            asset: asset(t, CryptoAssetType::SigningKey),
            remediation: Some(
                "Remove the private JWK from the repository, rotate the key (publish a new JWKS), and keep signing keys in a KMS / HSM or secret manager."
                    .into(),
            ),
            pqc_status: pqc,
            metadata,
        });
    }
    out
}

/// JWKS (keys plus one finding per distinct `alg`) at one site.
fn jwks_findings(keys: &[JwkInfo], site: &Site, extra: &[(String, String)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut algs: BTreeMap<String, Option<u32>> = BTreeMap::new();
    for (i, k) in keys.iter().enumerate() {
        out.extend(key_findings(k, i, site, extra));
        if let Some(a) = &k.alg {
            let e = algs.entry(a.clone()).or_insert(k.bits);
            // The weakest key decides an algorithm's classification.
            if let (Some(x), Some(y)) = (*e, k.bits) {
                *e = Some(x.min(y));
            }
        }
    }
    for (alg, bits) in algs {
        let key_bits = algorithms::jose(&alg)
            .filter(|a| a.family == "rsa")
            .and(bits);
        out.push(algorithm_finding(
            &AlgHit {
                alg,
                line: None,
                context: "jwks",
                detail: "alg of a published key".into(),
                key_bits,
                extra: extra.to_vec(),
            },
            site,
        ));
    }
    out
}

/// Every finding in one file's text (`rel` is the location reported).
pub fn scan_text(rel: &str, text: &str) -> Vec<Finding> {
    let site = Site {
        path: rel,
        source_type: "code",
        source: None,
        issuer: None,
    };
    let lower = rel.to_ascii_lowercase();
    let mut out = Vec::new();
    let json_like = lower.ends_with(".json")
        || lower.ends_with(".jwk")
        || lower.ends_with(".jwks")
        || lower.ends_with("openid-configuration")
        || lower.ends_with("/jwks")
        || lower == "jwks";
    let mut structured = false;
    if json_like {
        if let Ok(v) = serde_json::from_str::<Value>(text) {
            let keys = jwks_keys(&v);
            if !keys.is_empty() {
                structured = true;
                out.extend(jwks_findings(&keys, &site, &[]));
            }
            if is_discovery_doc(&v) {
                structured = true;
                let issuer = s(&v, "issuer");
                for (alg, fields) in discovery_algorithms(&v) {
                    let mut extra = vec![("jose_field".to_string(), fields.join(","))];
                    if let Some(i) = &issuer {
                        extra.push(("issuer".into(), i.clone()));
                    }
                    out.push(algorithm_finding(
                        &AlgHit {
                            alg,
                            line: None,
                            context: "oidc-discovery",
                            detail: format!("advertised in {}", fields.join(", ")),
                            key_bits: None,
                            extra,
                        },
                        &site,
                    ));
                }
            }
        }
    }
    if !structured {
        out.extend(
            library_hits(text)
                .iter()
                .map(|h| algorithm_finding(h, &site)),
        );
    }
    out.extend(
        literal_hits(text)
            .iter()
            .map(|h| algorithm_finding(h, &site)),
    );
    out
}

pub struct JoseScanner {
    config: JoseScannerConfig,
}

impl JoseScanner {
    pub fn new(config: JoseScannerConfig) -> Self {
        Self { config }
    }

    fn wanted(path: &Path) -> bool {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if NAMES.contains(&name.as_str()) || name.starts_with(".env") {
            return true;
        }
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
            .unwrap_or(false)
    }

    fn collect(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
        if files.len() >= MAX_FILES {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            if files.len() >= MAX_FILES {
                return;
            }
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                let n = e.file_name().to_string_lossy().to_string();
                if !SKIP_DIRS.contains(&n.as_str()) {
                    Self::collect(&p, files);
                }
            } else if ft.is_file()
                && Self::wanted(&p)
                && e.metadata()
                    .map(|m| m.len() <= MAX_FILE_SIZE)
                    .unwrap_or(false)
            {
                files.push(p);
            }
        }
    }

    fn scan_tree(&self, root: &Path) -> Vec<Finding> {
        let mut files = Vec::new();
        if root.is_file() {
            files.push(root.to_path_buf());
        } else {
            Self::collect(root, &mut files);
        }
        let mut out = Vec::new();
        for f in files {
            let Ok(text) = std::fs::read_to_string(&f) else {
                continue;
            };
            let rel = f
                .strip_prefix(root)
                .ok()
                .filter(|r| !r.as_os_str().is_empty())
                .unwrap_or(&f)
                .to_string_lossy()
                .replace('\\', "/");
            out.extend(scan_text(&rel, &text));
            if out.len() >= MAX_FINDINGS {
                out.truncate(MAX_FINDINGS);
                break;
            }
        }
        out
    }

    fn http_ok(&self, url: &str) -> bool {
        let u = url.trim().to_ascii_lowercase();
        u.starts_with("https://") || (self.config.allow_http && u.starts_with("http://"))
    }

    async fn get_json(&self, client: &reqwest::Client, url: &str) -> Result<Value, String> {
        if !self.http_ok(url) {
            return Err(format!(
                "{url}: only https:// is fetched (set scanner.jose.allow_http for a lab issuer)"
            ));
        }
        let mut r = client
            .get(url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| format!("{url}: {e}"))?;
        if !r.status().is_success() {
            return Err(format!("{url}: HTTP {}", r.status().as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = r.chunk().await.map_err(|e| format!("{url}: {e}"))? {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BODY {
                return Err(format!("{url}: larger than {MAX_BODY} bytes"));
            }
        }
        serde_json::from_slice(&body).map_err(|e| format!("{url}: not JSON ({e})"))
    }

    /// Fetch one issuer's discovery document and JWKS.
    async fn scan_issuer(&self, issuer: &str) -> (Vec<Finding>, Vec<String>) {
        let issuer = issuer.trim().trim_end_matches('/').to_string();
        let mut errors = Vec::new();
        let timeout = std::time::Duration::from_secs(self.config.timeout_secs.max(1));
        let Ok(client) = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout)
            .redirect(reqwest::redirect::Policy::limited(3))
            .user_agent("quantawatch-jose-discovery")
            .build()
        else {
            return (Vec::new(), vec!["HTTP client could not be built".into()]);
        };
        let site = Site {
            path: &issuer,
            source_type: "oidc_issuer",
            source: Some("oidc-issuer"),
            issuer: Some(&issuer),
        };
        let doc = match self
            .get_json(
                &client,
                &format!("{issuer}/.well-known/openid-configuration"),
            )
            .await
        {
            Ok(d) => d,
            Err(e) => return (Vec::new(), vec![e]),
        };
        let mut base_extra: Vec<(String, String)> = Vec::new();
        match s(&doc, "issuer") {
            Some(i) if i.trim_end_matches('/') != issuer => {
                base_extra.push(("issuer_mismatch".into(), i.clone()));
                errors.push(format!(
                    "discovery document names issuer {i}, not the configured {issuer}"
                ));
            }
            _ => {}
        }
        let mut keys = Vec::new();
        let jwks_uri = s(&doc, "jwks_uri");
        if let Some(uri) = &jwks_uri {
            match self.get_json(&client, uri).await {
                Ok(j) => keys = jwks_keys(&j),
                Err(e) => errors.push(e),
            }
        } else {
            errors.push(format!("{issuer}: discovery document has no jwks_uri"));
        }
        let mut extra = base_extra.clone();
        if let Some(u) = &jwks_uri {
            extra.push(("jwks_uri".into(), u.clone()));
        }
        let mut out = Vec::new();
        // RS* / PS* go by the smallest RSA key the issuer publishes.
        let min_rsa = keys
            .iter()
            .filter(|k| k.kty == "RSA")
            .filter_map(|k| k.bits)
            .min();
        for (alg, fields) in discovery_algorithms(&doc) {
            let mut e = base_extra.clone();
            e.push(("jose_field".into(), fields.join(",")));
            let key_bits = algorithms::jose(&alg)
                .filter(|a| a.family == "rsa")
                .and(min_rsa);
            out.push(algorithm_finding(
                &AlgHit {
                    alg,
                    line: None,
                    context: "oidc-issuer",
                    detail: format!("advertised in {}", fields.join(", ")),
                    key_bits,
                    extra: e,
                },
                &site,
            ));
        }
        for (i, k) in keys.iter().enumerate() {
            out.extend(key_findings(k, i, &site, &extra));
        }
        (out, errors)
    }
}

#[async_trait]
impl Scanner for JoseScanner {
    fn id(&self) -> &str {
        "jose"
    }
    fn display_name(&self) -> &str {
        "JWS / JWT Discovery"
    }
    fn categories(&self) -> Vec<FindingCategory> {
        vec![
            FindingCategory::MissingPqc,
            FindingCategory::WeakAlgorithm,
            FindingCategory::ShortKeyLength,
            FindingCategory::HardcodedKey,
            FindingCategory::PqcReady,
            FindingCategory::ClassicalCrypto,
        ]
    }
    fn supports(&self, t: &TargetType) -> bool {
        matches!(t, TargetType::CodeDirectory | TargetType::OidcIssuer)
    }
    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let started_at = Utc::now();
        let (findings, errors) = match target.target_type {
            TargetType::OidcIssuer => self.scan_issuer(&target.address).await,
            _ => {
                let root = std::path::PathBuf::from(&target.address);
                let found = tokio::task::spawn_blocking({
                    let me = JoseScanner::new(self.config.clone());
                    move || me.scan_tree(&root)
                })
                .await
                .map_err(|e| ScannerError::Other(e.to_string()))?;
                (found, Vec::new())
            }
        };
        let status = match (errors.is_empty(), findings.is_empty()) {
            (true, _) => ScanStatus::Completed,
            (false, false) => ScanStatus::PartialFailure,
            (false, true) => ScanStatus::Failed,
        };
        Ok(ScanResult {
            scanner_id: "jose".into(),
            target_id: target.id.clone(),
            started_at,
            completed_at: Utc::now(),
            findings,
            status,
            error: (!errors.is_empty()).then(|| errors.join("; ")),
        })
    }
}

#[cfg(test)]
mod tests;
