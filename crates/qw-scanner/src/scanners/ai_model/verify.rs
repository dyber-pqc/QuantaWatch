//! Cryptographic verification of OpenSSF model-signing / Sigstore bundles.
//!
//! [`verify_bundle`] checks a bundle the way `model_signing verify` does, and
//! reports one of three outcomes:
//!
//! * **Verified** — the signature is valid, the signer is trusted (a public
//!   key you supplied, a certificate chain to a CA you supplied, or a Sigstore
//!   Fulcio certificate logged in Rekor), the in-toto statement is internally
//!   consistent, and every file of the model matches the signed manifest with
//!   no unsigned extras.
//! * **Failed** — something that was checked is wrong: bad signature, broken
//!   chain, Rekor entry that does not match, identity policy mismatch, a file
//!   whose digest differs, a signed file that is missing, or a file that is not
//!   covered by the signature.
//! * **Unverifiable** — a check could not be made, most often because no trust
//!   input matches the bundle (a key-based bundle without the public key, a
//!   certificate chain to a CA that was not supplied) or the model is larger
//!   than the hashing budget. The reason says which.
//!
//! What is checked:
//!
//! * DSSE signature over the PAE encoding (and the pre-1.0 `model_signing`
//!   encoding), ECDSA P-256 / P-384 / P-521 with the curve's hash; Ed25519.
//! * `messageSignature` bundles (cosign `sign-blob`): the signature over the
//!   file's SHA-256, and that digest against the file.
//! * Key-based bundles: the `publicKey.hint` (SHA-256 of the PEM public key)
//!   selects the supplied key. Transparency-log entries of such a bundle are
//!   checked like keyless ones when their log is in the trusted root.
//! * Certificate bundles: leaf → bundle intermediates → a supplied CA root
//!   (signatures, issuer/subject chaining, CA basic constraints, validity at the
//!   leaf's start like `model_signing`), leaf usable for signing. With CRLs
//!   supplied (`--model-crl`, `ai_model.verify.crls`): a current CRL signed by
//!   the leaf's issuer is required and must not list the leaf; CRLs for higher
//!   links are applied when supplied. A revoked certificate, or a CRL that is
//!   not signed by the issuer it names, fails; a missing or stale CRL leaves
//!   the model unverifiable.
//! * Sigstore keyless bundles, following the Sigstore client specification:
//!   * **Signing time.** At least one verified time source is required: an
//!     RFC 3161 timestamp (CMS `SignedData` over a `TSTInfo` whose message
//!     imprint is the hash of the signature, signed by a timestamp authority
//!     of the trusted root: signer = the authority's certificate, chained to
//!     its root at `genTime`, time-stamping EKU, `genTime` inside the
//!     authority's `validFor`), and/or the signed entry timestamp of a Rekor
//!     v1 entry. Without either the bundle fails.
//!   * **Certificate.** Leaf → a Fulcio CA of the trusted root valid at every
//!     verified time; the leaf valid at those times and code-signing.
//!   * **Certificate Transparency.** The leaf's embedded precertificate SCT
//!     (RFC 6962 §3.2: TBSCertificate without the SCT extension, plus the
//!     SHA-256 of the issuer's key) verifies with a CT log key of the trusted
//!     root (selected by log ID, SCT time inside the log's `validFor`;
//!     ECDSA or RSA). Required unless [`Policy::require_sct`] is off.
//!   * **Rekor v1** (`hashedrekord` / `dsse` 0.0.1, `intoto` 0.0.2): the SET
//!     and/or the RFC 9162 inclusion proof plus the checkpoint signed by the
//!     log; the entry body names this bundle's payload hash, signature and
//!     certificate.
//!   * **Rekor v2** (`hashedrekord` / `dsse` 0.0.2, rekor-tiles): no SET or
//!     integrated time, so time must come from an RFC 3161 timestamp. The
//!     entry body is rebuilt from the bundle (digest — of the PAE for a DSSE
//!     envelope — signature, verifier certificate or key with its
//!     `keyDetails`), must equal the bundle's `canonicalizedBody`, and its
//!     canonical JSON is the Merkle leaf for the inclusion proof. The
//!     checkpoint must be a signed note whose origin is the log's host and
//!     that carries a signature from the log's key (Ed25519 or ECDSA) under
//!     that name; witness cosignatures are ignored. The log key must be valid
//!     at the timestamp.
//!   * Optional identity (SAN) and OIDC issuer policy.
//!   * **Revocation** is not checked for Fulcio certificates: Fulcio publishes
//!     no CRL or OCSP; its certificates live for minutes and are judged at
//!     the verified signing time instead. The verdict says so.
//! * The in-toto statement: predicate type, single subject whose digest is
//!   SHA-256 over the resource digests in order, per-file (or per-shard)
//!   SHA-256, missing files, and files present but not signed (honouring the
//!   statement's `ignore_paths` and the signature file itself).
//!
//! Not checked: OCSP; delta CRLs and CRL distribution-point scoping; witness
//! cosignatures on checkpoints; the RFC 3161 nonce and policy OID (they only
//! matter to the requester).

use base64::Engine;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::collections::{BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use x509_parser::prelude::*;

#[path = "verify_pki.rs"]
mod pki;

const IN_TOTO: &str = "application/vnd.in-toto+json";
const PREDICATE_V1: &str = "https://model_signing/signature/v1.0";
const PREDICATE_COMPAT: &str = "https://model_signing/Digests/v0.1";
const MAX_RESOURCES: usize = 100_000;
const MAX_WALK: usize = 200_000;
const OID_FULCIO_ISSUER_V1: &str = "1.3.6.1.4.1.57264.1.1";
const OID_FULCIO_ISSUER_V2: &str = "1.3.6.1.4.1.57264.1.8";
const OID_EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";

/// The Sigstore public-good trusted root (Fulcio CAs, Rekor and CT log keys),
/// as distributed by the Sigstore TUF repository. Refresh with
/// `qw verify-model --sigstore-trusted-root` or by replacing this file.
pub const PUBLIC_GOOD_TRUSTED_ROOT: &str = include_str!("sigstore-trusted-root.json");

// --- Outcome ------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Verified,
    Failed,
    Unverifiable,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::Verified => "verified",
            Outcome::Failed => "failed",
            Outcome::Unverifiable => "unverifiable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Verification {
    pub outcome: Outcome,
    /// `key`, `certificate` or `sigstore`.
    pub method: Option<&'static str>,
    /// Certificate identity (SAN / CN) or `sha256:<hint>` of the key.
    pub signer: Option<String>,
    /// OIDC issuer of a Fulcio certificate.
    pub issuer: Option<String>,
    pub log_index: Option<u64>,
    /// Rekor v1 integrated time, when its signed entry timestamp verified.
    pub integrated_time: Option<i64>,
    /// The verified signing time used for the Sigstore certificate (an RFC
    /// 3161 timestamp when present, else the Rekor integrated time).
    pub signing_time: Option<i64>,
    /// Each verified time source, e.g. `RFC 3161 timestamp from <TSA>
    /// (2025-06-12T12:02:20Z)`.
    pub time_sources: Vec<String>,
    /// CT log whose SCT in the Sigstore certificate verified.
    pub sct_log: Option<String>,
    /// Human-readable summary of what was (not) established.
    pub reason: String,
    /// Model directory (or file) the statement was checked against.
    pub model_root: PathBuf,
    pub files_checked: usize,
    pub mismatched: Vec<String>,
    pub missing: Vec<String>,
    pub extra: Vec<String>,
    /// Signed digests per resource name (normalised, `/`-separated).
    pub digests: HashMap<String, String>,
}

impl Verification {
    fn new(root: &Path) -> Self {
        Self {
            outcome: Outcome::Unverifiable,
            method: None,
            signer: None,
            issuer: None,
            log_index: None,
            integrated_time: None,
            signing_time: None,
            time_sources: Vec::new(),
            sct_log: None,
            reason: String::new(),
            model_root: root.to_path_buf(),
            files_checked: 0,
            mismatched: Vec::new(),
            missing: Vec::new(),
            extra: Vec::new(),
            digests: HashMap::new(),
        }
    }
    fn fail(mut self, why: impl Into<String>) -> Self {
        self.outcome = Outcome::Failed;
        self.reason = why.into();
        self
    }
    fn unverifiable(mut self, why: impl Into<String>) -> Self {
        self.outcome = Outcome::Unverifiable;
        self.reason = why.into();
        self
    }
}

// --- Trust inputs -------------------------------------------------------------

#[derive(Debug, Clone)]
struct LogKey {
    key_id: Vec<u8>,
    spki: Vec<u8>,
    start: Option<i64>,
    end: Option<i64>,
    base_url: String,
}

impl LogKey {
    fn valid_at(&self, t: i64) -> bool {
        self.start.is_none_or(|s| s <= t) && self.end.is_none_or(|e| t <= e)
    }
}

/// An RFC 3161 timestamp authority of the trusted root.
#[derive(Debug, Clone)]
struct Tsa {
    /// Signing certificate first, root last (trusted-root order).
    certs: Vec<Vec<u8>>,
    start: Option<i64>,
    end: Option<i64>,
    uri: String,
}

#[derive(Debug, Clone)]
struct CaChain {
    /// Intermediate(s) first, root last (trusted-root order).
    certs: Vec<Vec<u8>>,
    start: Option<i64>,
    end: Option<i64>,
}

/// A Sigstore trusted root (`application/vnd.dev.sigstore.trustedroot+json`).
#[derive(Debug, Clone, Default)]
pub struct TrustedRoot {
    tlogs: Vec<LogKey>,
    cas: Vec<CaChain>,
    ctlogs: Vec<LogKey>,
    tsas: Vec<Tsa>,
}

fn rfc3339(v: Option<&serde_json::Value>) -> Option<i64> {
    v.and_then(|s| s.as_str())
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|t| t.timestamp())
}

impl TrustedRoot {
    pub fn parse(json: &[u8]) -> anyhow::Result<Self> {
        let v: serde_json::Value = serde_json::from_slice(json)?;
        let mt = v.get("mediaType").and_then(|m| m.as_str()).unwrap_or("");
        anyhow::ensure!(
            mt.starts_with("application/vnd.dev.sigstore.trustedroot"),
            "not a Sigstore trusted root (mediaType {mt:?})"
        );
        let mut out = TrustedRoot::default();
        for (field, list) in [("tlogs", &mut out.tlogs), ("ctlogs", &mut out.ctlogs)] {
            for t in v
                .get(field)
                .and_then(|t| t.as_array())
                .into_iter()
                .flatten()
            {
                let (Some(id), Some(raw)) = (
                    t.pointer("/logId/keyId")
                        .and_then(|k| k.as_str())
                        .and_then(b64),
                    t.pointer("/publicKey/rawBytes")
                        .and_then(|k| k.as_str())
                        .and_then(b64),
                ) else {
                    continue;
                };
                let start = rfc3339(t.pointer("/publicKey/validFor/start"));
                // A log key's validity must have a start (the spec's
                // TimeRange); an open start would trust it for any time.
                anyhow::ensure!(
                    start.is_some() || field != "tlogs",
                    "trusted root: transparency log {} has no validFor.start",
                    t.get("baseUrl").and_then(|u| u.as_str()).unwrap_or("?")
                );
                list.push(LogKey {
                    key_id: id,
                    spki: raw,
                    start,
                    end: rfc3339(t.pointer("/publicKey/validFor/end")),
                    base_url: t
                        .get("baseUrl")
                        .and_then(|u| u.as_str())
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
        for t in v
            .get("timestampAuthorities")
            .and_then(|t| t.as_array())
            .into_iter()
            .flatten()
        {
            let certs: Vec<Vec<u8>> = t
                .pointer("/certChain/certificates")
                .and_then(|a| a.as_array())
                .into_iter()
                .flatten()
                .filter_map(|x| x.get("rawBytes").and_then(|r| r.as_str()).and_then(b64))
                .collect();
            if certs.is_empty() {
                continue;
            }
            out.tsas.push(Tsa {
                certs,
                start: rfc3339(t.pointer("/validFor/start")),
                end: rfc3339(t.pointer("/validFor/end")),
                uri: t
                    .get("uri")
                    .and_then(|u| u.as_str())
                    .unwrap_or("")
                    .to_string(),
            });
        }
        for c in v
            .get("certificateAuthorities")
            .and_then(|t| t.as_array())
            .into_iter()
            .flatten()
        {
            let certs: Vec<Vec<u8>> = c
                .pointer("/certChain/certificates")
                .and_then(|a| a.as_array())
                .into_iter()
                .flatten()
                .filter_map(|x| x.get("rawBytes").and_then(|r| r.as_str()).and_then(b64))
                .collect();
            if certs.is_empty() {
                continue;
            }
            out.cas.push(CaChain {
                certs,
                start: rfc3339(c.pointer("/validFor/start")),
                end: rfc3339(c.pointer("/validFor/end")),
            });
        }
        anyhow::ensure!(
            !out.cas.is_empty(),
            "trusted root has no certificate authorities"
        );
        Ok(out)
    }

    pub fn public_good() -> Self {
        Self::parse(PUBLIC_GOOD_TRUSTED_ROOT.as_bytes()).expect("bundled trusted root parses")
    }
}

/// What to trust when verifying. The default trusts only the Sigstore
/// public-good instance (keyless signing); key- and certificate-based bundles
/// need [`Policy::keys`] / [`Policy::ca_roots`].
#[derive(Debug, Clone)]
pub struct Policy {
    /// SubjectPublicKeyInfo DER of trusted signing keys.
    pub keys: Vec<Vec<u8>>,
    /// DER certificates of trusted CA roots for certificate-based signing.
    pub ca_roots: Vec<Vec<u8>>,
    /// Sigstore trusted root for keyless bundles (None disables keyless).
    pub sigstore: Option<TrustedRoot>,
    /// Accepted signer identities (SAN email / URI, or subject CN); empty =
    /// any, reported.
    pub identities: Vec<String>,
    /// Accepted OIDC issuers for Fulcio certificates; empty = any.
    pub issuers: Vec<String>,
    /// Stop hashing model files after this many bytes (0 = no limit).
    pub max_hash_bytes: u64,
    /// DER X.509 CRLs for certificate-signed bundles (a user CA). When any
    /// is given, a current CRL from the signing certificate's issuer is
    /// required. Not used for Sigstore: Fulcio publishes no CRL.
    pub crls: Vec<Vec<u8>>,
    /// Require a verified embedded SCT in Sigstore certificates (default
    /// true). When false, an SCT that cannot be verified is only noted.
    pub require_sct: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            keys: Vec::new(),
            ca_roots: Vec::new(),
            sigstore: Some(TrustedRoot::public_good()),
            identities: Vec::new(),
            issuers: Vec::new(),
            max_hash_bytes: 0,
            crls: Vec::new(),
            require_sct: true,
        }
    }
}

impl Policy {
    /// Build a policy from the scanner configuration, reading the key, CA and
    /// trusted-root files it names.
    pub fn from_config(cfg: &crate::types::ModelVerifyConfig) -> anyhow::Result<Self> {
        let mut p = Policy {
            sigstore: None,
            identities: cfg.identities.clone(),
            issuers: cfg.issuers.clone(),
            max_hash_bytes: cfg.max_bytes,
            require_sct: cfg.require_sct,
            ..Policy::default()
        };
        for f in &cfg.public_keys {
            let text = std::fs::read_to_string(f)
                .map_err(|e| anyhow::anyhow!("model signing key {f}: {e}"))?;
            let (keys, certs) = parse_pem(&text);
            anyhow::ensure!(
                !keys.is_empty() || !certs.is_empty(),
                "model signing key {f}: no PEM PUBLIC KEY found"
            );
            p.keys.extend(keys);
            // A certificate given as a key: trust its public key.
            for c in certs {
                if let Ok((_, x)) = parse_x509_certificate(&c) {
                    p.keys.push(x.public_key().raw.to_vec());
                }
            }
        }
        for f in &cfg.ca_roots {
            let text = std::fs::read_to_string(f)
                .map_err(|e| anyhow::anyhow!("model signing CA {f}: {e}"))?;
            let certs = parse_pem(&text).1;
            anyhow::ensure!(
                !certs.is_empty(),
                "model signing CA {f}: no PEM CERTIFICATE found"
            );
            p.ca_roots.extend(certs);
        }
        for f in &cfg.crls {
            let bytes =
                std::fs::read(f).map_err(|e| anyhow::anyhow!("model signing CRL {f}: {e}"))?;
            let crls = pki::crls_from_file(&bytes);
            anyhow::ensure!(
                !crls.is_empty(),
                "model signing CRL {f}: no X.509 CRL (PEM or DER) found"
            );
            p.crls.extend(crls);
        }
        if let Some(f) = &cfg.sigstore_trusted_root {
            let bytes =
                std::fs::read(f).map_err(|e| anyhow::anyhow!("Sigstore trusted root {f}: {e}"))?;
            p.sigstore = Some(
                TrustedRoot::parse(&bytes)
                    .map_err(|e| anyhow::anyhow!("Sigstore trusted root {f}: {e}"))?,
            );
        } else if cfg.sigstore_public_good {
            p.sigstore = Some(TrustedRoot::public_good());
        }
        Ok(p)
    }
}

/// Parse PEM text holding `PUBLIC KEY` and/or `CERTIFICATE` blocks:
/// `(spki DERs, certificate DERs)`.
pub fn parse_pem(text: &str) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    (
        pem_blocks(text, "PUBLIC KEY"),
        pem_blocks(text, "CERTIFICATE"),
    )
}

/// The DER of every PEM block labelled `want`.
fn pem_blocks(text: &str, want: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut label: Option<String> = None;
    let mut body = String::new();
    for line in text.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("-----BEGIN ") {
            label = Some(rest.trim_end_matches('-').to_string());
            body.clear();
        } else if l.starts_with("-----END ") {
            if let (Some(lb), Some(der)) = (label.take(), b64(&body)) {
                if lb == want {
                    out.push(der);
                }
            }
        } else if label.is_some() {
            body.push_str(l);
        }
    }
    out
}

/// `model_signing`'s key hint: SHA-256 (hex) of the PEM SubjectPublicKeyInfo
/// as `cryptography` writes it (64-column base64, trailing newline).
pub fn key_hint(spki_der: &[u8]) -> String {
    let b = base64::engine::general_purpose::STANDARD.encode(spki_der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    hex(&Sha256::digest(pem.as_bytes()))
}

// --- Small helpers ------------------------------------------------------------

fn b64(s: &str) -> Option<Vec<u8>> {
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    base64::engine::general_purpose::STANDARD
        .decode(&t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(&t))
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(&t))
        .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&t))
        .ok()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum HashAlg {
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlg {
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            HashAlg::Sha256 => Sha256::digest(data).to_vec(),
            HashAlg::Sha384 => Sha384::digest(data).to_vec(),
            HashAlg::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// A parsed verification key.
enum Key {
    P256(p256::ecdsa::VerifyingKey),
    P384(p384::ecdsa::VerifyingKey),
    P521(Box<p521::ecdsa::VerifyingKey>),
    Ed25519(ed25519_dalek::VerifyingKey),
    Rsa(Box<rsa::RsaPublicKey>),
}

impl Key {
    fn from_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<Self, String> {
        let oid = spki.algorithm.algorithm.to_id_string();
        let data: &[u8] = &spki.subject_public_key.data;
        match oid.as_str() {
            "1.2.840.10045.2.1" => {
                let curve = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.as_oid().ok())
                    .map(|o| o.to_id_string())
                    .unwrap_or_default();
                match curve.as_str() {
                    "1.2.840.10045.3.1.7" => p256::ecdsa::VerifyingKey::from_sec1_bytes(data)
                        .map(Key::P256)
                        .map_err(|e| format!("bad P-256 key: {e}")),
                    "1.3.132.0.34" => p384::ecdsa::VerifyingKey::from_sec1_bytes(data)
                        .map(Key::P384)
                        .map_err(|e| format!("bad P-384 key: {e}")),
                    "1.3.132.0.35" => p521::ecdsa::VerifyingKey::from_sec1_bytes(data)
                        .map(|k| Key::P521(Box::new(k)))
                        .map_err(|e| format!("bad P-521 key: {e}")),
                    c => Err(format!("unsupported EC curve {c}")),
                }
            }
            "1.3.101.112" => {
                let b: [u8; 32] = data
                    .try_into()
                    .map_err(|_| "bad Ed25519 key length".to_string())?;
                ed25519_dalek::VerifyingKey::from_bytes(&b)
                    .map(Key::Ed25519)
                    .map_err(|e| format!("bad Ed25519 key: {e}"))
            }
            "1.2.840.113549.1.1.1" => {
                use rsa::pkcs1::DecodeRsaPublicKey;
                rsa::RsaPublicKey::from_pkcs1_der(data)
                    .map(|k| Key::Rsa(Box::new(k)))
                    .map_err(|e| format!("bad RSA key: {e}"))
            }
            o => Err(format!(
                "unsupported key algorithm {}",
                crate::algorithms::resolve(o)
            )),
        }
    }

    fn from_spki_der(der: &[u8]) -> Result<Self, String> {
        let (_, spki) =
            SubjectPublicKeyInfo::from_der(der).map_err(|e| format!("bad public key: {e}"))?;
        Self::from_spki(&spki)
    }

    /// The hash `model_signing` pairs with an EC key.
    fn curve_hash(&self) -> HashAlg {
        match self {
            Key::P384(_) => HashAlg::Sha384,
            Key::P521(_) => HashAlg::Sha512,
            _ => HashAlg::Sha256,
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Key::P256(_) => "ECDSA-P256",
            Key::P384(_) => "ECDSA-P384",
            Key::P521(_) => "ECDSA-P521",
            Key::Ed25519(_) => "Ed25519",
            Key::Rsa(_) => "RSA",
        }
    }

    /// Verify `sig` over `msg` hashed with `hash` (ECDSA: DER or fixed-size
    /// signature; RSA: PKCS#1 v1.5; Ed25519 signs `msg` itself).
    fn verify(&self, hash: HashAlg, msg: &[u8], sig: &[u8]) -> bool {
        self.verify_prehash(hash, &hash.digest(msg), Some(msg), sig)
    }

    fn verify_prehash(&self, hash: HashAlg, digest: &[u8], msg: Option<&[u8]>, sig: &[u8]) -> bool {
        use ecdsa::signature::hazmat::PrehashVerifier;
        match self {
            Key::P256(k) => p256::ecdsa::Signature::from_der(sig)
                .or_else(|_| p256::ecdsa::Signature::from_slice(sig))
                .is_ok_and(|s| k.verify_prehash(digest, &s).is_ok()),
            Key::P384(k) => p384::ecdsa::Signature::from_der(sig)
                .or_else(|_| p384::ecdsa::Signature::from_slice(sig))
                .is_ok_and(|s| k.verify_prehash(digest, &s).is_ok()),
            Key::P521(k) => p521::ecdsa::Signature::from_der(sig)
                .or_else(|_| p521::ecdsa::Signature::from_slice(sig))
                .is_ok_and(|s| k.verify_prehash(digest, &s).is_ok()),
            Key::Ed25519(k) => {
                let (Some(m), Ok(s)) = (msg, ed25519_dalek::Signature::from_slice(sig)) else {
                    return false;
                };
                k.verify_strict(m, &s).is_ok()
            }
            Key::Rsa(k) => {
                let scheme = match hash {
                    HashAlg::Sha256 => rsa::Pkcs1v15Sign::new::<Sha256>(),
                    HashAlg::Sha384 => rsa::Pkcs1v15Sign::new::<Sha384>(),
                    HashAlg::Sha512 => rsa::Pkcs1v15Sign::new::<Sha512>(),
                };
                k.verify(scheme, digest, sig).is_ok()
            }
        }
    }
}

// --- X.509 --------------------------------------------------------------------

struct Cert<'a> {
    der: &'a [u8],
    x: X509Certificate<'a>,
}

fn parse_cert(der: &[u8]) -> Result<Cert<'_>, String> {
    let (_, x) = parse_x509_certificate(der).map_err(|e| format!("bad certificate: {e}"))?;
    Ok(Cert { der, x })
}

/// Verify `child`'s signature with `issuer`'s key and the name chaining.
fn signed_by(child: &Cert<'_>, issuer: &Cert<'_>) -> Result<(), String> {
    if child.x.issuer().as_raw() != issuer.x.subject().as_raw() {
        return Err(format!(
            "certificate '{}' is not issued by '{}'",
            child.x.subject(),
            issuer.x.subject()
        ));
    }
    let key = Key::from_spki(issuer.x.public_key())?;
    let alg = child.x.signature_algorithm.algorithm.to_id_string();
    let hash = match alg.as_str() {
        "1.2.840.10045.4.3.2" | "1.2.840.113549.1.1.11" => HashAlg::Sha256,
        "1.2.840.10045.4.3.3" | "1.2.840.113549.1.1.12" => HashAlg::Sha384,
        "1.2.840.10045.4.3.4" | "1.2.840.113549.1.1.13" => HashAlg::Sha512,
        "1.3.101.112" => HashAlg::Sha512,
        a => {
            return Err(format!(
                "unsupported certificate signature algorithm {}",
                crate::algorithms::resolve(a)
            ))
        }
    };
    let tbs = child.x.tbs_certificate.as_ref();
    if key.verify(hash, tbs, &child.x.signature_value.data) {
        Ok(())
    } else {
        Err(format!(
            "signature on certificate '{}' does not verify with the key of '{}'",
            child.x.subject(),
            issuer.x.subject()
        ))
    }
}

fn valid_at(c: &Cert<'_>, t: i64) -> bool {
    let v = c.x.validity();
    v.not_before.timestamp() <= t && t <= v.not_after.timestamp()
}

fn is_ca(c: &Cert<'_>) -> bool {
    c.x.basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|b| b.value.ca)
}

/// Chain `leaf` → `intermediates` (any order) → one of `anchors`, all valid at
/// `t`. Anchors are trusted as given (their own signature is not required).
/// Returns the certificates above the leaf: its issuer first, the anchor
/// last (empty when the leaf is itself an anchor).
fn build_chain_path<'b, 'a>(
    leaf: &'b Cert<'a>,
    intermediates: &'b [Cert<'a>],
    anchors: &'b [Cert<'a>],
    t: i64,
) -> Result<Vec<&'b Cert<'a>>, String> {
    if !valid_at(leaf, t) {
        let v = leaf.x.validity();
        let name = Some(leaf.x.subject().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| cert_identity(leaf))
            .unwrap_or_default();
        return Err(format!(
            "signing certificate '{name}' (valid {} to {}) is not valid at the signing time {}",
            pki::fmt_time(v.not_before.timestamp()),
            pki::fmt_time(v.not_after.timestamp()),
            pki::fmt_time(t)
        ));
    }
    let mut cur = leaf;
    let mut path = Vec::new();
    let mut last_err = String::from("no issuer found");
    for _ in 0..=intermediates.len() {
        for a in anchors {
            if a.der == cur.der {
                return Ok(path);
            }
            if cur.x.issuer().as_raw() == a.x.subject().as_raw() {
                match signed_by(cur, a) {
                    Ok(()) if valid_at(a, t) => {
                        path.push(a);
                        return Ok(path);
                    }
                    Ok(()) => last_err = format!("CA '{}' is not valid then", a.x.subject()),
                    Err(e) => last_err = e,
                }
            }
        }
        let next = intermediates.iter().find(|i| {
            i.der != cur.der
                && cur.x.issuer().as_raw() == i.x.subject().as_raw()
                && signed_by(cur, i).is_ok()
        });
        match next {
            Some(i) if is_ca(i) && valid_at(i, t) => {
                path.push(i);
                cur = i;
            }
            Some(i) => {
                return Err(format!(
                    "intermediate '{}' is not a valid CA at the signing time",
                    i.x.subject()
                ))
            }
            None => break,
        }
    }
    Err(format!(
        "certificate chain from '{}' does not reach a trusted root ({last_err})",
        leaf.x.subject()
    ))
}

fn can_sign(c: &Cert<'_>) -> bool {
    let ku =
        c.x.key_usage()
            .ok()
            .flatten()
            .is_some_and(|k| k.value.digital_signature());
    let eku =
        c.x.extended_key_usage()
            .ok()
            .flatten()
            .is_some_and(|e| e.value.code_signing);
    ku || eku
}

fn has_code_signing_eku(c: &Cert<'_>) -> bool {
    c.x.extensions().iter().any(|e| {
        e.oid.to_id_string() == "2.5.29.37"
            && matches!(e.parsed_extension(), ParsedExtension::ExtendedKeyUsage(u)
                if u.code_signing || u.other.iter().any(|o| o.to_id_string() == OID_EKU_CODE_SIGNING))
    })
}

/// SAN email / URI, else subject CN.
fn cert_identity(c: &Cert<'_>) -> Option<String> {
    let mut email = None;
    let mut uri = None;
    if let Ok(Some(san)) = c.x.subject_alternative_name() {
        for gn in &san.value.general_names {
            match gn {
                GeneralName::RFC822Name(e) if email.is_none() => email = Some(e.to_string()),
                GeneralName::URI(u) if uri.is_none() => uri = Some(u.to_string()),
                _ => {}
            }
        }
    }
    email.or(uri).or_else(|| {
        c.x.subject()
            .iter_common_name()
            .next()
            .and_then(|cn| cn.as_str().ok())
            .map(str::to_string)
    })
}

/// Fulcio OIDC issuer extension (v2 DER UTF8String, else v1 raw string).
fn fulcio_issuer(c: &Cert<'_>) -> Option<String> {
    let mut v1 = None;
    for e in c.x.extensions() {
        let oid = e.oid.to_id_string();
        if oid == OID_FULCIO_ISSUER_V2 {
            if let Ok((_, s)) = x509_parser::der_parser::der::parse_der_utf8string(e.value) {
                if let Ok(s) = s.as_str() {
                    return Some(s.to_string());
                }
            }
        } else if oid == OID_FULCIO_ISSUER_V1 {
            v1 = std::str::from_utf8(e.value).ok().map(str::to_string);
        }
    }
    v1
}

// --- DSSE ---------------------------------------------------------------------

fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut v = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    )
    .into_bytes();
    v.extend_from_slice(payload);
    v
}

/// Python `repr(bytes)`, as embedded by `model_signing` 0.2's PAE bug.
fn py_bytes_repr(b: &[u8]) -> String {
    let quote = if b.contains(&b'\'') && !b.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut s = String::from("b");
    s.push(quote);
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            b'\t' => s.push_str("\\t"),
            b'\n' => s.push_str("\\n"),
            b'\r' => s.push_str("\\r"),
            c if c as char == quote => {
                s.push('\\');
                s.push(quote);
            }
            0x20..=0x7e => s.push(c as char),
            c => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s.push(quote);
    s
}

fn pae_compat(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    format!(
        "DSSEV1 {} {} {} {}",
        payload_type.len(),
        payload_type,
        payload.len(),
        py_bytes_repr(payload)
    )
    .into_bytes()
}

// --- Rekor --------------------------------------------------------------------

fn merkle_inclusion(index: u64, size: u64, leaf: [u8; 32], proof: &[Vec<u8>], root: &[u8]) -> bool {
    if index >= size {
        return false;
    }
    let node = |l: &[u8], r: &[u8]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([1u8]);
        h.update(l);
        h.update(r);
        h.finalize().into()
    };
    let (mut fnn, mut sn) = (index, size - 1);
    let mut r = leaf;
    for p in proof {
        if sn == 0 || p.len() != 32 {
            return false;
        }
        if fnn & 1 == 1 || fnn == sn {
            r = node(p, &r);
            if fnn & 1 == 0 {
                while fnn & 1 == 0 && fnn != 0 {
                    fnn >>= 1;
                    sn >>= 1;
                }
            }
        } else {
            r = node(&r, p);
        }
        fnn >>= 1;
        sn >>= 1;
    }
    sn == 0 && r.as_slice() == root
}

/// What was signed, and the signature.
enum Signed {
    Dsse {
        payload_type: String,
        payload: Vec<u8>,
        sig: Vec<u8>,
    },
    Message {
        digest: Vec<u8>,
        sig: Vec<u8>,
    },
}

impl Signed {
    fn sig(&self) -> &[u8] {
        match self {
            Signed::Dsse { sig, .. } | Signed::Message { sig, .. } => sig,
        }
    }
}

/// The signer as a transparency-log entry records it.
#[derive(Clone, Copy)]
enum Signer<'a> {
    /// DER certificate.
    Cert(&'a [u8]),
    /// DER SubjectPublicKeyInfo.
    PublicKey(&'a [u8]),
}

/// A verified transparency-log entry.
struct LogProof {
    log_index: u64,
    /// The integrated time, when a signed entry timestamp covers it (v1).
    set_time: Option<i64>,
    /// Index into the trusted root's `tlogs`.
    log: usize,
    /// A Rekor v2 (rekor-tiles) entry.
    v2: bool,
}

fn json_u64(v: Option<&serde_json::Value>) -> Option<u64> {
    v.and_then(|v| v.as_str().and_then(|s| s.parse().ok()).or(v.as_u64()))
}

fn json_i64(v: Option<&serde_json::Value>) -> Option<i64> {
    v.and_then(|v| v.as_str().and_then(|s| s.parse().ok()).or(v.as_i64()))
}

/// Whether a base64 PEM (a Rekor v1 `publicKey.content` / `verifier`) is
/// `signer`.
fn pem_is_signer(v: Option<&serde_json::Value>, signer: Signer<'_>) -> bool {
    let Some(pem) = v
        .and_then(|x| x.as_str())
        .and_then(b64)
        .and_then(|b| String::from_utf8(b).ok())
    else {
        return false;
    };
    let (keys, certs) = parse_pem(&pem);
    match signer {
        Signer::Cert(d) => certs.first().map(Vec::as_slice) == Some(d),
        Signer::PublicKey(d) => keys.first().map(Vec::as_slice) == Some(d),
    }
}

/// Canonical JSON (RFC 8785 for the strings, enums and objects Rekor v2
/// entries hold): keys sorted, no whitespace.
fn canonical_json(v: &serde_json::Value, out: &mut String) {
    match v {
        serde_json::Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::Value::String((*k).clone()).to_string());
                out.push(':');
                canonical_json(&m[k.as_str()], out);
            }
            out.push('}');
        }
        serde_json::Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                canonical_json(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// Sigstore `PublicKeyDetails` of a signing key, and the hash a Rekor v2
/// `hashedrekord` pairs with it.
fn key_details(key: &Key) -> Result<(&'static str, HashAlg), String> {
    Ok(match key {
        Key::P256(_) => ("PKIX_ECDSA_P256_SHA_256", HashAlg::Sha256),
        Key::P384(_) => ("PKIX_ECDSA_P384_SHA_384", HashAlg::Sha384),
        Key::P521(_) => ("PKIX_ECDSA_P521_SHA_512", HashAlg::Sha512),
        Key::Ed25519(_) => ("PKIX_ED25519_PH", HashAlg::Sha512),
        Key::Rsa(k) => {
            use rsa::traits::PublicKeyParts;
            let d = match k.size() * 8 {
                2048 => "PKIX_RSA_PKCS1V15_2048_SHA256",
                3072 => "PKIX_RSA_PKCS1V15_3072_SHA256",
                4096 => "PKIX_RSA_PKCS1V15_4096_SHA256",
                b => return Err(format!("RSA-{b} keys have no Rekor v2 key details")),
            };
            (d, HashAlg::Sha256)
        }
    })
}

fn hash_name(h: HashAlg) -> &'static str {
    match h {
        HashAlg::Sha256 => "SHA2_256",
        HashAlg::Sha384 => "SHA2_384",
        HashAlg::Sha512 => "SHA2_512",
    }
}

/// The Rekor v2 entry body this bundle must have been logged as
/// (rekor-tiles `Entry`, protobuf JSON field names).
fn v2_body(
    kind: &str,
    signed: &Signed,
    signer: Signer<'_>,
    key: &Key,
) -> Result<serde_json::Value, String> {
    use serde_json::json;
    let enc = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let (kd, h) = key_details(key)?;
    let verifier = match signer {
        Signer::Cert(d) => json!({"keyDetails": kd, "x509Certificate": {"rawBytes": enc(d)}}),
        Signer::PublicKey(d) => json!({"keyDetails": kd, "publicKey": {"rawBytes": enc(d)}}),
    };
    let hashed = |alg: &str, digest: &[u8], sig: &[u8]| {
        json!({
            "apiVersion": "0.0.2",
            "kind": "hashedrekord",
            "spec": {"hashedRekordV002": {
                "data": {"algorithm": alg, "digest": enc(digest)},
                "signature": {"content": enc(sig), "verifier": verifier.clone()},
            }},
        })
    };
    match (kind, signed) {
        ("hashedrekord", Signed::Message { digest, sig }) => Ok(hashed("SHA2_256", digest, sig)),
        // DSSE logged as a hashedrekord over its PAE (rekor-v2 spec 6.1.4).
        (
            "hashedrekord",
            Signed::Dsse {
                payload_type,
                payload,
                sig,
            },
        ) => Ok(hashed(
            hash_name(h),
            &h.digest(&pae(payload_type, payload)),
            sig,
        )),
        ("dsse", Signed::Dsse { payload, sig, .. }) => Ok(json!({
            "apiVersion": "0.0.2",
            "kind": "dsse",
            "spec": {"dsseV002": {
                "payloadHash": {"algorithm": "SHA2_256", "digest": enc(&Sha256::digest(payload))},
                "signatures": [{"content": enc(sig), "verifier": verifier}],
            }},
        })),
        (k, _) => Err(format!(
            "a Rekor v2 {k:?} entry cannot record this kind of signature"
        )),
    }
}

/// `(index, tree size, root hash, path)` of an inclusion proof.
type Proof = (u64, u64, Vec<u8>, Vec<Vec<u8>>);

fn inclusion_proof(ip: &serde_json::Value) -> Result<Proof, String> {
    let (Some(idx), Some(size)) = (json_u64(ip.get("logIndex")), json_u64(ip.get("treeSize")))
    else {
        return Err("inclusion proof is incomplete".into());
    };
    let root_hash = ip
        .get("rootHash")
        .and_then(|r| r.as_str())
        .and_then(|r| unhex(r).or_else(|| b64(r)))
        .ok_or("inclusion proof has no root hash")?;
    let hashes: Vec<Vec<u8>> = ip
        .get("hashes")
        .and_then(|h| h.as_array())
        .into_iter()
        .flatten()
        .filter_map(|h| h.as_str().and_then(|s| unhex(s).or_else(|| b64(s))))
        .collect();
    Ok((idx, size, root_hash, hashes))
}

fn leaf_hash(body: &[u8]) -> [u8; 32] {
    let mut lh = Sha256::new();
    lh.update([0u8]);
    lh.update(body);
    lh.finalize().into()
}

/// Host of a URL (`https://host:port/path` -> `host`).
fn url_host(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = match host.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host,
    };
    (!host.is_empty()).then_some(host)
}

/// Verify a transparency-log entry and that it records this signature by
/// `signer`. Rekor v1: the signed entry timestamp and/or the inclusion proof
/// with a signed checkpoint. Rekor v2: the inclusion proof over the rebuilt
/// entry and the signed checkpoint.
fn verify_tlog_entry(
    te: &serde_json::Value,
    root: &TrustedRoot,
    signed: &Signed,
    signer: Signer<'_>,
) -> Result<LogProof, String> {
    let kind = te
        .pointer("/kindVersion/kind")
        .and_then(|k| k.as_str())
        .unwrap_or("");
    let version = te
        .pointer("/kindVersion/version")
        .and_then(|k| k.as_str())
        .unwrap_or("");
    let log_index =
        json_u64(te.get("logIndex")).ok_or("transparency-log entry has no log index")?;
    let key_id = te
        .pointer("/logId/keyId")
        .and_then(|k| k.as_str())
        .and_then(b64)
        .ok_or("transparency-log entry has no log id")?;
    let (log_pos, log) = root
        .tlogs
        .iter()
        .enumerate()
        .find(|(_, l)| l.key_id == key_id)
        .ok_or("transparency-log entry is from a log the trusted root does not list")?;
    let log_key = Key::from_spki_der(&log.spki)?;

    if version == "0.0.2" && matches!(kind, "hashedrekord" | "dsse") {
        // --- Rekor v2 ---------------------------------------------------------
        let signing_key = match signer {
            Signer::Cert(d) => Key::from_spki(parse_cert(d)?.x.public_key())?,
            Signer::PublicKey(d) => Key::from_spki_der(d)?,
        };
        let ip = te
            .get("inclusionProof")
            .ok_or("the Rekor v2 entry has no inclusion proof")?;
        let env = ip
            .pointer("/checkpoint/envelope")
            .and_then(|e| e.as_str())
            .ok_or("the Rekor v2 entry has no checkpoint")?;
        let expected = v2_body(kind, signed, signer, &signing_key)?;
        if let Some(cb) = te.get("canonicalizedBody").and_then(|b| b.as_str()) {
            let raw = b64(cb).ok_or("transparency-log entry body is not base64")?;
            let actual: serde_json::Value =
                serde_json::from_slice(&raw).map_err(|_| "transparency-log body is not JSON")?;
            if actual != expected {
                return Err(
                    "the Rekor v2 entry does not record this signature, digest and signer".into(),
                );
            }
        }
        let mut canon = String::new();
        canonical_json(&expected, &mut canon);
        let (idx, size, root_hash, hashes) = inclusion_proof(ip)?;
        if !merkle_inclusion(idx, size, leaf_hash(canon.as_bytes()), &hashes, &root_hash) {
            return Err("transparency-log inclusion proof does not verify".into());
        }
        let origin = url_host(&log.base_url)
            .ok_or("the trusted root gives no base URL for the Rekor v2 log")?;
        verify_checkpoint(env, &log_key, &key_id, size, &root_hash, Some(origin))?;
        return Ok(LogProof {
            log_index,
            set_time: None,
            log: log_pos,
            v2: true,
        });
    }

    // --- Rekor v1 -------------------------------------------------------------
    let body_b64 = te
        .get("canonicalizedBody")
        .and_then(|b| b.as_str())
        .ok_or("transparency-log entry has no body")?;
    let body = b64(body_b64).ok_or("transparency-log entry body is not base64")?;
    let int_time = json_i64(te.get("integratedTime"));
    if int_time.is_some_and(|t| !log.valid_at(t)) {
        return Err("transparency-log key was not valid at the entry's integrated time".into());
    }

    // 1. Body is about this signature.
    let b: serde_json::Value =
        serde_json::from_slice(&body).map_err(|_| "transparency-log body is not JSON")?;
    let sig = signed.sig();
    let payload: &[u8] = match signed {
        Signed::Dsse { payload, .. } => payload,
        Signed::Message { digest, .. } => digest,
    };
    let payload_hash_ok = |p: Option<&serde_json::Value>| {
        p.and_then(|v| v.as_str())
            .is_some_and(|h| h.eq_ignore_ascii_case(&hex(&Sha256::digest(payload))))
    };
    match kind {
        "dsse" => {
            if !payload_hash_ok(b.pointer("/spec/payloadHash/value")) {
                return Err("transparency-log entry is for a different payload".into());
            }
            let ok = b
                .pointer("/spec/signatures")
                .and_then(|s| s.as_array())
                .into_iter()
                .flatten()
                .any(|s| {
                    s.get("signature")
                        .and_then(|x| x.as_str())
                        .and_then(b64)
                        .as_deref()
                        == Some(sig)
                        && pem_is_signer(s.get("verifier"), signer)
                });
            if !ok {
                return Err(
                    "transparency-log entry does not record this signature and certificate".into(),
                );
            }
        }
        "intoto" => {
            if !payload_hash_ok(b.pointer("/spec/content/payloadHash/value")) {
                return Err("transparency-log entry is for a different payload".into());
            }
            // in-toto 0.0.2 stores each signature base64-encoded twice.
            let ok = b
                .pointer("/spec/content/envelope/signatures")
                .and_then(|s| s.as_array())
                .into_iter()
                .flatten()
                .any(|s| {
                    s.get("sig")
                        .and_then(|x| x.as_str())
                        .and_then(b64)
                        .and_then(|x| String::from_utf8(x).ok())
                        .and_then(|x| b64(&x))
                        .as_deref()
                        == Some(sig)
                        && pem_is_signer(s.get("publicKey"), signer)
                });
            if !ok {
                return Err(
                    "transparency-log entry does not record this signature and certificate".into(),
                );
            }
        }
        "hashedrekord" => {
            let s = b
                .pointer("/spec/signature/content")
                .and_then(|x| x.as_str())
                .and_then(b64);
            let h = b
                .pointer("/spec/data/hash/value")
                .and_then(|x| x.as_str())
                .unwrap_or("");
            if s.as_deref() != Some(sig)
                || !pem_is_signer(b.pointer("/spec/signature/publicKey/content"), signer)
                || !h.eq_ignore_ascii_case(&hex(payload))
            {
                return Err(
                    "transparency-log entry does not record this signature, certificate and digest"
                        .into(),
                );
            }
        }
        k => return Err(format!("unsupported transparency-log entry kind {k:?}")),
    }

    // 2. Signed entry timestamp.
    let mut anchored = false;
    let mut set_time = None;
    if let Some(set) = te
        .pointer("/inclusionPromise/signedEntryTimestamp")
        .and_then(|s| s.as_str())
        .and_then(b64)
    {
        let t = int_time.ok_or("transparency-log entry has a SET but no integrated time")?;
        let canon = format!(
            "{{\"body\":\"{}\",\"integratedTime\":{},\"logID\":\"{}\",\"logIndex\":{}}}",
            body_b64,
            t,
            hex(&key_id),
            log_index
        );
        if !log_key.verify(HashAlg::Sha256, canon.as_bytes(), &set) {
            return Err("transparency-log signed entry timestamp does not verify".into());
        }
        anchored = true;
        set_time = Some(t);
    }

    // 3. Inclusion proof + checkpoint.
    if let Some(ip) = te.get("inclusionProof") {
        let (idx, size, root_hash, hashes) = inclusion_proof(ip)?;
        if !merkle_inclusion(idx, size, leaf_hash(&body), &hashes, &root_hash) {
            return Err("transparency-log inclusion proof does not verify".into());
        }
        if let Some(env) = ip.pointer("/checkpoint/envelope").and_then(|e| e.as_str()) {
            verify_checkpoint(env, &log_key, &key_id, size, &root_hash, None)?;
            anchored = true;
        }
    }
    if !anchored {
        return Err(
            "transparency-log entry has neither a signed entry timestamp nor a signed checkpoint"
                .into(),
        );
    }
    Ok(LogProof {
        log_index,
        set_time,
        log: log_pos,
        v2: false,
    })
}

/// The signed-note key hash of an Ed25519 log key (C2SP signed-note).
fn note_key_hint(name: &str, key: &Key) -> Option<[u8; 4]> {
    let Key::Ed25519(k) = key else { return None };
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([b'\n', 0x01]);
    h.update(k.as_bytes());
    let d = h.finalize();
    Some([d[0], d[1], d[2], d[3]])
}

/// Verify a checkpoint (C2SP signed note) against the inclusion proof's tree
/// size and root, signed by the log `key`. With `origin` (Rekor v2), the
/// note's origin line and the signature's name must be that host.
fn verify_checkpoint(
    env: &str,
    key: &Key,
    key_id: &[u8],
    size: u64,
    root_hash: &[u8],
    origin: Option<&str>,
) -> Result<(), String> {
    let (note, sigs) = env
        .split_once("\n\n")
        .ok_or("checkpoint is not a signed note")?;
    if sigs.contains("\n\n") {
        return Err("checkpoint is not a signed note (more than one blank line)".into());
    }
    let text = format!("{note}\n");
    let mut lines = note.split('\n');
    let first = lines.next().unwrap_or("");
    if first.is_empty() {
        return Err("checkpoint has no origin".into());
    }
    if let Some(o) = origin {
        if first != o {
            return Err(format!(
                "checkpoint origin {first:?} is not the transparency log {o:?}"
            ));
        }
    }
    let n: u64 = lines
        .next()
        .and_then(|l| l.trim().parse().ok())
        .ok_or("checkpoint has no tree size")?;
    let r = lines
        .next()
        .and_then(|l| b64(l.trim()))
        .ok_or("checkpoint has no root hash")?;
    if n != size || r != root_hash {
        return Err("checkpoint does not match the inclusion proof".into());
    }
    for l in sigs.lines() {
        let Some((name, sig_b64)) = l
            .strip_prefix("\u{2014} ")
            .and_then(|rest| rest.split_once(' '))
        else {
            continue;
        };
        // Rekor v2 checkpoints are signed under the log's name; other names
        // are witnesses, whose keys the trusted root does not carry.
        if origin.is_some() && name != first {
            continue;
        }
        let Some(sig) = b64(sig_b64) else { continue };
        if sig.len() <= 4 {
            continue;
        }
        let hint_ok = (key_id.len() >= 4 && sig[..4] == key_id[..4])
            || note_key_hint(name, key).is_some_and(|h| sig[..4] == h);
        if hint_ok && key.verify(HashAlg::Sha256, text.as_bytes(), &sig[4..]) {
            return Ok(());
        }
    }
    Err("checkpoint is not signed by the transparency log".into())
}

// --- Files --------------------------------------------------------------------

fn sha256_range(path: &Path, start: u64, end: Option<u64>) -> std::io::Result<String> {
    use std::io::{Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    f.seek(SeekFrom::Start(start))?;
    let mut left = end.map(|e| e.saturating_sub(start));
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let want = left.map_or(buf.len(), |l| (l as usize).min(buf.len()));
        if want == 0 {
            break;
        }
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        if let Some(l) = left.as_mut() {
            *l -= n as u64;
        }
    }
    Ok(hex(&h.finalize()))
}

fn rel_name(root: &Path, p: &Path) -> String {
    p.strip_prefix(root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}

fn walk_files(root: &Path, out: &mut Vec<PathBuf>) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            if out.len() >= MAX_WALK {
                return;
            }
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() || std::fs::metadata(&p).is_ok_and(|m| m.is_file()) {
                out.push(p);
            }
        }
    }
}

fn ignored(name: &str, ignore: &[String]) -> bool {
    ignore.iter().any(|i| {
        let i = i.trim_start_matches("./").trim_end_matches('/');
        !i.is_empty()
            && (name == i
                || name.starts_with(&format!("{i}/"))
                || name.split('/').next() == Some(i))
    })
}

struct Resource {
    name: String,
    digest: String,
    /// `(start, end)` for shard serialization.
    range: Option<(u64, u64)>,
}

/// `name:start:end` -> (name, range).
fn shard(n: &str) -> (String, Option<(u64, u64)>) {
    let mut parts = n.rsplitn(3, ':');
    let (end, start, base) = (parts.next(), parts.next(), parts.next());
    if let (Some(b), Some(s), Some(e)) = (base, start, end) {
        if let (Ok(s), Ok(e)) = (s.parse::<u64>(), e.parse::<u64>()) {
            return (b.to_string(), Some((s, e)));
        }
    }
    (n.to_string(), None)
}

/// Check the statement's resources against the files under `root`.
fn check_files(
    v: &mut Verification,
    root: &Path,
    sig_file: &Path,
    resources: &[Resource],
    ignore: &[String],
    max_bytes: u64,
) -> Result<(), String> {
    let root_name = root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let model_is_file = root.is_file();
    let resolve = |name: &str| -> Option<PathBuf> {
        if model_is_file {
            return (root.file_name().map(|f| f.to_string_lossy()) == Some(name.into())
                || resources.len() == 1)
                .then(|| root.to_path_buf());
        }
        let p = root.join(name);
        if p.is_file() {
            return Some(p);
        }
        name.strip_prefix(&format!("{root_name}/"))
            .map(|n| root.join(n))
            .filter(|p| p.is_file())
    };
    // Budget.
    if max_bytes > 0 {
        let total: u64 = resources
            .iter()
            .filter_map(|r| {
                let p = resolve(&r.name)?;
                let len = std::fs::metadata(p).ok()?.len();
                Some(r.range.map_or(len, |(s, e)| e.saturating_sub(s).min(len)))
            })
            .sum();
        if total > max_bytes {
            return Err(format!(
                "the model's signed files total {total} bytes, over the hashing limit of \
                 {max_bytes}; their digests were not checked"
            ));
        }
    }
    let mut covered = BTreeSet::new();
    for r in resources {
        let Some(p) = resolve(&r.name) else {
            v.missing.push(r.name.clone());
            continue;
        };
        covered.insert(rel_name(root, &p));
        let got = match r.range {
            Some((s, e)) => sha256_range(&p, s, Some(e)),
            None => sha256_range(&p, 0, None),
        }
        .map_err(|e| format!("could not read {}: {e}", p.display()))?;
        v.files_checked += 1;
        if !got.eq_ignore_ascii_case(&r.digest) {
            v.mismatched.push(r.name.clone());
        }
    }
    if !model_is_file {
        let mut files = Vec::new();
        walk_files(root, &mut files);
        let sig_rel = rel_name(root, sig_file);
        for f in files {
            let n = rel_name(root, &f);
            if covered.contains(&n) || n == sig_rel || ignored(&n, ignore) {
                continue;
            }
            v.extra.push(n);
        }
        v.extra.sort();
    }
    Ok(())
}

/// Most RFC 3161 timestamps looked at in one bundle.
const MAX_TIMESTAMPS: usize = 32;

/// Sigstore keyless trust for the certificate `leaf`, in the order of the
/// Sigstore client specification: verified time (RFC 3161 timestamps, the
/// Rekor v1 signed entry timestamp), the transparency-log entry, the Fulcio
/// chain at every verified time, code-signing EKU, then the embedded SCT.
/// Fills `v`; on failure returns the outcome and the reason.
#[allow(clippy::too_many_arguments)]
fn verify_keyless(
    v: &mut Verification,
    notes: &mut Vec<String>,
    leaf: &Cert<'_>,
    leaf_der: &[u8],
    signed: &Signed,
    tlog: &[serde_json::Value],
    timestamps: &[Vec<u8>],
    root: &TrustedRoot,
    require_sct: bool,
) -> Result<(), (Outcome, String)> {
    let fail = |s: String| Err((Outcome::Failed, s));

    // (0) RFC 3161 timestamps over the signature.
    let mut times: Vec<(i64, String)> = Vec::new();
    let mut ts_errs: Vec<String> = Vec::new();
    for der in timestamps.iter().take(MAX_TIMESTAMPS) {
        match pki::verify_rfc3161(der, signed.sig(), root) {
            Ok(t) => times.push((t.time, format!("RFC 3161 timestamp from {}", t.tsa))),
            Err(e) => ts_errs.push(e),
        }
    }

    // (1) The transparency-log entry.
    let mut proof = None;
    let mut first_err = None;
    for te in tlog {
        match verify_tlog_entry(te, root, signed, Signer::Cert(leaf_der)) {
            Ok(p) => {
                proof = Some(p);
                break;
            }
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
    let Some(proof) = proof else {
        let e = first_err.unwrap_or_default();
        let outcome = if e.contains("not supported") || e.contains("unsupported") {
            Outcome::Unverifiable
        } else {
            Outcome::Failed
        };
        return Err((outcome, e));
    };
    v.log_index = Some(proof.log_index);
    if let Some(t) = proof.set_time {
        v.integrated_time = Some(t);
        times.push((t, "Rekor signed entry timestamp".into()));
    }

    // (2) At least one verified source of time.
    if times.is_empty() {
        let mut why = String::from(
            "no verified signing time: the bundle has neither a Rekor signed entry timestamp \
             nor a valid RFC 3161 timestamp",
        );
        if proof.v2 {
            why.push_str(" (Rekor v2 entries carry no time, so a timestamp is required)");
        }
        if !ts_errs.is_empty() {
            why.push_str(&format!(" ({})", ts_errs.join("; ")));
        }
        return fail(why);
    }
    if proof.v2 {
        let log = &root.tlogs[proof.log];
        if let Some((t, _)) = times.iter().find(|(t, _)| !log.valid_at(*t)) {
            return fail(format!(
                "the key of Rekor v2 log {} was not valid at the signing time {}",
                log.base_url,
                pki::fmt_time(*t)
            ));
        }
    }

    // (3) Fulcio chain, valid at every verified time.
    let mut issuers: Vec<Vec<u8>> = Vec::new();
    for (t, src) in &times {
        let mut chain_err = Some("no Fulcio CA of the trusted root is valid then".to_string());
        for ca in &root.cas {
            if ca.start.is_some_and(|s| *t < s) || ca.end.is_some_and(|e| *t > e) {
                continue;
            }
            let parsed: Vec<Cert<'_>> =
                ca.certs.iter().filter_map(|d| parse_cert(d).ok()).collect();
            let Some((anchor, inter)) = parsed.split_last() else {
                continue;
            };
            match build_chain_path(leaf, inter, std::slice::from_ref(anchor), *t) {
                Ok(path) => {
                    if issuers.is_empty() {
                        issuers = path.iter().map(|c| c.der.to_vec()).collect();
                    }
                    chain_err = None;
                    break;
                }
                Err(e) => chain_err = Some(e),
            }
        }
        if let Some(e) = chain_err {
            return fail(format!(
                "Sigstore certificate at {} ({src}): {e}",
                pki::fmt_time(*t)
            ));
        }
    }
    if !has_code_signing_eku(leaf) {
        return fail("the Sigstore certificate is not for code signing".into());
    }

    // (4) Certificate Transparency: the embedded SCT.
    let issuer_certs: Vec<Cert<'_>> = issuers.iter().filter_map(|d| parse_cert(d).ok()).collect();
    match pki::verify_embedded_sct(leaf, &issuer_certs, root) {
        Ok((log, _)) => v.sct_log = Some(log),
        Err(e) if require_sct => return fail(format!("Sigstore certificate transparency: {e}")),
        Err(e) => notes.push(format!("the certificate's SCT was not verified ({e})")),
    }

    v.signing_time = times.first().map(|(t, _)| *t);
    v.time_sources = times
        .iter()
        .map(|(t, s)| format!("{s} ({})", pki::fmt_time(*t)))
        .collect();
    notes.push(
        "revocation not applicable: Fulcio publishes no CRL, and its short-lived certificate \
         was checked at the verified signing time"
            .into(),
    );
    Ok(())
}

// --- Entry point --------------------------------------------------------------

/// Verify the bundle at `sig_file` against the model at `model_root` (the
/// directory the statement's resource names are relative to, or the single
/// signed file for a `messageSignature` bundle).
pub fn verify_bundle(sig_file: &Path, model_root: &Path, policy: &Policy) -> Verification {
    let v = Verification::new(model_root);
    let bytes = match std::fs::read(sig_file) {
        Ok(b) => b,
        Err(e) => return v.unverifiable(format!("could not read the bundle: {e}")),
    };
    let bundle: serde_json::Value = match serde_json::from_slice(&bytes) {
        Ok(b) => b,
        Err(_) => return v.fail("the signature file is not a JSON Sigstore bundle"),
    };
    let vm = bundle.get("verificationMaterial");

    // Signing material.
    let leaf_der: Option<Vec<u8>> = vm
        .and_then(|m| m.pointer("/certificate/rawBytes"))
        .or_else(|| vm.and_then(|m| m.pointer("/x509CertificateChain/certificates/0/rawBytes")))
        .and_then(|r| r.as_str())
        .and_then(b64);
    let chain_ders: Vec<Vec<u8>> = vm
        .and_then(|m| m.pointer("/x509CertificateChain/certificates"))
        .and_then(|a| a.as_array())
        .into_iter()
        .flatten()
        .skip(1)
        .filter_map(|c| c.get("rawBytes").and_then(|r| r.as_str()).and_then(b64))
        .collect();
    let hint = vm
        .and_then(|m| m.pointer("/publicKey/hint"))
        .and_then(|h| h.as_str())
        .filter(|h| !h.is_empty())
        .map(str::to_string);
    let tlog: Vec<serde_json::Value> = vm
        .and_then(|m| m.get("tlogEntries"))
        .and_then(|t| t.as_array())
        .cloned()
        .unwrap_or_default();
    let timestamps: Vec<Vec<u8>> = vm
        .and_then(|m| m.pointer("/timestampVerificationData/rfc3161Timestamps"))
        .and_then(|t| t.as_array())
        .into_iter()
        .flatten()
        .filter_map(|t| {
            t.get("signedTimestamp")
                .and_then(|s| s.as_str())
                .and_then(b64)
        })
        .collect();

    // What was signed, and the signature.
    let signed = if let Some(env) = bundle.get("dsseEnvelope") {
        let pt = env
            .get("payloadType")
            .and_then(|p| p.as_str())
            .unwrap_or("")
            .to_string();
        let payload = env.get("payload").and_then(|p| p.as_str()).and_then(b64);
        let sig = env
            .pointer("/signatures/0/sig")
            .and_then(|s| s.as_str())
            .and_then(b64);
        match (payload, sig) {
            (Some(payload), Some(sig)) => Signed::Dsse {
                payload_type: pt,
                payload,
                sig,
            },
            _ => return v.fail("the DSSE envelope has no payload or signature"),
        }
    } else if let Some(ms) = bundle.get("messageSignature") {
        let alg = ms
            .pointer("/messageDigest/algorithm")
            .and_then(|a| a.as_str())
            .unwrap_or("SHA2_256");
        if !alg.contains("256") {
            return v.unverifiable(format!("message digest algorithm {alg} is not supported"));
        }
        let digest = ms
            .pointer("/messageDigest/digest")
            .and_then(|d| d.as_str())
            .and_then(b64);
        let sig = ms.get("signature").and_then(|s| s.as_str()).and_then(b64);
        match (digest, sig) {
            (Some(digest), Some(sig)) if digest.len() == 32 => Signed::Message { digest, sig },
            _ => return v.fail("the message signature is incomplete"),
        }
    } else {
        return v.fail("the bundle has neither a DSSE envelope nor a message signature");
    };

    let mut v = v;
    // Facts appended to a verified verdict.
    let mut notes: Vec<String> = Vec::new();
    // --- Who signed, and is that trusted? -------------------------------------
    let (key, trust_note): (Key, Option<String>) = if let Some(leaf_der) = &leaf_der {
        let leaf = match parse_cert(leaf_der) {
            Ok(c) => c,
            Err(e) => return v.fail(e),
        };
        let key = match Key::from_spki(leaf.x.public_key()) {
            Ok(k) => k,
            Err(e) => return v.unverifiable(e),
        };
        v.signer = cert_identity(&leaf);
        let issuer = fulcio_issuer(&leaf);
        v.issuer = issuer.clone();
        let mut note = None;
        if let (Some(root), false) = (&policy.sigstore, tlog.is_empty()) {
            // Keyless: Fulcio certificate, Rekor, timestamps, CT.
            v.method = Some("sigstore");
            if let Err((outcome, why)) = verify_keyless(
                &mut v,
                &mut notes,
                &leaf,
                leaf_der,
                &signed,
                &tlog,
                &timestamps,
                root,
                policy.require_sct,
            ) {
                return match outcome {
                    Outcome::Failed => v.fail(why),
                    _ => v.unverifiable(why),
                };
            }
            if !policy.issuers.is_empty()
                && !issuer
                    .as_deref()
                    .is_some_and(|i| policy.issuers.iter().any(|p| p == i))
            {
                return v.fail(format!(
                    "signer issuer {} is not one of the accepted issuers",
                    issuer.as_deref().unwrap_or("(none)")
                ));
            }
        } else {
            v.method = Some("certificate");
            if policy.ca_roots.is_empty() {
                note = Some(
                    "the certificate chain was not checked because no trusted CA root was \
                     supplied"
                        .to_string(),
                );
            } else {
                let anchors: Vec<Cert<'_>> = policy
                    .ca_roots
                    .iter()
                    .filter_map(|d| parse_cert(d).ok())
                    .collect();
                let inter: Vec<Cert<'_>> = chain_ders
                    .iter()
                    .filter_map(|d| parse_cert(d).ok())
                    .collect();
                // model_signing checks the chain at the leaf's start time.
                let t = leaf.x.validity().not_before.timestamp();
                let path = match build_chain_path(&leaf, &inter, &anchors, t) {
                    Ok(p) => p,
                    Err(e) => return v.fail(e),
                };
                if !can_sign(&leaf) {
                    return v.fail("the signing certificate cannot be used for signing");
                }
                if policy.crls.is_empty() {
                    notes.push("revocation not checked (no CRL supplied)".into());
                } else {
                    let mut chain: Vec<&Cert<'_>> = vec![&leaf];
                    chain.extend(path.iter().copied());
                    match pki::check_crls(&chain, &policy.crls, chrono::Utc::now().timestamp()) {
                        Ok(used) => notes.push(format!(
                            "not revoked according to the CRL of {}",
                            used.iter()
                                .map(|u| format!("'{u}'"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )),
                        Err(pki::Revocation::Failed(e)) => return v.fail(e),
                        Err(pki::Revocation::Unknown(e)) => note = Some(e),
                    }
                }
            }
        }
        if !policy.identities.is_empty()
            && !v
                .signer
                .as_deref()
                .is_some_and(|s| policy.identities.iter().any(|p| p == s))
        {
            let who = v.signer.clone().unwrap_or_else(|| "(none)".into());
            return v.fail(format!(
                "signer identity {who} is not one of the accepted identities"
            ));
        }
        (key, note)
    } else {
        v.method = Some("key");
        let mut chosen = None;
        for k in &policy.keys {
            let h = key_hint(k);
            if hint.as_deref().is_none_or(|x| x.eq_ignore_ascii_case(&h)) {
                if let Ok(key) = Key::from_spki_der(k) {
                    v.signer = Some(format!("key sha256:{h}"));
                    chosen = Some((key, k));
                    break;
                }
            }
        }
        match chosen {
            Some((k, spki)) => {
                // Transparency-log entries of a key-signed bundle: checked when
                // their log is in the trusted root.
                if let (Some(root), false) = (&policy.sigstore, tlog.is_empty()) {
                    for te in &tlog {
                        let listed = te
                            .pointer("/logId/keyId")
                            .and_then(|x| x.as_str())
                            .and_then(b64)
                            .is_some_and(|id| root.tlogs.iter().any(|l| l.key_id == id));
                        if !listed {
                            notes.push(
                                "a transparency-log entry from a log the trusted root does not \
                                 list was not checked"
                                    .into(),
                            );
                            continue;
                        }
                        match verify_tlog_entry(te, root, &signed, Signer::PublicKey(spki)) {
                            Ok(p) => {
                                v.log_index.get_or_insert(p.log_index);
                                if let Some(t) = p.set_time {
                                    v.integrated_time.get_or_insert(t);
                                }
                            }
                            Err(e) => return v.fail(e),
                        }
                    }
                }
                (k, None)
            }
            None => {
                v.signer = hint.as_ref().map(|h| format!("key sha256:{h}"));
                return v.unverifiable(match (&hint, policy.keys.is_empty()) {
                    (Some(h), true) => format!(
                        "the bundle is signed with a raw public key (hint {h}); supply that \
                         public key to verify it"
                    ),
                    (Some(h), false) => {
                        format!("none of the supplied public keys is the signing key (hint {h})")
                    }
                    (None, _) => "the bundle names no certificate or key".to_string(),
                });
            }
        }
    };

    // --- Signature -------------------------------------------------------------
    match &signed {
        Signed::Dsse {
            payload_type,
            payload,
            sig,
        } => {
            if payload_type != IN_TOTO {
                return v.fail(format!("unexpected DSSE payload type {payload_type:?}"));
            }
            let h = key.curve_hash();
            let ok = key.verify(h, &pae(payload_type, payload), sig)
                || key.verify(h, &pae_compat(payload_type, payload), sig)
                || key.verify(HashAlg::Sha256, &pae_compat(payload_type, payload), sig);
            if !ok {
                return v.fail(format!(
                    "the DSSE signature does not verify with the {} signing key",
                    key.name()
                ));
            }
            // --- Statement --------------------------------------------------
            let stmt: serde_json::Value = match serde_json::from_slice(payload) {
                Ok(s) => s,
                Err(_) => return v.fail("the signed payload is not JSON"),
            };
            let pt = stmt
                .get("predicateType")
                .and_then(|p| p.as_str())
                .unwrap_or("");
            let mut resources = Vec::new();
            let mut ignore: Vec<String> = Vec::new();
            if pt == PREDICATE_V1 {
                let subjects = stmt
                    .get("subject")
                    .and_then(|s| s.as_array())
                    .cloned()
                    .unwrap_or_default();
                if subjects.len() != 1 {
                    return v.fail("the statement must have exactly one subject");
                }
                let expected = subjects[0]
                    .pointer("/digest/sha256")
                    .and_then(|d| d.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let mut root_h = Sha256::new();
                for r in stmt
                    .pointer("/predicate/resources")
                    .and_then(|r| r.as_array())
                    .into_iter()
                    .flatten()
                    .take(MAX_RESOURCES)
                {
                    let alg = r.get("algorithm").and_then(|a| a.as_str()).unwrap_or("");
                    let (Some(name), Some(d)) = (
                        r.get("name").and_then(|n| n.as_str()),
                        r.get("digest").and_then(|d| d.as_str()).and_then(unhex),
                    ) else {
                        return v.fail("a signed resource has no name or digest");
                    };
                    if alg != "sha256" || d.len() != 32 {
                        return v.unverifiable(format!(
                            "resource digest algorithm {alg:?} is not supported"
                        ));
                    }
                    root_h.update(&d);
                    let (n, range) = shard(&name.replace('\\', "/"));
                    resources.push(Resource {
                        name: n,
                        digest: hex(&d),
                        range,
                    });
                }
                if hex(&root_h.finalize()) != expected {
                    return v.fail(
                        "the statement is inconsistent: its subject digest does not cover its \
                         resources",
                    );
                }
                ignore = stmt
                    .pointer("/predicate/serialization/ignore_paths")
                    .and_then(|i| i.as_array())
                    .into_iter()
                    .flatten()
                    .filter_map(|p| p.as_str())
                    .flat_map(|p| {
                        // Older signers recorded paths relative to their working
                        // directory; fall back to the last component then.
                        let p = p.replace('\\', "/");
                        let last = p.rsplit('/').next().unwrap_or("").to_string();
                        if p.contains('/') && !model_root.join(&p).exists() {
                            vec![p, last]
                        } else {
                            vec![p]
                        }
                    })
                    .collect();
            } else if pt == PREDICATE_COMPAT {
                for s in stmt
                    .get("subject")
                    .and_then(|s| s.as_array())
                    .into_iter()
                    .flatten()
                    .take(MAX_RESOURCES)
                {
                    let (Some(name), Some(d)) = (
                        s.get("name").and_then(|n| n.as_str()),
                        s.pointer("/digest/sha256").and_then(|d| d.as_str()),
                    ) else {
                        continue;
                    };
                    let (n, range) = shard(&name.replace('\\', "/"));
                    resources.push(Resource {
                        name: n,
                        digest: d.to_ascii_lowercase(),
                        range,
                    });
                }
            } else {
                return v.unverifiable(format!(
                    "predicate type {pt:?} is not a model-signing statement"
                ));
            }
            for r in &resources {
                v.digests.insert(r.name.clone(), r.digest.clone());
            }
            if let Err(e) = check_files(
                &mut v,
                model_root,
                sig_file,
                &resources,
                &ignore,
                policy.max_hash_bytes,
            ) {
                return v.unverifiable(e);
            }
        }
        Signed::Message { digest, sig } => {
            if !key.verify_prehash(HashAlg::Sha256, digest, None, sig) {
                return v.fail(format!(
                    "the message signature does not verify with the {} signing key",
                    key.name()
                ));
            }
            let target = if model_root.is_file() {
                model_root.to_path_buf()
            } else {
                return v.unverifiable("the signed file could not be identified");
            };
            match sha256_range(&target, 0, None) {
                Ok(h) => {
                    let name = rel_name(target.parent().unwrap_or(Path::new("")), &target);
                    v.digests.insert(name.clone(), hex(digest));
                    v.files_checked = 1;
                    if h != hex(digest) {
                        v.mismatched.push(name);
                    }
                }
                Err(e) => return v.unverifiable(format!("could not read the signed file: {e}")),
            }
        }
    }

    // --- Verdict -------------------------------------------------------------------
    let mut problems = Vec::new();
    if !v.mismatched.is_empty() {
        problems.push(format!("modified: {}", v.mismatched.join(", ")));
    }
    if !v.missing.is_empty() {
        problems.push(format!("missing: {}", v.missing.join(", ")));
    }
    if !v.extra.is_empty() {
        let shown: Vec<_> = v.extra.iter().take(20).cloned().collect();
        problems.push(format!(
            "not covered by the signature: {}",
            shown.join(", ")
        ));
    }
    if !problems.is_empty() {
        let why = format!(
            "the signature is valid but the model does not match it ({})",
            problems.join("; ")
        );
        return v.fail(why);
    }
    let who = match (v.method, &v.signer, &v.issuer) {
        (Some("sigstore"), Some(s), Some(i)) => format!("Sigstore identity {s} (issuer {i})"),
        (Some("sigstore"), Some(s), None) => format!("Sigstore identity {s}"),
        (_, Some(s), _) => s.clone(),
        _ => "the signer".to_string(),
    };
    if let Some(n) = trust_note {
        let checked = v.files_checked;
        return v.unverifiable(format!(
            "the signature by {who} is valid and all {checked} file(s) match, but {n}"
        ));
    }
    let checked = v.files_checked;
    v.outcome = Outcome::Verified;
    v.reason = format!("signed by {who}; signature valid and all {checked} file(s) match");
    if let Some(i) = v.log_index {
        v.reason.push_str(&format!("; Rekor log index {i}"));
    }
    if !v.time_sources.is_empty() {
        v.reason.push_str(&format!(
            "; signing time from {}",
            v.time_sources.join(" and ")
        ));
    }
    if let Some(l) = &v.sct_log {
        v.reason.push_str(&format!(
            "; certificate logged to CT log {l} (SCT verified)"
        ));
    }
    for n in &notes {
        v.reason.push_str("; ");
        v.reason.push_str(n);
    }
    v
}
