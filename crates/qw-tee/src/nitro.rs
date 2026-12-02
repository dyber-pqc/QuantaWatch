//! AWS Nitro Enclaves attestation documents.
//!
//! An enclave asks the Nitro Secure Module (NSM, `/dev/nsm`) for an
//! *attestation document*: a CBOR map (module id, timestamp, locked PCRs, the
//! signing certificate and its CA bundle, and caller-supplied `user_data` /
//! `nonce` / `public_key`) wrapped in a COSE_Sign1 envelope signed with ES384
//! (ECDSA P-384 / SHA-384) by a short-lived certificate that chains to the
//! AWS Nitro Enclaves root G1.
//!
//! [`verify_document`] checks one **offline**, with no AWS call and no trust in
//! the host that produced it, following AWS's published validation steps
//! (<https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html>):
//!
//! 1. decode the (optionally tag-18) COSE_Sign1 structure and require the
//!    protected header to be exactly `{1: -35}` (ES384);
//! 2. decode the attestation document and check its syntax (`digest` is
//!    `"SHA384"`, PCRs are 48 bytes, size limits);
//! 3. `cabundle[0]` must be the pinned root (SHA-256 of its DER), and the chain
//!    `root -> cabundle[1..] -> certificate` must verify, every issuer being a
//!    CA, every certificate valid at the verification time;
//! 4. the COSE signature over `Sig_structure = ["Signature1", protected, h'',
//!    payload]` must verify under the leaf certificate's P-384 key;
//! 5. the document's `nonce` must equal the expected binding value (QuantaWatch:
//!    SHA-256 of the ML-DSA-65 quote payload); `user_data`, if present, too.
//!
//! **Verification time.** Nitro leaf certificates live for a few hours, so a
//! CBOM checked later would always fail a "valid now" test. By default the
//! chain is evaluated at the document's own (signed) `timestamp`; callers that
//! want AWS's literal "current date" rule pass `at = now`. Nitro PKI publishes
//! no revocation information (AWS: "CRL must be disabled").

use std::collections::BTreeMap;

use ciborium::value::Value;

use crate::x509;

/// SHA-256 fingerprint of the AWS Nitro Enclaves Root G1 certificate, as
/// published by AWS at
/// <https://docs.aws.amazon.com/enclaves/latest/user/verify-root.html>
/// (`64:1A:03:21:A3:E2:44:EF:E4:56:46:31:95:D6:06:31:7E:D7:CD:CC:3C:17:56:E0:98:93:F3:C6:8F:79:BB:5B`).
/// The certificate itself is distributed in
/// <https://aws-nitro-enclaves.amazonaws.com/AWS_NitroEnclaves_Root-G1.zip>.
pub const AWS_NITRO_ROOT_G1_SHA256: &str =
    "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

/// The AWS Nitro Enclaves Root G1 certificate (`CN=aws.nitro-enclaves, O=Amazon,
/// OU=AWS, C=US`, P-384, valid 2019-10-28 to 2049-10-28). Shipped for reference
/// and so tests can prove the pinned fingerprint names this certificate;
/// verification pins [`AWS_NITRO_ROOT_G1_SHA256`] against `cabundle[0]`.
pub const AWS_NITRO_ROOT_G1_PEM: &str = include_str!("../certs/aws_nitro_enclaves_root_g1.crt");

/// COSE algorithm identifier for ES384 (RFC 9053).
const COSE_ALG_ES384: i128 = -35;

/// Which Nitro root(s) a verifier trusts. Production code uses
/// [`NitroTrust::aws`]; tests inject their own root fingerprint.
#[derive(Debug, Clone)]
pub struct NitroTrust {
    pub root_sha256: Vec<[u8; 32]>,
}

impl NitroTrust {
    /// Trust only the AWS Nitro Enclaves Root G1.
    pub fn aws() -> Self {
        let mut fp = [0u8; 32];
        hex::decode_to_slice(AWS_NITRO_ROOT_G1_SHA256, &mut fp).expect("pinned fingerprint");
        Self {
            root_sha256: vec![fp],
        }
    }
}

impl Default for NitroTrust {
    fn default() -> Self {
        Self::aws()
    }
}

/// A decoded (not yet verified) Nitro attestation document.
#[derive(Debug, Clone, PartialEq)]
pub struct NitroDocument {
    pub module_id: String,
    /// Milliseconds since the UNIX epoch, set by the Nitro hypervisor.
    pub timestamp_ms: u64,
    pub digest: String,
    pub pcrs: BTreeMap<u32, Vec<u8>>,
    pub certificate: Vec<u8>,
    pub cabundle: Vec<Vec<u8>>,
    pub public_key: Option<Vec<u8>>,
    pub user_data: Option<Vec<u8>>,
    pub nonce: Option<Vec<u8>>,
}

/// The parts of a COSE_Sign1 structure (RFC 9052 section 4.2).
#[derive(Debug, Clone)]
pub struct CoseSign1 {
    pub protected: Vec<u8>,
    pub payload: Vec<u8>,
    pub signature: Vec<u8>,
}

/// What a successful verification established.
#[derive(Debug, Clone, PartialEq)]
pub struct NitroVerdict {
    pub module_id: String,
    pub timestamp_ms: u64,
    /// Hex PCR values by index (PCR0 = enclave image, 1 = kernel + bootstrap,
    /// 2 = application, 3 = parent IAM role, 4 = parent instance id,
    /// 8 = enclave image signing certificate).
    pub pcrs: BTreeMap<u32, String>,
    /// SHA-256 of the root certificate the chain ended in.
    pub root_fingerprint: String,
    /// Subject CNs from the root down to the signing certificate.
    pub chain: Vec<String>,
    /// Seconds since the epoch at which certificate validity was evaluated.
    pub validity_checked_at: i64,
    /// Things a relying party should know (e.g. debug-mode enclave).
    pub warnings: Vec<String>,
}

impl NitroVerdict {
    /// Hex PCR`i`, if the document carried it.
    pub fn pcr(&self, i: u32) -> Option<&str> {
        self.pcrs.get(&i).map(String::as_str)
    }
}

fn decode_cbor(bytes: &[u8], what: &str) -> Result<Value, String> {
    let mut rd = bytes;
    let v: Value =
        ciborium::de::from_reader(&mut rd).map_err(|e| format!("{what}: invalid CBOR: {e}"))?;
    if !rd.is_empty() {
        return Err(format!("{what}: trailing bytes after CBOR item"));
    }
    Ok(v)
}

fn encode_cbor(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).expect("CBOR encoding into a Vec cannot fail");
    out
}

/// Decode a COSE_Sign1 envelope (tagged with CBOR tag 18 or untagged).
pub fn parse_cose_sign1(bytes: &[u8]) -> Result<CoseSign1, String> {
    let v = match decode_cbor(bytes, "COSE_Sign1")? {
        Value::Tag(18, inner) => *inner,
        Value::Tag(t, _) => return Err(format!("COSE_Sign1: unexpected CBOR tag {t}")),
        v => v,
    };
    let Value::Array(items) = v else {
        return Err("COSE_Sign1: not a CBOR array".into());
    };
    let [protected, unprotected, payload, signature]: [Value; 4] = items
        .try_into()
        .map_err(|_| "COSE_Sign1: array must have 4 elements".to_string())?;
    let Value::Bytes(protected) = protected else {
        return Err("COSE_Sign1: protected header is not a byte string".into());
    };
    if !matches!(unprotected, Value::Map(_)) {
        return Err("COSE_Sign1: unprotected header is not a map".into());
    }
    let Value::Bytes(payload) = payload else {
        return Err(
            "COSE_Sign1: payload is not a byte string (detached payloads unsupported)".into(),
        );
    };
    let Value::Bytes(signature) = signature else {
        return Err("COSE_Sign1: signature is not a byte string".into());
    };
    Ok(CoseSign1 {
        protected,
        payload,
        signature,
    })
}

/// The protected header must be exactly `{1: -35}` (alg: ES384).
fn check_protected_header(protected: &[u8]) -> Result<(), String> {
    let Value::Map(entries) = decode_cbor(protected, "COSE protected header")? else {
        return Err("COSE protected header is not a map".into());
    };
    let mut alg = None;
    for (k, v) in &entries {
        match (k, v) {
            (Value::Integer(k), Value::Integer(v)) if i128::from(*k) == 1 => {
                alg = Some(i128::from(*v))
            }
            (Value::Integer(k), _) if i128::from(*k) == 1 => {
                return Err("COSE alg is not an integer".into())
            }
            // crit (2) would demand we understand headers we do not.
            (Value::Integer(k), _) if i128::from(*k) == 2 => {
                return Err("COSE protected header has critical parameters".into())
            }
            _ => {}
        }
    }
    match alg {
        Some(COSE_ALG_ES384) => Ok(()),
        Some(a) => Err(format!("COSE alg {a} is not ES384 (-35)")),
        None => Err("COSE protected header has no alg".into()),
    }
}

fn bytes_field(v: &Value, name: &str, max: usize) -> Result<Vec<u8>, String> {
    match v {
        Value::Bytes(b) if b.len() <= max => Ok(b.clone()),
        Value::Bytes(_) => Err(format!("attestation document: {name} exceeds {max} bytes")),
        _ => Err(format!("attestation document: {name} is not a byte string")),
    }
}

fn opt_bytes_field(v: &Value, name: &str) -> Result<Option<Vec<u8>>, String> {
    match v {
        Value::Null => Ok(None),
        v => bytes_field(v, name, 1024).map(Some),
    }
}

/// Decode the attestation document carried as the COSE payload.
pub fn parse_document(payload: &[u8]) -> Result<NitroDocument, String> {
    let Value::Map(entries) = decode_cbor(payload, "attestation document")? else {
        return Err("attestation document is not a CBOR map".into());
    };
    let mut module_id = None;
    let mut timestamp = None;
    let mut digest = None;
    let mut pcrs = None;
    let mut certificate = None;
    let mut cabundle = None;
    let mut public_key = None;
    let mut user_data = None;
    let mut nonce = None;
    for (k, v) in &entries {
        let Value::Text(k) = k else {
            return Err("attestation document: non-text key".into());
        };
        match k.as_str() {
            "module_id" => match v {
                Value::Text(s) if !s.is_empty() => module_id = Some(s.clone()),
                _ => return Err("attestation document: bad module_id".into()),
            },
            "timestamp" => match v {
                Value::Integer(i) => {
                    timestamp = Some(
                        u64::try_from(*i)
                            .map_err(|_| "attestation document: bad timestamp".to_string())?,
                    )
                }
                _ => return Err("attestation document: bad timestamp".into()),
            },
            "digest" => match v {
                Value::Text(s) => digest = Some(s.clone()),
                _ => return Err("attestation document: bad digest".into()),
            },
            "pcrs" => {
                let Value::Map(m) = v else {
                    return Err("attestation document: pcrs is not a map".into());
                };
                let mut out = BTreeMap::new();
                for (i, val) in m {
                    let idx = match i {
                        Value::Integer(i) => u32::try_from(*i).ok().filter(|i| *i < 32),
                        _ => None,
                    }
                    .ok_or("attestation document: bad PCR index")?;
                    let val = bytes_field(val, "pcr", 64)?;
                    if ![32, 48, 64].contains(&val.len()) {
                        return Err(format!("attestation document: PCR{idx} has a bad length"));
                    }
                    if out.insert(idx, val).is_some() {
                        return Err(format!("attestation document: duplicate PCR{idx}"));
                    }
                }
                pcrs = Some(out);
            }
            "certificate" => certificate = Some(bytes_field(v, "certificate", 1024)?),
            "cabundle" => {
                let Value::Array(a) = v else {
                    return Err("attestation document: cabundle is not an array".into());
                };
                cabundle = Some(
                    a.iter()
                        .map(|c| bytes_field(c, "cabundle entry", 1024))
                        .collect::<Result<Vec<_>, _>>()?,
                );
            }
            "public_key" => public_key = opt_bytes_field(v, "public_key")?,
            "user_data" => user_data = opt_bytes_field(v, "user_data")?,
            "nonce" => nonce = opt_bytes_field(v, "nonce")?,
            _ => {} // tolerate future fields
        }
    }
    let missing = |f: &str| format!("attestation document: missing {f}");
    let doc = NitroDocument {
        module_id: module_id.ok_or_else(|| missing("module_id"))?,
        timestamp_ms: timestamp.ok_or_else(|| missing("timestamp"))?,
        digest: digest.ok_or_else(|| missing("digest"))?,
        pcrs: pcrs.ok_or_else(|| missing("pcrs"))?,
        certificate: certificate.ok_or_else(|| missing("certificate"))?,
        cabundle: cabundle.ok_or_else(|| missing("cabundle"))?,
        public_key,
        user_data,
        nonce,
    };
    if doc.digest != "SHA384" {
        return Err(format!(
            "attestation document: digest '{}' is not SHA384",
            doc.digest
        ));
    }
    if doc.pcrs.values().any(|p| p.len() != 48) {
        return Err("attestation document: SHA384 PCRs must be 48 bytes".into());
    }
    if doc.certificate.is_empty() || doc.cabundle.iter().any(Vec::is_empty) {
        return Err("attestation document: empty certificate".into());
    }
    Ok(doc)
}

/// The COSE `Sig_structure` an ES384 signer signs (RFC 9052 section 4.4).
pub fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    encode_cbor(&Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.to_vec()),
        Value::Bytes(Vec::new()),
        Value::Bytes(payload.to_vec()),
    ]))
}

/// Verify a Nitro attestation document offline and check that its `nonce`
/// equals `expected_nonce`. `at` (UNIX seconds) is when certificate validity
/// is evaluated; `None` means the document's own signed timestamp.
pub fn verify_document(
    document: &[u8],
    expected_nonce: &[u8],
    trust: &NitroTrust,
    at: Option<i64>,
) -> Result<NitroVerdict, String> {
    let cose = parse_cose_sign1(document)?;
    check_protected_header(&cose.protected)?;
    let doc = parse_document(&cose.payload)?;
    let at = at.unwrap_or((doc.timestamp_ms / 1000) as i64);

    // --- certificate chain: pinned root -> cabundle[1..] -> leaf ---
    let root_der = doc
        .cabundle
        .first()
        .ok_or("attestation document: empty cabundle")?;
    let root_fp = x509::sha256(root_der);
    if !trust.root_sha256.contains(&root_fp) {
        return Err(format!(
            "cabundle root {} is not the pinned AWS Nitro Enclaves root",
            hex::encode(root_fp)
        ));
    }
    let bundle = doc
        .cabundle
        .iter()
        .map(|d| x509::parse(d))
        .collect::<Result<Vec<_>, _>>()?;
    let leaf = x509::parse(&doc.certificate)?;
    let root = &bundle[0];
    x509::verify_issued_by(root, root).map_err(|e| format!("root certificate: {e}"))?;
    for (i, c) in bundle.iter().enumerate() {
        x509::require_ca(c, &format!("cabundle[{i}]"))?;
        x509::check_validity(c, at, &format!("cabundle[{i}]"))?;
        if i > 0 {
            x509::verify_issued_by(c, &bundle[i - 1])
                .map_err(|e| format!("broken certificate chain at cabundle[{i}]: {e}"))?;
        }
    }
    x509::verify_issued_by(&leaf, bundle.last().expect("non-empty"))
        .map_err(|e| format!("broken certificate chain at the signing certificate: {e}"))?;
    x509::check_validity(&leaf, at, "signing certificate")?;

    // --- COSE signature by the leaf key ---
    use p384::ecdsa::signature::Verifier;
    let key = x509::p384_key(&leaf)?;
    let sig = p384::ecdsa::Signature::from_slice(&cose.signature)
        .map_err(|_| "COSE signature is not a 96-byte ES384 signature".to_string())?;
    key.verify(&sig_structure(&cose.protected, &cose.payload), &sig)
        .map_err(|_| "COSE_Sign1 signature does not verify (document tampered?)".to_string())?;

    // --- binding to the caller's value ---
    match &doc.nonce {
        Some(n) if n.as_slice() == expected_nonce => {}
        Some(n) => {
            return Err(format!(
                "nonce mismatch: document carries {} but the quote payload hashes to {}",
                hex::encode(n),
                hex::encode(expected_nonce)
            ))
        }
        None => return Err("attestation document carries no nonce".into()),
    }
    if let Some(u) = &doc.user_data {
        if u.as_slice() != expected_nonce {
            return Err("user_data does not match the quote payload digest".into());
        }
    }

    let mut warnings = Vec::new();
    if doc.pcrs.get(&0).is_some_and(|p| p.iter().all(|b| *b == 0)) {
        warnings.push(
            "PCR0 is all zeros: the enclave runs in debug mode, so its memory is observable \
             by the parent instance and the measurements attest nothing"
                .into(),
        );
    }
    let mut chain: Vec<String> = bundle.iter().map(x509::subject_cn).collect();
    chain.push(x509::subject_cn(&leaf));
    Ok(NitroVerdict {
        module_id: doc.module_id,
        timestamp_ms: doc.timestamp_ms,
        pcrs: doc.pcrs.iter().map(|(i, v)| (*i, hex::encode(v))).collect(),
        root_fingerprint: hex::encode(root_fp),
        chain,
        validity_checked_at: at,
        warnings,
    })
}

/// Encode the CBOR request the NSM driver expects for an attestation document:
/// `{"Attestation": {"user_data": h'..', "nonce": h'..', "public_key": null}}`
/// (the serde encoding of `aws-nitro-enclaves-nsm-api`'s `Request::Attestation`).
pub fn nsm_attestation_request(user_data: Option<&[u8]>, nonce: Option<&[u8]>) -> Vec<u8> {
    let opt = |b: Option<&[u8]>| b.map(|b| Value::Bytes(b.to_vec())).unwrap_or(Value::Null);
    encode_cbor(&Value::Map(vec![(
        Value::Text("Attestation".into()),
        Value::Map(vec![
            (Value::Text("user_data".into()), opt(user_data)),
            (Value::Text("nonce".into()), opt(nonce)),
            (Value::Text("public_key".into()), Value::Null),
        ]),
    )]))
}

/// Decode the NSM's response to an attestation request: the COSE_Sign1
/// document bytes, or the NSM's error code.
pub fn nsm_attestation_response(resp: &[u8]) -> Result<Vec<u8>, String> {
    let mut rd = resp;
    let v: Value = ciborium::de::from_reader(&mut rd)
        .map_err(|e| format!("NSM response: invalid CBOR: {e}"))?;
    match v {
        Value::Map(m) => {
            for (k, v) in m {
                match (k, v) {
                    (Value::Text(k), Value::Map(inner)) if k == "Attestation" => {
                        for (k, v) in inner {
                            if !matches!(&k, Value::Text(k) if k == "document") {
                                continue;
                            }
                            // A CBOR byte string, or (serde's default encoding
                            // of a `Vec<u8>`) an array of small integers.
                            return match v {
                                Value::Bytes(doc) => Ok(doc),
                                Value::Array(a) => a
                                    .into_iter()
                                    .map(|x| match x {
                                        Value::Integer(i) => u8::try_from(i).ok(),
                                        _ => None,
                                    })
                                    .collect::<Option<Vec<u8>>>()
                                    .ok_or_else(|| "NSM response: bad document array".into()),
                                _ => Err("NSM response: document is not bytes".into()),
                            };
                        }
                        return Err("NSM response: Attestation without document".into());
                    }
                    (Value::Text(k), Value::Text(e)) if k == "Error" => {
                        return Err(format!("NSM returned error {e}"))
                    }
                    _ => {}
                }
            }
            Err("NSM response: unexpected shape".into())
        }
        Value::Text(e) => Err(format!("NSM returned error {e}")),
        _ => Err("NSM response: unexpected shape".into()),
    }
}
