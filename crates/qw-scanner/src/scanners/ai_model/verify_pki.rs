//! PKI evidence beyond the signature itself, for [`super`] (the model-signing
//! verifier): the Fulcio certificate's embedded SCT (RFC 6962), RFC 3161
//! signed timestamps (CMS `SignedData` over a `TSTInfo`) and X.509 CRLs.
//!
//! The DER needed here is small and fixed, so it is read with a minimal
//! tag-length-value walker instead of a full ASN.1 stack.

use super::{build_chain_path, parse_cert, Cert, HashAlg, Key, TrustedRoot};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

const OID_SCT_LIST: &str = "1.3.6.1.4.1.11129.2.4.2";
const OID_EKU_PRECERT_SIGNING: &str = "1.3.6.1.4.1.11129.2.4.4";
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const OID_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const OID_ATTR_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const OID_ATTR_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const OID_ATTR_SIGNING_CERT_V2: &str = "1.2.840.113549.1.9.16.2.47";

// --- DER --------------------------------------------------------------------

/// One DER element: its tag byte, the whole encoding and the contents.
#[derive(Clone, Copy)]
pub(super) struct Tlv<'a> {
    pub tag: u8,
    pub full: &'a [u8],
    pub body: &'a [u8],
}

/// Read one element (single-byte tags, definite lengths) and the rest.
pub(super) fn read_tlv(i: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let tag = *i.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let l0 = *i.get(1)? as usize;
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for k in 0..n {
            len = (len << 8) | *i.get(2 + k)? as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    let full = i.get(..end)?;
    Some((
        Tlv {
            tag,
            full,
            body: &full[hdr..],
        },
        &i[end..],
    ))
}

/// The elements inside a constructed value.
pub(super) fn children(mut body: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    while !body.is_empty() {
        let (t, rest) = read_tlv(body)?;
        out.push(t);
        body = rest;
    }
    Some(out)
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = content.len();
    if n < 0x80 {
        v.push(n as u8);
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        v.push(0x80 | bytes.len() as u8);
        v.extend_from_slice(&bytes);
    }
    v.extend_from_slice(content);
    v
}

/// Dotted form of an OBJECT IDENTIFIER's contents.
pub(super) fn oid_string(body: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut acc: u64 = 0;
    for (k, b) in body.iter().enumerate() {
        acc = (acc << 7) | u64::from(b & 0x7f);
        if b & 0x80 == 0 {
            if parts.is_empty() {
                let (a, c) = if acc < 40 {
                    (0, acc)
                } else if acc < 80 {
                    (1, acc - 40)
                } else {
                    (2, acc - 80)
                };
                parts.push(a);
                parts.push(c);
            } else {
                parts.push(acc);
            }
            acc = 0;
        } else if k + 1 == body.len() {
            return String::new();
        }
    }
    parts
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

fn oid_of(t: Option<&Tlv<'_>>) -> String {
    t.filter(|t| t.tag == 0x06)
        .map(|t| oid_string(t.body))
        .unwrap_or_default()
}

/// Hash named by an AlgorithmIdentifier SEQUENCE (digest or signature OID).
fn hash_of_alg(alg: &Tlv<'_>) -> Option<HashAlg> {
    let c = children(alg.body)?;
    match oid_of(c.first()).as_str() {
        "2.16.840.1.101.3.4.2.1" | "1.2.840.10045.4.3.2" | "1.2.840.113549.1.1.11" => {
            Some(HashAlg::Sha256)
        }
        "2.16.840.1.101.3.4.2.2" | "1.2.840.10045.4.3.3" | "1.2.840.113549.1.1.12" => {
            Some(HashAlg::Sha384)
        }
        "2.16.840.1.101.3.4.2.3" | "1.2.840.10045.4.3.4" | "1.2.840.113549.1.1.13" => {
            Some(HashAlg::Sha512)
        }
        _ => None,
    }
}

/// `YYYYMMDDHHMMSS[.fff]Z` -> Unix seconds.
fn generalized_time(body: &[u8]) -> Option<i64> {
    let s = std::str::from_utf8(body).ok()?;
    let s = s.strip_suffix('Z')?;
    let main = s.split('.').next()?;
    if main.len() != 14 || !main.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    chrono::NaiveDateTime::parse_from_str(main, "%Y%m%d%H%M%S")
        .ok()
        .map(|t| t.and_utc().timestamp())
}

pub(super) fn fmt_time(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0)
        .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| t.to_string())
}

// --- SCT (RFC 6962) ---------------------------------------------------------

struct Sct<'a> {
    log_id: &'a [u8],
    timestamp_ms: u64,
    extensions: &'a [u8],
    hash: u8,
    sig_alg: u8,
    signature: &'a [u8],
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if b.len() < n {
        return None;
    }
    let (h, t) = b.split_at(n);
    *b = t;
    Some(h)
}

fn take_u16_prefixed<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let l = take(b, 2)?;
    take(b, usize::from(u16::from_be_bytes([l[0], l[1]])))
}

/// The TLS-encoded `SignedCertificateTimestampList` of an SCT extension.
fn parse_sct_list(ext_value: &[u8]) -> Result<Vec<Sct<'_>>, String> {
    let bad = || "the certificate's SCT list is malformed".to_string();
    let (os, rest) = read_tlv(ext_value).ok_or_else(bad)?;
    if os.tag != 0x04 || !rest.is_empty() {
        return Err(bad());
    }
    let mut b = os.body;
    let mut list = take_u16_prefixed(&mut b).ok_or_else(bad)?;
    if !b.is_empty() || list.is_empty() {
        return Err(bad());
    }
    let mut out = Vec::new();
    while !list.is_empty() {
        let mut s = take_u16_prefixed(&mut list).ok_or_else(bad)?;
        let version = take(&mut s, 1).ok_or_else(bad)?[0];
        let log_id = take(&mut s, 32).ok_or_else(bad)?;
        let ts = take(&mut s, 8).ok_or_else(bad)?;
        let extensions = take_u16_prefixed(&mut s).ok_or_else(bad)?;
        let algs = take(&mut s, 2).ok_or_else(bad)?;
        let signature = take_u16_prefixed(&mut s).ok_or_else(bad)?;
        if !s.is_empty() {
            return Err(bad());
        }
        if version != 0 {
            continue;
        }
        let mut t = [0u8; 8];
        t.copy_from_slice(ts);
        out.push(Sct {
            log_id,
            timestamp_ms: u64::from_be_bytes(t),
            extensions,
            hash: algs[0],
            sig_alg: algs[1],
            signature,
        });
    }
    Ok(out)
}

/// The precertificate TBSCertificate: `tbs` with the SCT list extension
/// removed (RFC 6962 §3.2).
fn precert_tbs(tbs: &[u8]) -> Option<Vec<u8>> {
    let (seq, _) = read_tlv(tbs)?;
    let mut content = Vec::new();
    for c in children(seq.body)? {
        if c.tag != 0xa3 {
            content.extend_from_slice(c.full);
            continue;
        }
        let (exts, _) = read_tlv(c.body)?;
        let mut kept = Vec::new();
        for e in children(exts.body)? {
            let parts = children(e.body)?;
            if oid_of(parts.first()) != OID_SCT_LIST {
                kept.extend_from_slice(e.full);
            }
        }
        content.extend_from_slice(&der_wrap(0xa3, &der_wrap(0x30, &kept)));
    }
    Some(der_wrap(0x30, &content))
}

fn has_eku_oid(c: &Cert<'_>, oid: &str) -> bool {
    c.x.extended_key_usage()
        .ok()
        .flatten()
        .is_some_and(|e| e.value.other.iter().any(|o| o.to_id_string() == oid))
}

/// Verify the leaf's embedded precertificate SCT against the trusted root's
/// CT logs. `issuers` is the verified chain above the leaf (direct issuer
/// first). Returns the CT log's URL and the SCT time.
pub(super) fn verify_embedded_sct(
    leaf: &Cert<'_>,
    issuers: &[Cert<'_>],
    root: &TrustedRoot,
) -> Result<(String, i64), String> {
    let mut lists = leaf
        .x
        .extensions()
        .iter()
        .filter(|e| e.oid.to_id_string() == OID_SCT_LIST);
    let ext = lists.next().ok_or(
        "the certificate has no embedded SCT (it was not logged to Certificate Transparency)",
    )?;
    if lists.next().is_some() {
        return Err("the certificate has more than one SCT list".into());
    }
    let scts = parse_sct_list(ext.value)?;
    // A precertificate signing certificate is skipped for the key hash.
    let issuer = match issuers {
        [first, second, ..] if has_eku_oid(first, OID_EKU_PRECERT_SIGNING) => second,
        [first, ..] => first,
        [] => return Err("the certificate's issuer is unknown".into()),
    };
    let issuer_key_hash = Sha256::digest(issuer.x.public_key().raw);
    let tbs = precert_tbs(leaf.x.tbs_certificate.as_ref())
        .ok_or("the certificate's TBSCertificate could not be re-encoded")?;
    if tbs.len() >= 1 << 24 {
        return Err("the certificate is too large for an SCT".into());
    }
    let mut last = String::from("no SCT is from a CT log of the trusted root");
    for sct in &scts {
        let Some(log) = root.ctlogs.iter().find(|l| l.key_id == sct.log_id) else {
            continue;
        };
        let t = (sct.timestamp_ms / 1000) as i64;
        if log.start.is_some_and(|s| t < s) || log.end.is_some_and(|e| t > e) {
            last = format!(
                "the SCT time {} is outside the validity of CT log {}",
                fmt_time(t),
                log.base_url
            );
            continue;
        }
        let hash = match sct.hash {
            4 => HashAlg::Sha256,
            5 => HashAlg::Sha384,
            6 => HashAlg::Sha512,
            h => {
                last = format!("unsupported SCT hash algorithm {h}");
                continue;
            }
        };
        let key = match Key::from_spki_der(&log.spki) {
            Ok(k) => k,
            Err(e) => {
                last = format!("CT log {} key: {e}", log.base_url);
                continue;
            }
        };
        let alg_ok = matches!(
            (&key, sct.sig_alg),
            (Key::P256(_) | Key::P384(_) | Key::P521(_), 3) | (Key::Rsa(_), 1)
        );
        if !alg_ok {
            last = format!(
                "the SCT signature algorithm does not match CT log {} key",
                log.base_url
            );
            continue;
        }
        // digitally-signed struct (RFC 6962 §3.2), precert_entry.
        let mut m = Vec::with_capacity(tbs.len() + 64 + sct.extensions.len());
        m.push(0); // sct_version v1
        m.push(0); // signature_type certificate_timestamp
        m.extend_from_slice(&sct.timestamp_ms.to_be_bytes());
        m.extend_from_slice(&[0, 1]); // entry_type precert_entry
        m.extend_from_slice(&issuer_key_hash);
        m.extend_from_slice(&(tbs.len() as u32).to_be_bytes()[1..]);
        m.extend_from_slice(&tbs);
        m.extend_from_slice(&(sct.extensions.len() as u16).to_be_bytes());
        m.extend_from_slice(sct.extensions);
        if key.verify(hash, &m, sct.signature) {
            return Ok((log.base_url.clone(), t));
        }
        last = format!(
            "the SCT signature does not verify with the key of CT log {}",
            log.base_url
        );
    }
    Err(last)
}

// --- RFC 3161 -----------------------------------------------------------------

/// A verified RFC 3161 timestamp.
pub(super) struct Timestamp {
    pub time: i64,
    pub tsa: String,
}

struct TokenParts<'a> {
    tst_der: &'a [u8],
    gen_time: i64,
    imprint_alg: HashAlg,
    imprint: &'a [u8],
    certs: Vec<&'a [u8]>,
    sid_issuer: Option<&'a [u8]>,
    sid_serial: Option<&'a [u8]>,
    sid_ski: Option<&'a [u8]>,
    digest_alg: HashAlg,
    signed_attrs: Option<Vec<u8>>,
    content_type_ok: bool,
    message_digest: Option<&'a [u8]>,
    ess_cert_hash: Option<(HashAlg, &'a [u8])>,
    sig_hash: Option<HashAlg>,
    signature: &'a [u8],
}

fn parse_token(der: &[u8]) -> Result<TokenParts<'_>, String> {
    let bad = |what: &str| format!("the RFC 3161 timestamp is malformed ({what})");
    let (outer, _) = read_tlv(der).ok_or_else(|| bad("not DER"))?;
    let top = children(outer.body).ok_or_else(|| bad("not DER"))?;
    // TimeStampResp { status, timeStampToken } or a bare ContentInfo.
    let content_info = if top.first().is_some_and(|t| t.tag == 0x30) {
        let status = children(top[0].body).ok_or_else(|| bad("status"))?;
        let code = status
            .first()
            .filter(|s| s.tag == 0x02)
            .map(|s| s.body)
            .ok_or_else(|| bad("status"))?;
        if code != [0] && code != [1] {
            return Err("the timestamp authority did not grant the timestamp".into());
        }
        let tok = top.get(1).ok_or_else(|| bad("no token"))?;
        children(tok.body).ok_or_else(|| bad("token"))?
    } else {
        top
    };
    if oid_of(content_info.first()) != OID_SIGNED_DATA {
        return Err(bad("not CMS SignedData"));
    }
    let sd_wrap = content_info
        .get(1)
        .filter(|t| t.tag == 0xa0)
        .ok_or_else(|| bad("SignedData"))?;
    let (sd, _) = read_tlv(sd_wrap.body).ok_or_else(|| bad("SignedData"))?;
    let sd = children(sd.body).ok_or_else(|| bad("SignedData"))?;
    let encap =
        children(sd.get(2).ok_or_else(|| bad("content"))?.body).ok_or_else(|| bad("content"))?;
    if oid_of(encap.first()) != OID_TST_INFO {
        return Err(bad("content is not a TSTInfo"));
    }
    let econtent = encap
        .get(1)
        .filter(|t| t.tag == 0xa0)
        .and_then(|t| read_tlv(t.body))
        .filter(|(t, _)| t.tag == 0x04)
        .map(|(t, _)| t.body)
        .ok_or_else(|| bad("TSTInfo"))?;
    let certs: Vec<&[u8]> = sd
        .iter()
        .skip(3)
        .find(|t| t.tag == 0xa0)
        .and_then(|t| children(t.body))
        .unwrap_or_default()
        .iter()
        .filter(|c| c.tag == 0x30)
        .map(|c| c.full)
        .collect();
    let signer_infos = sd
        .iter()
        .rev()
        .find(|t| t.tag == 0x31)
        .and_then(|t| children(t.body))
        .ok_or_else(|| bad("SignerInfos"))?;
    if signer_infos.len() != 1 {
        return Err(bad("expected exactly one SignerInfo"));
    }
    let si = children(signer_infos[0].body).ok_or_else(|| bad("SignerInfo"))?;

    // TSTInfo.
    let (tst, _) = read_tlv(econtent).ok_or_else(|| bad("TSTInfo"))?;
    let tst_c = children(tst.body).ok_or_else(|| bad("TSTInfo"))?;
    let mi = children(tst_c.get(2).ok_or_else(|| bad("messageImprint"))?.body)
        .ok_or_else(|| bad("messageImprint"))?;
    let imprint_alg = mi
        .first()
        .and_then(hash_of_alg)
        .ok_or_else(|| bad("unsupported messageImprint hash"))?;
    let imprint = mi
        .get(1)
        .filter(|t| t.tag == 0x04)
        .map(|t| t.body)
        .ok_or_else(|| bad("messageImprint"))?;
    let gen_time = tst_c
        .get(4)
        .filter(|t| t.tag == 0x18)
        .and_then(|t| generalized_time(t.body))
        .ok_or_else(|| bad("genTime"))?;

    // SignerInfo.
    let (mut sid_issuer, mut sid_serial, mut sid_ski) = (None, None, None);
    match si.get(1) {
        Some(t) if t.tag == 0x30 => {
            let ias = children(t.body).ok_or_else(|| bad("sid"))?;
            sid_issuer = ias.first().map(|n| n.full);
            sid_serial = ias.get(1).map(|s| s.body);
        }
        Some(t) if t.tag == 0x80 => sid_ski = Some(t.body),
        _ => return Err(bad("sid")),
    }
    let digest_alg = si
        .get(2)
        .and_then(hash_of_alg)
        .ok_or_else(|| bad("unsupported SignerInfo digest"))?;
    let mut idx = 3;
    let mut signed_attrs = None;
    let mut content_type_ok = false;
    let mut message_digest = None;
    let mut ess_cert_hash = None;
    if let Some(sa) = si.get(3).filter(|t| t.tag == 0xa0) {
        idx = 4;
        let mut enc = sa.full.to_vec();
        enc[0] = 0x31;
        signed_attrs = Some(enc);
        for attr in children(sa.body).ok_or_else(|| bad("signedAttrs"))? {
            let a = children(attr.body).ok_or_else(|| bad("signedAttrs"))?;
            let vals = a.get(1).and_then(|v| children(v.body)).unwrap_or_default();
            match oid_of(a.first()).as_str() {
                OID_ATTR_CONTENT_TYPE => {
                    content_type_ok = vals.len() == 1 && oid_of(vals.first()) == OID_TST_INFO;
                }
                OID_ATTR_MESSAGE_DIGEST => {
                    message_digest = vals.first().filter(|v| v.tag == 0x04).map(|v| v.body);
                }
                OID_ATTR_SIGNING_CERT_V2 => {
                    // SigningCertificateV2 { certs SEQUENCE OF ESSCertIDv2 }
                    let first_id = vals
                        .first()
                        .and_then(|v| children(v.body))
                        .and_then(|c| c.first().copied())
                        .and_then(|seq| children(seq.body))
                        .and_then(|c| c.first().copied())
                        .and_then(|id| children(id.body));
                    if let Some(id) = first_id {
                        let (alg, hash) = match id.first() {
                            Some(a) if a.tag == 0x30 => (hash_of_alg(a), id.get(1)),
                            _ => (Some(HashAlg::Sha256), id.first()),
                        };
                        if let (Some(alg), Some(h)) = (alg, hash.filter(|h| h.tag == 0x04)) {
                            ess_cert_hash = Some((alg, h.body));
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let sig_alg = si.get(idx).ok_or_else(|| bad("signatureAlgorithm"))?;
    let signature = si
        .get(idx + 1)
        .filter(|t| t.tag == 0x04)
        .map(|t| t.body)
        .ok_or_else(|| bad("signature"))?;
    Ok(TokenParts {
        tst_der: econtent,
        gen_time,
        imprint_alg,
        imprint,
        certs,
        sid_issuer,
        sid_serial,
        sid_ski,
        digest_alg,
        signed_attrs,
        content_type_ok,
        message_digest,
        ess_cert_hash,
        sig_hash: hash_of_alg(sig_alg),
        signature,
    })
}

fn sid_matches(p: &TokenParts<'_>, c: &Cert<'_>) -> bool {
    if let (Some(i), Some(s)) = (p.sid_issuer, p.sid_serial) {
        return c.x.issuer().as_raw() == i && c.x.raw_serial() == s;
    }
    if let Some(ski) = p.sid_ski {
        return c.x.extensions().iter().any(|e| {
            matches!(e.parsed_extension(), ParsedExtension::SubjectKeyIdentifier(k) if k.0 == ski)
        });
    }
    false
}

/// Verify an RFC 3161 `TimeStampResp` (or bare token) over `signature`
/// against the trusted root's timestamp authorities.
pub(super) fn verify_rfc3161(
    der: &[u8],
    signature: &[u8],
    root: &TrustedRoot,
) -> Result<Timestamp, String> {
    let p = parse_token(der)?;
    if p.imprint_alg.digest(signature) != p.imprint {
        return Err("the RFC 3161 timestamp is not over this signature".into());
    }
    // The signer signs the signed attributes (or, without them, the TSTInfo).
    let signed: &[u8] = match &p.signed_attrs {
        Some(sa) => {
            if !p.content_type_ok {
                return Err(
                    "the RFC 3161 timestamp's content-type attribute is not TSTInfo".into(),
                );
            }
            if p.message_digest != Some(p.digest_alg.digest(p.tst_der).as_slice()) {
                return Err(
                    "the RFC 3161 timestamp's message digest does not match its TSTInfo".into(),
                );
            }
            sa
        }
        None => p.tst_der,
    };
    if root.tsas.is_empty() {
        return Err("the trusted root lists no timestamp authority".into());
    }
    let embedded: Vec<Cert<'_>> = p.certs.iter().filter_map(|d| parse_cert(d).ok()).collect();
    let mut last = String::from("no timestamp authority of the trusted root signed it");
    for tsa in &root.tsas {
        let chain: Vec<Cert<'_>> = tsa
            .certs
            .iter()
            .filter_map(|d| parse_cert(d).ok())
            .collect();
        if chain.len() != tsa.certs.len() || chain.is_empty() {
            continue;
        }
        // Sigstore convention: [leaf, intermediates.., root]. With only a root
        // listed, the leaf must be embedded in the token.
        let (leaf, inter, anchor): (&Cert<'_>, &[Cert<'_>], &Cert<'_>) = if chain.len() >= 2 {
            (
                &chain[0],
                &chain[1..chain.len() - 1],
                &chain[chain.len() - 1],
            )
        } else {
            match embedded.iter().find(|c| sid_matches(&p, c)) {
                Some(c) => (c, &[], &chain[0]),
                None => continue,
            }
        };
        if !sid_matches(&p, leaf) {
            continue;
        }
        if let Some(e) = embedded.iter().find(|c| sid_matches(&p, c)) {
            if e.der != leaf.der {
                last = "the certificate embedded in the RFC 3161 timestamp is not the trusted \
                        timestamp authority's"
                    .into();
                continue;
            }
        }
        if let Some((alg, h)) = p.ess_cert_hash {
            if alg.digest(leaf.der) != h {
                last = "the RFC 3161 timestamp's signing-certificate attribute names another \
                        certificate"
                    .into();
                continue;
            }
        }
        let key = match Key::from_spki(leaf.x.public_key()) {
            Ok(k) => k,
            Err(e) => {
                last = e;
                continue;
            }
        };
        if !key.verify(p.sig_hash.unwrap_or(p.digest_alg), signed, p.signature) {
            last = format!(
                "the RFC 3161 timestamp's signature does not verify with the key of '{}'",
                leaf.x.subject()
            );
            continue;
        }
        if !leaf
            .x
            .extended_key_usage()
            .ok()
            .flatten()
            .is_some_and(|e| e.value.time_stamping)
        {
            last = format!(
                "timestamp authority certificate '{}' is not for time stamping",
                leaf.x.subject()
            );
            continue;
        }
        if let Err(e) = build_chain_path(leaf, inter, std::slice::from_ref(anchor), p.gen_time) {
            last = format!("timestamp authority: {e}");
            continue;
        }
        if tsa.start.is_some_and(|s| p.gen_time < s) || tsa.end.is_some_and(|e| p.gen_time > e) {
            last = format!(
                "the RFC 3161 timestamp ({}) is outside the validity of timestamp authority {}",
                fmt_time(p.gen_time),
                tsa.uri
            );
            continue;
        }
        return Ok(Timestamp {
            time: p.gen_time,
            tsa: tsa.uri.clone(),
        });
    }
    Err(last)
}

// --- CRL ----------------------------------------------------------------------

/// Outcome of a CRL check that did not pass.
pub(super) enum Revocation {
    /// Revoked, or a CRL that claims the issuer but is not signed by it.
    Failed(String),
    /// No usable CRL: missing for the signer's issuer, or stale.
    Unknown(String),
}

/// Check `chain` (leaf first; each certificate's issuer follows it; the last
/// element is the trust anchor) against the supplied DER CRLs at `now`.
/// A CRL from the leaf's issuer is required; CRLs for higher links are used
/// when supplied. Returns the issuers whose CRLs were consulted.
pub(super) fn check_crls(
    chain: &[&Cert<'_>],
    crls: &[Vec<u8>],
    now: i64,
) -> Result<Vec<String>, Revocation> {
    let parsed: Vec<_> = crls
        .iter()
        .filter_map(|d| parse_x509_crl(d).ok().map(|(_, c)| c))
        .collect();
    let mut used = Vec::new();
    for (i, pair) in chain.windows(2).enumerate() {
        let (cert, issuer) = (pair[0], pair[1]);
        let mut found = false;
        for crl in parsed
            .iter()
            .filter(|c| c.issuer().as_raw() == issuer.x.subject().as_raw())
        {
            let alg = crl.signature_algorithm.algorithm.to_id_string();
            let hash = match alg.as_str() {
                "1.2.840.10045.4.3.2" | "1.2.840.113549.1.1.11" => HashAlg::Sha256,
                "1.2.840.10045.4.3.3" | "1.2.840.113549.1.1.12" => HashAlg::Sha384,
                "1.2.840.10045.4.3.4" | "1.2.840.113549.1.1.13" => HashAlg::Sha512,
                a => {
                    return Err(Revocation::Unknown(format!(
                        "the CRL of '{}' uses an unsupported signature algorithm {}",
                        issuer.x.subject(),
                        crate::algorithms::resolve(a)
                    )))
                }
            };
            let ok = Key::from_spki(issuer.x.public_key()).is_ok_and(|k| {
                k.verify(hash, crl.tbs_cert_list.as_ref(), &crl.signature_value.data)
            });
            if !ok {
                return Err(Revocation::Failed(format!(
                    "the CRL that names '{}' as its issuer is not signed by it",
                    issuer.x.subject()
                )));
            }
            if issuer
                .x
                .key_usage()
                .ok()
                .flatten()
                .is_some_and(|k| !k.value.crl_sign())
            {
                return Err(Revocation::Failed(format!(
                    "'{}' is not allowed to sign CRLs",
                    issuer.x.subject()
                )));
            }
            let this = crl.last_update().timestamp();
            let Some(next) = crl.next_update().map(|t| t.timestamp()) else {
                return Err(Revocation::Unknown(format!(
                    "the CRL of '{}' has no next-update time",
                    issuer.x.subject()
                )));
            };
            if now < this || now > next {
                return Err(Revocation::Unknown(format!(
                    "the CRL of '{}' is not current (valid {} to {}); revocation status is unknown",
                    issuer.x.subject(),
                    fmt_time(this),
                    fmt_time(next)
                )));
            }
            if let Some(r) = crl
                .iter_revoked_certificates()
                .find(|r| r.raw_serial() == cert.x.raw_serial())
            {
                return Err(Revocation::Failed(format!(
                    "certificate '{}' (serial {}) was revoked on {} by '{}'",
                    cert.x.subject(),
                    cert.x.raw_serial_as_string(),
                    fmt_time(r.revocation_date.timestamp()),
                    issuer.x.subject()
                )));
            }
            found = true;
        }
        if found {
            used.push(issuer.x.subject().to_string());
        } else if i == 0 {
            return Err(Revocation::Unknown(format!(
                "no CRL from '{}', the signing certificate's issuer, was supplied",
                issuer.x.subject()
            )));
        }
    }
    Ok(used)
}

/// CRLs from a file: PEM `X509 CRL` blocks, else the file as one DER CRL.
pub(super) fn crls_from_file(bytes: &[u8]) -> Vec<Vec<u8>> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        let pem = super::pem_blocks(text, "X509 CRL");
        if !pem.is_empty() {
            return pem;
        }
    }
    if parse_x509_crl(bytes).is_ok() {
        vec![bytes.to_vec()]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_helpers_round_trip() {
        // 1.3.6.1.4.1.11129.2.4.2
        let oid = [0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02];
        assert_eq!(oid_string(&oid), OID_SCT_LIST);
        let long = vec![7u8; 300];
        let w = der_wrap(0x04, &long);
        let (t, rest) = read_tlv(&w).unwrap();
        assert!(rest.is_empty());
        assert_eq!(t.body, long.as_slice());
        assert_eq!(generalized_time(b"20250612120220Z"), Some(1749729740));
        assert_eq!(generalized_time(b"20250612120220.123Z"), Some(1749729740));
        assert_eq!(generalized_time(b"20250612120220"), None);
    }
}
