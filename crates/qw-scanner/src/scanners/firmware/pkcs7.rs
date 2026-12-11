//! PKCS#7 / CMS `SignedData` (RFC 5652): the certificates it carries and, per
//! signer, the digest and signature algorithms and the signer certificate.
//! Enough to describe Authenticode, UEFI capsule and authenticated-variable
//! signatures; nothing is verified here.

use crate::scanners::keystore::der::{self, Tlv, TAG_INTEGER, TAG_OID, TAG_SEQUENCE};

const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
/// DER of the signedData OID (06 09 2a 86 48 86 f7 0d 01 07 02).
pub const SIGNED_DATA_OID_DER: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
];
const TAG_SET: u8 = 0x31;
const TAG_CTX0: u8 = 0xa0;
const TAG_CTX1: u8 = 0xa1;

#[derive(Debug, Clone)]
pub struct Signer {
    /// Resolved digest algorithm, e.g. "SHA-256".
    pub digest: String,
    /// Resolved signature algorithm, e.g. "RSA" / "SHA256withRSA" / "ECDSA-SHA384".
    pub signature: String,
    /// Index into `SignedData::certs` of the certificate matching the
    /// signer's issuer and serial number.
    pub cert: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct SignedData<'a> {
    /// The whole ContentInfo encoding.
    pub raw: &'a [u8],
    /// Inner content type, e.g. SPC_INDIRECT_DATA for Authenticode.
    pub content_type: String,
    pub certs: Vec<&'a [u8]>,
    pub signers: Vec<Signer>,
}

/// Parse a ContentInfo holding SignedData from the front of `b`.
pub fn parse(b: &[u8]) -> Option<SignedData<'_>> {
    let (ci, _) = der::expect(b, TAG_SEQUENCE)?;
    let (oid, rest) = der::expect(ci.content, TAG_OID)?;
    if der::oid_to_string(oid.content)? != OID_SIGNED_DATA {
        return None;
    }
    let (explicit, _) = der::expect(rest, TAG_CTX0)?;
    parse_signed_data(explicit.content, ci.raw)
}

/// Parse a bare SignedData SEQUENCE (as in a UEFI authenticated variable,
/// where the ContentInfo wrapper is optional).
pub fn parse_bare(b: &[u8]) -> Option<SignedData<'_>> {
    parse(b).or_else(|| {
        let (sd, _) = der::read_tlv(b)?;
        (sd.tag == TAG_SEQUENCE).then_some(())?;
        parse_signed_data(sd.raw, sd.raw)
    })
}

fn parse_signed_data<'a>(seq: &'a [u8], raw: &'a [u8]) -> Option<SignedData<'a>> {
    let (sd, _) = der::expect(seq, TAG_SEQUENCE)?;
    let parts = der::children(sd.content);
    let mut it = parts.iter();
    let version = it.next()?;
    if version.tag != TAG_INTEGER {
        return None;
    }
    let digest_algs = it.next()?;
    if digest_algs.tag != TAG_SET {
        return None;
    }
    let encap = it.next()?;
    if encap.tag != TAG_SEQUENCE {
        return None;
    }
    let content_type = der::expect(encap.content, TAG_OID)
        .and_then(|(o, _)| der::oid_to_string(o.content))
        .unwrap_or_default();
    let mut certs = Vec::new();
    let mut signer_set: Option<&Tlv<'_>> = None;
    for p in it {
        match p.tag {
            TAG_CTX0 => {
                for c in der::children(p.content) {
                    if c.tag == TAG_SEQUENCE && x509_parser::parse_x509_certificate(c.raw).is_ok() {
                        certs.push(c.raw);
                    }
                }
            }
            TAG_CTX1 => {}
            TAG_SET => signer_set = Some(p),
            _ => {}
        }
    }
    let signers = signer_set
        .map(|s| {
            der::children(s.content)
                .iter()
                .filter_map(|si| signer_info(si, &certs))
                .collect()
        })
        .unwrap_or_default();
    Some(SignedData {
        raw,
        content_type,
        certs,
        signers,
    })
}

fn alg_name(t: &Tlv<'_>) -> Option<String> {
    let (oid, _) = der::alg_id(t.content)?;
    Some(crate::algorithms::resolve(&oid))
}

fn signer_info(si: &Tlv<'_>, certs: &[&[u8]]) -> Option<Signer> {
    if si.tag != TAG_SEQUENCE {
        return None;
    }
    let f = der::children(si.content);
    // version, sid, digestAlgorithm, [0] signedAttrs?, signatureAlgorithm, signature
    let sid = f.get(1)?;
    let digest = alg_name(f.get(2)?)?;
    let mut idx = 3;
    if f.get(idx).is_some_and(|t| t.tag == TAG_CTX0) {
        idx += 1;
    }
    let signature = alg_name(f.get(idx)?)?;
    let cert = match sid.tag {
        // IssuerAndSerialNumber
        TAG_SEQUENCE => {
            let parts = der::children(sid.content);
            let issuer = parts.first()?.raw;
            let serial = parts.get(1)?.content;
            certs.iter().position(|c| {
                x509_parser::parse_x509_certificate(c).is_ok_and(|(_, x)| {
                    x.tbs_certificate.issuer.as_raw() == issuer
                        && x.tbs_certificate.raw_serial() == serial
                })
            })
        }
        _ => None,
    };
    Some(Signer {
        digest,
        signature,
        cert,
    })
}

/// Every SignedData ContentInfo in a blob, found by the signedData OID.
pub fn find_all(b: &[u8]) -> Vec<SignedData<'_>> {
    let mut out: Vec<SignedData<'_>> = Vec::new();
    let mut covered = 0usize;
    for o in memchr::memmem::find_iter(b, SIGNED_DATA_OID_DER) {
        if o < covered {
            continue;
        }
        // ContentInfo starts with 30 82 LL LL (or 30 83 / 30 81) right before.
        for back in [4usize, 5, 3, 2] {
            let Some(start) = o.checked_sub(back) else {
                continue;
            };
            if b[start] != TAG_SEQUENCE {
                continue;
            }
            if let Some(sd) = parse(&b[start..]) {
                covered = start + sd.raw.len();
                out.push(sd);
                break;
            }
        }
    }
    out
}
