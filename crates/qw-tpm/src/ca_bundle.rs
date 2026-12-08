//! Build an EK CA bundle directory for [`crate::EkTrustStore::load`] (and so
//! `qw tpm-enroll --ek-roots`) from TPM vendor CA certificates: Microsoft's
//! `TrustedTpm.cab`, a directory (e.g. that cabinet already extracted, or a
//! vendor's download), or a single `.crt` / `.cer` / `.der` / `.pem` /
//! `.p7b` file.
//!
//! QuantaWatch does not ship any vendor CA: the operator downloads the bundle
//! they decide to trust and imports it. Microsoft publishes `TrustedTpm.cab`
//! at <https://go.microsoft.com/fwlink/?linkid=2097925> ("Install trusted TPM
//! root certificates", Windows Server guarded fabric documentation).
//!
//! `TrustedTpm.cab` holds one folder per TPM vendor, each with `RootCA` and
//! `IntermediateCA` subfolders of DER certificates (plus the `setup.cmd` /
//! `setup.ps1` that load them into the Windows TrustedTpm stores). Every
//! certificate is parsed and classified by what it is, not only by where it
//! was found: self-signed certificates are trust anchors, everything else is
//! an intermediate, and mismatches with the folder are reported.
//!
//! Output layout: `<out>/<vendor>/RootCA/<name>_<sha256[..8]>.der` and
//! `<out>/<vendor>/IntermediateCA/...`. Names carry the certificate hash, so
//! importing again (or a newer cabinet) into the same directory adds new
//! certificates and leaves identical ones alone; nothing is deleted.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Serialize;
use x509_parser::prelude::*;

use crate::cab;

/// Where certificates were read from.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SourceKind {
    Cabinet,
    Directory,
    File,
}

/// Certificate counts for one vendor folder.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VendorCounts {
    pub vendor: String,
    pub roots: usize,
    pub intermediates: usize,
    /// Of the above, how many are outside their validity period now.
    pub expired: usize,
    /// Certificate-like files that did not parse.
    pub skipped: usize,
}

/// One imported certificate.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImportedCert {
    pub vendor: String,
    /// "root" or "intermediate".
    pub role: &'static str,
    pub subject: String,
    pub issuer: String,
    pub not_after: String,
    pub expired: bool,
    pub sha256: String,
    /// Path inside the source.
    pub source: String,
    /// File written (relative to the output directory).
    pub file: String,
    /// False if an identical file was already in the output directory.
    pub written: bool,
}

/// What an import did.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub source: String,
    pub source_kind: SourceKind,
    /// SHA-256 of the cabinet or file imported (not set for a directory).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    /// Cabinet folder compression ("MSZIP", "none").
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub compression: Vec<&'static str>,
    pub files_seen: usize,
    pub output: String,
    pub vendors: Vec<VendorCounts>,
    pub certificates: Vec<ImportedCert>,
    /// The same certificate found again (same SHA-256), not counted twice.
    pub duplicates: usize,
    /// Things an operator should look at (misfiled, unusable, unparseable).
    pub notes: Vec<String>,
}

impl ImportReport {
    pub fn roots(&self) -> usize {
        self.vendors.iter().map(|v| v.roots).sum()
    }
    pub fn intermediates(&self) -> usize {
        self.vendors.iter().map(|v| v.intermediates).sum()
    }
    pub fn expired(&self) -> usize {
        self.vendors.iter().map(|v| v.expired).sum()
    }
    pub fn skipped(&self) -> usize {
        self.vendors.iter().map(|v| v.skipped).sum()
    }
}

/// Extensions treated as "should be a certificate": if one of these does not
/// parse it is reported, other files (scripts, readmes) are ignored.
const CERT_EXTENSIONS: [&str; 8] = ["cer", "crt", "der", "pem", "p7b", "p7c", "cert", "spc"];

fn has_cert_extension(name: &str) -> bool {
    name.rsplit_once('.')
        .map(|(_, e)| CERT_EXTENSIONS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

/// What a source holds: its kind, `(path inside the source, bytes)` pairs,
/// the SHA-256 of a file source, and a cabinet's compression methods.
type SourceContents = (
    SourceKind,
    Vec<(String, Vec<u8>)>,
    Option<String>,
    Vec<&'static str>,
);

/// Read `(path inside the source, bytes)` pairs.
fn read_source(source: &Path) -> Result<SourceContents, String> {
    let meta = std::fs::metadata(source).map_err(|e| format!("{}: {e}", source.display()))?;
    if meta.is_dir() {
        let mut out = Vec::new();
        walk(source, source, &mut out, 0)?;
        return Ok((SourceKind::Directory, out, None, Vec::new()));
    }
    if meta.len() > 256 << 20 {
        return Err(format!("{} is larger than 256 MiB", source.display()));
    }
    let bytes = std::fs::read(source).map_err(|e| format!("{}: {e}", source.display()))?;
    let hash = Some(hex::encode(crate::sha256(&bytes)));
    if cab::is_cab(&bytes) {
        let info = cab::read_cab(&bytes).map_err(|e| format!("{}: {e}", source.display()))?;
        let files = info
            .files
            .into_iter()
            .map(|f| (f.name.replace('\\', "/"), f.data))
            .collect();
        return Ok((SourceKind::Cabinet, files, hash, info.compression));
    }
    let name = source
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "certificate".into());
    Ok((SourceKind::File, vec![(name, bytes)], hash, Vec::new()))
}

fn walk(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
    depth: usize,
) -> Result<(), String> {
    if depth > 8 {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for p in entries {
        let meta = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        if meta.is_dir() {
            walk(root, &p, out, depth + 1)?;
        } else if meta.is_file() && meta.len() <= 1 << 20 {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            let bytes = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            out.push((rel, bytes));
        }
    }
    Ok(())
}

/// Every X.509 certificate (DER) in a buffer: a DER certificate, PEM
/// (CERTIFICATE and PKCS7 blocks), or a DER PKCS #7 / CMS SignedData
/// certificate bag (`.p7b`).
pub fn certificates_in(bytes: &[u8]) -> Vec<Vec<u8>> {
    if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
        let mut out = Vec::new();
        for pem in x509_parser::pem::Pem::iter_from_buffer(bytes).flatten() {
            match pem.label.as_str() {
                "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
                    if X509Certificate::from_der(&pem.contents).is_ok() {
                        out.push(pem.contents)
                    }
                }
                "PKCS7" | "CMS" => out.extend(pkcs7_certificates(&pem.contents)),
                _ => {}
            }
        }
        return out;
    }
    let trimmed = crate::ek::der_prefix(bytes);
    if X509Certificate::from_der(trimmed).is_ok() {
        return vec![trimmed.to_vec()];
    }
    pkcs7_certificates(bytes)
}

/// DER TLV: (tag, header length, content length).
fn tlv(b: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *b.first()?;
    if tag & 0x1F == 0x1F {
        return None; // multi-byte tags do not occur here
    }
    let first = *b.get(1)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7F;
        if n == 0 || n > 4 || b.len() < 2 + n {
            return None; // indefinite (BER) or absurd lengths
        }
        let len = b[2..2 + n]
            .iter()
            .fold(0usize, |a, &x| (a << 8) | x as usize);
        (len, 2 + n)
    };
    (hdr.checked_add(len)? <= b.len()).then_some((tag, hdr, len))
}

/// Split the content of a constructed DER value into its child TLVs.
fn children(mut b: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (tag, hdr, len) = tlv(b)?;
        out.push((tag, &b[..hdr + len]));
        b = &b[hdr + len..];
    }
    Some(out)
}

fn content(b: &[u8]) -> Option<&[u8]> {
    let (_, hdr, len) = tlv(b)?;
    Some(&b[hdr..hdr + len])
}

/// id-signedData, 1.2.840.113549.1.7.2.
const OID_SIGNED_DATA: [u8; 11] = [
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02,
];

/// The `certificates` of a PKCS #7 / CMS SignedData (RFC 5652 5.1):
/// ContentInfo { contentType id-signedData, content [0] EXPLICIT SignedData {
/// version, digestAlgorithms, encapContentInfo, certificates [0] IMPLICIT
/// SET OF Certificate, ... } }.
pub fn pkcs7_certificates(der: &[u8]) -> Vec<Vec<u8>> {
    fn inner(der: &[u8]) -> Option<Vec<Vec<u8>>> {
        let (tag, hdr, len) = tlv(der)?;
        if tag != 0x30 {
            return None;
        }
        let ci = children(&der[hdr..hdr + len])?;
        if ci.len() < 2 || ci[0].1 != OID_SIGNED_DATA || ci[1].0 != 0xA0 {
            return None;
        }
        let signed_data = content(ci[1].1)?;
        let sd = children(content(signed_data)?)?;
        let certs = sd.iter().find(|(t, _)| *t == 0xA0)?;
        Some(
            children(content(certs.1)?)?
                .into_iter()
                .filter(|(t, c)| *t == 0x30 && X509Certificate::from_der(c).is_ok())
                .map(|(_, c)| c.to_vec())
                .collect(),
        )
    }
    inner(der).unwrap_or_default()
}

/// Keep a path component to a safe file-name subset.
fn safe_component(s: &str, max: usize) -> String {
    let mut out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches(|c: char| c == '.' || c == ' ')
        .to_string();
    out.truncate(max);
    if out.is_empty() {
        out.push('_');
    }
    out
}

/// What role the source folder suggests ("RootCA" / "IntermediateCA").
fn folder_hint(path: &str) -> Option<bool> {
    let dirs: Vec<String> = path
        .split('/')
        .rev()
        .skip(1)
        .map(|s| s.to_ascii_lowercase())
        .collect();
    for d in dirs {
        if d == "rootca" || d == "root" || d == "roots" {
            return Some(true);
        }
        if d == "intermediateca" || d == "intermediate" || d == "intermediates" {
            return Some(false);
        }
    }
    None
}

/// Import TPM vendor CA certificates from `source` (cabinet, directory or
/// file) into the bundle directory `out` (created if needed). `vendor`
/// names the vendor folder for a single file, or for files at the top of
/// a directory / cabinet; in a cabinet or directory the first path
/// component is the vendor otherwise.
pub fn import(source: &Path, out: &Path, vendor: Option<&str>) -> Result<ImportReport, String> {
    let (kind, files, source_sha256, compression) = read_source(source)?;
    let default_vendor = vendor
        .map(|v| safe_component(v, 64))
        .unwrap_or_else(|| match kind {
            SourceKind::File => "imported".into(),
            _ => "_toplevel".into(),
        });

    let mut vendors: BTreeMap<String, VendorCounts> = BTreeMap::new();
    let mut certs = Vec::new();
    let mut notes = Vec::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut duplicates = 0usize;
    let mut planned: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let files_seen = files.len();

    for (path, bytes) in &files {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        let vendor_name = match (&kind, parts.len()) {
            (SourceKind::File, _) | (_, 0 | 1) => default_vendor.clone(),
            _ => safe_component(parts[0], 64),
        };
        let found = certificates_in(bytes);
        if found.is_empty() {
            if has_cert_extension(path) {
                vendors
                    .entry(vendor_name.clone())
                    .or_insert_with(|| VendorCounts {
                        vendor: vendor_name.clone(),
                        ..Default::default()
                    })
                    .skipped += 1;
                notes.push(format!("{path}: not a certificate (skipped)"));
            }
            continue;
        }
        let stem = parts
            .last()
            .map(|n| n.rsplit_once('.').map_or(*n, |(s, _)| s))
            .unwrap_or("certificate");
        for der in found {
            let hash = crate::sha256(&der);
            if !seen.insert(hash) {
                duplicates += 1;
                continue;
            }
            let (_, cert) = X509Certificate::from_der(&der).map_err(|e| format!("{path}: {e}"))?;
            let self_issued = cert.subject().as_raw() == cert.issuer().as_raw();
            let self_signed = self_issued && crate::x509sig::verify_cert_signature(&cert, None);
            let subject = cert.subject().to_string();
            if self_issued && !self_signed {
                notes.push(format!(
                    "{path}: '{subject}' is self-issued but its signature does not verify with \
                     a supported algorithm (RSA, ECDSA P-256/P-384/P-521, Ed25519); it cannot act as a \
                     trust anchor (stored as an intermediate)"
                ));
            }
            match (folder_hint(path), self_signed) {
                (Some(true), false) if !self_issued => notes.push(format!(
                    "{path}: '{subject}' is in a root folder but is not self-signed (stored as \
                     an intermediate)"
                )),
                (Some(false), true) => notes.push(format!(
                    "{path}: '{subject}' is in an intermediate folder but is self-signed, so it \
                     is a trust anchor (stored as a root)"
                )),
                _ => {}
            }
            let is_ca = matches!(cert.basic_constraints(), Ok(Some(bc)) if bc.value.ca);
            if !is_ca {
                notes.push(format!(
                    "{path}: '{subject}' is not a CA certificate (basicConstraints cA not set); \
                     EK verification will not accept it as an issuer"
                ));
            }
            let expired = !cert.validity().is_valid();
            let role = if self_signed { "root" } else { "intermediate" };
            let sub = if self_signed {
                "RootCA"
            } else {
                "IntermediateCA"
            };
            let file_name = format!(
                "{}_{}.der",
                safe_component(stem, 96),
                &hex::encode(hash)[..8]
            );
            let rel = format!("{vendor_name}/{sub}/{file_name}");
            let dest = out.join(&vendor_name).join(sub).join(&file_name);
            let written = match std::fs::read(&dest) {
                Ok(existing) => existing != der,
                Err(_) => true,
            };
            let counts = vendors
                .entry(vendor_name.clone())
                .or_insert_with(|| VendorCounts {
                    vendor: vendor_name.clone(),
                    ..Default::default()
                });
            if self_signed {
                counts.roots += 1;
            } else {
                counts.intermediates += 1;
            }
            if expired {
                counts.expired += 1;
            }
            certs.push(ImportedCert {
                vendor: vendor_name.clone(),
                role,
                subject,
                issuer: cert.issuer().to_string(),
                not_after: cert.validity().not_after.to_string(),
                expired,
                sha256: hex::encode(hash),
                source: path.clone(),
                file: rel,
                written,
            });
            if written {
                planned.push((dest, der));
            }
        }
    }

    if certs.is_empty() {
        return Err(format!(
            "no certificates found in {} ({files_seen} file(s) read)",
            source.display()
        ));
    }
    for (dest, der) in &planned {
        if let Some(dir) = dest.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        std::fs::write(dest, der).map_err(|e| format!("{}: {e}", dest.display()))?;
    }
    if !certs.iter().any(|c| c.role == "root") {
        notes.push(
            "no self-signed root was imported: EK chains only verify up to a root, so add the \
             vendor's root CA as well"
                .into(),
        );
    }
    Ok(ImportReport {
        source: source.display().to_string(),
        source_kind: kind,
        source_sha256,
        compression,
        files_seen,
        output: out.display().to_string(),
        vendors: vendors.into_values().collect(),
        certificates: certs,
        duplicates,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cab::tests::build_cab;

    fn testdata(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join("tpm-ca")
            .join(name)
    }

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "qw-tpm-ca-{tag}-{}-{}",
            std::process::id(),
            hex::encode(
                &crate::sha256(format!("{:?}", std::time::SystemTime::now()).as_bytes())[..4]
            )
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn rcgen_ca(
        cn: &str,
        issuer: Option<(&rcgen::Certificate, &rcgen::KeyPair)>,
    ) -> (rcgen::Certificate, rcgen::KeyPair) {
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name = rcgen::DistinguishedName::new();
        p.distinguished_name.push(rcgen::DnType::CommonName, cn);
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = match issuer {
            Some((ic, ik)) => p.signed_by(&key, ic, ik).unwrap(),
            None => p.self_signed(&key).unwrap(),
        };
        (cert, key)
    }

    /// The synthetic cabinet built with Windows `makecab` (MSZIP, header
    /// reserve like a signed cabinet, several CFDATA blocks): see
    /// testdata/tpm-ca/README.md. Two vendors, roots and intermediates in DER,
    /// PEM and PKCS #7, plus a non-certificate file in a RootCA folder.
    #[test]
    fn imports_the_synthetic_makecab_cabinet() {
        let out = tempdir("cab");
        let r = import(&testdata("synthetic-TrustedTpm.cab"), &out, None).unwrap();
        assert_eq!(r.source_kind, SourceKind::Cabinet);
        assert_eq!(r.compression, vec!["MSZIP"]);
        let by: BTreeMap<_, _> = r.vendors.iter().map(|v| (v.vendor.as_str(), v)).collect();
        let a = by["QWTestVendorA"];
        assert_eq!((a.roots, a.intermediates, a.skipped), (1, 1, 0));
        let b = by["QWTestVendorB"];
        assert_eq!((b.roots, b.intermediates, b.skipped), (1, 1, 1));
        assert_eq!(r.roots(), 2);
        assert_eq!(r.intermediates(), 2);
        assert_eq!(r.expired(), 0);
        assert!(r.notes.iter().any(|n| n.contains("not-a-cert")));
        // The written bundle loads as an EK trust store...
        let store = crate::EkTrustStore::load(&out).unwrap();
        assert_eq!((store.roots.len(), store.intermediates.len()), (2, 2));
        // ...that verifies a synthetic EK certificate issued by vendor A's
        // intermediate for the P-256 EK with secret scalar 0x09..09.
        let ek_sk = p256::SecretKey::from_slice(&[9u8; 32]).unwrap();
        let ek = crate::ek::EkPublic::parse(&crate::ek::tests::ecc_ek_public(&ek_sk)).unwrap();
        let ek_cert = std::fs::read(testdata("synthetic-ek-p256.der")).unwrap();
        let v = crate::verify_ek_certificate(&ek_cert, &ek, &store).unwrap();
        assert_eq!(
            v.chain,
            vec![
                "CN=QW Test Vendor A EK Intermediate CA (synthetic)".to_string(),
                "CN=QW Test Vendor A EK Root CA (synthetic)".to_string()
            ]
        );
        // Importing again writes nothing new and deletes nothing.
        let again = import(&testdata("synthetic-TrustedTpm.cab"), &out, None).unwrap();
        assert!(again.certificates.iter().all(|c| !c.written));
        assert_eq!(again.roots(), 2);
        let _ = std::fs::remove_dir_all(&out);
    }

    /// The same contents through makecab with no compression.
    #[test]
    fn imports_the_uncompressed_makecab_cabinet() {
        let out = tempdir("cabnone");
        let r = import(&testdata("synthetic-TrustedTpm-none.cab"), &out, None).unwrap();
        assert_eq!(r.compression, vec!["none"]);
        assert_eq!((r.roots(), r.intermediates(), r.skipped()), (2, 2, 1));
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn imports_directories_single_files_and_pkcs7() {
        let (root, root_key) = rcgen_ca("QW Unit Root", None);
        let (inter, _) = rcgen_ca("QW Unit Intermediate", Some((&root, &root_key)));
        let (inter2, _) = rcgen_ca("QW Unit Intermediate 2", Some((&root, &root_key)));
        let (other_root, _) = rcgen_ca("QW Unit Other Root", None);

        // A directory laid out like the extracted cabinet; the intermediate
        // misfiled under RootCA, and a duplicate.
        let src = tempdir("srcdir");
        std::fs::create_dir_all(src.join("VendX/RootCA")).unwrap();
        std::fs::create_dir_all(src.join("VendX/IntermediateCA")).unwrap();
        std::fs::write(src.join("VendX/RootCA/root.cer"), root.der()).unwrap();
        std::fs::write(src.join("VendX/RootCA/oops.crt"), inter2.der()).unwrap();
        std::fs::write(src.join("VendX/IntermediateCA/i.der"), inter.der()).unwrap();
        std::fs::write(src.join("VendX/IntermediateCA/dup.pem"), inter.pem()).unwrap();
        std::fs::write(src.join("setup.cmd"), b"@echo off").unwrap();
        let out = tempdir("outdir");
        let r = import(&src, &out, None).unwrap();
        assert_eq!(r.source_kind, SourceKind::Directory);
        assert_eq!((r.roots(), r.intermediates()), (1, 2));
        assert_eq!(r.duplicates, 1);
        assert!(
            r.notes
                .iter()
                .any(|n| n.contains("oops.crt") && n.contains("not self-signed")),
            "{:?}",
            r.notes
        );
        assert!(out.join("VendX/IntermediateCA").is_dir());

        // A DER PKCS #7 certificate bag, as a single file with --vendor.
        let p7 = pkcs7_bag(&[root.der().as_ref(), other_root.der().as_ref()]);
        assert_eq!(pkcs7_certificates(&p7).len(), 2);
        let f = src.join("bundle.p7b");
        std::fs::write(&f, &p7).unwrap();
        let out2 = tempdir("outp7");
        let r = import(&f, &out2, Some("Vend/../Y")).unwrap();
        assert_eq!(r.source_kind, SourceKind::File);
        assert_eq!(r.vendors.len(), 1);
        assert_eq!(r.vendors[0].vendor, "Vend_.._Y");
        assert_eq!(r.roots(), 2);
        assert!(r.source_sha256.is_some());
        // PEM-armoured PKCS #7 too.
        let pem = format!(
            "-----BEGIN PKCS7-----\n{}\n-----END PKCS7-----\n",
            crate::ek::tests::base64_encode(&p7)
        );
        assert_eq!(certificates_in(pem.as_bytes()).len(), 2);
        // Nothing usable: an error, and nothing written.
        std::fs::write(src.join("junk.crt"), b"not a cert").unwrap();
        let out3 = tempdir("outjunk");
        assert!(import(&src.join("junk.crt"), &out3, None).is_err());
        assert!(!out3.exists());
        for d in [src, out, out2] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    #[test]
    fn imports_an_in_memory_cabinet() {
        let (root, _) = rcgen_ca("QW Cab Root", None);
        let pem = root.pem();
        let files: [(&str, &[u8]); 2] = [
            ("setup.ps1", b"# synthetic"),
            ("VendC\\RootCA\\c.pem", pem.as_bytes()),
        ];
        let src = tempdir("memcab");
        std::fs::create_dir_all(&src).unwrap();
        let cab = src.join("t.cab");
        std::fs::write(&cab, build_cab(&files, Some((20, 0, 0)), 64)).unwrap();
        let out = src.join("out");
        let r = import(&cab, &out, None).unwrap();
        assert_eq!(r.vendors[0].vendor, "VendC");
        assert_eq!(r.roots(), 1);
        assert_eq!(r.files_seen, 2);
        let _ = std::fs::remove_dir_all(src);
    }

    /// Minimal DER SignedData certificate bag (what `openssl crl2pkcs7
    /// -nocrl` and Windows certificate export write).
    fn pkcs7_bag(certs: &[&[u8]]) -> Vec<u8> {
        fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut v = vec![tag];
            let n = body.len();
            if n < 0x80 {
                v.push(n as u8);
            } else if n < 0x100 {
                v.extend_from_slice(&[0x81, n as u8]);
            } else {
                v.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
            }
            v.extend_from_slice(body);
            v
        }
        let certs: Vec<u8> = certs.concat();
        let mut sd = Vec::new();
        sd.extend_from_slice(&[0x02, 0x01, 0x01]); // version 1
        sd.extend_from_slice(&[0x31, 0x00]); // digestAlgorithms
        sd.extend(wrap(
            0x30,
            &[
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01,
            ],
        )); // encapContentInfo: id-data
        sd.extend(wrap(0xA0, &certs));
        sd.extend_from_slice(&[0x31, 0x00]); // signerInfos
        let mut ci = OID_SIGNED_DATA.to_vec();
        ci.extend(wrap(0xA0, &wrap(0x30, &sd)));
        wrap(0x30, &ci)
    }
}
