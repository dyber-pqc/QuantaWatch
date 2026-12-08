//! Verification collateral from Intel PCS and AMD KDS: TCB Info and QE
//! Identity documents, the certificates that sign them, and CRLs.
//!
//! Every item is self-authenticating (signed by a key that chains to a pinned
//! vendor root), so it does not matter where it came from: a directory the
//! operator filled, files passed on the command line, the gateway's
//! evidence, or a fetch from the vendor. The verifiers pick what they need
//! (the TCB Info for the platform's FMSPC, the CRL issued by the platform's
//! CA) and check signatures and freshness themselves.
//!
//! [`Collateral::add`] classifies one document by its content, so file names
//! do not matter:
//!
//! * JSON with a top-level `tcbInfo` member: an Intel TCB Info;
//! * JSON with a top-level `enclaveIdentity` member: an Intel QE Identity;
//! * PEM or DER certificates (an issuer-chain header, URL-encoded or not);
//! * PEM (`X509 CRL`) or DER CRLs.

use std::path::Path;

/// Collateral documents, kept as raw bytes (JSON as served, DER for
/// certificates and CRLs).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Collateral {
    /// Intel TCB Info documents (`{"tcbInfo":...,"signature":...}`).
    pub tcb_infos: Vec<Vec<u8>>,
    /// Intel QE Identity documents (`{"enclaveIdentity":...,"signature":...}`).
    pub qe_identities: Vec<Vec<u8>>,
    /// DER certificates, e.g. the Intel SGX TCB Signing certificate.
    pub certs: Vec<Vec<u8>>,
    /// DER CRLs.
    pub crls: Vec<Vec<u8>>,
}

fn push_unique(v: &mut Vec<Vec<u8>>, item: Vec<u8>) -> usize {
    if v.contains(&item) {
        0
    } else {
        v.push(item);
        1
    }
}

/// Decode `%XX` escapes (the PCS issuer-chain headers are URL-encoded PEM).
pub(crate) fn percent_decode(s: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' && i + 2 < s.len() {
            if let (Some(h), Some(l)) = (hex(s[i + 1]), hex(s[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

impl Collateral {
    pub fn is_empty(&self) -> bool {
        self.tcb_infos.is_empty()
            && self.qe_identities.is_empty()
            && self.certs.is_empty()
            && self.crls.is_empty()
    }

    /// Add every item from another set.
    pub fn merge(&mut self, other: Collateral) {
        for x in other.tcb_infos {
            push_unique(&mut self.tcb_infos, x);
        }
        for x in other.qe_identities {
            push_unique(&mut self.qe_identities, x);
        }
        for x in other.certs {
            push_unique(&mut self.certs, x);
        }
        for x in other.crls {
            push_unique(&mut self.crls, x);
        }
    }

    /// Classify and add one document; returns how many items it held.
    pub fn add(&mut self, bytes: &[u8]) -> Result<usize, String> {
        let t = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
        let start = t
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(t.len());
        let t = &t[start..];
        if t.first() == Some(&b'{') {
            let v: serde_json::Value = serde_json::from_slice(t)
                .map_err(|e| format!("collateral JSON does not parse: {e}"))?;
            return if v.get("tcbInfo").is_some() {
                Ok(push_unique(&mut self.tcb_infos, t.to_vec()))
            } else if v.get("enclaveIdentity").is_some() {
                Ok(push_unique(&mut self.qe_identities, t.to_vec()))
            } else {
                Err("JSON collateral is neither a TCB Info nor a QE Identity".into())
            };
        }
        if t.first() == Some(&0x30) {
            if crate::x509::parse(t).is_ok() {
                return Ok(push_unique(&mut self.certs, t.to_vec()));
            }
            if crate::crl::issuer_raw(t).is_some() {
                return Ok(push_unique(&mut self.crls, t.to_vec()));
            }
            return Err("DER collateral is neither a certificate nor a CRL".into());
        }
        let decoded;
        let pem = if t.windows(13).any(|w| w == b"-----BEGIN%20") {
            decoded = percent_decode(t);
            &decoded[..]
        } else {
            t
        };
        let mut n = 0;
        let mut found = false;
        for p in x509_parser::pem::Pem::iter_from_buffer(pem) {
            let p = p.map_err(|e| format!("bad PEM collateral: {e}"))?;
            match p.label.as_str() {
                "CERTIFICATE" => {
                    crate::x509::parse(&p.contents)?;
                    found = true;
                    n += push_unique(&mut self.certs, p.contents);
                }
                "X509 CRL" => {
                    if crate::crl::issuer_raw(&p.contents).is_none() {
                        return Err("malformed X.509 CRL in PEM collateral".into());
                    }
                    found = true;
                    n += push_unique(&mut self.crls, p.contents);
                }
                _ => {}
            }
        }
        if !found {
            return Err(
                "not recognised as collateral (expected TCB Info / QE Identity JSON, or \
                 certificates / CRLs in PEM or DER)"
                    .into(),
            );
        }
        Ok(n)
    }

    /// Load a collateral file, or every file in a directory (not recursive;
    /// `*.md` / `*.txt` notes and dot-files are skipped).
    pub fn load(path: &Path) -> Result<Self, String> {
        let mut c = Collateral::default();
        c.load_into(path)?;
        Ok(c)
    }

    /// [`Collateral::load`] into an existing set.
    pub fn load_into(&mut self, path: &Path) -> Result<(), String> {
        let meta =
            std::fs::metadata(path).map_err(|e| format!("collateral {}: {e}", path.display()))?;
        if meta.is_dir() {
            let mut entries: Vec<_> = std::fs::read_dir(path)
                .map_err(|e| format!("collateral {}: {e}", path.display()))?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();
            entries.sort();
            for p in entries {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or_default();
                if name.starts_with('.')
                    || ext.eq_ignore_ascii_case("md")
                    || ext.eq_ignore_ascii_case("txt")
                {
                    continue;
                }
                self.load_file(&p)?;
            }
            Ok(())
        } else {
            self.load_file(path)
        }
    }

    fn load_file(&mut self, p: &Path) -> Result<(), String> {
        let b = std::fs::read(p).map_err(|e| format!("collateral {}: {e}", p.display()))?;
        self.add(&b)
            .map(|_| ())
            .map_err(|e| format!("collateral {}: {e}", p.display()))
    }

    /// Every item as a separate document, the way [`crate::TeeEvidence`]
    /// carries collateral.
    pub fn to_blobs(&self) -> Vec<Vec<u8>> {
        self.tcb_infos
            .iter()
            .chain(&self.qe_identities)
            .chain(&self.certs)
            .chain(&self.crls)
            .cloned()
            .collect()
    }

    /// The inverse of [`Collateral::to_blobs`].
    pub fn from_blobs<B: AsRef<[u8]>>(blobs: impl IntoIterator<Item = B>) -> Result<Self, String> {
        let mut c = Collateral::default();
        for b in blobs {
            c.add(b.as_ref())?;
        }
        Ok(c)
    }
}
