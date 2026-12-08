//! Keystore scanner tests. Every key below is a throwaway generated for these
//! tests (openssl 3.5 / ssh-keygen) and protects nothing.

use super::*;
use base64::Engine;

const RSA1024_PKCS8: &str = r"-----BEGIN PRIVATE KEY-----
MIICdQIBADANBgkqhkiG9w0BAQEFAASCAl8wggJbAgEAAoGBALZO98s67x9FuEwB
cE/hRx9TxhXM46pf5g9SvdBzQfaMD55fmjiwtQbx7cGbNMnPLenR6USFCf7wMMkN
ZYoigPQOFKVUbI8JUE7BgaNKcBYzQ+HzFZ3pDUZ3lWDjlVlfR7+J4EuJ2UvWTmjJ
8TnkOHvW752oieISMqvX4ZIdv92PAgMBAAECgYAVGvE+2tTB9w1N50C8TqUwMD+X
WH/mwnFcxsRotF8njrFkMUcmVvauFiXjKveigVScZAuwPgKZO+85504g/ruU0yX9
iQLCGc4JpRxDhQnXOxe4gcYmmcWtywaLZ/tvOwp11NjrVxm+Wjecgestg2lIGHL/
Hd6u3OIvam+TC6gzGQJBAO4/IacZAw/180LnJa4cLQGTlurg2FZ1NUteIl63rRhX
+l4L5Zm/honkN27MH8e4dlv0xnr97rLte7F/SrAKtgUCQQDD5L4eN4mGjumCYrpN
XAicLgduJuzIibUrH+n6Sw6eZ/aXvql9ElUKWW6uVFN8iVnPgBF9DKbCRHgrAcLH
/iWDAkBL8P+vHb/mJIXH+5n9J6oI6Jygfc83r+CvB3B5NJ8ONWzu8WfcXDpsVbx9
qr8ukFPZ9+oUZkDh8+ULrQGHn8JpAkAlVIzqYzkA/HEBWOEZ5uT5JkhiNGbBHIT6
z90dxnnls/gpGLthy0GLdFmEPSufuujzgvtSMjwBH10rDO3agNMTAkB6pEvBisDH
5CW1hZibsc3XiMCVakgd4UfOmFUY3mZ25UkZazFVUCvi6a9fRwTTt3IatpjFk441
+FKDD2kHzd3S
-----END PRIVATE KEY-----
";

const RSA1024_PKCS1: &str = r"-----BEGIN RSA PRIVATE KEY-----
MIICWwIBAAKBgQC2TvfLOu8fRbhMAXBP4UcfU8YVzOOqX+YPUr3Qc0H2jA+eX5o4
sLUG8e3BmzTJzy3p0elEhQn+8DDJDWWKIoD0DhSlVGyPCVBOwYGjSnAWM0Ph8xWd
6Q1Gd5Vg45VZX0e/ieBLidlL1k5oyfE55Dh71u+dqIniEjKr1+GSHb/djwIDAQAB
AoGAFRrxPtrUwfcNTedAvE6lMDA/l1h/5sJxXMbEaLRfJ46xZDFHJlb2rhYl4yr3
ooFUnGQLsD4CmTvvOedOIP67lNMl/YkCwhnOCaUcQ4UJ1zsXuIHGJpnFrcsGi2f7
bzsKddTY61cZvlo3nIHrLYNpSBhy/x3ertziL2pvkwuoMxkCQQDuPyGnGQMP9fNC
5yWuHC0Bk5bq4NhWdTVLXiJet60YV/peC+WZv4aJ5DduzB/HuHZb9MZ6/e6y7Xux
f0qwCrYFAkEAw+S+HjeJho7pgmK6TVwInC4HbibsyIm1Kx/p+ksOnmf2l76pfRJV
CllurlRTfIlZz4ARfQymwkR4KwHCx/4lgwJAS/D/rx2/5iSFx/uZ/SeqCOicoH3P
N6/grwdweTSfDjVs7vFn3Fw6bFW8faq/LpBT2ffqFGZA4fPlC60Bh5/CaQJAJVSM
6mM5APxxAVjhGebk+SZIYjRmwRyE+s/dHcZ55bP4KRi7YctBi3RZhD0rn7ro84L7
UjI8AR9dKwzt2oDTEwJAeqRLwYrAx+QltYWYm7HN14jAlWpIHeFHzphVGN5mduVJ
GWsxVVAr4umvX0cE07dyGraYxZOONfhSgw9pB83d0g==
-----END RSA PRIVATE KEY-----
";

const RSA1024_SPKI: &str = r"-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC2TvfLOu8fRbhMAXBP4UcfU8YV
zOOqX+YPUr3Qc0H2jA+eX5o4sLUG8e3BmzTJzy3p0elEhQn+8DDJDWWKIoD0DhSl
VGyPCVBOwYGjSnAWM0Ph8xWd6Q1Gd5Vg45VZX0e/ieBLidlL1k5oyfE55Dh71u+d
qIniEjKr1+GSHb/djwIDAQAB
-----END PUBLIC KEY-----
";
/// `openssl pkey -pubout -outform DER | sha256sum` of the RSA key above.
const RSA1024_FP: &str = "0286c630eae8cad1d0b3b7cc6eac3d63762bf310d3eda92ec67adfd3448c58c2";

const EC_PKCS8: &str = r"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgWYkSQt3dlTfb13vJ
fEnLupvjV7ogUPM1PXPrtvZPuFKhRANCAAS7zVokUmHCRBmpLbDOCRuQJ69DCE5L
yKbfVsYiB0+Rc1ibU4J3YqmH+XD+T9dg00C4xsjOvoQB1rWRxAfDG6jk
-----END PRIVATE KEY-----
";

const EC_SEC1: &str = r"-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIFmJEkLd3ZU329d7yXxJy7qb41e6IFDzNT1z67b2T7hSoAoGCCqGSM49
AwEHoUQDQgAEu81aJFJhwkQZqS2wzgkbkCevQwhOS8im31bGIgdPkXNYm1OCd2Kp
h/lw/k/XYNNAuMbIzr6EAda1kcQHwxuo5A==
-----END EC PRIVATE KEY-----
";
/// SPKI SHA-256 of the P-256 key above (and of the certificates below).
const EC_FP: &str = "827f9952417c7192c6822da6bb87f9c6760b22d9000ab41ab40d192b77aa4577";

const ED25519_PKCS8: &str = r"-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIAgHvX0jZDSdcmLrcaxMqrUYeNo47lVS9GY4q+8RZe/x
-----END PRIVATE KEY-----
";

/// The Ed25519 key above, `openssl pkcs8 -topk8 -v2 aes-256-cbc`.
const ED25519_ENCRYPTED: &str = r"-----BEGIN ENCRYPTED PRIVATE KEY-----
MIGjMF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBCIXDG2dmE5VRaYs2OA
1WM9AgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQXUAS1zPndPReSVsQ
oRjNAARAgvtOCwuVXWMw8Vc+liiqS3WzkCcw9J3fD+FE4tcEAvVZTIiBieL9ywB3
OV1n8cbF8adAorm3jvniuXfvHrwwhQ==
-----END ENCRYPTED PRIVATE KEY-----
";

/// Self-signed P-256 certificate (valid 10 years from 2026-12-02).
const EC_CERT: &str = r"-----BEGIN CERTIFICATE-----
MIIBeTCCAR+gAwIBAgIUcmWDBDlj/85+X9c2nLa5yWG9+igwCgYIKoZIzj0EAwIw
EjEQMA4GA1UEAwwHcXctdGVzdDAeFw0yNjEyMDIxMzMxNTdaFw0zNjExMjkxMzMx
NTdaMBIxEDAOBgNVBAMMB3F3LXRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC
AAS7zVokUmHCRBmpLbDOCRuQJ69DCE5LyKbfVsYiB0+Rc1ibU4J3YqmH+XD+T9dg
00C4xsjOvoQB1rWRxAfDG6jko1MwUTAdBgNVHQ4EFgQUDOgq6CrMafIeEMy5yH07
Mx1I0PgwHwYDVR0jBBgwFoAUDOgq6CrMafIeEMy5yH07Mx1I0PgwDwYDVR0TAQH/
BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiEAvgU3Rie7pZ3Ms1fa+fphExbIdmj3
dX62xsG+AXdiqmQCIGSY9gnHXdU0lyRN4JmOtxcZ5Me8kAhMB1/hveejmS63
-----END CERTIFICATE-----
";

/// Same key, validity 2019-01-01 .. 2020-01-01.
const EXPIRED_CERT: &str = r"-----BEGIN CERTIFICATE-----
MIIBfjCCASWgAwIBAgIUQ5OxGy3altX8zXCLHqheuCHkCHQwCgYIKoZIzj0EAwIw
FTETMBEGA1UEAwwKcXctZXhwaXJlZDAeFw0xOTAxMDEwMDAwMDBaFw0yMDAxMDEw
MDAwMDBaMBUxEzARBgNVBAMMCnF3LWV4cGlyZWQwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAS7zVokUmHCRBmpLbDOCRuQJ69DCE5LyKbfVsYiB0+Rc1ibU4J3YqmH
+XD+T9dg00C4xsjOvoQB1rWRxAfDG6jko1MwUTAdBgNVHQ4EFgQUDOgq6CrMafIe
EMy5yH07Mx1I0PgwHwYDVR0jBBgwFoAUDOgq6CrMafIeEMy5yH07Mx1I0PgwDwYD
VR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBEAiB3qjOAiB4L+MLRISYVekTU
czoO5cHxrOVFM4qNRt1fCQIgGrbU050vygnRF0HFuX9MGXNOersZ7ee6hive+/y/
Uuw=
-----END CERTIFICATE-----
";

const SSH_ED25519: &str = r"-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACD+daVVjrbufTZYZjJyjYoFxENupsO+hu1nNnwZiIqYsAAAAIjmyvsE5sr7
BAAAAAtzc2gtZWQyNTUxOQAAACD+daVVjrbufTZYZjJyjYoFxENupsO+hu1nNnwZiIqYsA
AAAEAHpQ6R3wSWxLDHwDN/5vH5vIRcvsI8q+IAcstapwC48f51pVWOtu59NlhmMnKNigXE
Q26mw76G7Wc2fBmIipiwAAAABHRlc3QB
-----END OPENSSH PRIVATE KEY-----
";
/// `ssh-keygen -lf` of the key above.
const SSH_ED25519_FP: &str = "SHA256:lnpIy2trgHEjudQL7H7rBbXQLJFKWMAdRqtPpYSgkKM";

const SSH_ED25519_ENCRYPTED: &str = r"-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABAIGuyQjm
GRDizw+i7xGLMiAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAIAH8OAYjdVrPLOy1
Sfs2AERphIonLlgEJtDDOEw7cGHfAAAAkAI69sMY7KuHFjWZzC7hPh+jmgGscKsUEBMYGv
IOGeXX2+cO0q+/HgOL5v7CXoSL5vlaFTKD7/pwhGKWxKQfFOE5NcoizBod+XWdO20bBKem
timsc/qknO5M0yjUzjGgyA6xI5JEHfyAMqNUbLQdLStOyulzaVHWopnDXrDSjxQs0S3OPf
lJPeCBnzRO7WjatQ==
-----END OPENSSH PRIVATE KEY-----
";

const SSH_RSA_PUB: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCw5ZqqJRJCc/1yqdruMttllf7C4T7yKM6IJqFCJyp2Xd4KPjC3lpAkKP2dra5BERryPrL2rRuNBha3+03QllBYHi5KbksHUn+B2VN1v6brUBCXDulz6wFo8b14qrzgXOQI4IKeY/TTb5Gxg7nLEsU19eoOKqaRXSjboYUCbsfvWQ== r";
const SSH_RSA_FP: &str = "SHA256:W+PwgU22z6L/XbYe24zULTyFGvYAHGtMSHAqqhULPLo";
const SSH_ED_PUB: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP51pVWOtu59NlhmMnKNigXEQ26mw76G7Wc2fBmIipiw test";

fn pem_der(pem: &str) -> Vec<u8> {
    pem::parse_blocks(pem).remove(0).der
}

fn scan_text(name: &str, text: &str) -> Vec<Finding> {
    let mut sink = Sink::default();
    scan_bytes(
        name,
        Path::new(name),
        text.as_bytes(),
        &[],
        &mut sink,
        false,
    );
    sink.findings
}

fn by_cat(f: &[Finding], c: &str) -> Vec<Finding> {
    f.iter()
        .filter(|x| x.category.to_string() == c)
        .cloned()
        .collect()
}

fn meta<'a>(f: &'a Finding, k: &str) -> Option<&'a str> {
    f.metadata.get(k).map(String::as_str)
}

/// Every base64 body line of a PEM, for leak assertions.
fn body_lines(pem: &str) -> Vec<String> {
    pem.lines()
        .filter(|l| !l.starts_with("-----") && l.len() >= 16)
        .map(str::to_string)
        .collect()
}

fn assert_no_leak(findings: &[Finding], secrets: &[String]) {
    let json = serde_json::to_string(findings).unwrap();
    for s in secrets {
        assert!(!json.contains(s.as_str()), "finding output leaks {s:?}");
    }
}

#[test]
fn rsa_pkcs8_short_key_unencrypted_with_public_fingerprint() {
    let f = scan_text("k.pem", RSA1024_PKCS8);
    let inv = by_cat(&f, "short_key_length");
    assert_eq!(inv.len(), 1);
    assert_eq!(inv[0].asset.algorithm.as_deref(), Some("RSA-1024"));
    assert_eq!(inv[0].asset.key_length, Some(1024));
    assert_eq!(meta(&inv[0], "fingerprint_sha256"), Some(RSA1024_FP));
    assert_eq!(meta(&inv[0], "format"), Some("pem-pkcs8"));
    let unenc = by_cat(&f, "hardcoded_key");
    assert_eq!(unenc.len(), 1);
    assert_eq!(unenc[0].title, "Unencrypted private key at rest");
    assert_eq!(meta(&unenc[0], "encrypted"), Some("false"));
}

#[test]
fn pkcs1_and_spki_share_the_pkcs8_fingerprint() {
    let p1 = scan_text("k.pem", RSA1024_PKCS1);
    assert_eq!(meta(&p1[0], "fingerprint_sha256"), Some(RSA1024_FP));
    assert_eq!(meta(&p1[0], "format"), Some("pem-pkcs1"));
    let spki = scan_text("k.pub.pem", RSA1024_SPKI);
    assert_eq!(spki.len(), 1, "public keys get no 'unencrypted' finding");
    assert_eq!(meta(&spki[0], "fingerprint_sha256"), Some(RSA1024_FP));
    assert_eq!(meta(&spki[0], "key_kind"), Some("public"));
}

#[test]
fn ec_pkcs8_and_sec1_resolve_curve_and_fingerprint() {
    for (pem, fmt) in [(EC_PKCS8, "pem-pkcs8"), (EC_SEC1, "pem-sec1")] {
        let f = scan_text("ec.key", pem);
        let inv = by_cat(&f, "missing_pqc");
        assert_eq!(inv.len(), 1, "{fmt}");
        assert_eq!(inv[0].asset.algorithm.as_deref(), Some("ECDSA-P256"));
        assert_eq!(meta(&inv[0], "fingerprint_sha256"), Some(EC_FP), "{fmt}");
        assert_eq!(meta(&inv[0], "format"), Some(fmt));
        assert!(inv[0].remediation.as_deref().unwrap().contains("ML-DSA-65"));
    }
}

#[test]
fn ed25519_is_quantum_vulnerable() {
    let f = scan_text("ed.pem", ED25519_PKCS8);
    let inv = by_cat(&f, "missing_pqc");
    assert_eq!(inv[0].asset.algorithm.as_deref(), Some("Ed25519"));
    assert_eq!(inv[0].pqc_status, PqcStatus::ClassicalSecure);
    // No public key in a v1 PKCS#8 Ed25519 key: no fingerprint rather than a
    // hash of private material.
    assert!(meta(&inv[0], "fingerprint_sha256").is_none());
}

#[test]
fn encrypted_pkcs8_reports_scheme_not_algorithm() {
    let f = scan_text("ed.enc.pem", ED25519_ENCRYPTED);
    assert!(by_cat(&f, "hardcoded_key").is_empty());
    let c = by_cat(&f, "classical_crypto");
    assert_eq!(c.len(), 1);
    assert_eq!(meta(&c[0], "encrypted"), Some("true"));
    assert_eq!(
        meta(&c[0], "protection"),
        Some("PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC)")
    );
    assert_eq!(meta(&c[0], "kdf_iterations"), Some("2048"));
    assert_eq!(c[0].pqc_status, PqcStatus::Unknown);
}

#[test]
fn legacy_pem_encryption_is_weak() {
    let pem = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
               DEK-Info: DES-EDE3-CBC,0011223344556677\n\nAAECAwQFBgcICQ==\n\
               -----END RSA PRIVATE KEY-----\n";
    let f = scan_text("legacy.key", pem);
    assert!(by_cat(&f, "hardcoded_key").is_empty());
    let weak = by_cat(&f, "weak_algorithm");
    assert_eq!(weak.len(), 1);
    assert_eq!(meta(&weak[0], "cipher"), Some("DES-EDE3-CBC"));
    let inv = by_cat(&f, "missing_pqc");
    assert_eq!(inv[0].asset.algorithm.as_deref(), Some("RSA"));
    assert_eq!(meta(&inv[0], "encrypted"), Some("true"));
}

#[test]
fn certificates_pem_der_and_expired() {
    let f = scan_text("c.pem", EC_CERT);
    assert_eq!(f.len(), 1);
    assert!(matches!(
        f[0].asset.asset_type,
        CryptoAssetType::Certificate
    ));
    assert_eq!(f[0].category.to_string(), "missing_pqc");
    assert_eq!(f[0].asset.algorithm.as_deref(), Some("ECDSA-P256"));
    assert_eq!(meta(&f[0], "fingerprint_sha256"), Some(EC_FP));
    assert_eq!(meta(&f[0], "signature_algorithm"), Some("ECDSA-SHA256"));

    let der = pem_der(EC_CERT);
    let mut sink = Sink::default();
    scan_bytes("c.der", Path::new("c.der"), &der, &[], &mut sink, false);
    assert_eq!(sink.findings.len(), 1);
    assert_eq!(meta(&sink.findings[0], "format"), Some("der-x509"));

    let f = scan_text("old.crt", EXPIRED_CERT);
    assert_eq!(f[0].category.to_string(), "expired_certificate");
}

#[test]
fn pqc_pkcs8_keys_are_pqc_ready() {
    // OneAsymmetricKey for ML-DSA-65 with a 32-byte seed (FIPS 204 / RFC 9881 shape).
    let alg = der::der_wrap(
        der::TAG_SEQUENCE,
        &der::der_wrap(
            der::TAG_OID,
            &der::oid_from_dotted("2.16.840.1.101.3.4.3.18").unwrap(),
        ),
    );
    let seed = der::der_wrap(0x80, &[7u8; 32]);
    let key = der::der_wrap(
        der::TAG_SEQUENCE,
        &[
            vec![2, 1, 0],
            alg,
            der::der_wrap(der::TAG_OCTET_STRING, &seed),
        ]
        .concat(),
    );
    let k = der::parse_pkcs8(&key).unwrap();
    assert_eq!(k.algorithm, "ML-DSA-65");
    let mut sink = Sink::default();
    sink.private_key("p.pem", &k, Meta::new("pem-pkcs8"), None, None);
    let ready = by_cat(&sink.findings, "pqc_ready");
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].pqc_status, PqcStatus::PqcReady);
    // Still unencrypted at rest — PQC does not excuse that.
    assert_eq!(by_cat(&sink.findings, "hardcoded_key").len(), 1);
}

#[test]
fn openssh_private_keys() {
    let f = scan_text("id_ed25519", SSH_ED25519);
    let inv = by_cat(&f, "missing_pqc");
    assert_eq!(inv[0].asset.algorithm.as_deref(), Some("Ed25519"));
    assert_eq!(meta(&inv[0], "fingerprint_ssh"), Some(SSH_ED25519_FP));
    assert_eq!(meta(&inv[0], "format"), Some("openssh"));
    assert_eq!(by_cat(&f, "hardcoded_key").len(), 1);

    let f = scan_text("id_enc", SSH_ED25519_ENCRYPTED);
    assert!(by_cat(&f, "hardcoded_key").is_empty());
    let inv = by_cat(&f, "missing_pqc");
    assert_eq!(meta(&inv[0], "encrypted"), Some("true"));
    assert_eq!(meta(&inv[0], "kdf"), Some("bcrypt"));
    assert_eq!(meta(&inv[0], "cipher"), Some("aes256-ctr"));
    assert_eq!(meta(&inv[0], "kdf_iterations"), Some("24"));
}

#[test]
fn openssh_public_key_lines() {
    let f = scan_text("id_rsa.pub", SSH_RSA_PUB);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].asset.algorithm.as_deref(), Some("RSA-1024"));
    assert_eq!(f[0].category.to_string(), "short_key_length");
    assert_eq!(meta(&f[0], "fingerprint_ssh"), Some(SSH_RSA_FP));

    // authorized_keys with options, known_hosts with host patterns, a comment
    // line, garbage, and a duplicate.
    let text = format!(
        "# keys\nfrom=\"10.0.0.0/8\",no-pty {SSH_ED_PUB}\n\
         host.example,10.1.2.3 {SSH_RSA_PUB}\nssh-rsa notbase64!! x\n{SSH_ED_PUB}\n"
    );
    let f = scan_text("authorized_keys", &text);
    assert_eq!(f.len(), 2);
    let ed = f
        .iter()
        .find(|x| x.asset.algorithm.as_deref() == Some("Ed25519"))
        .unwrap();
    assert_eq!(meta(ed, "key_kind"), Some("public"));
    assert_eq!(ed.severity, FindingSeverity::Low);
}

fn sun_protected_key() -> Vec<u8> {
    // EncryptedPrivateKeyInfo with the Sun JKS KeyProtector OID; opaque body.
    let alg = der::der_wrap(
        der::TAG_SEQUENCE,
        &[
            der::der_wrap(
                der::TAG_OID,
                &der::oid_from_dotted("1.3.6.1.4.1.42.2.17.1.1").unwrap(),
            ),
            vec![der::TAG_NULL, 0],
        ]
        .concat(),
    );
    der::der_wrap(
        der::TAG_SEQUENCE,
        &[alg, der::der_wrap(der::TAG_OCTET_STRING, &[0xAB; 48])].concat(),
    )
}

#[test]
fn jks_trusted_and_key_entries() {
    let cert = pem_der(EC_CERT);
    let key = sun_protected_key();
    let bytes = jks::build(
        jks::JKS_MAGIC,
        &[("rootca", &cert)],
        &[("server", &key, &[&cert])],
    );
    let mut sink = Sink::default();
    scan_bytes("s.jks", Path::new("s.jks"), &bytes, &[], &mut sink, false);
    let f = sink.findings;

    let key_inv: Vec<_> = f
        .iter()
        .filter(|x| meta(x, "entry_type") == Some("protected private key entry"))
        .collect();
    assert_eq!(key_inv.len(), 2, "inventory + weak protection");
    assert!(key_inv
        .iter()
        .any(|x| x.asset.algorithm.as_deref() == Some("ECDSA-P256")
            && meta(x, "encrypted") == Some("true")
            && meta(x, "alias") == Some("server")));
    assert!(key_inv
        .iter()
        .any(|x| x.category.to_string() == "weak_algorithm"));
    assert!(by_cat(&f, "hardcoded_key").is_empty());
    assert!(f.iter().any(
        |x| meta(x, "entry_type") == Some("trusted certificate entry")
            && meta(x, "entry") == Some("s.jks#rootca")
    ));
    assert!(f.iter().any(|x| x.title == "Legacy JKS keystore format"));
}

#[test]
fn jceks_and_truncated_keystores() {
    let cert = pem_der(EC_CERT);
    let bytes = jks::build(jks::JCEKS_MAGIC, &[("ca", &cert)], &[]);
    let ks = jks::parse(&bytes).unwrap();
    assert!(ks.jceks);
    assert_eq!(ks.entries.len(), 1);
    // Truncated: parsed entries survive, nothing panics.
    let ks = jks::parse(&bytes[..bytes.len() / 2]).unwrap();
    assert!(ks.incomplete);
    assert!(jks::parse(b"\xfe\xed\xfe\xed").is_none());
}

fn build_p12(password: &str) -> Vec<u8> {
    let key = pem_der(EC_PKCS8);
    let cert = p12_keystore::Certificate::from_der(&pem_der(EC_CERT)).unwrap();
    let mut ks = p12_keystore::KeyStore::new();
    ks.add_entry(
        "tls",
        p12_keystore::KeyStoreEntry::PrivateKeyChain(p12_keystore::PrivateKeyChain::new(
            key,
            [1u8, 2, 3, 4],
            [cert],
        )),
    );
    ks.writer(password).write().unwrap()
}

#[test]
fn pkcs12_empty_password_is_unencrypted() {
    let p12 = build_p12("");
    let mut sink = Sink::default();
    scan_bytes("a.p12", Path::new("a.p12"), &p12, &[], &mut sink, false);
    let f = sink.findings;
    let unenc = by_cat(&f, "hardcoded_key");
    assert_eq!(unenc.len(), 1);
    assert_eq!(meta(&unenc[0], "opened_with"), Some("empty_password"));
    let inv = by_cat(&f, "missing_pqc");
    assert!(inv.iter().any(
        |x| matches!(x.asset.asset_type, CryptoAssetType::SigningKey)
            && x.asset.algorithm.as_deref() == Some("ECDSA-P256")
            && meta(x, "fingerprint_sha256") == Some(EC_FP)
    ));
    assert!(inv
        .iter()
        .any(|x| matches!(x.asset.asset_type, CryptoAssetType::Certificate)));
    assert!(meta(&inv[0], "key_protection")
        .unwrap()
        .starts_with("PBES2"));
}

#[test]
fn pkcs12_configured_password_and_locked_container() {
    let password = "qw-test-p12-Passw0rd";
    let p12 = build_p12(password);

    // Configured password (by env var name) opens it.
    let candidates = vec![("QW_TEST_P12_PW".to_string(), password.to_string())];
    let mut sink = Sink::default();
    scan_bytes(
        "b.pfx",
        Path::new("b.pfx"),
        &p12,
        &candidates,
        &mut sink,
        false,
    );
    let f = sink.findings;
    assert!(by_cat(&f, "hardcoded_key").is_empty());
    let key = f
        .iter()
        .find(|x| matches!(x.asset.asset_type, CryptoAssetType::SigningKey))
        .unwrap();
    assert_eq!(meta(key, "opened_with"), Some("configured_password"));
    assert_eq!(meta(key, "password_env"), Some("QW_TEST_P12_PW"));
    assert_eq!(meta(key, "encrypted"), Some("true"));
    assert_no_leak(&f, &[password.to_string()]);

    // No usable password: an encrypted container, no error, no contents.
    let mut sink = Sink::default();
    scan_bytes("b.pfx", Path::new("b.pfx"), &p12, &[], &mut sink, false);
    let f = sink.findings;
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].category.to_string(), "classical_crypto");
    assert_eq!(f[0].pqc_status, PqcStatus::Unknown);
    assert_eq!(meta(&f[0], "encrypted"), Some("true"));
    assert_eq!(meta(&f[0], "shrouded_keys"), Some("1"));
    assert!(meta(&f[0], "protection").unwrap().contains("AES-256-CBC"));
}

#[tokio::test]
async fn scan_directory_reads_env_passwords_and_never_leaks_material() {
    let dir = tempfile::tempdir().unwrap();
    let w = |name: &str, data: &[u8]| {
        let p = dir.path().join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    };
    w("tls/server.key", RSA1024_PKCS8.as_bytes());
    w("tls/server.crt", EC_CERT.as_bytes());
    w("tls/ec.pem", format!("{EC_SEC1}{EC_CERT}").as_bytes());
    w("home/.ssh/id_ed25519", SSH_ED25519.as_bytes());
    w("home/.ssh/authorized_keys", SSH_ED_PUB.as_bytes());
    // No key-ish extension: found by sniffing the PEM header.
    w(
        "conf/embedded.conf",
        format!("x=1\n{ED25519_PKCS8}").as_bytes(),
    );
    // Skipped: unrelated file and vendored directory.
    w("README.txt", b"nothing to see");
    w("node_modules/pkg/key.pem", RSA1024_PKCS8.as_bytes());

    let env_name = "QW_KEYSTORE_TEST_PW_7F3A";
    let password = "dir-scan-Passw0rd!";
    std::env::set_var(env_name, password);
    w("java/store.p12", &build_p12(password));

    let scanner = KeystoreScanner::new(KeystoreScannerConfig {
        enabled: true,
        paths: vec![],
        password_env: vec![env_name.to_string()],
        ..Default::default()
    });
    let target = ScanTarget::keystore(&dir.path().to_string_lossy());
    let r = scanner.scan(&target).await.unwrap();
    assert!(matches!(r.status, ScanStatus::Completed));
    let f = &r.findings;

    assert!(f
        .iter()
        .all(|x| !x.asset.location.path.contains("node_modules")));
    assert!(f
        .iter()
        .any(|x| x.asset.location.path.ends_with("embedded.conf")));
    assert!(f
        .iter()
        .any(|x| meta(x, "opened_with") == Some("configured_password")));
    assert!(f
        .iter()
        .any(|x| meta(x, "fingerprint_ssh") == Some(SSH_ED25519_FP)));
    // RSA key, SEC1 key, OpenSSH key, embedded Ed25519 key.
    assert_eq!(by_cat(f, "hardcoded_key").len(), 4);
    assert!(f.iter().all(|x| x.asset.discovered_by == "keystore"));

    let mut secrets = vec![password.to_string()];
    for pem in [RSA1024_PKCS8, EC_SEC1, SSH_ED25519, ED25519_PKCS8] {
        secrets.extend(body_lines(pem));
    }
    // And the raw private scalar of the Ed25519 key, in any encoding.
    let ed_der = pem_der(ED25519_PKCS8);
    let scalar = &ed_der[ed_der.len() - 32..];
    secrets.push(base64::engine::general_purpose::STANDARD.encode(scalar));
    secrets.push(scalar.iter().map(|b| format!("{b:02x}")).collect());
    assert_no_leak(f, &secrets);
    std::env::remove_var(env_name);
}

#[tokio::test]
async fn single_file_and_missing_path() {
    let dir = tempfile::tempdir().unwrap();
    // A key file with an unhelpful name is still parsed when targeted directly.
    let p = dir.path().join("blob.bin");
    std::fs::write(&p, SSH_RSA_PUB).unwrap();
    let scanner = KeystoreScanner::new(KeystoreScannerConfig::default());
    let r = scanner
        .scan(&ScanTarget::keystore(&p.to_string_lossy()))
        .await
        .unwrap();
    assert_eq!(r.findings.len(), 1);
    assert!(scanner
        .scan(&ScanTarget::keystore(
            &dir.path().join("nope").to_string_lossy()
        ))
        .await
        .is_err());
    assert!(scanner.supports(&TargetType::KeystorePath));
    assert!(!scanner.supports(&TargetType::CodeDirectory));
}

#[test]
fn malformed_inputs_do_not_panic() {
    let mut sink = Sink::default();
    for junk in [
        &b"\x30\x82\xff\xff"[..],
        b"\xfe\xed\xfe\xed\x00\x00\x00\x02\xff\xff\xff\xff",
        b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA\n-----END OPENSSH PRIVATE KEY-----\n",
        b"\x30\x03\x02\x01\x03",
    ] {
        scan_bytes("x.p12", Path::new("x.p12"), junk, &[], &mut sink, true);
    }
    assert!(sink.findings.is_empty());
}

// --- JKS / JCEKS key-entry decryption ---------------------------------------
//
// SYNTHETIC fixtures built without a JDK by tests/fixtures/keystore/
// gen_java_keystores.py (openssl CLI + Python hashlib; see the README there).

const FIXTURE_JKS: &[u8] = include_bytes!("../../../tests/fixtures/keystore/synthetic.jks");
const FIXTURE_JCEKS: &[u8] = include_bytes!("../../../tests/fixtures/keystore/synthetic.jceks");
const FIXTURE_PASSWORD: &str = "qw-fixture-Passw0rd";

fn scan_store(name: &str, bytes: &[u8], candidates: &[(String, String)]) -> Vec<Finding> {
    let mut sink = Sink::default();
    scan_bytes(name, Path::new(name), bytes, candidates, &mut sink, false);
    sink.findings
}

/// The inventory finding (not the weak-protection one) of a key entry.
fn key_inventory<'a>(f: &'a [Finding], alias: &str) -> &'a Finding {
    f.iter()
        .find(|x| {
            meta(x, "alias") == Some(alias)
                && meta(x, "entry_type") == Some("protected private key entry")
                && x.category.to_string() != "weak_algorithm"
        })
        .unwrap_or_else(|| panic!("no key inventory for {alias}: {f:#?}"))
}

/// Every encoding of every decrypted PKCS#8 plaintext in a store, plus the
/// password: none may appear in findings.
fn store_secrets(bytes: &[u8]) -> Vec<String> {
    let mut out = vec![FIXTURE_PASSWORD.to_string()];
    for e in jks::parse(bytes).unwrap().entries {
        if let jks::Entry::PrivateKey { encrypted, .. } = e {
            let plain = jks::recover_key(&encrypted, FIXTURE_PASSWORD).unwrap();
            // The last 32 bytes hold private scalar material for every key type.
            let tail = &plain[plain.len() - 32..];
            out.push(base64::engine::general_purpose::STANDARD.encode(plain.as_slice()));
            out.push(base64::engine::general_purpose::STANDARD.encode(tail));
            out.push(tail.iter().map(|b| format!("{b:02x}")).collect());
        }
    }
    out
}

fn assert_decrypted(f: &[Finding], alias: &str, alg: &str, bits: Option<u32>) -> Finding {
    let k = key_inventory(f, alias).clone();
    assert_eq!(k.asset.algorithm.as_deref(), Some(alg), "{alias}");
    assert_eq!(k.asset.key_length, bits, "{alias}");
    assert_eq!(meta(&k, "key_source"), Some("decrypted"), "{alias}");
    assert_eq!(meta(&k, "opened_with"), Some("configured_password"));
    assert_eq!(meta(&k, "encrypted"), Some("true"));
    k
}

#[test]
fn jks_fixture_decrypts_with_configured_password() {
    let candidates = vec![("QW_FIXTURE_KS_PW".to_string(), FIXTURE_PASSWORD.to_string())];
    let f = scan_store("synthetic.jks", FIXTURE_JKS, &candidates);

    let rsa = assert_decrypted(&f, "rsa-key", "RSA-2048", Some(2048));
    assert_eq!(meta(&rsa, "password_env"), Some("QW_FIXTURE_KS_PW"));
    assert_eq!(meta(&rsa, "store_integrity"), Some("verified"));
    assert_eq!(meta(&rsa, "matches_certificate"), Some("true"));
    assert!(meta(&rsa, "protection")
        .unwrap()
        .contains("JKS proprietary"));
    let ec = assert_decrypted(&f, "ec-key", "ECDSA-P256", Some(256));
    assert!(meta(&ec, "curve").unwrap().contains("256"));
    assert_eq!(meta(&ec, "matches_certificate"), Some("true"));
    assert_decrypted(&f, "ed25519-key", "Ed25519", Some(256));

    // JKS protection is still weak, decrypted or not.
    assert_eq!(
        f.iter()
            .filter(
                |x| meta(x, "entry_type") == Some("protected private key entry")
                    && x.category.to_string() == "weak_algorithm"
            )
            .count(),
        3
    );
    assert!(by_cat(&f, "hardcoded_key").is_empty());
    let legacy = f
        .iter()
        .find(|x| x.title == "Legacy JKS keystore format")
        .unwrap();
    assert_eq!(meta(legacy, "store_integrity"), Some("verified"));
    assert!(f
        .iter()
        .any(|x| meta(x, "entry") == Some("synthetic.jks#trusted-ca")));
    assert_no_leak(&f, &store_secrets(FIXTURE_JKS));
}

#[test]
fn jceks_fixture_decrypts_pbe_md5_tdes_and_jks_protected_keys() {
    let candidates = vec![("QW_FIXTURE_KS_PW".to_string(), FIXTURE_PASSWORD.to_string())];
    let f = scan_store("synthetic.jceks", FIXTURE_JCEKS, &candidates);
    let rsa = assert_decrypted(&f, "rsa-key", "RSA-2048", Some(2048));
    assert!(meta(&rsa, "protection")
        .unwrap()
        .contains("PBEWithMD5AndTripleDES"));
    assert_eq!(meta(&rsa, "kdf_iterations"), Some("2048"));
    assert_eq!(meta(&rsa, "store_integrity"), Some("verified"));
    // Equal salt halves (the PBECipherCore reversal quirk), 20 iterations.
    let ec = assert_decrypted(&f, "ec-key", "ECDSA-P256", Some(256));
    assert_eq!(meta(&ec, "kdf_iterations"), Some("20"));
    // A JKS-protected key inside a JCEKS store.
    let ed = key_inventory(&f, "ed25519-key");
    assert_eq!(ed.asset.algorithm.as_deref(), Some("Ed25519"));
    assert_eq!(meta(ed, "key_source"), Some("decrypted"));
    assert!(meta(ed, "protection").unwrap().contains("JKS proprietary"));
    assert!(f.iter().any(|x| x.title == "Legacy JCEKS keystore format"));
    assert_no_leak(&f, &store_secrets(FIXTURE_JCEKS));
}

#[test]
fn jks_without_or_with_wrong_password_keeps_todays_inventory() {
    for (name, bytes) in [("s.jks", FIXTURE_JKS), ("s.jceks", FIXTURE_JCEKS)] {
        let none = scan_store(name, bytes, &[]);
        let wrong_pw = "not-the-Passw0rd";
        let wrong = scan_store(
            name,
            bytes,
            &[("QW_WRONG".to_string(), wrong_pw.to_string())],
        );
        for f in [&none, &wrong] {
            for (alias, alg) in [
                ("rsa-key", "RSA-2048"),
                ("ec-key", "ECDSA-P256"),
                ("ed25519-key", "Ed25519"),
            ] {
                let k = key_inventory(f, alias);
                // Inferred from the certificate chain, as before decryption existed.
                assert_eq!(k.asset.algorithm.as_deref(), Some(alg));
                assert_eq!(meta(k, "key_source"), Some("certificate_chain"));
                assert_eq!(meta(k, "encrypted"), Some("true"));
                assert!(meta(k, "opened_with").is_none());
                assert!(meta(k, "password_env").is_none());
            }
        }
        assert!(none.iter().all(|x| meta(x, "store_integrity").is_none()));
        assert!(wrong
            .iter()
            .any(|x| meta(x, "store_integrity") == Some("not_verified")));
        assert_eq!(none.len(), wrong.len());
        assert_no_leak(&wrong, &[wrong_pw.to_string()]);
        assert_no_leak(&none, &store_secrets(bytes));
    }
}

#[test]
fn jks_check_digest_mismatch_is_detected() {
    // Flip one ciphertext byte of the RSA entry: its SHA-1 check digest (and
    // the store digest) no longer verify, the other entries still decrypt.
    let ks = jks::parse(FIXTURE_JKS).unwrap();
    let jks::Entry::PrivateKey { encrypted, .. } = &ks.entries[0] else {
        panic!("first entry is the RSA key");
    };
    let at = memchr::memmem::find(FIXTURE_JKS, encrypted).unwrap() + encrypted.len() - 30;
    let mut tampered = FIXTURE_JKS.to_vec();
    tampered[at] ^= 0x01;
    let ks2 = jks::parse(&tampered).unwrap();
    let jks::Entry::PrivateKey {
        encrypted: enc2, ..
    } = &ks2.entries[0]
    else {
        panic!()
    };
    assert_eq!(
        jks::recover_key(enc2, FIXTURE_PASSWORD).unwrap_err(),
        jks::RecoverError::WrongPassword
    );
    assert_eq!(
        jks::verify_integrity(&tampered, &ks2, FIXTURE_PASSWORD),
        Some(false)
    );
    assert_eq!(
        jks::verify_integrity(FIXTURE_JKS, &ks, FIXTURE_PASSWORD),
        Some(true)
    );

    let candidates = vec![("P".to_string(), FIXTURE_PASSWORD.to_string())];
    let f = scan_store("t.jks", &tampered, &candidates);
    assert_eq!(
        meta(key_inventory(&f, "rsa-key"), "key_source"),
        Some("certificate_chain")
    );
    assert_eq!(
        meta(key_inventory(&f, "ec-key"), "key_source"),
        Some("decrypted")
    );
    assert!(f
        .iter()
        .any(|x| meta(x, "store_integrity") == Some("not_verified")));
}

#[tokio::test]
async fn scanner_reads_keystore_passwords_from_files_and_env() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("app.jks"), FIXTURE_JKS).unwrap();
    std::fs::write(dir.path().join("app.jceks"), FIXTURE_JCEKS).unwrap();
    let secrets = tempfile::tempdir().unwrap();
    let pw_file = secrets.path().join("keystore-password");
    // Mounted-secret style: trailing CRLF, extra lines ignored.
    std::fs::write(&pw_file, format!("{FIXTURE_PASSWORD}\r\nsecond line\n")).unwrap();
    let missing = secrets.path().join("absent").to_string_lossy().to_string();
    let pw_file = pw_file.to_string_lossy().to_string();

    let scanner = KeystoreScanner::new(KeystoreScannerConfig {
        enabled: true,
        paths: vec![],
        password_env: vec!["QW_KEYSTORE_TEST_UNSET_9C1E".to_string()],
        password_files: vec![missing, pw_file.clone()],
    });
    let r = scanner
        .scan(&ScanTarget::keystore(&dir.path().to_string_lossy()))
        .await
        .unwrap();
    let decrypted: Vec<_> = r
        .findings
        .iter()
        .filter(|x| meta(x, "key_source") == Some("decrypted"))
        .collect();
    // 3 keys x 2 stores, each an inventory and a weak-protection finding.
    assert_eq!(decrypted.len(), 12);
    assert!(decrypted
        .iter()
        .all(|x| meta(x, "password_file") == Some(pw_file.as_str())
            && meta(x, "password_env").is_none()));
    assert_no_leak(&r.findings, &[FIXTURE_PASSWORD.to_string()]);

    // The same through an environment variable.
    let env_name = "QW_KEYSTORE_TEST_JKS_PW_51D2";
    std::env::set_var(env_name, FIXTURE_PASSWORD);
    let scanner = KeystoreScanner::new(KeystoreScannerConfig {
        password_env: vec![env_name.to_string()],
        ..Default::default()
    });
    let r = scanner
        .scan(&ScanTarget::keystore(
            &dir.path().join("app.jks").to_string_lossy(),
        ))
        .await
        .unwrap();
    std::env::remove_var(env_name);
    let rsa = key_inventory(&r.findings, "rsa-key");
    assert_eq!(meta(rsa, "key_source"), Some("decrypted"));
    assert_eq!(meta(rsa, "password_env"), Some(env_name));
    assert_no_leak(&r.findings, &[FIXTURE_PASSWORD.to_string()]);
}
