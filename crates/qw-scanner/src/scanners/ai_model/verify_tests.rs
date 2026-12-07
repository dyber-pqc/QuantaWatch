//! Model-signature verification against real `model_signing` bundles.

use super::verify::*;
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/scanners/ai_model/testdata/model-signing")
}

fn pem(name: &str) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    parse_pem(&std::fs::read_to_string(fixtures().join(name)).unwrap())
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let p = e.path();
        let t = to.join(e.file_name());
        if p.is_dir() {
            copy_dir(&p, &t);
        } else {
            std::fs::copy(&p, &t).unwrap();
        }
    }
}

/// A writable copy of a fixture model directory.
fn scratch(name: &str) -> (tempfile::TempDir, PathBuf) {
    let td = tempfile::tempdir().unwrap();
    let dir = td.path().join(name);
    copy_dir(&fixtures().join(name), &dir);
    (td, dir)
}

fn key_policy(pub_file: &str) -> Policy {
    Policy {
        keys: pem(pub_file).0,
        ..Policy::default()
    }
}

fn run(dir: &Path, policy: &Policy) -> Verification {
    verify_bundle(&dir.join("model.sig"), dir, policy)
}

#[test]
fn key_hint_matches_model_signing() {
    let text = std::fs::read(fixtures().join("key-p256.pub")).unwrap();
    let (keys, _) = pem("key-p256.pub");
    let want = super::verify::key_hint(&keys[0]);
    use sha2::Digest;
    let got: String = sha2::Sha256::digest(&text)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(want, got);
}

#[test]
fn ec_key_bundles_verify_with_the_supplied_key() {
    for (model, key) in [
        ("model-key-p256", "key-p256.pub"),
        ("model-key-p384", "key-p384.pub"),
    ] {
        let dir = fixtures().join(model);
        let v = run(&dir, &key_policy(key));
        assert_eq!(v.outcome, Outcome::Verified, "{model}: {}", v.reason);
        assert_eq!(v.method, Some("key"));
        assert_eq!(v.files_checked, 3, "{model}");
        assert!(v.signer.as_deref().unwrap().starts_with("key sha256:"));
    }
}

#[test]
fn key_bundle_without_or_with_the_wrong_key_is_unverifiable() {
    let dir = fixtures().join("model-key-p256");
    let none = run(&dir, &Policy::default());
    assert_eq!(none.outcome, Outcome::Unverifiable, "{}", none.reason);
    assert!(
        none.reason.contains("supply that public key"),
        "{}",
        none.reason
    );

    let wrong = run(&dir, &key_policy("key-p384.pub"));
    assert_eq!(wrong.outcome, Outcome::Unverifiable, "{}", wrong.reason);
    assert!(wrong.reason.contains("none of the supplied public keys"));
}

#[test]
fn a_forged_signature_fails() {
    // The P-384 key claims to be the P-256 signer: strip the hint so the key is
    // tried, and the signature must then fail.
    let (_td, dir) = scratch("model-key-p256");
    let sig = dir.join("model.sig");
    let mut b: serde_json::Value = serde_json::from_slice(&std::fs::read(&sig).unwrap()).unwrap();
    b["verificationMaterial"]["publicKey"]["hint"] = serde_json::Value::String(String::new());
    std::fs::write(&sig, serde_json::to_vec(&b).unwrap()).unwrap();
    let v = run(&dir, &key_policy("key-p384.pub"));
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(
        v.reason.contains("DSSE signature does not verify"),
        "{}",
        v.reason
    );
}

#[test]
fn a_tampered_payload_fails() {
    let (_td, dir) = scratch("model-key-p256");
    let sig = dir.join("model.sig");
    let mut b: serde_json::Value = serde_json::from_slice(&std::fs::read(&sig).unwrap()).unwrap();
    use base64::Engine;
    let e = base64::engine::general_purpose::STANDARD;
    let payload = e
        .decode(b["dsseEnvelope"]["payload"].as_str().unwrap())
        .unwrap();
    let forged = String::from_utf8(payload)
        .unwrap()
        .replace("44e3a3fc", "00000000");
    b["dsseEnvelope"]["payload"] = serde_json::Value::String(e.encode(forged));
    std::fs::write(&sig, serde_json::to_vec(&b).unwrap()).unwrap();
    let v = run(&dir, &key_policy("key-p256.pub"));
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
}

#[test]
fn modified_missing_and_unsigned_files_fail() {
    let p = key_policy("key-p256.pub");

    let (_t1, dir) = scratch("model-key-p256");
    std::fs::write(dir.join("model.safetensors"), b"tampered").unwrap();
    let v = run(&dir, &p);
    assert_eq!(v.outcome, Outcome::Failed);
    assert_eq!(v.mismatched, vec!["model.safetensors".to_string()]);

    let (_t2, dir) = scratch("model-key-p256");
    std::fs::remove_file(dir.join("sub/tokenizer.txt")).unwrap();
    let v = run(&dir, &p);
    assert_eq!(v.outcome, Outcome::Failed);
    assert_eq!(v.missing, vec!["sub/tokenizer.txt".to_string()]);

    let (_t3, dir) = scratch("model-key-p256");
    std::fs::write(dir.join("sub/extra.py"), b"import os").unwrap();
    let v = run(&dir, &p);
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert_eq!(v.extra, vec!["sub/extra.py".to_string()]);

    // Git metadata is in the statement's ignore_paths.
    let (_t4, dir) = scratch("model-key-p256");
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    std::fs::write(dir.join(".git/HEAD"), b"ref: refs/heads/main").unwrap();
    let v = run(&dir, &p);
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
}

#[test]
fn hashing_budget_makes_it_unverifiable_not_verified() {
    let p = Policy {
        max_hash_bytes: 100,
        ..key_policy("key-p256.pub")
    };
    let v = run(&fixtures().join("model-key-p256"), &p);
    assert_eq!(v.outcome, Outcome::Unverifiable, "{}", v.reason);
    assert!(v.reason.contains("hashing limit"));
}

#[test]
fn certificate_bundle_verifies_against_the_supplied_root() {
    let dir = fixtures().join("model-cert");
    let p = Policy {
        ca_roots: pem("ca-root.crt").1,
        ..Policy::default()
    };
    let v = run(&dir, &p);
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
    assert_eq!(v.method, Some("certificate"));
    assert_eq!(v.signer.as_deref(), Some("ml-release@example.com"));

    // Identity policy.
    let strict = Policy {
        identities: vec!["someone-else@example.com".into()],
        ..p.clone()
    };
    assert_eq!(run(&dir, &strict).outcome, Outcome::Failed);
    let ok = Policy {
        identities: vec!["ml-release@example.com".into()],
        ..p
    };
    assert_eq!(run(&dir, &ok).outcome, Outcome::Verified);
}

#[test]
fn certificate_bundle_without_or_with_the_wrong_root() {
    let dir = fixtures().join("model-cert");
    let none = run(&dir, &Policy::default());
    assert_eq!(none.outcome, Outcome::Unverifiable, "{}", none.reason);
    assert!(
        none.reason.contains("no trusted CA root"),
        "{}",
        none.reason
    );
    assert_eq!(none.files_checked, 3);

    let other = rcgen::generate_simple_self_signed(vec!["Test Model Root".into()]).unwrap();
    let wrong = Policy {
        ca_roots: vec![other.cert.der().to_vec()],
        ..Policy::default()
    };
    let v = run(&dir, &wrong);
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(
        v.reason.contains("does not reach a trusted root"),
        "{}",
        v.reason
    );
}

#[test]
fn sigstore_keyless_bundle_verifies_against_the_public_good_root() {
    let dir = fixtures().join("keyless-v1.1.0");
    let v = run(&dir, &Policy::default());
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
    assert_eq!(v.method, Some("sigstore"));
    assert_eq!(v.signer.as_deref(), Some("stefanb@us.ibm.com"));
    assert_eq!(
        v.issuer.as_deref(),
        Some("https://sigstore.verify.ibm.com/oauth2")
    );
    assert_eq!(v.log_index, Some(598151086));
    assert_eq!(v.files_checked, 2);

    let policy = Policy {
        identities: vec!["stefanb@us.ibm.com".into()],
        issuers: vec!["https://sigstore.verify.ibm.com/oauth2".into()],
        ..Policy::default()
    };
    assert_eq!(run(&dir, &policy).outcome, Outcome::Verified);
    let wrong_issuer = Policy {
        issuers: vec!["https://accounts.google.com".into()],
        ..Policy::default()
    };
    assert_eq!(run(&dir, &wrong_issuer).outcome, Outcome::Failed);
}

fn edit_tlog(f: impl Fn(&mut serde_json::Value)) -> Verification {
    let (_td, dir) = scratch("keyless-v1.1.0");
    let sig = dir.join("model.sig");
    let mut b: serde_json::Value = serde_json::from_slice(&std::fs::read(&sig).unwrap()).unwrap();
    f(&mut b["verificationMaterial"]["tlogEntries"][0]);
    std::fs::write(&sig, serde_json::to_vec(&b).unwrap()).unwrap();
    run(&dir, &Policy::default())
}

#[test]
fn sigstore_transparency_evidence_is_checked() {
    // Wrong integrated time breaks the signed entry timestamp.
    let v = edit_tlog(|te| {
        te["integratedTime"] = serde_json::Value::String("1760062341".into());
    });
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(v.reason.contains("signed entry timestamp"), "{}", v.reason);

    // With no SET, the inclusion proof + checkpoint still anchor the entry...
    let v = edit_tlog(|te| {
        te.as_object_mut().unwrap().remove("inclusionPromise");
    });
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);

    // ...and a broken proof is caught.
    let v = edit_tlog(|te| {
        te.as_object_mut().unwrap().remove("inclusionPromise");
        let h = &mut te["inclusionProof"]["hashes"][0];
        let s = h.as_str().unwrap().to_string();
        *h = serde_json::Value::String(format!("00{}", &s[2..]));
    });
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(v.reason.contains("inclusion proof"), "{}", v.reason);

    // An entry from a log the trusted root does not list.
    let v = edit_tlog(|te| {
        te["logId"]["keyId"] = serde_json::Value::String("AAAA".into());
    });
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
}

#[test]
fn sigstore_without_a_trusted_root_falls_back_to_unanchored() {
    let p = Policy {
        sigstore: None,
        ..Policy::default()
    };
    let v = run(&fixtures().join("keyless-v1.1.0"), &p);
    assert_eq!(v.outcome, Outcome::Unverifiable, "{}", v.reason);
}

#[test]
fn bundled_trusted_root_parses() {
    let r = TrustedRoot::public_good();
    let _ = r;
    assert!(TrustedRoot::parse(b"{\"mediaType\":\"x\"}").is_err());
}

#[test]
fn the_scanner_reports_verification_per_model_file() {
    let (_td, dir) = scratch("keyless-v1.1.0");
    // Make the signed files look like model weights so the walk picks them up.
    let findings = super::scan_root(&dir, 1 << 30, Some(Policy::default()));
    let _ = findings; // signme-* are not model files: nothing to report.

    let (_td2, dir) = scratch("model-key-p256");
    let p = key_policy("key-p256.pub");
    let findings = super::scan_root(&dir, 1 << 30, Some(p.clone()));
    let f = findings
        .iter()
        .find(|f| f.asset.location.path.ends_with("model.safetensors"))
        .expect("model.safetensors inventoried");
    assert_eq!(
        f.metadata.get("signature_verified").map(String::as_str),
        Some("verified"),
        "{:?}",
        f.metadata
    );
    assert_eq!(
        f.metadata.get("signature_method").map(String::as_str),
        Some("key")
    );
    assert!(f.description.contains("The signature was verified"));

    // Tamper: a High "verification failed" finding appears.
    std::fs::write(dir.join("config.json"), b"{\"model_type\": \"evil\"}").unwrap();
    let findings = super::scan_root(&dir, 1 << 30, Some(p));
    assert!(findings
        .iter()
        .any(|f| f.title == "Model signature verification failed"
            && f.severity == crate::types::FindingSeverity::High));
    let w = findings
        .iter()
        .find(|f| f.asset.location.path.ends_with("model.safetensors"))
        .unwrap();
    assert_eq!(
        w.metadata.get("signature_verified").map(String::as_str),
        Some("failed")
    );

    // No trust input: unverifiable, with the reason.
    let findings = super::scan_root(&dir, 1 << 30, Some(Policy::default()));
    let w = findings
        .iter()
        .find(|f| f.asset.location.path.ends_with("model.safetensors"))
        .unwrap();
    assert_eq!(
        w.metadata.get("signature_verified").map(String::as_str),
        Some("unverifiable")
    );
}
