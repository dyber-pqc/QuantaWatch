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

// --- SCT, RFC 3161, Rekor v2, revocation ------------------------------------

#[test]
fn keyless_model_bundle_checks_sct_and_rfc3161_timestamp() {
    let v = run(&fixtures().join("keyless-v1.1.0"), &Policy::default());
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
    assert_eq!(v.sct_log.as_deref(), Some("https://ctfe.sigstore.dev/2022"));
    assert_eq!(v.time_sources.len(), 2, "{:?}", v.time_sources);
    assert!(
        v.time_sources[0].starts_with("RFC 3161 timestamp from https://timestamp.sigstore.dev"),
        "{:?}",
        v.time_sources
    );
    assert!(v.time_sources[1].starts_with("Rekor signed entry timestamp"));
    assert_eq!(v.integrated_time, Some(1760062340));
    assert!(v.signing_time.is_some());
    assert!(v.reason.contains("SCT verified"), "{}", v.reason);
    assert!(v.reason.contains("Fulcio publishes no CRL"), "{}", v.reason);
}

/// The public-good trusted root as JSON, edited by `f`.
fn edited_root(f: impl Fn(&mut serde_json::Value)) -> TrustedRoot {
    let mut r: serde_json::Value = serde_json::from_str(PUBLIC_GOOD_TRUSTED_ROOT).unwrap();
    f(&mut r);
    TrustedRoot::parse(&serde_json::to_vec(&r).unwrap()).unwrap()
}

#[test]
fn keyless_sct_is_required_unless_relaxed() {
    let dir = fixtures().join("keyless-v1.1.0");
    // No CT log in the trusted root: the SCT cannot be verified.
    let no_ct = edited_root(|r| r["ctlogs"] = serde_json::json!([]));
    let strict = Policy {
        sigstore: Some(no_ct.clone()),
        ..Policy::default()
    };
    let v = run(&dir, &strict);
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(
        v.reason.contains("certificate transparency"),
        "{}",
        v.reason
    );

    let relaxed = Policy {
        sigstore: Some(no_ct),
        require_sct: false,
        ..Policy::default()
    };
    let v = run(&dir, &relaxed);
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
    assert!(v.reason.contains("SCT was not verified"), "{}", v.reason);

    // The CT log's validity window must cover the SCT time.
    let expired = edited_root(|r| {
        for l in r["ctlogs"].as_array_mut().unwrap() {
            l["publicKey"]["validFor"]["end"] = "2023-01-01T00:00:00Z".into();
        }
    });
    let v = run(
        &dir,
        &Policy {
            sigstore: Some(expired),
            ..Policy::default()
        },
    );
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(v.reason.contains("outside the validity"), "{}", v.reason);

    // A different key under the right log ID: the SCT signature fails.
    let wrong_key = edited_root(|r| {
        let other = r["tlogs"][0]["publicKey"]["rawBytes"].clone();
        for l in r["ctlogs"].as_array_mut().unwrap() {
            l["publicKey"]["rawBytes"] = other.clone();
        }
    });
    let v = run(
        &dir,
        &Policy {
            sigstore: Some(wrong_key),
            ..Policy::default()
        },
    );
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(
        v.reason.contains("SCT signature does not verify"),
        "{}",
        v.reason
    );
}

fn edit_bundle(name: &str, f: impl Fn(&mut serde_json::Value)) -> (tempfile::TempDir, PathBuf) {
    let (td, dir) = scratch(name);
    let sig = dir.join("model.sig");
    let mut b: serde_json::Value = serde_json::from_slice(&std::fs::read(&sig).unwrap()).unwrap();
    f(&mut b);
    std::fs::write(&sig, serde_json::to_vec(&b).unwrap()).unwrap();
    (td, dir)
}

fn conformance() -> PathBuf {
    fixtures().join("sigstore-conformance")
}

fn conformance_bundle(case: &str) -> serde_json::Value {
    serde_json::from_slice(
        &std::fs::read(conformance().join(case).join("bundle.sigstore.json")).unwrap(),
    )
    .unwrap()
}

#[test]
fn keyless_needs_a_verified_time_source() {
    // No SET and a timestamp over another signature: no verified time.
    let foreign = conformance_bundle("rekor2-happy-path")["verificationMaterial"]
        ["timestampVerificationData"]
        .clone();
    let (_td, dir) = edit_bundle("keyless-v1.1.0", |b| {
        let vm = &mut b["verificationMaterial"];
        vm["tlogEntries"][0]
            .as_object_mut()
            .unwrap()
            .remove("inclusionPromise");
        vm["timestampVerificationData"] = foreign.clone();
    });
    let v = run(&dir, &Policy::default());
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(
        v.reason.contains("no verified signing time"),
        "{}",
        v.reason
    );
    assert!(v.reason.contains("not over this signature"), "{}", v.reason);

    // The SET alone is enough.
    let (_td, dir) = edit_bundle("keyless-v1.1.0", |b| {
        b["verificationMaterial"]
            .as_object_mut()
            .unwrap()
            .remove("timestampVerificationData");
    });
    let v = run(&dir, &Policy::default());
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
    assert_eq!(v.time_sources.len(), 1);
}

const CONFORMANCE_IDENTITY: &str = "https://github.com/sigstore-conformance/extremely-dangerous-public-oidc-beacon/.github/workflows/extremely-dangerous-oidc-beacon.yml@refs/heads/main";
const CONFORMANCE_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Verify a sigstore-conformance `bundle-verify` case the way its test
/// harness does: the case's trusted root (else public good), identity and
/// issuer (else the conformance beacon), artifact (else `a.txt`).
fn run_conformance(case: &str, edit: impl Fn(&mut Policy)) -> Result<Verification, String> {
    let dir = conformance().join(case);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).ok();
    let root = match std::fs::read(dir.join("trusted_root.json")) {
        Ok(b) => TrustedRoot::parse(&b).map_err(|e| e.to_string())?,
        Err(_) => TrustedRoot::public_good(),
    };
    let mut p = Policy {
        sigstore: Some(root),
        identities: vec![read("identity")
            .unwrap_or(CONFORMANCE_IDENTITY.into())
            .trim()
            .into()],
        issuers: vec![read("issuer")
            .unwrap_or(CONFORMANCE_ISSUER.into())
            .trim()
            .into()],
        ..Policy::default()
    };
    edit(&mut p);
    let artifact = if dir.join("artifact").is_file() {
        dir.join("artifact")
    } else {
        conformance().join("a.txt")
    };
    Ok(verify_bundle(
        &dir.join("bundle.sigstore.json"),
        &artifact,
        &p,
    ))
}

#[test]
fn sigstore_conformance_bundles() {
    let mut cases: Vec<String> = std::fs::read_dir(conformance())
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    cases.sort();
    assert!(cases.len() >= 40, "{cases:?}");
    for case in &cases {
        let dsse = conformance_bundle(case).get("dsseEnvelope").is_some();
        match run_conformance(case, |_| {}) {
            Err(e) => assert!(
                case.ends_with("_fail"),
                "{case}: trusted root rejected: {e}"
            ),
            Ok(v) if case.ends_with("_fail") => {
                assert_eq!(v.outcome, Outcome::Failed, "{case}: {}", v.reason)
            }
            // Generic in-toto statements: every Sigstore check passed, and
            // only the model-signing predicate is missing.
            Ok(v) if dsse => {
                assert_eq!(v.outcome, Outcome::Unverifiable, "{case}: {}", v.reason);
                assert!(
                    v.reason.contains("not a model-signing statement"),
                    "{case}: {}",
                    v.reason
                );
                assert!(v.log_index.is_some(), "{case}");
            }
            Ok(v) => {
                assert_eq!(v.outcome, Outcome::Verified, "{case}: {}", v.reason);
                assert_eq!(v.method, Some("sigstore"), "{case}");
                assert!(v.sct_log.is_some(), "{case}");
            }
        }
    }
}

fn conformance_reason(case: &str) -> String {
    let v = run_conformance(case, |_| {}).unwrap();
    assert_eq!(v.outcome, Outcome::Failed, "{case}: {}", v.reason);
    v.reason
}

#[test]
fn rekor_v2_entry_with_rfc3161_time_verifies() {
    let v = run_conformance("rekor2-happy-path", |_| {}).unwrap();
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
    assert_eq!(v.log_index, Some(735));
    assert_eq!(v.integrated_time, None);
    assert_eq!(v.time_sources.len(), 1);
    assert!(
        v.time_sources[0].starts_with("RFC 3161 timestamp from https://timestamp.sigstage.dev"),
        "{:?}",
        v.time_sources
    );
    assert_eq!(v.files_checked, 1);

    // SCT with a CT extension (static CT leaf index), DSSE over PAE in a v2
    // hashedrekord.
    let v = run_conformance("rekor2-dsse-happy-path", |_| {}).unwrap();
    assert_eq!(
        v.sct_log.as_deref(),
        Some("https://log2026-1.ctfe.sigstage.dev"),
        "{}",
        v.reason
    );
}

#[test]
fn rekor_v2_and_timestamp_negatives_name_the_failed_check() {
    for (case, want) in [
        (
            "rekor2-timestamp-payload-mismatch_fail",
            "not over this signature",
        ),
        ("rekor2-no-timestamp_fail", "no verified signing time"),
        ("rekor2-no-inclusion-proof_fail", "no inclusion proof"),
        (
            "rekor2-checkpoint-missing-log-signature_fail",
            "not signed by the transparency log",
        ),
        ("rekor2-checkpoint-missing-origin_fail", "checkpoint origin"),
        (
            "rekor2-checkpoint-no-matching-signature_fail",
            "checkpoint origin",
        ),
        ("rekor2-checkpoint-missing-size_fail", "tree size"),
        ("rekor2-checkpoint-missing-root-hash_fail", "root hash"),
        (
            "rekor2-dsse-mismatch-envelope_fail",
            "does not record this signature",
        ),
        (
            "rekor2-timestamp-outside-trust-root-tsa-validity_fail",
            "outside the validity of timestamp authority",
        ),
        (
            "rekor2-timestamp-outside-tsa-cert-validity_fail",
            "timestamp authority",
        ),
        ("invalid-ct-key_fail", "certificate transparency"),
        (
            "intoto-tsa-timestamp-outside-cert-validity_fail",
            "not valid at the signing time",
        ),
    ] {
        let r = conformance_reason(case);
        assert!(r.contains(want), "{case}: {r}");
    }
    assert!(run_conformance("trust-root-tlog-missing-validity-start_fail", |_| {}).is_err());
    // A relaxed SCT policy accepts the bundle whose CT key is wrong.
    let v = run_conformance("invalid-ct-key_fail", |p| p.require_sct = false).unwrap();
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
}

#[test]
fn rekor_v2_tampering_is_caught() {
    let base = conformance_bundle("rekor2-happy-path");
    let check = |f: &dyn Fn(&mut serde_json::Value), want: &str| {
        let td = tempfile::tempdir().unwrap();
        let mut b = base.clone();
        f(&mut b);
        let p = td.path().join("bundle.sigstore.json");
        std::fs::write(&p, serde_json::to_vec(&b).unwrap()).unwrap();
        let root = TrustedRoot::parse(
            &std::fs::read(conformance().join("rekor2-happy-path/trusted_root.json")).unwrap(),
        )
        .unwrap();
        let policy = Policy {
            sigstore: Some(root),
            ..Policy::default()
        };
        let v = verify_bundle(&p, &conformance().join("a.txt"), &policy);
        assert_eq!(v.outcome, Outcome::Failed, "{want}: {}", v.reason);
        assert!(v.reason.contains(want), "{want}: {}", v.reason);
    };
    // A broken inclusion proof.
    check(
        &|b| {
            let h = &mut b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["hashes"][2];
            let s = h.as_str().unwrap().to_string();
            *h = format!("AAAA{}", &s[4..]).into();
        },
        "inclusion proof does not verify",
    );
    // The proof for another leaf index.
    check(
        &|b| {
            b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]["logIndex"] =
                "734".into();
        },
        "inclusion proof does not verify",
    );
    // A body that names another signer certificate.
    check(
        &|b| {
            use base64::Engine;
            let e = base64::engine::general_purpose::STANDARD;
            let te = &mut b["verificationMaterial"]["tlogEntries"][0];
            let mut body: serde_json::Value = serde_json::from_slice(
                &e.decode(te["canonicalizedBody"].as_str().unwrap()).unwrap(),
            )
            .unwrap();
            body["spec"]["hashedRekordV002"]["signature"]["verifier"]["keyDetails"] =
                "PKIX_ECDSA_P384_SHA_384".into();
            te["canonicalizedBody"] = e.encode(serde_json::to_vec(&body).unwrap()).into();
        },
        "does not record this signature",
    );
    // A forged checkpoint root.
    check(
        &|b| {
            let env = &mut b["verificationMaterial"]["tlogEntries"][0]["inclusionProof"]
                ["checkpoint"]["envelope"];
            let s = env.as_str().unwrap().replace("\n736\n", "\n737\n");
            *env = s.into();
        },
        "checkpoint does not match",
    );
}

fn crl_policy(crls: &[&str]) -> Policy {
    let dir = fixtures().join("model-cert-crl");
    Policy {
        ca_roots: vec![std::fs::read(dir.join("ca-root.der")).unwrap()],
        crls: crls
            .iter()
            .map(|c| std::fs::read(dir.join(c)).unwrap())
            .collect(),
        ..Policy::default()
    }
}

#[test]
fn certificate_bundle_revocation_with_crls() {
    let dir = fixtures().join("model-cert-crl/model");

    let v = run(&dir, &crl_policy(&[]));
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
    assert!(v.reason.contains("revocation not checked"), "{}", v.reason);

    let v = run(&dir, &crl_policy(&["crl-good.crl"]));
    assert_eq!(v.outcome, Outcome::Verified, "{}", v.reason);
    assert!(
        v.reason
            .contains("not revoked according to the CRL of 'CN=Test CRL Model Intermediate'"),
        "{}",
        v.reason
    );

    let v = run(&dir, &crl_policy(&["crl-revoked.crl"]));
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(v.reason.contains("was revoked"), "{}", v.reason);

    let v = run(&dir, &crl_policy(&["crl-expired.crl"]));
    assert_eq!(v.outcome, Outcome::Unverifiable, "{}", v.reason);
    assert!(v.reason.contains("is not current"), "{}", v.reason);

    // A CRL whose signature does not verify with the issuer's key.
    let mut forged = std::fs::read(fixtures().join("model-cert-crl/crl-good.crl")).unwrap();
    let n = forged.len();
    forged[n - 3] ^= 0x01;
    let p = Policy {
        crls: vec![forged],
        ..crl_policy(&[])
    };
    let v = run(&dir, &p);
    assert_eq!(v.outcome, Outcome::Failed, "{}", v.reason);
    assert!(v.reason.contains("is not signed by it"), "{}", v.reason);

    // CRLs that do not cover the signer's issuer: revocation status unknown.
    let v = run(
        &fixtures().join("model-cert"),
        &Policy {
            ca_roots: pem("ca-root.crt").1,
            ..crl_policy(&["crl-good.crl"])
        },
    );
    assert_eq!(v.outcome, Outcome::Unverifiable, "{}", v.reason);
    assert!(v.reason.contains("no CRL from"), "{}", v.reason);
}

#[test]
fn crl_files_load_from_the_config() {
    let dir = fixtures().join("model-cert-crl");
    let s = |f: &str| dir.join(f).to_string_lossy().to_string();
    let cfg = crate::types::ModelVerifyConfig {
        crls: vec![s("crl-revoked.crl")],
        ..Default::default()
    };
    let p = Policy::from_config(&cfg).unwrap();
    assert_eq!(p.crls.len(), 1);
    assert!(p.require_sct);
    let bad = crate::types::ModelVerifyConfig {
        crls: vec![s("ca-root.der")],
        ..Default::default()
    };
    assert!(Policy::from_config(&bad).is_err());
}
