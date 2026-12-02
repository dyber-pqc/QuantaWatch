//! Verifier tests. No Nitro or SEV-SNP hardware is involved: the fixtures are
//! self-generated (`testpki`), with test roots injected through the same trust
//! parameters that carry the pinned AWS / AMD roots in production. The real
//! AWS and AMD root certificates are exercised where possible (fingerprint
//! pins, self-signatures, ARK -> ASK RSASSA-PSS signatures).

use crate::testpki::{self, *};
use crate::{nitro, sev, x509};

const DIGEST: [u8; 32] = [0xAB; 32];

fn nitro_trust(pki: &NitroPki) -> nitro::NitroTrust {
    nitro::NitroTrust {
        root_sha256: vec![sha256(&pki.root)],
    }
}

fn sev_trust(pki: &AmdPki) -> sev::SevTrust {
    sev::SevTrust {
        ark_sha256: vec![sha256(&pki.ark)],
        certs: vec![pki.ask.clone(), pki.ark.clone()],
    }
}

// ---------------------------------------------------------------------------
// Pinned vendor roots
// ---------------------------------------------------------------------------

#[test]
fn pinned_aws_root_is_the_shipped_certificate_and_self_signed() {
    let der = sev::certs_from_pem_or_der(nitro::AWS_NITRO_ROOT_G1_PEM.as_bytes()).unwrap();
    assert_eq!(der.len(), 1);
    assert_eq!(
        hex::encode(sha256(&der[0])),
        nitro::AWS_NITRO_ROOT_G1_SHA256
    );
    let c = x509::parse(&der[0]).unwrap();
    assert_eq!(x509::subject_cn(&c), "aws.nitro-enclaves");
    // Real ECDSA P-384 / SHA-384 self-signature through our verifier.
    x509::verify_issued_by(&c, &c).unwrap();
    x509::require_ca(&c, "root").unwrap();
    assert_eq!(nitro::NitroTrust::aws().root_sha256, vec![sha256(&der[0])]);
}

#[test]
fn pinned_amd_arks_match_shipped_chains_and_sign_their_asks() {
    for (pem, ark_cn, ask_cn) in [
        (sev::AMD_MILAN_CERT_CHAIN_PEM, "ARK-Milan", "SEV-Milan"),
        (sev::AMD_GENOA_CERT_CHAIN_PEM, "ARK-Genoa", "SEV-Genoa"),
    ] {
        let certs = sev::certs_from_pem_or_der(pem.as_bytes()).unwrap();
        assert_eq!(certs.len(), 2);
        let ask = x509::parse(&certs[0]).unwrap();
        let ark = x509::parse(&certs[1]).unwrap();
        assert_eq!(x509::subject_cn(&ark), ark_cn);
        assert_eq!(x509::subject_cn(&ask), ask_cn);
        let pin = sev::AMD_ARK_SHA256
            .iter()
            .find(|(n, _)| *n == ark_cn)
            .unwrap()
            .1;
        assert_eq!(hex::encode(sha256(&certs[1])), pin);
        // Real RSASSA-PSS / SHA-384 (4096-bit) signatures.
        x509::verify_issued_by(&ark, &ark).unwrap();
        x509::verify_issued_by(&ask, &ark).unwrap();
        x509::require_ca(&ask, "ASK").unwrap();
        assert!(x509::verify_issued_by(&ark, &ask).is_err());
        // One flipped bit in the ASK's signature breaks it.
        let mut bad = certs[0].clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        let bad = x509::parse(&bad).unwrap();
        let e = x509::verify_issued_by(&bad, &ark).unwrap_err();
        assert!(e.contains("does not verify"), "{e}");
    }
    // Milan's ASK is not issued by Genoa's ARK.
    let milan = sev::certs_from_pem_or_der(sev::AMD_MILAN_CERT_CHAIN_PEM.as_bytes()).unwrap();
    let genoa = sev::certs_from_pem_or_der(sev::AMD_GENOA_CERT_CHAIN_PEM.as_bytes()).unwrap();
    let (m_ask, g_ark) = (
        x509::parse(&milan[0]).unwrap(),
        x509::parse(&genoa[1]).unwrap(),
    );
    assert!(x509::verify_issued_by(&m_ask, &g_ark).is_err());
    let t = sev::SevTrust::amd();
    assert_eq!(t.ark_sha256.len(), 2);
    assert_eq!(t.certs.len(), 4);
}

// ---------------------------------------------------------------------------
// AWS Nitro
// ---------------------------------------------------------------------------

#[test]
fn nitro_document_verifies_and_reports_pcrs() {
    let pki = nitro_pki();
    let doc = nitro_document(&pki, &DocSpec::new(&pki, &DIGEST));
    let v = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap();
    assert_eq!(v.module_id, "i-0test-enc0123456789");
    assert_eq!(v.pcr(0), Some(hex::encode([0x11; 48]).as_str()));
    assert_eq!(v.pcr(8), Some(hex::encode([8u8; 48]).as_str()));
    assert_eq!(
        v.chain,
        vec!["test-nitro-root", "test-nitro-zonal", "test-nitro-enclave"]
    );
    assert_eq!(v.validity_checked_at, 1_800_000_000);
    assert_eq!(v.root_fingerprint, hex::encode(sha256(&pki.root)));
    assert!(v.warnings.is_empty());
}

#[test]
fn nitro_untagged_cose_is_accepted() {
    use ciborium::value::Value;
    let pki = nitro_pki();
    let doc = nitro_document(&pki, &DocSpec::new(&pki, &DIGEST));
    let Value::Tag(18, inner) = ciborium::de::from_reader::<Value, _>(doc.as_slice()).unwrap()
    else {
        panic!("tagged")
    };
    let mut untagged = Vec::new();
    ciborium::ser::into_writer(&*inner, &mut untagged).unwrap();
    nitro::verify_document(&untagged, &DIGEST, &nitro_trust(&pki), None).unwrap();
}

#[test]
fn nitro_rejects_the_test_root_under_the_aws_pin() {
    let pki = nitro_pki();
    let doc = nitro_document(&pki, &DocSpec::new(&pki, &DIGEST));
    let e = nitro::verify_document(&doc, &DIGEST, &nitro::NitroTrust::aws(), None).unwrap_err();
    assert!(e.contains("not the pinned AWS Nitro Enclaves root"), "{e}");
}

#[test]
fn nitro_rejects_a_tampered_document() {
    let pki = nitro_pki();
    let good = DocSpec::new(&pki, &DIGEST);
    let protected = protected_es384();
    let sig_over_good = {
        let doc = cose_sign1(&protected, &nitro_payload(&good), pki.leaf_key.ec_key());
        nitro::parse_cose_sign1(&doc).unwrap().signature
    };
    // Same signature, but PCR0 changed in the payload.
    let mut evil = DocSpec::new(&pki, &DIGEST);
    evil.pcr0 = [0x22; 48];
    let v = ciborium::value::Value::Tag(
        18,
        Box::new(ciborium::value::Value::Array(vec![
            ciborium::value::Value::Bytes(protected),
            ciborium::value::Value::Map(vec![]),
            ciborium::value::Value::Bytes(nitro_payload(&evil)),
            ciborium::value::Value::Bytes(sig_over_good),
        ])),
    );
    let mut doc = Vec::new();
    ciborium::ser::into_writer(&v, &mut doc).unwrap();
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("signature does not verify"), "{e}");

    // A flipped bit in the encoded signature is caught the same way.
    let mut doc = nitro_document(&pki, &good);
    let n = doc.len();
    doc[n - 1] ^= 1;
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("signature does not verify"), "{e}");
}

#[test]
fn nitro_rejects_wrong_or_missing_nonce() {
    let pki = nitro_pki();
    let doc = nitro_document(&pki, &DocSpec::new(&pki, &DIGEST));
    let e = nitro::verify_document(&doc, &[0xCD; 32], &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("nonce mismatch"), "{e}");

    let mut d = DocSpec::new(&pki, &DIGEST);
    d.nonce = None;
    let doc = nitro_document(&pki, &d);
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("no nonce"), "{e}");

    let mut d = DocSpec::new(&pki, &DIGEST);
    d.user_data = Some(vec![0; 32]);
    let doc = nitro_document(&pki, &d);
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("user_data"), "{e}");
}

#[test]
fn nitro_rejects_a_broken_chain() {
    let pki = nitro_pki();
    let other = nitro_pki();
    // Bundle names the right root, but the intermediate is from another PKI:
    // its signature does not verify under our root.
    let mut d = DocSpec::new(&pki, &DIGEST);
    d.cabundle = vec![pki.root.clone(), other.inter.clone()];
    let doc = nitro_document(&pki, &d);
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("broken certificate chain at cabundle[1]"), "{e}");

    // Intermediate missing entirely: leaf is not issued by the root.
    let mut d = DocSpec::new(&pki, &DIGEST);
    d.cabundle = vec![pki.root.clone()];
    let doc = nitro_document(&pki, &d);
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("signing certificate"), "{e}");

    // A leaf certified by someone else's intermediate.
    let mut d = DocSpec::new(&pki, &DIGEST);
    d.certificate = other.leaf.clone();
    let doc = cose_sign1(
        &protected_es384(),
        &nitro_payload(&d),
        other.leaf_key.ec_key(),
    );
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("broken certificate chain"), "{e}");
}

#[test]
fn nitro_rejects_a_wrong_root() {
    let pki = nitro_pki();
    let rogue = nitro_pki();
    // A self-consistent document under a different root.
    let doc = nitro_document(&rogue, &DocSpec::new(&rogue, &DIGEST));
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("not the pinned"), "{e}");
    // The pinned root placed in cabundle[0] over a rogue chain.
    let mut d = DocSpec::new(&rogue, &DIGEST);
    d.cabundle[0] = pki.root.clone();
    let doc = nitro_document(&rogue, &d);
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("broken certificate chain"), "{e}");
}

#[test]
fn nitro_checks_certificate_validity_and_ca_flags() {
    // Leaf that expired before the document timestamp.
    let root_k = TestKey::ec();
    let leaf_k = TestKey::ec();
    let root = issue(&Spec::new("r", "r", true), &root_k.spki(), &root_k);
    let mut ls = Spec::new("leaf", "r", false);
    ls.not_after = 1_700_000_000;
    let leaf = issue(&ls, &leaf_k.spki(), &root_k);
    let pki = NitroPki {
        root: root.clone(),
        inter: root.clone(),
        leaf: leaf.clone(),
        leaf_key: leaf_k,
    };
    let mut d = DocSpec::new(&pki, &DIGEST);
    d.cabundle = vec![root.clone()];
    let doc = nitro_document(&pki, &d);
    let trust = nitro_trust(&pki);
    let e = nitro::verify_document(&doc, &DIGEST, &trust, None).unwrap_err();
    assert!(e.contains("expired"), "{e}");
    // Evaluated at an earlier time it is fine.
    nitro::verify_document(&doc, &DIGEST, &trust, Some(1_650_000_000)).unwrap();

    // An intermediate that is not a CA may not issue the leaf.
    let inter_k = TestKey::ec();
    let leaf_k = TestKey::ec();
    let inter = issue(&Spec::new("i", "r", false), &inter_k.spki(), &root_k);
    let leaf = issue(&Spec::new("leaf", "i", false), &leaf_k.spki(), &inter_k);
    let pki = NitroPki {
        root: root.clone(),
        inter: inter.clone(),
        leaf,
        leaf_key: leaf_k,
    };
    let doc = nitro_document(&pki, &DocSpec::new(&pki, &DIGEST));
    let e = nitro::verify_document(&doc, &DIGEST, &trust, None).unwrap_err();
    assert!(e.contains("not a CA"), "{e}");
}

#[test]
fn nitro_rejects_non_es384_and_flags_debug_enclaves() {
    let pki = nitro_pki();
    let mut protected = Vec::new();
    ciborium::ser::into_writer(
        &ciborium::value::Value::Map(vec![(
            ciborium::value::Value::Integer(1.into()),
            ciborium::value::Value::Integer((-7).into()),
        )]),
        &mut protected,
    )
    .unwrap();
    let d = DocSpec::new(&pki, &DIGEST);
    let doc = cose_sign1(&protected, &nitro_payload(&d), pki.leaf_key.ec_key());
    let e = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap_err();
    assert!(e.contains("not ES384"), "{e}");

    let mut d = DocSpec::new(&pki, &DIGEST);
    d.pcr0 = [0; 48];
    let doc = nitro_document(&pki, &d);
    let v = nitro::verify_document(&doc, &DIGEST, &nitro_trust(&pki), None).unwrap();
    assert!(v.warnings[0].contains("debug mode"));

    assert!(nitro::verify_document(b"\x01\x02", &DIGEST, &nitro_trust(&pki), None).is_err());
}

#[test]
fn nsm_request_and_response_encoding() {
    use ciborium::value::Value;
    let req = nitro::nsm_attestation_request(Some(&[1, 2]), Some(&[3]));
    let v: Value = ciborium::de::from_reader(req.as_slice()).unwrap();
    let Value::Map(m) = v else { panic!() };
    assert_eq!(m[0].0, Value::Text("Attestation".into()));
    let Value::Map(inner) = &m[0].1 else { panic!() };
    assert!(inner.contains(&(Value::Text("nonce".into()), Value::Bytes(vec![3]))));
    assert!(inner.contains(&(Value::Text("user_data".into()), Value::Bytes(vec![1, 2]))));
    assert!(inner.contains(&(Value::Text("public_key".into()), Value::Null)));

    let mut ok = Vec::new();
    ciborium::ser::into_writer(
        &Value::Map(vec![(
            Value::Text("Attestation".into()),
            Value::Map(vec![(
                Value::Text("document".into()),
                Value::Bytes(vec![9, 9]),
            )]),
        )]),
        &mut ok,
    )
    .unwrap();
    ok.extend_from_slice(&[0; 16]); // driver buffers may be zero padded
    assert_eq!(nitro::nsm_attestation_response(&ok).unwrap(), vec![9, 9]);
    let mut arr = Vec::new();
    ciborium::ser::into_writer(
        &Value::Map(vec![(
            Value::Text("Attestation".into()),
            Value::Map(vec![(
                Value::Text("document".into()),
                Value::Array(vec![Value::Integer(7.into()), Value::Integer(200.into())]),
            )]),
        )]),
        &mut arr,
    )
    .unwrap();
    assert_eq!(nitro::nsm_attestation_response(&arr).unwrap(), vec![7, 200]);
    let mut err = Vec::new();
    ciborium::ser::into_writer(
        &Value::Map(vec![(
            Value::Text("Error".into()),
            Value::Text("InvalidArgument".into()),
        )]),
        &mut err,
    )
    .unwrap();
    assert!(nitro::nsm_attestation_response(&err)
        .unwrap_err()
        .contains("InvalidArgument"));
}

// ---------------------------------------------------------------------------
// AMD SEV-SNP
// ---------------------------------------------------------------------------

const NOW: i64 = 1_800_000_000;

#[test]
fn snp_report_verifies_and_reports_measurement_tcb_policy() {
    let pki = amd_pki();
    let report = snp_report(&pki, &padded(&DIGEST));
    let v = sev::verify_report(&report, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap();
    assert_eq!(v.signing_key, "VCEK");
    assert_eq!(v.product_root, "ARK-Test");
    assert_eq!(v.chain, vec!["ARK-Test", "SEV-Test", "SEV-VCEK"]);
    assert_eq!(v.measurement, hex::encode([0x5A; 48]));
    assert_eq!(v.reported_tcb, sev::TcbVersion::from_raw(TCB));
    assert_eq!(
        (
            v.reported_tcb.boot_loader,
            v.reported_tcb.snp,
            v.reported_tcb.microcode
        ),
        (3, 8, 115)
    );
    assert_eq!(v.firmware_version, (1, 55, 21));
    assert!(v.policy_flags.smt_allowed && !v.policy_flags.debug_allowed);
    assert_eq!(v.chip_id, hex::encode(CHIP_ID));
    assert!(v.warnings.is_empty());
}

#[test]
fn snp_rejects_the_test_chain_under_the_amd_pins() {
    let pki = amd_pki();
    let report = snp_report(&pki, &padded(&DIGEST));
    let mut amd = sev::SevTrust::amd();
    // Even with the test certificates offered as candidates, they do not end
    // in a pinned AMD ARK.
    amd.add_certs([pki.ask.clone(), pki.ark.clone()]);
    let e = sev::verify_report(&report, &pki.vcek, &DIGEST, &amd, NOW).unwrap_err();
    assert!(e.contains("does not chain to a pinned AMD root"), "{e}");
}

#[test]
fn snp_rejects_a_tampered_report() {
    let pki = amd_pki();
    let mut report = snp_report(&pki, &padded(&DIGEST));
    report[0x90] ^= 1; // measurement
    let e = sev::verify_report(&report, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap_err();
    assert!(e.contains("signature does not verify"), "{e}");

    let mut report = snp_report(&pki, &padded(&DIGEST));
    report[0x2A0] ^= 1; // signature R
    assert!(sev::verify_report(&report, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).is_err());

    let mut report = snp_report(&pki, &padded(&DIGEST));
    report[0x2A0 + 60] = 1; // R component beyond 384 bits
    let e = sev::verify_report(&report, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap_err();
    assert!(e.contains("exceeds 384 bits"), "{e}");

    let e =
        sev::verify_report(&report[..100], &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap_err();
    assert!(e.contains("1184 bytes"), "{e}");
}

#[test]
fn snp_rejects_wrong_report_data() {
    let pki = amd_pki();
    let report = snp_report(&pki, &padded(&DIGEST));
    let e = sev::verify_report(&report, &pki.vcek, &[0xCD; 32], &sev_trust(&pki), NOW).unwrap_err();
    assert!(e.contains("REPORT_DATA mismatch"), "{e}");

    // The digest followed by non-zero padding is not the binding either.
    let mut rd = padded(&DIGEST);
    rd[63] = 1;
    let report = snp_report(&pki, &rd);
    let e = sev::verify_report(&report, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap_err();
    assert!(e.contains("REPORT_DATA mismatch"), "{e}");
}

#[test]
fn snp_rejects_a_broken_chain() {
    let pki = amd_pki();
    let report = snp_report(&pki, &padded(&DIGEST));
    // ASK missing from the candidates.
    let trust = sev::SevTrust {
        ark_sha256: vec![sha256(&pki.ark)],
        certs: vec![pki.ark.clone()],
    };
    let e = sev::verify_report(&report, &pki.vcek, &DIGEST, &trust, NOW).unwrap_err();
    assert!(e.contains("does not chain"), "{e}");

    // A VCEK named as issued by the ASK but signed by an impostor key.
    let impostor = TestKey::ec();
    let mut s = Spec::new("SEV-VCEK", "SEV-Test", false);
    s.extensions = vcek_extensions(&CHIP_ID, TCB);
    let fake_vcek = issue(&s, &pki.vcek_key.spki(), &impostor);
    let e = sev::verify_report(&report, &fake_vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap_err();
    assert!(e.contains("does not chain"), "{e}");

    // The right chain, but a VCEK for a different key than signed the report.
    let other = amd_pki();
    let e = sev::verify_report(&report, &other.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap_err();
    assert!(e.contains("signature does not verify"), "{e}");
}

#[test]
fn snp_rejects_a_wrong_root() {
    let pki = amd_pki();
    let report = snp_report(&pki, &padded(&DIGEST));
    // An impostor "ARK-Test" (same name, different key) is the only pinned root.
    let rogue_k = TestKey::ec();
    let rogue_ark = issue(
        &Spec::new("ARK-Test", "ARK-Test", true),
        &rogue_k.spki(),
        &rogue_k,
    );
    let trust = sev::SevTrust {
        ark_sha256: vec![sha256(&rogue_ark)],
        certs: vec![pki.ask.clone(), rogue_ark, pki.ark.clone()],
    };
    let e = sev::verify_report(&report, &pki.vcek, &DIGEST, &trust, NOW).unwrap_err();
    assert!(e.contains("does not chain to a pinned AMD root"), "{e}");

    // No pinned root at all among the candidates.
    let trust = sev::SevTrust {
        ark_sha256: vec![[7; 32]],
        certs: vec![pki.ask.clone(), pki.ark.clone()],
    };
    let e = sev::verify_report(&report, &pki.vcek, &DIGEST, &trust, NOW).unwrap_err();
    assert!(e.contains("no pinned AMD root key"), "{e}");
}

#[test]
fn snp_vcek_must_match_chip_and_tcb() {
    let report_pki = amd_pki();
    // Same VCEK key, but a certificate for another chip.
    let mut s = Spec::new("SEV-VCEK", "SEV-Test", false);
    s.extensions = vcek_extensions(&[0xC2; 64], TCB);
    let ask_k = TestKey::Rsa(Box::new(rsa_test_ask_key()));
    let wrong_chip = issue(&s, &report_pki.vcek_key.spki(), &ask_k);
    let report = snp_report(&report_pki, &padded(&DIGEST));
    let e = sev::verify_report(&report, &wrong_chip, &DIGEST, &sev_trust(&report_pki), NOW)
        .unwrap_err();
    assert!(e.contains("hwID"), "{e}");

    // ... or for another TCB (snpSPL 9 instead of 8).
    let mut s = Spec::new("SEV-VCEK", "SEV-Test", false);
    s.extensions = vcek_extensions(&CHIP_ID, u64::from_le_bytes([3, 0, 0, 0, 0, 0, 9, 115]));
    let wrong_tcb = issue(&s, &report_pki.vcek_key.spki(), &ask_k);
    let e =
        sev::verify_report(&report, &wrong_tcb, &DIGEST, &sev_trust(&report_pki), NOW).unwrap_err();
    assert!(e.contains("snpSPL"), "{e}");

    // A VCEK without the AMD extensions is refused.
    let bare = issue(
        &Spec::new("SEV-VCEK", "SEV-Test", false),
        &report_pki.vcek_key.spki(),
        &ask_k,
    );
    let e = sev::verify_report(&report, &bare, &DIGEST, &sev_trust(&report_pki), NOW).unwrap_err();
    assert!(e.contains("hwID"), "{e}");
}

fn rsa_test_ask_key() -> rsa::RsaPrivateKey {
    // testpki caches (ARK, ASK); reuse the ASK so the chain itself is valid.
    testpki::cached_ask_key()
}

#[test]
fn snp_checks_validity_signature_algo_and_signing_key() {
    let pki = amd_pki();
    let report = snp_report(&pki, &padded(&DIGEST));
    // Spec::new certificates expire at 4e9.
    let e = sev::verify_report(&report, &pki.vcek, &DIGEST, &sev_trust(&pki), 4_100_000_000)
        .unwrap_err();
    assert!(e.contains("expired"), "{e}");

    let mut r = snp_report_body(&padded(&DIGEST));
    r[0x34] = 2;
    sign_report(&mut r, pki.vcek_key.ec_key());
    let e = sev::verify_report(&r, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap_err();
    assert!(e.contains("signature algorithm"), "{e}");

    let mut r = snp_report_body(&padded(&DIGEST));
    r[0x48] = 7 << 2; // SIGNING_KEY = none
    sign_report(&mut r, pki.vcek_key.ec_key());
    let e = sev::verify_report(&r, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap_err();
    assert!(e.contains("SIGNING_KEY=7"), "{e}");

    // Debug policy is verified but flagged.
    let mut r = snp_report_body(&padded(&DIGEST));
    r[0x08..0x10].copy_from_slice(&(0x3_0000u64 | 1 << 19).to_le_bytes());
    sign_report(&mut r, pki.vcek_key.ec_key());
    let v = sev::verify_report(&r, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap();
    assert!(v.policy_flags.debug_allowed);
    assert!(v.warnings[0].contains("debugging"));
}

#[test]
fn snp_report_response_parsing() {
    let mut resp = vec![0u8; 4000];
    resp[4..8].copy_from_slice(&(sev::REPORT_LEN as u32).to_le_bytes());
    resp[0x20] = 0x42;
    let r = sev::parse_report_response(&resp).unwrap();
    assert_eq!(r.len(), sev::REPORT_LEN);
    assert_eq!(r[0], 0x42);
    resp[0] = 0x16; // SEV firmware error status
    assert!(sev::parse_report_response(&resp)
        .unwrap_err()
        .contains("status 0x16"));
}

// ---------------------------------------------------------------------------
// TeeEvidence end to end
// ---------------------------------------------------------------------------

fn opts_for(nitro_pki: Option<&NitroPki>, amd: Option<&AmdPki>) -> crate::VerifyOptions {
    let mut o = crate::VerifyOptions::default();
    if let Some(p) = nitro_pki {
        o.nitro = nitro_trust(p);
    }
    if let Some(p) = amd {
        o.sev = sev_trust(p);
        o.sev_at = Some(NOW);
    }
    o
}

#[test]
fn evidence_round_trips_and_binds_signed_measurements() {
    let npki = nitro_pki();
    let ev = crate::TeeEvidence {
        platform: crate::PLATFORM_NITRO.into(),
        evidence: hex::encode(nitro_document(&npki, &DocSpec::new(&npki, &DIGEST))),
        certs: vec![],
    };
    let json = serde_json::to_string(&ev).unwrap();
    assert!(json.contains("\"platform\":\"aws-nitro\"") && !json.contains("certs"));
    let ev: crate::TeeEvidence = serde_json::from_str(&json).unwrap();
    let v = crate::verify_evidence(&ev, &DIGEST, &opts_for(Some(&npki), None));
    let pcr0 = hex::encode([0x11; 48]);
    let signed = vec![
        ("tee-platform".to_string(), "aws-nitro".to_string()),
        ("nitro-pcr0".to_string(), pcr0.clone()),
    ];
    crate::check_signed_measurements(&signed, Some(&v)).unwrap();
    // Stripped evidence.
    assert!(crate::check_signed_measurements(&signed, None)
        .unwrap_err()
        .contains("stripped"));
    // Evidence nobody declared.
    assert!(crate::check_signed_measurements(&[], Some(&v)).is_err());
    // Evidence from a different enclave image than the signed PCR0.
    let other = vec![
        ("tee-platform".to_string(), "aws-nitro".to_string()),
        ("nitro-pcr0".to_string(), "00".repeat(48)),
    ];
    assert!(crate::check_signed_measurements(&other, Some(&v))
        .unwrap_err()
        .contains("differs"));
    // Every signed PCR is checked, not only PCR0.
    let mut pcr8 = signed.clone();
    pcr8.push(("nitro-pcr8".to_string(), hex::encode([8u8; 48])));
    crate::check_signed_measurements(&pcr8, Some(&v)).unwrap();
    pcr8.last_mut().unwrap().1 = hex::encode([9u8; 48]);
    assert!(crate::check_signed_measurements(&pcr8, Some(&v))
        .unwrap_err()
        .contains("PCR8"));
    // Wrong platform declared.
    let sevd = vec![("tee-platform".to_string(), "amd-sev-snp".to_string())];
    assert!(crate::check_signed_measurements(&sevd, Some(&v)).is_err());
    // No TEE at all: fine.
    crate::check_signed_measurements(&[], None).unwrap();
}

#[test]
fn sev_evidence_uses_embedded_or_supplied_vcek() {
    let pki = amd_pki();
    let report = snp_report(&pki, &padded(&DIGEST));
    let mut ev = crate::TeeEvidence {
        platform: crate::PLATFORM_SEV_SNP.into(),
        evidence: hex::encode(&report),
        certs: vec![hex::encode(&pki.vcek)],
    };
    let o = opts_for(None, Some(&pki));
    let v = crate::verify_evidence(&ev, &DIGEST, &o).unwrap();
    assert_eq!(
        v.identity(),
        ("sev-snp-measurement", hex::encode([0x5A; 48]))
    );

    // Without a VCEK the error names the KDS URL to fetch it from.
    ev.certs.clear();
    let e = crate::verify_evidence(&ev, &DIGEST, &o).unwrap_err();
    assert!(e.contains("kdsintf.amd.com/vcek/v1/Milan/c1c1"), "{e}");
    assert!(e.contains("blSPL=3&teeSPL=0&snpSPL=8&ucodeSPL=115"), "{e}");
    // Supplied out of band.
    let mut o2 = o.clone();
    o2.sev_ek_cert = Some(pki.vcek.clone());
    crate::verify_evidence(&ev, &DIGEST, &o2).unwrap();

    // The evidence can also ship the ASK; trust still comes from the ARK pin.
    let mut o3 = o.clone();
    o3.sev.certs = vec![pki.ark.clone()];
    ev.certs = vec![hex::encode(&pki.vcek), hex::encode(&pki.ask)];
    crate::verify_evidence(&ev, &DIGEST, &o3).unwrap();

    ev.platform = "intel-tdx".into();
    assert!(crate::verify_evidence(&ev, &DIGEST, &o).is_err());
}
