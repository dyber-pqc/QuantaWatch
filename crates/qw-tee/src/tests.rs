//! Verifier tests. No Nitro, SEV-SNP or TDX hardware is involved: the fixtures
//! are self-generated (`testpki`), with test roots injected through the same
//! trust parameters that carry the pinned AWS / AMD / Intel roots in
//! production. The real AWS, AMD and Intel root certificates are exercised
//! where possible (fingerprint pins, self-signatures, ARK -> ASK RSASSA-PSS
//! and Intel root -> PCK CA ECDSA P-256 signatures).

use crate::testpki::{self, *};
use crate::{nitro, sev, tdx, x509};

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
        (sev::AMD_TURIN_CERT_CHAIN_PEM, "ARK-Turin", "SEV-Turin"),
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
    assert_eq!(t.ark_sha256.len(), 3);
    assert_eq!(t.certs.len(), 6);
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
        collateral: vec![],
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
        collateral: vec![],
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

    ev.platform = "arm-cca".into();
    assert!(crate::verify_evidence(&ev, &DIGEST, &o).is_err());
}

// ---------------------------------------------------------------------------
// Intel TDX
// ---------------------------------------------------------------------------

fn tdx_trust(pki: &IntelPki) -> tdx::TdxTrust {
    tdx::TdxTrust {
        root_sha256: vec![sha256(&pki.root)],
        certs: vec![],
        qe_mrsigner: TEST_QE_MRSIGNER,
        qe_isv_prod_id: tdx::INTEL_TD_QE_ISV_PROD_ID,
        tcb_signer_cn: TEST_TCB_SIGNER_CN.into(),
    }
}

fn tdx_quote_for(pki: &IntelPki, f: impl FnOnce(&mut QuoteSpec)) -> Vec<u8> {
    let mut spec = QuoteSpec::new(padded(&DIGEST));
    f(&mut spec);
    tdx_quote(pki, &spec)
}

fn tdx_err(quote: &[u8], trust: &tdx::TdxTrust) -> String {
    tdx::verify_quote(quote, &DIGEST, trust, NOW).unwrap_err()
}

#[test]
fn pinned_intel_root_is_the_shipped_certificate_and_signs_the_pck_cas() {
    let root = sev::certs_from_pem_or_der(tdx::INTEL_SGX_ROOT_CA_PEM.as_bytes()).unwrap();
    assert_eq!(root.len(), 1);
    // SHA-256 of Intel_SGX_Provisioning_Certification_RootCA.cer as served by
    // certificates.trustedservices.intel.com.
    assert_eq!(
        hex::encode(sha256(&root[0])),
        "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3"
    );
    assert_eq!(hex::encode(sha256(&root[0])), tdx::INTEL_SGX_ROOT_CA_SHA256);
    let c = x509::parse(&root[0]).unwrap();
    assert_eq!(x509::subject_cn(&c), "Intel SGX Root CA");
    // Real ECDSA P-256 / SHA-256 self-signature through our verifier.
    x509::verify_issued_by(&c, &c).unwrap();
    x509::require_ca(&c, "root").unwrap();
    x509::check_validity(&c, NOW, "root").unwrap();

    let cas = sev::certs_from_pem_or_der(tdx::INTEL_SGX_PCK_CA_CHAIN_PEM.as_bytes()).unwrap();
    let names: Vec<_> = cas
        .iter()
        .map(|d| {
            let ca = x509::parse(d).unwrap();
            x509::verify_issued_by(&ca, &c).unwrap();
            x509::require_ca(&ca, "PCK CA").unwrap();
            x509::subject_cn(&ca)
        })
        .collect();
    assert_eq!(
        names,
        vec!["Intel SGX PCK Platform CA", "Intel SGX PCK Processor CA"]
    );

    let trust = tdx::TdxTrust::intel();
    assert_eq!(trust.root_sha256, vec![sha256(&root[0])]);
    assert_eq!(trust.certs.len(), 3);
    assert_eq!(
        hex::encode(trust.qe_mrsigner),
        "dc9e2a7c6f948f17474e34a7fc43ed030f7c1563f1babddf6340c82e0e54a8c5"
    );
    assert_eq!(trust.qe_isv_prod_id, 2);
}

#[test]
fn tdx_quote_verifies_and_reports_measurements() {
    let pki = intel_pki();
    let quote = tdx_quote_for(&pki, |_| {});
    let v = tdx::verify_quote(&quote, &DIGEST, &tdx_trust(&pki), NOW).unwrap();
    assert_eq!(v.version, 4);
    assert_eq!(v.body, "TD 1.0");
    assert_eq!(
        v.chain,
        vec![
            "Test SGX Root CA",
            "Test SGX PCK Platform CA",
            "Test SGX PCK Certificate"
        ]
    );
    assert_eq!(v.root_fingerprint, hex::encode(sha256(&pki.root)));
    assert_eq!(v.fmspc.as_deref(), Some(hex::encode(TDX_FMSPC).as_str()));
    assert_eq!(v.pce_id.as_deref(), Some("0000"));
    assert_eq!(v.mr_td, hex::encode(TDX_MRTD));
    for i in 0..4u8 {
        assert_eq!(v.rtmr(i as u32).unwrap(), hex::encode([0xA0 | i; 48]));
    }
    assert_eq!(v.rtmr(4), None);
    assert_eq!(v.report_data, hex::encode(padded(&DIGEST)));
    assert_eq!(v.tee_tcb_svn, hex::encode([3u8; 16]));
    assert!(v.attributes.sept_ve_disable && !v.attributes.debug);
    assert_eq!(v.qe_mrsigner, hex::encode(TEST_QE_MRSIGNER));
    assert_eq!((v.qe_isv_prod_id, v.qe_isv_svn), (2, 4));
    assert_eq!(v.qe_vendor_id, hex::encode(tdx::INTEL_QE_VENDOR_ID));
    assert_eq!(v.tcb_status, tdx::TcbStatus::NotEvaluated);
    assert_eq!(v.tcb_status.as_str(), "not_evaluated");
    assert!(v.tee_tcb_svn2.is_none() && v.mr_servicetd.is_none());
    assert!(v.warnings.is_empty());
}

#[test]
fn tdx_v5_quotes_verify_and_sgx_bodies_are_refused() {
    let pki = intel_pki();
    for (body_type, name) in [(2, "TD 1.0"), (3, "TD 1.5")] {
        let quote = tdx_quote_for(&pki, |s| {
            s.version = 5;
            s.body_type = body_type;
        });
        let v = tdx::verify_quote(&quote, &DIGEST, &tdx_trust(&pki), NOW).unwrap();
        assert_eq!((v.version, v.body), (5, name));
        assert_eq!(v.mr_td, hex::encode(TDX_MRTD));
        assert_eq!(v.tee_tcb_svn2.is_some(), body_type == 3);
    }
    // Body type 1 is an SGX enclave report.
    let mut quote = tdx_quote_for(&pki, |s| {
        s.version = 5;
        s.body_type = 2;
    });
    quote[48] = 1;
    assert!(tdx_err(&quote, &tdx_trust(&pki)).contains("SGX enclave report"));
    // Declared body size disagrees with the body type.
    let mut quote = tdx_quote_for(&pki, |s| {
        s.version = 5;
        s.body_type = 2;
    });
    quote[48] = 3;
    assert!(tdx_err(&quote, &tdx_trust(&pki)).contains("must be 648 bytes"));
}

#[test]
fn tdx_rejects_the_test_chain_under_the_intel_pin() {
    let pki = intel_pki();
    let quote = tdx_quote_for(&pki, |_| {});
    let mut intel = tdx::TdxTrust::intel();
    intel.qe_mrsigner = TEST_QE_MRSIGNER;
    // Even with the test certificates offered as candidates, they do not end
    // in the pinned Intel root.
    intel.add_certs([pki.inter.clone(), pki.root.clone()]);
    let e = tdx_err(&quote, &intel);
    assert!(
        e.contains("does not chain to a pinned Intel SGX root"),
        "{e}"
    );
}

#[test]
fn tdx_rejects_a_tampered_body() {
    let pki = intel_pki();
    let trust = tdx_trust(&pki);
    let good = tdx_quote_for(&pki, |_| {});
    // MRTD, an RTMR, REPORT_DATA, the header.
    for off in [
        V4_BODY_OFFSET + 136,
        V4_BODY_OFFSET + 400,
        V4_BODY_OFFSET + 520,
        30,
    ] {
        let mut q = good.clone();
        q[off] ^= 1;
        let e = tdx_err(&q, &trust);
        assert!(e.contains("quote signature does not verify"), "{off}: {e}");
    }
    // The quote signature itself.
    let mut q = good.clone();
    q[48 + 584 + 4 + 10] ^= 1;
    assert!(tdx_err(&q, &trust).contains("signature"));
    // A different (valid) attestation key no longer matches the QE binding.
    let mut q = good.clone();
    let other = tdx_quote_for(&pki, |_| {});
    let ak = 48 + 584 + 4 + 64;
    q[ak..ak + 64].copy_from_slice(&other[ak..ak + 64]);
    assert!(tdx_err(&q, &trust).contains("does not bind the attestation key"));
}

#[test]
fn tdx_rejects_a_tampered_qe_report() {
    let pki = intel_pki();
    let trust = tdx_trust(&pki);
    let good = tdx_quote_for(&pki, |_| {});
    for field in [64, 128, 256, 320] {
        let mut q = good.clone();
        q[V4_QE_REPORT_OFFSET + field] ^= 1;
        let e = tdx_err(&q, &trust);
        assert!(e.contains("QE report signature does not verify"), "{e}");
    }
    // The QE report signed by some other key than the PCK.
    let mut q = good.clone();
    q[V4_QE_REPORT_OFFSET + 384 + 5] ^= 1;
    assert!(tdx_err(&q, &trust).contains("QE report signature"));
}

#[test]
fn tdx_rejects_a_wrong_qe_report_binding() {
    let pki = intel_pki();
    let trust = tdx_trust(&pki);
    // QE report data that hashes something else.
    let q = tdx_quote_for(&pki, |s| {
        s.qe_report_data = Some(padded(&sha256(b"another key")));
    });
    assert!(tdx_err(&q, &trust).contains("does not bind the attestation key"));
    // The right hash with non-zero padding.
    let q = tdx_quote_for(&pki, |s| {
        let mut rd = [0u8; 64];
        rd[63] = 1;
        s.qe_report_data = Some(rd);
    });
    assert!(tdx_err(&q, &trust).contains("does not bind the attestation key"));
    // QE authentication data altered after the QE report was signed.
    let mut q = tdx_quote_for(&pki, |_| {});
    q[V4_QE_REPORT_OFFSET + 384 + 64 + 2] ^= 1;
    assert!(tdx_err(&q, &trust).contains("does not bind the attestation key"));
}

#[test]
fn tdx_requires_the_trusted_quoting_enclave() {
    let pki = intel_pki();
    let trust = tdx_trust(&pki);
    let q = tdx_quote_for(&pki, |s| s.qe_mrsigner = [0x66; 32]);
    assert!(tdx_err(&q, &trust).contains("not the trusted TD QE"));
    let q = tdx_quote_for(&pki, |s| s.qe_isv_prod_id = 1);
    assert!(tdx_err(&q, &trust).contains("not the trusted TD QE"));
    // The Intel default pins Intel's TD QE, not the stand-in.
    let mut intel_qe = trust.clone();
    intel_qe.qe_mrsigner = tdx::TdxTrust::intel().qe_mrsigner;
    let q = tdx_quote_for(&pki, |_| {});
    assert!(tdx_err(&q, &intel_qe).contains("not the trusted TD QE"));
    // A debug QE.
    let q = tdx_quote_for(&pki, |s| s.qe_attributes[0] |= 0x02);
    assert!(tdx_err(&q, &trust).contains("debug mode"));
}

#[test]
fn tdx_rejects_a_wrong_root() {
    let pki = intel_pki();
    let quote = tdx_quote_for(&pki, |_| {});
    // An impostor "Test SGX Root CA" (same name, different key) is the only
    // pinned root.
    let rogue_k = TestKey::p256();
    let rogue = issue(
        &Spec::new("Test SGX Root CA", "Test SGX Root CA", true),
        &rogue_k.spki(),
        &rogue_k,
    );
    let mut trust = tdx_trust(&pki);
    trust.root_sha256 = vec![sha256(&rogue)];
    trust.certs = vec![rogue];
    let e = tdx_err(&quote, &trust);
    assert!(
        e.contains("does not chain to a pinned Intel SGX root"),
        "{e}"
    );

    // No pinned root at all among the candidates.
    trust.root_sha256 = vec![[7; 32]];
    assert!(tdx_err(&quote, &trust).contains("no pinned Intel SGX root CA"));
}

#[test]
fn tdx_checks_the_pck_chain() {
    let pki = intel_pki();
    let trust = tdx_trust(&pki);
    let quote = tdx_quote_for(&pki, |_| {});
    // Spec::new certificates are valid 1.6e9 .. 4e9.
    let e = tdx::verify_quote(&quote, &DIGEST, &trust, 4_100_000_000).unwrap_err();
    assert!(e.contains("expired"), "{e}");
    let e = tdx::verify_quote(&quote, &DIGEST, &trust, 1_500_000_000).unwrap_err();
    assert!(e.contains("not yet valid"), "{e}");

    // An expired PCK under a valid CA.
    let mut s = pck_spec();
    s.not_after = NOW - 1;
    let expired = issue(&s, &pki.pck_key.spki(), &pki.inter_key);
    let q = tdx_quote_for(&pki, |s| {
        s.chain_pem = Some(pck_chain_pem(&[&expired, &pki.inter, &pki.root]))
    });
    let e = tdx_err(&q, &trust);
    assert!(
        e.contains("PCK certificate") && e.contains("expired"),
        "{e}"
    );

    // A PCK named as issued by the platform CA but signed by an impostor.
    let impostor = TestKey::p256();
    let fake = issue(&pck_spec(), &pki.pck_key.spki(), &impostor);
    let q = tdx_quote_for(&pki, |s| {
        s.chain_pem = Some(pck_chain_pem(&[&fake, &pki.inter, &pki.root]))
    });
    assert!(tdx_err(&q, &trust).contains("does not chain"));

    // A PCK certificate for a different key than signed the QE report.
    let other = intel_pki();
    let q = tdx_quote_for(&pki, |s| {
        s.chain_pem = Some(pck_chain_pem(&[&other.pck, &other.inter, &other.root]))
    });
    let mut both = trust.clone();
    both.root_sha256.push(sha256(&other.root));
    assert!(tdx_err(&q, &both).contains("QE report signature does not verify"));

    // Intermediate missing from the quote: fails, unless the verifier has it.
    let q = tdx_quote_for(&pki, |s| s.chain_pem = Some(pck_chain_pem(&[&pki.pck])));
    let mut with_root = trust.clone();
    with_root.certs = vec![pki.root.clone()];
    assert!(tdx_err(&q, &with_root).contains("does not chain"));
    with_root.add_certs([pki.inter.clone()]);
    tdx::verify_quote(&q, &DIGEST, &with_root, NOW).unwrap();

    // Only the embedded PEM chain (type 5) is supported.
    let q = tdx_quote_for(&pki, |s| s.cert_data_type = 3);
    assert!(tdx_err(&q, &trust).contains("does not embed its PCK certificate chain"));
}

#[test]
fn tdx_rejects_wrong_report_data() {
    let pki = intel_pki();
    let trust = tdx_trust(&pki);
    let quote = tdx_quote_for(&pki, |_| {});
    let e = tdx::verify_quote(&quote, &[0xCD; 32], &trust, NOW).unwrap_err();
    assert!(e.contains("REPORT_DATA mismatch"), "{e}");
    // The digest followed by non-zero padding is not the binding either.
    let q = tdx_quote_for(&pki, |s| s.report_data[40] = 1);
    assert!(tdx_err(&q, &trust).contains("REPORT_DATA mismatch"));
}

#[test]
fn tdx_flags_debug_and_migratable_tds() {
    let pki = intel_pki();
    let q = tdx_quote_for(&pki, |s| s.td_attributes |= tdx::TD_ATTR_DEBUG);
    let v = tdx::verify_quote(&q, &DIGEST, &tdx_trust(&pki), NOW).unwrap();
    assert!(v.attributes.debug);
    assert_eq!(v.warnings.len(), 1);
    assert!(v.warnings[0].contains("debug mode"), "{:?}", v.warnings);
    let q = tdx_quote_for(&pki, |s| s.td_attributes |= tdx::TD_ATTR_MIGRATABLE);
    let v = tdx::verify_quote(&q, &DIGEST, &tdx_trust(&pki), NOW).unwrap();
    assert!(v.warnings[0].contains("migratable"));
}

#[test]
fn tdx_rejects_truncated_and_garbage_input_without_panicking() {
    let pki = intel_pki();
    let trust = tdx_trust(&pki);
    let good = tdx_quote_for(&pki, |_| {});
    // Every truncation fails cleanly.
    for n in 0..good.len() {
        assert!(
            tdx::verify_quote(&good[..n], &DIGEST, &trust, NOW).is_err(),
            "{n}"
        );
    }
    // Zero padding after the quote is tolerated; anything else is not.
    let mut padded_q = good.clone();
    padded_q.extend([0u8; 64]);
    tdx::verify_quote(&padded_q, &DIGEST, &trust, NOW).unwrap();
    padded_q.push(1);
    assert!(tdx_err(&padded_q, &trust).contains("unexpected bytes"));

    let field = |off: usize, v: &[u8]| {
        let mut q = good.clone();
        q[off..off + v.len()].copy_from_slice(v);
        tdx_err(&q, &trust)
    };
    assert!(field(0, &3u16.to_le_bytes()).contains("version 3"));
    assert!(field(2, &3u16.to_le_bytes()).contains("not ECDSA-256-with-P-256"));
    assert!(field(4, &0u32.to_le_bytes()).contains("not a TDX quote"));
    assert!(field(632, &u32::MAX.to_le_bytes()).contains("truncated"));
    assert!(field(632, &1u32.to_le_bytes()).contains("unexpected bytes"));
    assert!(field(764, &5u16.to_le_bytes()).contains("certification data type 5"));
    assert!(field(766, &u32::MAX.to_le_bytes()).contains("truncated"));
    let auth = V4_QE_REPORT_OFFSET + 384 + 64;
    assert!(field(auth, &u16::MAX.to_le_bytes()).contains("truncated"));
    let pck_len = auth + 2 + 32 + 2;
    assert!(field(pck_len, &0u32.to_le_bytes()).contains("does not match"));

    // Garbage of assorted lengths, and a valid header over garbage.
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for len in [0, 1, 47, 48, 631, 636, 1000, 5000] {
        let mut g: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        assert!(tdx::parse_quote(&g).is_err());
        if len >= 8 {
            g[..8].copy_from_slice(&good[..8]);
            assert!(tdx::verify_quote(&g, &DIGEST, &trust, NOW).is_err());
        }
    }
    // Random single-byte corruption anywhere never panics.
    for _ in 0..300 {
        let mut q = good.clone();
        let i = (next() as usize) % q.len();
        q[i] = next() as u8;
        let _ = tdx::verify_quote(&q, &DIGEST, &trust, NOW);
    }
    // A corrupt PEM chain.
    let q = tdx_quote_for(&pki, |s| {
        s.chain_pem = Some(b"-----BEGIN CERTIFICATE-----\n@@\n".to_vec())
    });
    assert!(tdx_err(&q, &trust).contains("PCK certificate chain"));
    let q = tdx_quote_for(&pki, |s| s.chain_pem = Some(vec![0]));
    assert!(tdx_err(&q, &trust).contains("no certificate"));
}

#[test]
fn tdx_evidence_round_trips_and_binds_signed_measurements() {
    let pki = intel_pki();
    let ev = crate::TeeEvidence {
        platform: crate::PLATFORM_TDX.into(),
        evidence: hex::encode(tdx_quote_for(&pki, |_| {})),
        certs: vec![],
        collateral: vec![],
    };
    // The pinned Intel root rejects the test chain.
    let mut o = crate::VerifyOptions {
        tdx_at: Some(NOW),
        ..Default::default()
    };
    assert!(crate::verify_evidence(&ev, &DIGEST, &o).is_err());
    o.tdx = tdx_trust(&pki);
    let v = crate::verify_evidence(&ev, &DIGEST, &o);
    assert!(matches!(v, Ok(crate::TeeVerdict::Tdx(_))), "{v:?}");
    let ok = v.as_ref().unwrap();
    assert_eq!(ok.platform(), "intel-tdx");
    assert_eq!(ok.identity(), ("tdx-mrtd", hex::encode(TDX_MRTD)));
    assert!(ok.warnings().is_empty());
    assert!(crate::verify_evidence(&ev, &[0; 32], &o).is_err());

    let mut signed = vec![
        ("tee-platform".to_string(), "intel-tdx".to_string()),
        ("tdx-mrtd".to_string(), hex::encode(TDX_MRTD)),
    ];
    for i in 0..3u8 {
        signed.push((format!("tdx-rtmr{i}"), hex::encode([0xA0 | i; 48])));
    }
    crate::check_signed_measurements(&signed, Some(&v)).unwrap();
    // A signed RTMR that differs from the quote.
    let mut bad = signed.clone();
    bad[3].1 = hex::encode([0u8; 48]);
    assert!(crate::check_signed_measurements(&bad, Some(&v))
        .unwrap_err()
        .contains("RTMR1"));
    // An RTMR index the quote does not have.
    let mut bad = signed.clone();
    bad.push(("tdx-rtmr9".into(), "00".into()));
    assert!(crate::check_signed_measurements(&bad, Some(&v)).is_err());
    // A different TD image than the signed MRTD.
    let mut bad = signed.clone();
    bad[1].1 = hex::encode([0u8; 48]);
    assert!(crate::check_signed_measurements(&bad, Some(&v))
        .unwrap_err()
        .contains("differs"));
    // Stripped, or declared as another platform.
    assert!(crate::check_signed_measurements(&signed, None).is_err());
    let sevd = vec![("tee-platform".to_string(), "amd-sev-snp".to_string())];
    assert!(crate::check_signed_measurements(&sevd, Some(&v)).is_err());

    // Extra CA candidates shipped in the evidence: the quote without its
    // intermediate verifies once the evidence carries it.
    let q = tdx_quote_for(&pki, |s| s.chain_pem = Some(pck_chain_pem(&[&pki.pck])));
    let mut ev2 = crate::TeeEvidence {
        platform: crate::PLATFORM_TDX.into(),
        evidence: hex::encode(q),
        certs: vec![],
        collateral: vec![],
    };
    o.tdx.certs = vec![pki.root.clone()];
    assert!(crate::verify_evidence(&ev2, &DIGEST, &o).is_err());
    ev2.certs = vec![hex::encode(&pki.inter)];
    crate::verify_evidence(&ev2, &DIGEST, &o).unwrap();
    ev2.certs = vec!["zz".into()];
    assert!(crate::verify_evidence(&ev2, &DIGEST, &o).is_err());
}

#[test]
fn pck_chain_pem_parsing() {
    let pki = intel_pki();
    let pem = pck_chain_pem(&[&pki.pck, &pki.inter]);
    let certs = tdx::pck_chain_from_pem(&pem).unwrap();
    assert_eq!(certs, vec![pki.pck.clone(), pki.inter.clone()]);
    // Real Intel PEM (the shipped root) parses the same way.
    let root = tdx::pck_chain_from_pem(tdx::INTEL_SGX_ROOT_CA_PEM.as_bytes()).unwrap();
    assert_eq!(hex::encode(sha256(&root[0])), tdx::INTEL_SGX_ROOT_CA_SHA256);
    assert!(tdx::pck_chain_from_pem(b"\0\0\n").is_err());
}
