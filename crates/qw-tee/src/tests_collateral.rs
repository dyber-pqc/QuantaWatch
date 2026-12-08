//! Collateral tests: Intel PCS TCB Info / QE Identity / CRLs, the TDX
//! TCB-level algorithm, AMD KDS CRLs, Turin, and the fetch / cache logic.
//!
//! Two kinds of fixtures, neither touching the network:
//!
//! * **Real vendor collateral** in `testdata/` (Intel PCS v4 for FMSPC
//!   `00806F050000`, AMD KDS CRLs), fetched once and committed with its
//!   provenance in `testdata/README.md`. It exercises the signature, CRL and
//!   TCB-level code against what Intel and AMD actually serve, chained to the
//!   pinned roots. No real TDX quote or SEV-SNP report is involved: a real
//!   PCK certificate would be needed for that, so the full quote pipeline
//!   runs on the generated PKI.
//! * **Generated PKI** (`testpki`): complete collateral for the test root,
//!   plus negatives (tampered signatures, revoked certificates, stale
//!   documents, out-of-date TCB levels).

use std::cell::RefCell;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Wake, Waker};

use crate::collateral::Collateral;
use crate::fetch::{self, HttpResponse};
use crate::pcs::{self, PlatformTcb, TcbPolicy, TcbStatus};
use crate::testpki::*;
use crate::{crl, sev, tdx, time, x509};

const DIGEST: [u8; 32] = [0xAB; 32];
const NOW: i64 = 1_800_000_000;

const REAL_TCB_INFO: &[u8] = include_bytes!("../testdata/intel-pcs/tdx_tcb_info_00806F050000.json");
const REAL_QE_IDENTITY: &[u8] = include_bytes!("../testdata/intel-pcs/tdx_qe_identity.json");
const REAL_TCB_CHAIN: &[u8] = include_bytes!("../testdata/intel-pcs/tcb_signing_chain.pem");
const REAL_PCK_CRL_PLATFORM: &[u8] = include_bytes!("../testdata/intel-pcs/pck_crl_platform.pem");
const REAL_PCK_CRL_PROCESSOR: &[u8] = include_bytes!("../testdata/intel-pcs/pck_crl_processor.pem");
const REAL_ROOT_CA_CRL: &[u8] = include_bytes!("../testdata/intel-pcs/root_ca_crl.der");
const REAL_KDS_CRLS: [(&str, &[u8]); 3] = [
    ("Milan", include_bytes!("../testdata/amd-kds/Milan.crl")),
    ("Genoa", include_bytes!("../testdata/amd-kds/Genoa.crl")),
    ("Turin", include_bytes!("../testdata/amd-kds/Turin.crl")),
];

/// A day after the Intel fixtures were fetched: every document is fresh.
fn fixture_at() -> i64 {
    time::parse_rfc3339("2026-12-09T00:00:00Z").unwrap()
}

fn tdx_trust(pki: &IntelPki) -> tdx::TdxTrust {
    tdx::TdxTrust {
        root_sha256: vec![sha256(&pki.root)],
        certs: vec![],
        qe_mrsigner: TEST_QE_MRSIGNER,
        qe_isv_prod_id: tdx::INTEL_TD_QE_ISV_PROD_ID,
        tcb_signer_cn: TEST_TCB_SIGNER_CN.into(),
    }
}

fn quote_for(pki: &IntelPki, f: impl FnOnce(&mut QuoteSpec)) -> Vec<u8> {
    let mut spec = QuoteSpec::new(padded(&DIGEST));
    f(&mut spec);
    tdx_quote(pki, &spec)
}

fn verify(
    pki: &IntelPki,
    quote: &[u8],
    c: &Collateral,
    policy: &TcbPolicy,
) -> Result<tdx::TdxVerdict, String> {
    tdx::verify_quote_with(quote, &DIGEST, &tdx_trust(pki), Some(c), policy, NOW)
}

/// The PEM certificates of a chain file.
fn pem_certs(b: &[u8]) -> Vec<Vec<u8>> {
    sev::certs_from_pem_or_der(b).unwrap()
}

fn intel_root_and_cas() -> (Vec<u8>, Vec<Vec<u8>>) {
    let root = pem_certs(tdx::INTEL_SGX_ROOT_CA_PEM.as_bytes()).remove(0);
    (root, pem_certs(tdx::INTEL_SGX_PCK_CA_CHAIN_PEM.as_bytes()))
}

/// The real TCB signing key, after checking its certificate chains to the
/// pinned root.
fn real_tcb_signer() -> p256::ecdsa::VerifyingKey {
    let (root_der, _) = intel_root_and_cas();
    let root = x509::parse(&root_der).unwrap();
    let chain = pem_certs(REAL_TCB_CHAIN);
    assert_eq!(chain.len(), 2);
    assert_eq!(
        chain[1], root_der,
        "the issuer chain ends in the pinned root"
    );
    let signer = x509::parse(&chain[0]).unwrap();
    assert_eq!(x509::subject_cn(&signer), tdx::INTEL_TCB_SIGNING_CN);
    x509::verify_issued_by(&signer, &root).unwrap();
    x509::check_validity(&signer, fixture_at(), "TCB signer").unwrap();
    x509::p256_key(&signer).unwrap()
}

// ---------------------------------------------------------------------------
// Real Intel PCS collateral
// ---------------------------------------------------------------------------

#[test]
fn real_intel_tcb_info_and_qe_identity_verify_under_the_pinned_root() {
    let key = real_tcb_signer();
    let info = pcs::verify_tcb_info(REAL_TCB_INFO, &key).unwrap();
    assert_eq!((info.id.as_str(), info.version), ("TDX", 3));
    assert_eq!(info.fmspc, "00806F050000");
    assert_eq!(info.pce_id, "0000");
    assert_eq!(info.tcb_evaluation_data_number, 20);
    assert_eq!(info.tcb_levels.len(), 6);
    assert_eq!(info.tdx_module_identities.len(), 2);
    assert_eq!(info.issue_date, "2026-12-08T07:26:39Z");

    let qe = pcs::verify_qe_identity(REAL_QE_IDENTITY, &key).unwrap();
    assert_eq!((qe.id.as_str(), qe.version, qe.isvprodid), ("TD_QE", 2, 2));
    // Cross-check of the pinned TD QE identity against Intel's signed one.
    assert_eq!(qe.mrsigner.to_ascii_lowercase(), tdx::INTEL_TD_QE_MRSIGNER);
    assert_eq!(qe.isvprodid, tdx::INTEL_TD_QE_ISV_PROD_ID);

    // One changed byte in the body, or in the signature, fails.
    let s = std::str::from_utf8(REAL_TCB_INFO).unwrap();
    let tampered = s.replacen(
        "\"tcbEvaluationDataNumber\":20",
        "\"tcbEvaluationDataNumber\":21",
        1,
    );
    assert_ne!(tampered, s);
    let e = pcs::verify_tcb_info(tampered.as_bytes(), &key).unwrap_err();
    assert!(e.contains("signature does not verify"), "{e}");
    let sig_at = s.rfind("\"signature\":\"").unwrap() + 14;
    let mut t = s.as_bytes().to_vec();
    t[sig_at] = if t[sig_at] == b'0' { b'1' } else { b'0' };
    assert!(pcs::verify_tcb_info(&t, &key).is_err());
    let q = std::str::from_utf8(REAL_QE_IDENTITY).unwrap().replacen(
        "\"isvprodid\":2",
        "\"isvprodid\":3",
        1,
    );
    assert!(pcs::verify_qe_identity(q.as_bytes(), &key)
        .unwrap_err()
        .contains("does not verify"));
    // The QE Identity is not accepted as a TCB Info, nor vice versa.
    assert!(pcs::verify_tcb_info(REAL_QE_IDENTITY, &key).is_err());
    // Signed by Intel, but not under a test key.
    let other = TestKey::p256();
    assert!(pcs::verify_tcb_info(REAL_TCB_INFO, other.p256_key().verifying_key()).is_err());
}

#[test]
fn real_intel_crls_verify_against_the_pinned_root_and_its_cas() {
    let (root_der, cas) = intel_root_and_cas();
    let root = x509::parse(&root_der).unwrap();
    let platform = x509::parse(&cas[0]).unwrap();
    let processor = x509::parse(&cas[1]).unwrap();
    let at = fixture_at();

    let root_crl = crl::verify_crl(&crl::crl_der(REAL_ROOT_CA_CRL).unwrap(), &root).unwrap();
    assert_eq!(root_crl.info.issuer, "Intel SGX Root CA");
    crl::check_fresh(
        "root CRL",
        root_crl.info.this_update,
        root_crl.info.next_update,
        at,
    )
    .unwrap();
    // Neither Intel PCK CA is revoked.
    assert!(!root_crl.revokes(&platform) && !root_crl.revokes(&processor));

    for (pem, ca, cn) in [
        (
            REAL_PCK_CRL_PLATFORM,
            &platform,
            "Intel SGX PCK Platform CA",
        ),
        (
            REAL_PCK_CRL_PROCESSOR,
            &processor,
            "Intel SGX PCK Processor CA",
        ),
    ] {
        let der = crl::crl_der(pem).unwrap();
        let v = crl::verify_crl(&der, ca).unwrap();
        assert_eq!(v.info.issuer, cn);
        assert!(v.info.entries > 0, "Intel's PCK CRLs list revoked PCKs");
        crl::check_fresh("PCK CRL", v.info.this_update, v.info.next_update, at).unwrap();
        // Two months later it is stale.
        let e = crl::check_fresh(
            "PCK CRL",
            v.info.this_update,
            v.info.next_update,
            at + 60 * 86_400,
        )
        .unwrap_err();
        assert!(e.contains("stale"), "{e}");
        // Not issued by the root, nor by the other CA.
        assert!(crl::verify_crl(&der, &root).is_err());
    }
    let der = crl::crl_der(REAL_PCK_CRL_PLATFORM).unwrap();
    assert!(crl::verify_crl(&der, &processor)
        .unwrap_err()
        .contains("issuer name"));
    // A flipped signature bit fails.
    let mut bad = der.clone();
    let n = bad.len();
    bad[n - 2] ^= 1;
    assert!(crl::verify_crl(&bad, &platform).is_err());
}

fn real_platform(sgx: [u8; 16], pce_svn: u16, tee_tcb_svn: [u8; 16]) -> PlatformTcb {
    PlatformTcb {
        fmspc: [0x00, 0x80, 0x6F, 0x05, 0x00, 0x00],
        pce_id: [0, 0],
        sgx_components: sgx,
        pce_svn,
        tee_tcb_svn,
        mrsigner_seam: [0; 48],
        seam_attributes: 0,
    }
}

fn svn(head: &[u8]) -> [u8; 16] {
    let mut s = [0u8; 16];
    s[..head.len()].copy_from_slice(head);
    s
}

#[test]
fn real_intel_tcb_levels_evaluate_like_intel_qvl() {
    let info = pcs::verify_tcb_info(REAL_TCB_INFO, &real_tcb_signer()).unwrap();
    let top = svn(&[9, 9, 2, 2, 4, 1, 0, 6]);

    // Latest everything: TDX module 3.x SVN 5 (TDX_03 UpToDate), late
    // microcode SVN 9.
    let m = pcs::match_platform(&info, &real_platform(top, 11, svn(&[5, 3, 9]))).unwrap();
    assert_eq!(m.status, TcbStatus::UpToDate);
    assert_eq!(m.tcb_date, "2025-08-13T00:00:00Z");
    assert!(m.advisory_ids.is_empty());
    assert_eq!(m.module_identity.as_deref(), Some("TDX_03"));
    assert_eq!(m.module_status, Some(TcbStatus::UpToDate));

    // One microcode SVN behind: the 2025-05-14 level, OutOfDate, with its
    // advisories.
    let m = pcs::match_platform(&info, &real_platform(top, 11, svn(&[5, 3, 8]))).unwrap();
    assert_eq!(m.status, TcbStatus::OutOfDate);
    assert_eq!(
        m.advisory_ids,
        [
            "INTEL-SA-01192",
            "INTEL-SA-01245",
            "INTEL-SA-01312",
            "INTEL-SA-01313"
        ]
    );
    // An old SGX TCB likewise.
    let m = pcs::match_platform(
        &info,
        &real_platform(svn(&[7, 7, 2, 2, 3, 1, 0, 3]), 11, svn(&[5, 3, 9])),
    )
    .unwrap();
    assert_eq!(
        (m.status, m.tcb_date.as_str()),
        (TcbStatus::OutOfDate, "2024-03-13T00:00:00Z")
    );
    assert!(m.advisory_ids.contains(&"INTEL-SA-01010".to_string()));

    // TDX module 3.x at SVN 3: the module identity is OutOfDate, which lowers
    // an UpToDate platform to OutOfDate.
    let m = pcs::match_platform(&info, &real_platform(top, 11, svn(&[3, 3, 9]))).unwrap();
    assert_eq!(m.status, TcbStatus::UpToDate);
    assert_eq!(m.module_status, Some(TcbStatus::OutOfDate));
    assert_eq!(
        pcs::converge(m.status, TcbStatus::OutOfDate),
        TcbStatus::OutOfDate
    );
    // TDX module 1.x at SVN 11 is UpToDate under TDX_01.
    let m = pcs::match_platform(&info, &real_platform(top, 11, svn(&[11, 1, 9]))).unwrap();
    assert_eq!(
        (m.module_identity.as_deref(), m.module_status),
        (Some("TDX_01"), Some(TcbStatus::UpToDate))
    );
    // A module major version Intel does not list: TCB not supported.
    let e = pcs::match_platform(&info, &real_platform(top, 11, svn(&[5, 7, 9]))).unwrap_err();
    assert!(e.contains("TDX_07"), "{e}");
    // Module version 0 (no identity): components compared from byte 0.
    let m = pcs::match_platform(&info, &real_platform(top, 11, svn(&[5, 0, 9]))).unwrap();
    assert_eq!((m.status, m.module_identity), (TcbStatus::UpToDate, None));
    let m = pcs::match_platform(&info, &real_platform(top, 11, svn(&[4, 0, 9]))).unwrap();
    assert_eq!(m.status, TcbStatus::OutOfDate);
    // PCESVN below every level, SGX TCB below every level: not supported.
    assert!(
        pcs::match_platform(&info, &real_platform(top, 4, svn(&[5, 3, 9])))
            .unwrap_err()
            .contains("TCB not supported")
    );
    assert!(pcs::match_platform(&info, &real_platform([1; 16], 11, svn(&[5, 3, 9]))).is_err());
    // Another platform's FMSPC or PCE ID.
    let mut p = real_platform(top, 11, svn(&[5, 3, 9]));
    p.fmspc[5] = 1;
    assert!(pcs::match_platform(&info, &p)
        .unwrap_err()
        .contains("FMSPC"));
    let mut p = real_platform(top, 11, svn(&[5, 3, 9]));
    p.pce_id = [0, 1];
    assert!(pcs::match_platform(&info, &p)
        .unwrap_err()
        .contains("PCE ID"));
    // A TDX module not signed by Intel (non-zero MRSIGNERSEAM).
    let mut p = real_platform(top, 11, svn(&[5, 3, 9]));
    p.mrsigner_seam[0] = 1;
    assert!(pcs::match_platform(&info, &p)
        .unwrap_err()
        .contains("MRSIGNERSEAM"));
    let mut p = real_platform(top, 11, svn(&[5, 3, 9]));
    p.seam_attributes = 1;
    assert!(pcs::match_platform(&info, &p)
        .unwrap_err()
        .contains("SEAMATTRIBUTES"));
}

fn intel_qe(isv_svn: u16) -> tdx::QeReport {
    let mut attributes = [0u8; 16];
    attributes[0] = 0x11;
    let mut mr_signer = [0u8; 32];
    hex::decode_to_slice(tdx::INTEL_TD_QE_MRSIGNER, &mut mr_signer).unwrap();
    tdx::QeReport {
        cpu_svn: [0; 16],
        misc_select: 0,
        attributes,
        mr_enclave: [0; 32],
        mr_signer,
        isv_prod_id: 2,
        isv_svn,
        report_data: [0; 64],
    }
}

#[test]
fn real_intel_qe_identity_levels() {
    let id = pcs::verify_qe_identity(REAL_QE_IDENTITY, &real_tcb_signer()).unwrap();
    let (s, date, adv) = pcs::match_qe(&id, &intel_qe(4)).unwrap();
    assert_eq!(
        (s, date.as_str()),
        (TcbStatus::UpToDate, "2025-08-13T00:00:00Z")
    );
    assert!(adv.is_empty());
    assert_eq!(
        pcs::match_qe(&id, &intel_qe(9)).unwrap().0,
        TcbStatus::UpToDate
    );
    // Below every listed level: revoked, as Intel's QVL treats it.
    assert_eq!(
        pcs::match_qe(&id, &intel_qe(3)).unwrap().0,
        TcbStatus::Revoked
    );
    // Attributes outside the mask are ignored; inside it they must match.
    let mut qe = intel_qe(4);
    qe.attributes[0] |= 0x04; // masked out by FB
    pcs::match_qe(&id, &qe).unwrap();
    qe.attributes[0] |= 0x02; // DEBUG: checked
    assert!(pcs::match_qe(&id, &qe).unwrap_err().contains("ATTRIBUTES"));
    let mut qe = intel_qe(4);
    qe.misc_select = 1;
    assert!(pcs::match_qe(&id, &qe).unwrap_err().contains("MISCSELECT"));
    let mut qe = intel_qe(4);
    qe.mr_signer[0] ^= 1;
    assert!(pcs::match_qe(&id, &qe).is_err());
    let mut qe = intel_qe(4);
    qe.isv_prod_id = 1;
    assert!(pcs::match_qe(&id, &qe).is_err());
}

#[test]
fn real_collateral_directory_loads_and_does_not_validate_a_test_chain() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/intel-pcs");
    let c = Collateral::load(&dir).unwrap();
    assert_eq!(c.tcb_infos.len(), 1);
    assert_eq!(c.qe_identities.len(), 1);
    assert_eq!(c.certs.len(), 2); // TCB Signing + root
    assert_eq!(c.crls.len(), 3); // platform, processor, root
                                 // The same documents as separate files, and as blobs.
    let mut f = Collateral::load(&dir.join("tdx_qe_identity.json")).unwrap();
    f.load_into(&dir.join("root_ca_crl.der")).unwrap();
    assert_eq!((f.qe_identities.len(), f.crls.len()), (1, 1));
    assert_eq!(Collateral::from_blobs(c.to_blobs()).unwrap(), c);
    // The issuer chain as PCS sends it in the header (URL-encoded).
    let enc: String = std::str::from_utf8(REAL_TCB_CHAIN)
        .unwrap()
        .replace(' ', "%20")
        .replace('\n', "%0A")
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    let mut h = Collateral::default();
    assert_eq!(h.add(enc.as_bytes()).unwrap(), 2);
    assert_eq!(h.certs, c.certs);
    assert!(Collateral::default().add(b"hello").is_err());
    assert!(Collateral::default().add(b"{\"x\":1}").is_err());

    // The test PKI uses the same FMSPC, but Intel's collateral cannot vouch
    // for a chain under another root: its CRLs are the Intel root's.
    let pki = intel_pki();
    let q = quote_for(&pki, |_| {});
    let e = tdx::verify_quote_with(
        &q,
        &DIGEST,
        &tdx_trust(&pki),
        Some(&c),
        &TcbPolicy::default(),
        fixture_at(),
    )
    .unwrap_err();
    assert!(e.contains("Root CA CRL"), "{e}");
}

// ---------------------------------------------------------------------------
// Generated PKI: the full quote pipeline
// ---------------------------------------------------------------------------

#[test]
fn tdx_collateral_up_to_date_verifies_and_reports() {
    let pki = intel_pki();
    let c = intel_collateral(&pki, NOW);
    let v = verify(&pki, &quote_for(&pki, |_| {}), &c, &TcbPolicy::default()).unwrap();
    assert_eq!(v.tcb_status, TcbStatus::UpToDate);
    assert_eq!(v.pck_ca, Some("platform"));
    let t = v.tcb.as_ref().unwrap();
    assert_eq!(t.platform_status, TcbStatus::UpToDate);
    assert_eq!(t.tdx_module_identity.as_deref(), Some("TDX_03"));
    assert_eq!(t.tdx_module_status, Some(TcbStatus::UpToDate));
    assert_eq!(t.qe_status, TcbStatus::UpToDate);
    assert!(t.advisory_ids.is_empty());
    assert_eq!(t.fmspc, "00806F050000");
    assert_eq!(t.tcb_evaluation_data_number, 20);
    assert_eq!(t.tcb_info_issue_date, time::format_rfc3339(NOW - 86_400));
    assert_eq!(
        t.tcb_info_next_update,
        time::format_rfc3339(NOW + 29 * 86_400)
    );
    assert_eq!(t.tcb_signer, TEST_TCB_SIGNER_CN);
    assert_eq!(t.pck_crl.issuer, "Test SGX PCK Platform CA");
    assert_eq!(t.root_ca_crl.issuer, "Test SGX Root CA");
    assert_eq!(t.pck_crl.number.as_deref(), Some("7"));
    assert!(v.warnings.is_empty(), "{:?}", v.warnings);
    assert!(!v.not_evaluated.iter().any(|n| n == tdx::NOT_EVALUATED));
    assert!(v
        .not_evaluated
        .iter()
        .any(|n| n.contains("tcbEvaluationDataNumber")));

    // Without collateral: NotEvaluated, and said so; unless policy requires it.
    let q = quote_for(&pki, |_| {});
    let v = tdx::verify_quote(&q, &DIGEST, &tdx_trust(&pki), NOW).unwrap();
    assert_eq!(v.tcb_status, TcbStatus::NotEvaluated);
    assert_eq!(v.not_evaluated, vec![tdx::NOT_EVALUATED.to_string()]);
    let strict = TcbPolicy {
        require_collateral: true,
        ..TcbPolicy::default()
    };
    let e = tdx::verify_quote_with(&q, &DIGEST, &tdx_trust(&pki), None, &strict, NOW).unwrap_err();
    assert!(
        e.contains("required by policy") && e.contains("00806f050000"),
        "{e}"
    );
    // An empty collateral set is the same as none.
    let v = verify(&pki, &q, &Collateral::default(), &TcbPolicy::default()).unwrap();
    assert_eq!(v.tcb_status, TcbStatus::NotEvaluated);

    // TD 1.5 quotes say TEE_TCB_SVN2 was not used.
    let q = quote_for(&pki, |s| {
        s.version = 5;
        s.body_type = 3;
    });
    let v = verify(&pki, &q, &c, &TcbPolicy::default()).unwrap();
    assert!(v.not_evaluated.iter().any(|n| n.contains("TEE_TCB_SVN2")));
}

#[test]
fn tdx_tampered_or_misattributed_collateral_fails() {
    let pki = intel_pki();
    let q = quote_for(&pki, |_| {});
    let good = intel_collateral(&pki, NOW);
    let p = TcbPolicy::default();

    let mut c = good.clone();
    let s = String::from_utf8(c.tcb_infos[0].clone()).unwrap();
    c.tcb_infos[0] = s.replacen("\"pcesvn\":11", "\"pcesvn\":1", 1).into_bytes();
    assert!(verify(&pki, &q, &c, &p)
        .unwrap_err()
        .contains("TCB Info signature"));

    let mut c = good.clone();
    let s = String::from_utf8(c.qe_identities[0].clone()).unwrap();
    c.qe_identities[0] = s.replacen("\"isvsvn\":4", "\"isvsvn\":1", 1).into_bytes();
    assert!(verify(&pki, &q, &c, &p)
        .unwrap_err()
        .contains("QE Identity signature"));

    // Signed by a look-alike "TCB Signing" certificate the root did not issue.
    let rogue_k = TestKey::p256();
    let rogue = issue(
        &Spec::new(TEST_TCB_SIGNER_CN, "Test SGX Root CA", false),
        &rogue_k.spki(),
        &TestKey::p256(),
    );
    let mut c = good.clone();
    c.certs = vec![rogue];
    let (i, n) = (NOW - 86_400, NOW + 86_400);
    c.tcb_infos = vec![signed_doc("tcbInfo", &tdx_tcb_info_body(i, n), &rogue_k)];
    assert!(verify(&pki, &q, &c, &p)
        .unwrap_err()
        .contains("TCB signing certificate"));
    // ... or by the PCK CA's key: the signer must be a non-CA leaf with the
    // TCB signing name.
    let mut c = good.clone();
    c.certs = vec![pki.inter.clone()];
    assert!(verify(&pki, &q, &c, &p)
        .unwrap_err()
        .contains("Test SGX TCB Signing"));

    // Missing pieces.
    let mut c = good.clone();
    c.qe_identities.clear();
    assert!(verify(&pki, &q, &c, &p)
        .unwrap_err()
        .contains("QE Identity"));
    let mut c = good.clone();
    let mut body = tdx_tcb_info_body(i, n);
    body["fmspc"] = "00906ED50000".into();
    c.tcb_infos = vec![signed_doc("tcbInfo", &body, &pki.tcb_signer_key)];
    assert!(verify(&pki, &q, &c, &p)
        .unwrap_err()
        .contains("missing a TDX TCB Info for FMSPC 00806f050000"));
    let mut c = good.clone();
    c.crls.remove(0);
    assert!(verify(&pki, &q, &c, &p).unwrap_err().contains("PCK CRL"));
    let mut c = good.clone();
    c.crls.remove(1);
    assert!(verify(&pki, &q, &c, &p)
        .unwrap_err()
        .contains("Root CA CRL"));
    // A PCK CRL in the CA's name but signed by another key.
    let mut c = good.clone();
    c.crls[0] = crl("Test SGX PCK Platform CA", &pki.root_key, i, n, &[]);
    assert!(verify(&pki, &q, &c, &p)
        .unwrap_err()
        .contains("does not verify"));

    // An SGX TCB Info, or the wrong PCE ID.
    let mut body = tdx_tcb_info_body(i, n);
    body["id"] = "SGX".into();
    let mut c = good.clone();
    c.tcb_infos = vec![signed_doc("tcbInfo", &body, &pki.tcb_signer_key)];
    assert!(verify(&pki, &q, &c, &p).unwrap_err().contains("not TDX"));
    let mut body = tdx_tcb_info_body(i, n);
    body["pceId"] = "0100".into();
    c.tcb_infos = vec![signed_doc("tcbInfo", &body, &pki.tcb_signer_key)];
    assert!(verify(&pki, &q, &c, &p).unwrap_err().contains("PCE ID"));
    // A QE Identity for another enclave.
    let mut body = tdx_qe_identity_body(i, n);
    body["id"] = "QE".into();
    let mut c = good.clone();
    c.qe_identities = vec![signed_doc("enclaveIdentity", &body, &pki.tcb_signer_key)];
    assert!(verify(&pki, &q, &c, &p).is_err());
}

#[test]
fn tdx_revoked_certificates_always_fail() {
    let pki = intel_pki();
    let q = quote_for(&pki, |_| {});
    let (i, n) = (NOW - 86_400, NOW + 86_400);
    let anything = TcbPolicy {
        accepted: TcbStatus::EVALUATED.to_vec(),
        allow_stale_collateral: true,
        require_collateral: false,
    };
    // The PCK in its CA's CRL.
    let mut c = intel_collateral(&pki, NOW);
    c.crls[0] = crl(
        "Test SGX PCK Platform CA",
        &pki.inter_key,
        i,
        n,
        &[&pki.pck],
    );
    let e = verify(&pki, &q, &c, &anything).unwrap_err();
    assert!(
        e.starts_with("Revoked") && e.contains("PCK certificate"),
        "{e}"
    );
    // The PCK CA in the root CRL.
    let mut c = intel_collateral(&pki, NOW);
    c.crls[1] = crl("Test SGX Root CA", &pki.root_key, i, n, &[&pki.inter]);
    let e = verify(&pki, &q, &c, &anything).unwrap_err();
    assert!(e.starts_with("Revoked") && e.contains("PCK CA"), "{e}");
    // The TCB signing certificate in the root CRL.
    let mut c = intel_collateral(&pki, NOW);
    c.crls[1] = crl("Test SGX Root CA", &pki.root_key, i, n, &[&pki.tcb_signer]);
    let e = verify(&pki, &q, &c, &anything).unwrap_err();
    assert!(
        e.contains("TCB signing certificate") && e.contains("revoked"),
        "{e}"
    );
    // Another certificate in the CRL is fine.
    let other = intel_pki();
    let mut c = intel_collateral(&pki, NOW);
    c.crls[0] = crl(
        "Test SGX PCK Platform CA",
        &pki.inter_key,
        i,
        n,
        &[&other.pck],
    );
    verify(&pki, &q, &c, &TcbPolicy::default()).unwrap();
    // A QE below every QE Identity level is Revoked, even if the policy lists
    // Revoked.
    let c = intel_collateral(&pki, NOW);
    let q1 = quote_for(&pki, |s| s.qe_isv_svn = 1);
    let e = verify(&pki, &q1, &c, &anything).unwrap_err();
    assert!(e.starts_with("Revoked"), "{e}");
    // A platform level Intel marked Revoked.
    let mut body = tdx_tcb_info_body(i, n);
    body["tcbLevels"][0]["tcbStatus"] = "Revoked".into();
    let mut c = intel_collateral(&pki, NOW);
    c.tcb_infos = vec![signed_doc("tcbInfo", &body, &pki.tcb_signer_key)];
    assert!(verify(&pki, &q, &c, &anything)
        .unwrap_err()
        .starts_with("Revoked"));
}

#[test]
fn tdx_stale_collateral_fails_unless_the_policy_allows_it() {
    let pki = intel_pki();
    let q = quote_for(&pki, |_| {});
    // Issued 60 days ago, nextUpdate 31 days ago.
    let old = intel_collateral(&pki, NOW - 60 * 86_400);
    let e = verify(&pki, &q, &old, &TcbPolicy::default()).unwrap_err();
    assert!(e.contains("stale Intel collateral"), "{e}");
    for what in ["Root CA CRL", "PCK CRL", "TCB Info", "QE Identity"] {
        assert!(e.contains(what), "{what}: {e}");
    }
    let lenient = TcbPolicy {
        allow_stale_collateral: true,
        ..TcbPolicy::default()
    };
    let v = verify(&pki, &q, &old, &lenient).unwrap();
    assert_eq!(v.tcb_status, TcbStatus::UpToDate);
    assert_eq!(v.warnings.len(), 4, "{:?}", v.warnings);
    assert!(v.warnings.iter().all(|w| w.contains("allowed by policy")));
    // Only the PCK CRL stale.
    let mut c = intel_collateral(&pki, NOW);
    c.crls[0] = crl(
        "Test SGX PCK Platform CA",
        &pki.inter_key,
        NOW - 10 * 86_400,
        NOW - 86_400,
        &[],
    );
    let e = verify(&pki, &q, &c, &TcbPolicy::default()).unwrap_err();
    assert!(
        e.contains("PCK CRL is stale") && !e.contains("TCB Info"),
        "{e}"
    );
    // Not yet valid (issued in the future).
    let future = intel_collateral(&pki, NOW + 30 * 86_400);
    assert!(verify(&pki, &q, &future, &TcbPolicy::default())
        .unwrap_err()
        .contains("not yet valid"));
}

/// A quote from a PCK certificate with SGX TCB `sgx` / `pcesvn`.
fn quote_with_pck_tcb(
    pki: &IntelPki,
    sgx: [u8; 16],
    pcesvn: u16,
    f: impl FnOnce(&mut QuoteSpec),
) -> Vec<u8> {
    let pck = issue(
        &pck_spec_tcb(&sgx, pcesvn),
        &pki.pck_key.spki(),
        &pki.inter_key,
    );
    quote_for(pki, |s| {
        s.chain_pem = Some(pck_chain_pem(&[&pck, &pki.inter, &pki.root]));
        f(s)
    })
}

#[test]
fn tdx_out_of_date_levels_fail_by_default_and_the_policy_can_accept_them() {
    let pki = intel_pki();
    let c = intel_collateral(&pki, NOW);
    let default = TcbPolicy::default();
    let accept = |s: &[TcbStatus]| TcbPolicy {
        accepted: s.to_vec(),
        ..TcbPolicy::default()
    };

    // SGX TCB 2 / PCESVN 10 and TDX microcode 2: the OutOfDate level.
    let q = quote_with_pck_tcb(&pki, [2; 16], 10, |s| {
        s.tee_tcb_svn = [2; 16];
        s.tee_tcb_svn[..2].copy_from_slice(&[3, 3]);
    });
    let e = verify(&pki, &q, &c, &default).unwrap_err();
    assert!(
        e.contains("TCB status OutOfDate is not accepted by policy (accepted: UpToDate)"),
        "{e}"
    );
    assert!(e.contains("INTEL-SA-TEST-1, INTEL-SA-TEST-2"), "{e}");
    assert!(e.contains("FMSPC 00806F050000"), "{e}");
    let v = verify(
        &pki,
        &q,
        &c,
        &accept(&[TcbStatus::UpToDate, TcbStatus::OutOfDate]),
    )
    .unwrap();
    assert_eq!(v.tcb_status, TcbStatus::OutOfDate);
    assert_eq!(
        v.tcb.as_ref().unwrap().advisory_ids,
        ["INTEL-SA-TEST-1", "INTEL-SA-TEST-2"]
    );
    assert!(v
        .warnings
        .iter()
        .any(|w| w.contains("OutOfDate (accepted by policy)")));

    // SGX TCB 3: SWHardeningNeeded.
    let q = quote_with_pck_tcb(&pki, [3; 16], 11, |_| {});
    let e = verify(&pki, &q, &c, &default).unwrap_err();
    assert!(e.contains("SWHardeningNeeded"), "{e}");
    let v = verify(&pki, &q, &c, &accept(&[TcbStatus::SWHardeningNeeded])).unwrap();
    assert_eq!(v.tcb_status, TcbStatus::SWHardeningNeeded);

    // Below every level: not supported, whatever the policy.
    let q = quote_with_pck_tcb(&pki, [1; 16], 11, |_| {});
    let all = accept(&TcbStatus::EVALUATED);
    assert!(verify(&pki, &q, &c, &all)
        .unwrap_err()
        .contains("TCB not supported"));

    // An out-of-date TDX module (TDX_03 SVN 1) or QE (ISVSVN 2) lowers an
    // UpToDate platform to OutOfDate.
    for f in [
        (|s: &mut QuoteSpec| s.tee_tcb_svn[0] = 1) as fn(&mut QuoteSpec),
        |s: &mut QuoteSpec| s.qe_isv_svn = 2,
    ] {
        let q = quote_for(&pki, f);
        let e = verify(&pki, &q, &c, &default).unwrap_err();
        assert!(e.contains("TCB status OutOfDate"), "{e}");
        let v = verify(&pki, &q, &c, &accept(&[TcbStatus::OutOfDate])).unwrap();
        let t = v.tcb.unwrap();
        assert_eq!(
            (t.status, t.platform_status),
            (TcbStatus::OutOfDate, TcbStatus::UpToDate)
        );
        assert!(!t.advisory_ids.is_empty());
    }
    // A TDX module major version the TCB Info does not list.
    let q = quote_for(&pki, |s| s.tee_tcb_svn[1] = 4);
    assert!(verify(&pki, &q, &c, &all).unwrap_err().contains("TDX_04"));
}

#[test]
fn tcb_status_names_and_convergence() {
    for s in TcbStatus::EVALUATED {
        assert_eq!(TcbStatus::parse(s.as_str()).unwrap(), s);
        assert_eq!(TcbStatus::parse(&s.as_str().to_lowercase()).unwrap(), s);
    }
    assert!(TcbStatus::parse("not_evaluated").is_err());
    assert!(TcbStatus::parse("Fine").is_err());
    assert_eq!(
        TcbStatus::parse_list("UpToDate, SWHardeningNeeded,").unwrap(),
        [TcbStatus::UpToDate, TcbStatus::SWHardeningNeeded]
    );
    use TcbStatus::*;
    assert_eq!(pcs::converge(UpToDate, OutOfDate), OutOfDate);
    assert_eq!(pcs::converge(SWHardeningNeeded, OutOfDate), OutOfDate);
    assert_eq!(
        pcs::converge(ConfigurationNeeded, OutOfDate),
        OutOfDateConfigurationNeeded
    );
    assert_eq!(
        pcs::converge(ConfigurationAndSWHardeningNeeded, OutOfDate),
        OutOfDateConfigurationNeeded
    );
    assert_eq!(pcs::converge(ConfigurationNeeded, Revoked), Revoked);
    assert_eq!(pcs::converge(OutOfDate, UpToDate), OutOfDate);
    assert_eq!(
        pcs::converge(SWHardeningNeeded, UpToDate),
        SWHardeningNeeded
    );
    assert_eq!(TcbPolicy::default().accepted, vec![UpToDate]);
}

#[test]
fn tdx_evidence_carries_collateral_and_the_verifier_can_supply_it() {
    let pki = intel_pki();
    let c = intel_collateral(&pki, NOW);
    let quote = quote_for(&pki, |_| {});
    let mut ev = crate::TeeEvidence {
        platform: crate::PLATFORM_TDX.into(),
        evidence: hex::encode(&quote),
        certs: vec![],
        collateral: c.to_blobs().iter().map(hex::encode).collect(),
    };
    let json = serde_json::to_string(&ev).unwrap();
    assert!(json.contains("\"collateral\":["));
    let mut o = crate::VerifyOptions {
        tdx: tdx_trust(&pki),
        tdx_at: Some(NOW),
        ..Default::default()
    };
    let v = crate::verify_evidence(&ev, &DIGEST, &o).unwrap();
    let crate::TeeVerdict::Tdx(t) = &v else {
        panic!()
    };
    assert_eq!(t.tcb_status, TcbStatus::UpToDate);
    assert!(v.not_evaluated().iter().all(|n| n != tdx::NOT_EVALUATED));

    // Stale evidence collateral, fresh collateral from the verifier: the
    // verifier's TCB Info wins and its fresh CRLs are the newest.
    ev.collateral = intel_collateral(&pki, NOW - 60 * 86_400)
        .to_blobs()
        .iter()
        .map(hex::encode)
        .collect();
    assert!(crate::verify_evidence(&ev, &DIGEST, &o).is_err());
    o.tdx_collateral = Some(c.clone());
    let v = crate::verify_evidence(&ev, &DIGEST, &o).unwrap();
    assert_eq!(v.not_evaluated().len(), 1);

    // No collateral anywhere: not evaluated.
    ev.collateral.clear();
    o.tdx_collateral = None;
    let v = crate::verify_evidence(&ev, &DIGEST, &o).unwrap();
    assert_eq!(v.not_evaluated(), [tdx::NOT_EVALUATED.to_string()]);
    // Malformed collateral is an error, not ignored.
    ev.collateral = vec!["zz".into()];
    assert!(crate::verify_evidence(&ev, &DIGEST, &o).is_err());
    ev.collateral = vec![hex::encode(b"not collateral")];
    assert!(crate::verify_evidence(&ev, &DIGEST, &o).is_err());
}

// ---------------------------------------------------------------------------
// AMD SEV-SNP: KDS CRLs and Turin
// ---------------------------------------------------------------------------

#[test]
fn real_amd_kds_crls_verify_against_the_pinned_arks() {
    let at = fixture_at();
    for (product, pem) in [
        ("Milan", sev::AMD_MILAN_CERT_CHAIN_PEM),
        ("Genoa", sev::AMD_GENOA_CERT_CHAIN_PEM),
        ("Turin", sev::AMD_TURIN_CERT_CHAIN_PEM),
    ] {
        let chain = pem_certs(pem.as_bytes());
        let (ask, ark) = (
            x509::parse(&chain[0]).unwrap(),
            x509::parse(&chain[1]).unwrap(),
        );
        let der = REAL_KDS_CRLS.iter().find(|(p, _)| *p == product).unwrap().1;
        assert_eq!(crl::issuer_name(der).unwrap(), format!("ARK-{product}"));
        // RSASSA-PSS / SHA-384 by the 4096-bit ARK.
        let v = crl::verify_crl(der, &ark).unwrap();
        assert_eq!(v.info.issuer, format!("ARK-{product}"));
        crl::check_fresh("KDS CRL", v.info.this_update, v.info.next_update, at).unwrap();
        // The shipped ASK is not revoked.
        assert!(!v.revokes(&ask), "{product} ASK revoked?");
        // The CRL is not signed by the ASK.
        assert!(crl::verify_crl(der, &ask).is_err());
    }
    // Genoa's CRL revokes one (older) certificate.
    let genoa_chain = pem_certs(sev::AMD_GENOA_CERT_CHAIN_PEM.as_bytes());
    let genoa_ark = x509::parse(&genoa_chain[1]).unwrap();
    let genoa = crl::verify_crl(REAL_KDS_CRLS[1].1, &genoa_ark).unwrap();
    assert_eq!(genoa.info.entries, 1);
    // Milan's CRL is not Genoa's.
    assert!(crl::verify_crl(REAL_KDS_CRLS[0].1, &genoa_ark).is_err());
}

fn sev_trust(pki: &AmdPki) -> sev::SevTrust {
    sev::SevTrust {
        ark_sha256: vec![sha256(&pki.ark)],
        certs: vec![pki.ask.clone(), pki.ark.clone()],
    }
}

#[test]
fn snp_revocation_against_the_kds_crl() {
    let pki = amd_pki();
    let report = snp_report(&pki, &padded(&DIGEST));
    let t = sev_trust(&pki);
    let p = sev::RevocationPolicy::default();
    let (i, n) = (NOW - 86_400, NOW + 40 * 86_400);
    let run = |crls: &[Vec<u8>], p: &sev::RevocationPolicy| {
        sev::verify_report_with(&report, &pki.vcek, &DIGEST, &t, crls, p, NOW)
    };

    // No CRL: verifies, and says revocation was not checked.
    let v = run(&[], &p).unwrap();
    assert!(v.revocation.is_none());
    assert_eq!(v.not_evaluated[0], sev::REVOCATION_NOT_CHECKED);
    let strict = sev::RevocationPolicy {
        require_crl: true,
        ..Default::default()
    };
    assert!(run(&[], &strict)
        .unwrap_err()
        .contains("required by policy"));

    // A fresh CRL that revokes something else.
    let other = amd_pki();
    let ok = amd_crl("ARK-Test", i, n, &[&other.ask]);
    let v = run(std::slice::from_ref(&ok), &strict).unwrap();
    let r = v.revocation.as_ref().unwrap();
    assert_eq!((r.issuer.as_str(), r.entries), ("ARK-Test", 1));
    assert!(!v
        .not_evaluated
        .iter()
        .any(|x| x == sev::REVOCATION_NOT_CHECKED));
    // Unrelated CRLs (another ARK's) are skipped.
    let unrelated = amd_crl("ARK-Other", i, n, &[]);
    run(&[unrelated.clone(), ok.clone()], &strict).unwrap();
    assert!(run(&[unrelated], &strict).is_err());

    // The ASK, or the VCEK, revoked.
    let e = run(&[amd_crl("ARK-Test", i, n, &[&pki.ask])], &p).unwrap_err();
    assert!(e.starts_with("Revoked") && e.contains("SEV-Test"), "{e}");
    let e = run(&[amd_crl("ARK-Test", i, n, &[&pki.vcek])], &p).unwrap_err();
    assert!(e.starts_with("Revoked") && e.contains("VCEK"), "{e}");
    // The newest CRL wins: an older one that does not list the ASK does not
    // hide a newer one that does.
    let older = amd_crl("ARK-Test", i - 86_400, n, &[]);
    let newer = amd_crl("ARK-Test", i, n, &[&pki.ask]);
    assert!(run(&[older, newer], &p).is_err());

    // Stale.
    let stale = amd_crl("ARK-Test", NOW - 50 * 86_400, NOW - 86_400, &[]);
    assert!(run(std::slice::from_ref(&stale), &p)
        .unwrap_err()
        .contains("stale"));
    let lenient = sev::RevocationPolicy {
        allow_stale_crl: true,
        ..Default::default()
    };
    let v = run(&[stale], &lenient).unwrap();
    assert!(v.warnings.iter().any(|w| w.contains("stale")));

    // In the ARK's name but signed by the ASK's key.
    let ask_k = TestKey::Rsa(Box::new(cached_ask_key()));
    let forged = crl("ARK-Test", &ask_k, i, n, &[]);
    assert!(run(&[forged], &p).unwrap_err().contains("does not verify"));

    // Through TeeEvidence: the CRL can ride along with the evidence.
    let mut ev = crate::TeeEvidence {
        platform: crate::PLATFORM_SEV_SNP.into(),
        evidence: hex::encode(&report),
        certs: vec![hex::encode(&pki.vcek)],
        collateral: vec![hex::encode(&ok)],
    };
    let mut o = crate::VerifyOptions {
        sev: t.clone(),
        sev_at: Some(NOW),
        sev_policy: strict.clone(),
        ..Default::default()
    };
    let v = crate::verify_evidence(&ev, &DIGEST, &o).unwrap();
    assert!(v
        .not_evaluated()
        .iter()
        .all(|x| x != sev::REVOCATION_NOT_CHECKED));
    ev.collateral.clear();
    assert!(crate::verify_evidence(&ev, &DIGEST, &o).is_err());
    o.sev_crls = vec![amd_crl("ARK-Test", i, n, &[&pki.vcek])];
    assert!(crate::verify_evidence(&ev, &DIGEST, &o)
        .unwrap_err()
        .contains("Revoked"));
}

#[test]
fn turin_tcb_layout_hwid_and_kds_url() {
    // Turin TCB_VERSION: fmc 1, bootloader 2, tee 3, snp 24, microcode 77.
    let raw = u64::from_le_bytes([1, 2, 3, 24, 0, 0, 0, 77]);
    let t = sev::TcbVersion::from_raw_turin(raw);
    assert_eq!(
        (t.fmc, t.boot_loader, t.tee, t.snp, t.microcode),
        (Some(1), 2, 3, 24, 77)
    );
    assert_eq!(
        t.to_string(),
        "fmc 1 bootloader 2 tee 3 snp 24 microcode 77"
    );
    let ext = vec![
        (OID_BL, der::int(2)),
        (OID_TEE, der::int(3)),
        (OID_SNP, der::int(24)),
        (OID_UCODE, der::int(77)),
        ("1.3.6.1.4.1.3704.1.3.9", der::int(1)),
        (OID_HWID, CHIP_ID[..8].to_vec()),
    ];
    let pki = amd_pki_named("ARK-Turin", "SEV-Turin", ext);
    let mut r = snp_report_body(&padded(&DIGEST));
    for off in [0x38, 0x180, 0x1E0, 0x1F0] {
        r[off..off + 8].copy_from_slice(&raw.to_le_bytes());
    }
    r[0x188] = 0x1A; // CPUID family: Turin
    r[0x189] = 0x02;
    sign_report(&mut r, pki.vcek_key.ec_key());
    let v = sev::verify_report(&r, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW).unwrap();
    assert_eq!(v.product, Some(sev::Product::Turin));
    assert_eq!(v.reported_tcb.fmc, Some(1));
    assert_eq!(v.reported_tcb.snp, 24);

    let parsed = sev::parse_report(&r).unwrap();
    assert_eq!(sev::product_from_report(&parsed), Some(sev::Product::Turin));
    let url = sev::kds_vcek_url("Turin", &parsed);
    assert_eq!(
        url,
        format!(
            "https://kdsintf.amd.com/vcek/v1/Turin/{}?fmcSPL=1&blSPL=2&teeSPL=3&snpSPL=24&ucodeSPL=77",
            hex::encode(&CHIP_ID[..8])
        )
    );
    assert_eq!(
        sev::kds_crl_url(sev::Product::Turin),
        "https://kdsintf.amd.com/vcek/v1/Turin/crl"
    );

    // A Turin VCEK for another chip, or with another fmcSPL, does not verify.
    let mut bad_r = r.clone();
    bad_r[0x1A0] ^= 1;
    sign_report(&mut bad_r, pki.vcek_key.ec_key());
    assert!(
        sev::verify_report(&bad_r, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW)
            .unwrap_err()
            .contains("hwID")
    );
    let mut bad_r = r.clone();
    bad_r[0x180] = 9; // fmc 9 in REPORTED_TCB
    sign_report(&mut bad_r, pki.vcek_key.ec_key());
    assert!(
        sev::verify_report(&bad_r, &pki.vcek, &DIGEST, &sev_trust(&pki), NOW)
            .unwrap_err()
            .contains("fmcSPL")
    );

    // CPUID decoding.
    let mut m = parsed.clone();
    for (fam, model, want) in [
        (0x19, 0x01, Some(sev::Product::Milan)),
        (0x19, 0x11, Some(sev::Product::Genoa)),
        (0x19, 0xA0, Some(sev::Product::Genoa)),
        (0x1A, 0x11, Some(sev::Product::Turin)),
        (0x17, 0x31, None),
    ] {
        m.cpuid_fam = Some(fam);
        m.cpuid_mod = Some(model);
        assert_eq!(sev::product_from_report(&m), want, "{fam:x}/{model:x}");
    }
    m.cpuid_fam = None;
    assert_eq!(sev::product_from_report(&m), None);
    assert_eq!(
        sev::Product::from_ark_cn("ARK-Genoa"),
        Some(sev::Product::Genoa)
    );
    assert_eq!(sev::Product::from_ark_cn("ARK-Test"), None);
}

// ---------------------------------------------------------------------------
// Fetch and cache (canned HTTP responses; no network)
// ---------------------------------------------------------------------------

struct Noop;
impl Wake for Noop {
    fn wake(self: std::sync::Arc<Self>) {}
}

/// Run a future whose I/O completes immediately (the canned getter).
fn block_on<T>(f: impl Future<Output = T>) -> T {
    let waker = Waker::from(std::sync::Arc::new(Noop));
    let mut cx = Context::from_waker(&waker);
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

/// A canned HTTP server: URL -> response; records every request.
struct Canned {
    routes: Vec<(String, HttpResponse)>,
    log: RefCell<Vec<String>>,
}

impl Canned {
    fn new(routes: Vec<(String, HttpResponse)>) -> Self {
        Self {
            routes,
            log: RefCell::new(Vec::new()),
        }
    }
    fn get(&self, url: String) -> impl Future<Output = Result<HttpResponse, String>> + '_ {
        self.log.borrow_mut().push(url.clone());
        let r = self
            .routes
            .iter()
            .find(|(u, _)| *u == url)
            .map(|(_, r)| r.clone())
            .unwrap_or(HttpResponse {
                status: 404,
                ..Default::default()
            });
        async move { Ok(r) }
    }
    fn requests(&self) -> usize {
        self.log.borrow().len()
    }
}

fn ok(body: Vec<u8>, headers: &[(&str, String)]) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
        body,
    }
}

fn url_encode_pem(certs: &[&[u8]]) -> String {
    let pem = String::from_utf8(pck_chain_pem(certs)).unwrap();
    pem.trim_end_matches('\0')
        .replace(' ', "%20")
        .replace('\n', "%0A")
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "qw-tee-{tag}-{}-{}",
        std::process::id(),
        hex::encode(&sha256(format!("{:?}", std::time::Instant::now()).as_bytes())[..4])
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn fetch_tdx_collateral_from_canned_pcs_and_cache() {
    let pki = intel_pki();
    let c = intel_collateral(&pki, NOW);
    let chain = url_encode_pem(&[&pki.tcb_signer, &pki.root]);
    let server = Canned::new(vec![
        (
            fetch::tdx_tcb_info_url("00806f050000"),
            ok(
                c.tcb_infos[0].clone(),
                &[("tcb-info-issuer-chain", chain.clone())],
            ),
        ),
        (
            fetch::tdx_qe_identity_url(),
            ok(
                c.qe_identities[0].clone(),
                &[("SGX-Enclave-Identity-Issuer-Chain", chain)],
            ),
        ),
        (fetch::pck_crl_url("platform"), ok(c.crls[0].clone(), &[])),
        (
            fetch::INTEL_ROOT_CA_CRL_URL.into(),
            ok(c.crls[1].clone(), &[]),
        ),
    ]);
    let get = |u: String| server.get(u);
    let quote = quote_for(&pki, |_| {});
    let info = tdx::pck_info(&quote).unwrap();
    assert_eq!(
        info,
        tdx::PckInfo {
            fmspc: "00806f050000".into(),
            ca: "platform"
        }
    );
    assert_eq!(
        fetch::tdx_tcb_info_url(&info.fmspc),
        "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806F050000"
    );
    assert_eq!(
        fetch::pck_crl_url("processor"),
        "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der"
    );

    let dir = temp_dir("pcs");
    let got = block_on(fetch::fetch_tdx_collateral(&get, &info, Some(&dir), NOW)).unwrap();
    assert_eq!(server.requests(), 4);
    let v = verify(&pki, &quote, &got, &TcbPolicy::default()).unwrap();
    assert_eq!(v.tcb_status, TcbStatus::UpToDate);
    // Second time: all from the cache.
    let again = block_on(fetch::fetch_tdx_collateral(&get, &info, Some(&dir), NOW)).unwrap();
    assert_eq!(server.requests(), 4);
    verify(&pki, &quote, &again, &TcbPolicy::default()).unwrap();
    // Past the cached documents' nextUpdate: fetched again.
    block_on(fetch::fetch_tdx_collateral(
        &get,
        &info,
        Some(&dir),
        NOW + 40 * 86_400,
    ))
    .unwrap();
    assert_eq!(server.requests(), 8);
    // The cache directory is also an offline collateral directory.
    let offline = Collateral::load(&dir.join("intel")).unwrap();
    verify(&pki, &quote, &offline, &TcbPolicy::default()).unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    // Without a cache, and an FMSPC PCS does not know: the HTTP error is
    // reported with its URL.
    let other = tdx::PckInfo {
        fmspc: "00906ed50000".into(),
        ca: "platform",
    };
    let e = block_on(fetch::fetch_tdx_collateral(&get, &other, None, NOW)).unwrap_err();
    assert!(
        e.contains("fmspc=00906ED50000") && e.contains("HTTP 404"),
        "{e}"
    );
    let bad = tdx::PckInfo {
        fmspc: "../x".into(),
        ca: "platform",
    };
    assert!(block_on(fetch::fetch_tdx_collateral(&get, &bad, None, NOW)).is_err());
}

#[test]
fn fetch_vcek_and_kds_crl_from_canned_kds_and_cache() {
    let pki = amd_pki();
    let report = snp_report(&pki, &padded(&DIGEST));
    let parsed = sev::parse_report(&report).unwrap();
    let crl_der = amd_crl("ARK-Test", NOW - 86_400, NOW + 40 * 86_400, &[]);
    // Unknown product (a report without CPUID): Milan 404s, Genoa serves it.
    let server = Canned::new(vec![
        (
            sev::kds_vcek_url("Genoa", &parsed),
            ok(pki.vcek.clone(), &[]),
        ),
        (
            sev::kds_crl_url(sev::Product::Genoa),
            ok(crl_der.clone(), &[]),
        ),
    ]);
    let get = |u: String| server.get(u);
    let dir = temp_dir("kds");
    let (p, vcek) = block_on(fetch::fetch_vcek(&get, &parsed, None, Some(&dir))).unwrap();
    assert_eq!((p, &vcek), (sev::Product::Genoa, &pki.vcek));
    assert_eq!(server.requests(), 2);
    // Cached: no request.
    block_on(fetch::fetch_vcek(
        &get,
        &parsed,
        Some(sev::Product::Genoa),
        Some(&dir),
    ))
    .unwrap();
    assert_eq!(server.requests(), 2);
    // Every product failing is an error naming the URLs.
    // Without a cache it is fetched again.
    block_on(fetch::fetch_vcek(&get, &parsed, None, None)).unwrap();
    let e = block_on(fetch::fetch_vcek(
        &get,
        &parsed,
        Some(sev::Product::Turin),
        None,
    ))
    .unwrap_err();
    assert!(
        e.contains("/vcek/v1/Turin/") && e.contains("HTTP 404"),
        "{e}"
    );

    let got = block_on(fetch::fetch_kds_crl(
        &get,
        sev::Product::Genoa,
        Some(&dir),
        NOW,
    ))
    .unwrap();
    assert_eq!(got, crl_der);
    let n = server.requests();
    block_on(fetch::fetch_kds_crl(
        &get,
        sev::Product::Genoa,
        Some(&dir),
        NOW,
    ))
    .unwrap();
    assert_eq!(server.requests(), n);
    assert!(block_on(fetch::fetch_kds_crl(&get, sev::Product::Milan, None, NOW)).is_err());
    let _ = std::fs::remove_dir_all(&dir);

    // The fetched VCEK and CRL verify the report.
    let v = sev::verify_report_with(
        &report,
        &vcek,
        &DIGEST,
        &sev_trust(&pki),
        &[got],
        &sev::RevocationPolicy {
            require_crl: true,
            ..Default::default()
        },
        NOW,
    )
    .unwrap();
    assert!(v.revocation.is_some());
}
