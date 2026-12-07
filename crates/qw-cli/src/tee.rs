//! `qw verify-attestation`: confidential-computing evidence (AWS Nitro
//! Enclaves, AMD SEV-SNP, Intel TDX), verified offline with `qw_tee` against
//! the pinned AWS / AMD / Intel roots.

use std::path::Path;

use qw_tee::{TeeVerdict, VerifyOptions};

/// Verifier options: pinned vendor roots plus any SEV-SNP / TDX certificates
/// the user supplied.
pub fn options(
    sev_vcek: Option<&Path>,
    sev_chain: Option<&Path>,
    tdx_chain: Option<&Path>,
) -> anyhow::Result<VerifyOptions> {
    let mut o = VerifyOptions::default();
    let read = |p: &Path| -> anyhow::Result<Vec<Vec<u8>>> {
        let b = std::fs::read(p).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
        qw_tee::sev::certs_from_pem_or_der(&b).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))
    };
    if let Some(p) = sev_vcek {
        o.sev_ek_cert = Some(read(p)?.remove(0));
    }
    if let Some(p) = sev_chain {
        o.sev.add_certs(read(p)?);
    }
    if let Some(p) = tdx_chain {
        o.tdx.add_certs(read(p)?);
    }
    Ok(o)
}

/// Verify the attestation's `teeEvidence` (if any) against SHA-256 of the
/// signed quote payload, and cross-check it with the signed measurements.
/// `None` = no TEE evidence and none declared.
pub fn verify(
    att: &serde_json::Value,
    quote_payload: &[u8],
    opts: &VerifyOptions,
) -> Option<Result<TeeVerdict, String>> {
    let digest = qw_tpm::sha256(quote_payload);
    let verdict = att.get("teeEvidence").filter(|v| !v.is_null()).map(|v| {
        serde_json::from_value::<qw_tee::TeeEvidence>(v.clone())
            .map_err(|e| format!("malformed teeEvidence: {e}"))
            .and_then(|ev| qw_tee::verify_evidence(&ev, &digest, opts))
    });
    let signed: Vec<(String, String)> = att["measurements"]
        .as_array()
        .map(|ms| {
            ms.iter()
                .map(|m| {
                    (
                        m["name"].as_str().unwrap_or_default().to_string(),
                        m["value"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    match qw_tee::check_signed_measurements(&signed, verdict.as_ref()) {
        Ok(()) => verdict,
        Err(e) => Some(Err(e)),
    }
}

fn short(h: &str) -> &str {
    &h[..h.len().min(32)]
}

/// Print the TEE section of the verification report.
pub fn print(result: &Option<Result<TeeVerdict, String>>) {
    match result {
        None => {}
        Some(Err(e)) => println!("  TEE evidence:  INVALID — {e}"),
        Some(Ok(TeeVerdict::Nitro(v))) => {
            println!(
                "  TEE evidence:  VALID — AWS Nitro Enclaves attestation document (ES384) bound to this quote"
            );
            println!("  Nitro chain:   {}", v.chain.join(" -> "));
            println!("  Nitro root:    {} (pinned)", v.root_fingerprint);
            println!("  Enclave:       {}", v.module_id);
            println!(
                "  Doc time:      {} ms since epoch (certificate validity checked at this time)",
                v.timestamp_ms
            );
            for i in [0u32, 1, 2, 3, 4, 8] {
                if let Some(p) = v.pcr(i) {
                    if i <= 2 || i == 8 || p.bytes().any(|b| b != b'0') {
                        println!("  PCR{i}:          {p}");
                    }
                }
            }
        }
        Some(Ok(TeeVerdict::SevSnp(v))) => {
            println!(
                "  TEE evidence:  VALID — AMD SEV-SNP attestation report (ECDSA P-384, {}) bound to this quote",
                v.signing_key
            );
            println!("  AMD chain:     {}", v.chain.join(" -> "));
            println!(
                "  AMD root:      {} (pinned {})",
                v.ark_fingerprint, v.product_root
            );
            println!("  Measurement:   {}", v.measurement);
            println!(
                "  Policy:        0x{:x} (ABI {}.{}, debug {}, SMT {}, migration agent {}, single socket {})",
                v.policy,
                v.policy_flags.abi_major,
                v.policy_flags.abi_minor,
                yes_no(v.policy_flags.debug_allowed),
                yes_no(v.policy_flags.smt_allowed),
                yes_no(v.policy_flags.migrate_ma),
                yes_no(v.policy_flags.single_socket)
            );
            println!("  Reported TCB:  {}", v.reported_tcb);
            println!("  Current TCB:   {}", v.current_tcb);
            println!("  Committed TCB: {}", v.committed_tcb);
            println!("  Launch TCB:    {}", v.launch_tcb);
            println!(
                "  Guest:         VMPL{}, SVN {}, report v{}",
                v.vmpl, v.guest_svn, v.version
            );
            if v.firmware_version != (0, 0, 0) {
                let (a, b, c) = v.firmware_version;
                println!("  Firmware:      {a}.{b}.{c}");
            }
            println!("  Host data:     {}", v.host_data);
            println!("  Chip id:       {}…", short(&v.chip_id));
        }
        Some(Ok(TeeVerdict::Tdx(v))) => {
            println!(
                "  TEE evidence:  VALID — Intel TDX quote v{} ({}, ECDSA P-256) bound to this quote",
                v.version, v.body
            );
            println!("  Intel chain:   {}", v.chain.join(" -> "));
            println!("  Intel root:    {} (pinned)", v.root_fingerprint);
            println!(
                "  TCB status:    {} — {}",
                v.tcb_status.as_str(),
                qw_tee::tdx::NOT_EVALUATED
            );
            if let Some(f) = &v.fmspc {
                println!("  FMSPC:         {f} (selects the Intel PCS TCB Info to check)");
            }
            println!("  MRTD:          {}", v.mr_td);
            for (i, r) in v.rtmr.iter().enumerate() {
                println!("  RTMR{i}:         {r}");
            }
            println!(
                "  TD attributes: 0x{:016x} (debug {}, migratable {}, SEPT_VE_DISABLE {})",
                v.td_attributes,
                yes_no(v.attributes.debug),
                yes_no(v.attributes.migratable),
                yes_no(v.attributes.sept_ve_disable)
            );
            println!("  XFAM:          0x{:016x}", v.xfam);
            println!("  TEE TCB SVN:   {}", v.tee_tcb_svn);
            if let Some(s) = &v.tee_tcb_svn2 {
                println!("  TEE TCB SVN2:  {s}");
            }
            println!("  MRSEAM:        {}…", short(&v.mr_seam));
            println!("  MRCONFIGID:    {}…", short(&v.mr_config_id));
            println!("  MROWNER:       {}…", short(&v.mr_owner));
            println!(
                "  Quoting encl.: MRSIGNER {}… ISVPRODID {} ISVSVN {} (pinned TD QE)",
                short(&v.qe_mrsigner),
                v.qe_isv_prod_id,
                v.qe_isv_svn
            );
        }
    }
    if let Some(Ok(v)) = result {
        for w in v.warnings() {
            println!("  WARNING:       {w}");
        }
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

/// The closing line for a TEE-attested CBOM.
pub fn verified_message(v: &TeeVerdict) -> String {
    match v {
        TeeVerdict::Nitro(_) => {
            "VERIFIED — the CBOM is authentically attested (ML-DSA-65), unmodified, \
             and bound to an AWS Nitro Enclaves attestation document chaining to the AWS Nitro \
             Enclaves Root G1. Compare the PCRs above with your enclave image's."
                .into()
        }
        TeeVerdict::SevSnp(s) => format!(
            "VERIFIED — the CBOM is authentically attested (ML-DSA-65), unmodified, and bound to \
             an AMD SEV-SNP report signed by a {} certified by AMD ({}). Compare the launch \
             measurement above with your guest image's.",
            s.signing_key, s.product_root
        ),
        TeeVerdict::Tdx(_) => "VERIFIED — the CBOM is authentically attested (ML-DSA-65), \
             unmodified, and bound to an Intel TDX quote whose PCK certificate chains to the \
             Intel SGX Root CA. Compare MRTD and the RTMRs above with your TD image's. The \
             platform's TCB status was not evaluated against Intel PCS collateral."
            .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qw_tee::testpki::{self, DocSpec};
    use serde_json::json;

    /// An attestation object shaped like the gateway's, for `payload`.
    fn attestation(
        measurements: &[(&str, &str)],
        ev: Option<qw_tee::TeeEvidence>,
    ) -> serde_json::Value {
        let ms: Vec<_> = measurements
            .iter()
            .map(|(n, v)| json!({"name": n, "value": v}))
            .collect();
        let mut a = json!({ "measurements": ms });
        if let Some(ev) = ev {
            a["teeEvidence"] = serde_json::to_value(ev).unwrap();
        }
        a
    }

    #[test]
    fn nitro_attestation_verifies_with_test_root_and_fails_with_aws_pin() {
        let pki = testpki::nitro_pki();
        let payload = b"digest|nonce|tee-platform=aws-nitro;nitro-pcr0=...";
        let digest = qw_tpm::sha256(payload);
        let ev = qw_tee::TeeEvidence {
            platform: "aws-nitro".into(),
            evidence: hex::encode(testpki::nitro_document(&pki, &DocSpec::new(&pki, &digest))),
            certs: vec![],
        };
        let pcr0 = hex::encode([0x11; 48]);
        let att = attestation(
            &[("tee-platform", "aws-nitro"), ("nitro-pcr0", &pcr0)],
            Some(ev),
        );
        let mut opts = VerifyOptions::default();
        // The real verifier pins AWS's root: a self-made document fails.
        let r = verify(&att, payload, &opts).unwrap();
        assert!(r.unwrap_err().contains("pinned AWS"));
        // With the test root injected, the same code path succeeds.
        opts.nitro.root_sha256 = vec![testpki::sha256(&pki.root)];
        assert!(matches!(
            verify(&att, payload, &opts),
            Some(Ok(TeeVerdict::Nitro(_)))
        ));
        // Bound to the payload.
        assert!(matches!(
            verify(&att, b"other payload", &opts),
            Some(Err(_))
        ));
    }

    #[test]
    fn stripped_or_undeclared_evidence_fails() {
        let att = attestation(&[("tee-platform", "amd-sev-snp")], None);
        let r = verify(&att, b"x", &VerifyOptions::default()).unwrap();
        assert!(r.unwrap_err().contains("stripped"));
        assert!(verify(&attestation(&[], None), b"x", &VerifyOptions::default()).is_none());
    }

    #[test]
    fn sev_snp_attestation_verifies_with_supplied_vcek() {
        let pki = testpki::amd_pki();
        let payload = b"digest|nonce|tee-platform=amd-sev-snp";
        let digest = qw_tpm::sha256(payload);
        let report = testpki::snp_report(&pki, &testpki::padded(&digest));
        let ev = qw_tee::TeeEvidence {
            platform: "amd-sev-snp".into(),
            evidence: hex::encode(report),
            certs: vec![],
        };
        let m = hex::encode([0x5A; 48]);
        let att = attestation(
            &[("tee-platform", "amd-sev-snp"), ("sev-snp-measurement", &m)],
            Some(ev),
        );
        let dir = std::env::temp_dir().join(format!("qw-tee-cli-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vcek = dir.join("vcek.der");
        std::fs::write(&vcek, &pki.vcek).unwrap();
        let chain = dir.join("chain.der");
        std::fs::write(&chain, &pki.ask).unwrap();
        let mut opts = options(Some(&vcek), Some(&chain), None).unwrap();
        // Pinned AMD roots reject the test ASK even though it was supplied.
        assert!(matches!(verify(&att, payload, &opts), Some(Err(_))));
        opts.sev.ark_sha256 = vec![testpki::sha256(&pki.ark)];
        opts.sev.certs.push(pki.ark.clone());
        opts.sev_at = Some(1_800_000_000);
        let r = verify(&att, payload, &opts);
        assert!(matches!(r, Some(Ok(TeeVerdict::SevSnp(_)))), "{r:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tdx_attestation_verifies_with_test_root_and_fails_with_intel_pin() {
        let pki = testpki::intel_pki();
        let payload = b"digest|nonce|tee-platform=intel-tdx";
        let digest = qw_tpm::sha256(payload);
        // The quote ships only the PCK; the intermediate comes from --tdx-chain.
        let mut spec = testpki::QuoteSpec::new(testpki::padded(&digest));
        spec.chain_pem = Some(testpki::pck_chain_pem(&[&pki.pck]));
        let ev = qw_tee::TeeEvidence {
            platform: "intel-tdx".into(),
            evidence: hex::encode(testpki::tdx_quote(&pki, &spec)),
            certs: vec![],
        };
        let mrtd = hex::encode(testpki::TDX_MRTD);
        let rtmr0 = hex::encode([0xA0u8; 48]);
        let att = attestation(
            &[
                ("tee-platform", "intel-tdx"),
                ("tdx-mrtd", &mrtd),
                ("tdx-rtmr0", &rtmr0),
            ],
            Some(ev),
        );
        let dir = std::env::temp_dir().join(format!("qw-tee-cli-tdx-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let chain = dir.join("pck-ca.der");
        std::fs::write(&chain, &pki.inter).unwrap();
        let mut opts = options(None, None, Some(&chain)).unwrap();
        opts.tdx_at = Some(1_800_000_000);
        // The pinned Intel root rejects the test chain.
        let r = verify(&att, payload, &opts).unwrap();
        assert!(r.unwrap_err().contains("pinned Intel SGX root"));
        opts.tdx.root_sha256 = vec![testpki::sha256(&pki.root)];
        opts.tdx.certs.push(pki.root.clone());
        opts.tdx.qe_mrsigner = testpki::TEST_QE_MRSIGNER;
        let r = verify(&att, payload, &opts);
        assert!(matches!(r, Some(Ok(TeeVerdict::Tdx(_)))), "{r:?}");
        let msg = verified_message(r.unwrap().as_ref().unwrap());
        assert!(msg.contains("TCB status was not evaluated"));
        // Bound to the payload.
        assert!(matches!(verify(&att, b"other", &opts), Some(Err(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
