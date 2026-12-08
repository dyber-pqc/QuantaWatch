//! `qw verify-attestation`: confidential-computing evidence (AWS Nitro
//! Enclaves, AMD SEV-SNP, Intel TDX), verified offline with `qw_tee` against
//! the pinned AWS / AMD / Intel roots, plus Intel PCS / AMD KDS collateral and
//! CRLs from files or (opt-in) fetched online.

use std::path::{Path, PathBuf};

use qw_tee::collateral::Collateral;
use qw_tee::fetch::{self, HttpResponse};
use qw_tee::{TeeVerdict, VerifyOptions};

/// The TEE-related flags of `qw verify-attestation`.
#[derive(Debug, Clone, Default)]
pub struct TeeArgs {
    pub sev_vcek: Option<PathBuf>,
    pub sev_chain: Option<PathBuf>,
    pub sev_crl: Vec<PathBuf>,
    pub sev_require_crl: bool,
    pub fetch_vcek: bool,
    pub tdx_chain: Option<PathBuf>,
    pub tdx_collateral: Vec<PathBuf>,
    pub fetch_tdx_collateral: bool,
    /// Comma-separated Intel TCB statuses to accept.
    pub tdx_accept_tcb: Option<String>,
    pub tdx_require_collateral: bool,
    pub allow_stale_collateral: bool,
    pub tee_cache: Option<PathBuf>,
}

/// Verifier options: pinned vendor roots plus any SEV-SNP / TDX certificates,
/// CRLs and collateral the user supplied, and the revocation / TCB policy.
pub fn options(a: &TeeArgs) -> anyhow::Result<VerifyOptions> {
    let mut o = VerifyOptions::default();
    let read = |p: &Path| -> anyhow::Result<Vec<Vec<u8>>> {
        let b = std::fs::read(p).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
        qw_tee::sev::certs_from_pem_or_der(&b).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))
    };
    if let Some(p) = &a.sev_vcek {
        o.sev_ek_cert = Some(read(p)?.remove(0));
    }
    if let Some(p) = &a.sev_chain {
        o.sev.add_certs(read(p)?);
    }
    for p in &a.sev_crl {
        let c = Collateral::load(p).map_err(|e| anyhow::anyhow!("{e}"))?;
        if c.crls.is_empty() {
            anyhow::bail!("{}: no CRL found", p.display());
        }
        o.sev_crls.extend(c.crls);
    }
    o.sev_policy.require_crl = a.sev_require_crl;
    o.sev_policy.allow_stale_crl = a.allow_stale_collateral;
    if let Some(p) = &a.tdx_chain {
        o.tdx.add_certs(read(p)?);
    }
    if !a.tdx_collateral.is_empty() {
        let mut c = Collateral::default();
        for p in &a.tdx_collateral {
            c.load_into(p).map_err(|e| anyhow::anyhow!("{e}"))?;
        }
        o.tdx_collateral = Some(c);
    }
    if let Some(list) = &a.tdx_accept_tcb {
        let accepted =
            qw_tee::tdx::TcbStatus::parse_list(list).map_err(|e| anyhow::anyhow!("{e}"))?;
        if accepted.is_empty() {
            anyhow::bail!("--tdx-accept-tcb lists no TCB status");
        }
        o.tdx_policy.accepted = accepted;
    }
    o.tdx_policy.require_collateral = a.tdx_require_collateral;
    o.tdx_policy.allow_stale_collateral = a.allow_stale_collateral;
    Ok(o)
}

/// Where fetched VCEKs, CRLs and Intel collateral are cached by default.
pub fn default_cache_dir() -> Option<PathBuf> {
    if let Some(d) = std::env::var_os("LOCALAPPDATA") {
        return Some(PathBuf::from(d).join("QuantaWatch").join("tee-cache"));
    }
    if let Some(d) = std::env::var_os("XDG_CACHE_HOME") {
        return Some(PathBuf::from(d).join("quantawatch").join("tee"));
    }
    std::env::var_os("HOME").map(|h| {
        PathBuf::from(h)
            .join(".cache")
            .join("quantawatch")
            .join("tee")
    })
}

/// A plain HTTPS GET for the Intel PCS / AMD KDS fetchers.
pub async fn http_get(client: &reqwest::Client, url: String) -> Result<HttpResponse, String> {
    let r = client.get(&url).send().await.map_err(|e| e.to_string())?;
    let status = r.status().as_u16();
    let headers = r
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_string(), v.to_str().ok()?.to_string())))
        .collect();
    let body = r.bytes().await.map_err(|e| e.to_string())?.to_vec();
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `--fetch-vcek` / `--fetch-tdx-collateral`: fetch what the evidence in `att`
/// needs from AMD KDS / Intel PCS (or the cache) into `opts`. Returns one line
/// per document set fetched, for the report. Does nothing (and touches no
/// network) unless one of the flags is set and the matching evidence is present.
pub async fn fetch_online(
    att: &serde_json::Value,
    opts: &mut VerifyOptions,
    a: &TeeArgs,
) -> anyhow::Result<Vec<String>> {
    let mut notes = Vec::new();
    if !a.fetch_vcek && !a.fetch_tdx_collateral {
        return Ok(notes);
    }
    let Some(ev) = att
        .get("teeEvidence")
        .filter(|v| !v.is_null())
        .and_then(|v| serde_json::from_value::<qw_tee::TeeEvidence>(v.clone()).ok())
    else {
        return Ok(notes);
    };
    let Ok(raw) = hex::decode(&ev.evidence) else {
        return Ok(notes);
    };
    let cache = a.tee_cache.clone().or_else(default_cache_dir);
    let cache = cache.as_deref();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .user_agent(concat!("quantawatch/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let get = |url: String| {
        let c = client.clone();
        async move { http_get(&c, url).await }
    };
    let now = unix_now();
    match ev.platform.as_str() {
        qw_tee::PLATFORM_SEV_SNP if a.fetch_vcek => {
            let report = qw_tee::sev::parse_report(&raw).map_err(|e| anyhow::anyhow!("{e}"))?;
            let ek = match &opts.sev_ek_cert {
                Some(c) => Some(c.clone()),
                None => ev.certs.first().and_then(|h| hex::decode(h).ok()),
            };
            let product = match ek {
                Some(c) => qw_tee::sev::product_from_ek_cert(&c)
                    .or_else(|| qw_tee::sev::product_from_report(&report)),
                None => {
                    let (p, der) = fetch::fetch_vcek(&get, &report, None, cache)
                        .await
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    notes.push(format!(
                        "VCEK for this chip from AMD KDS ({}) — {p}",
                        qw_tee::sev::kds_vcek_url(p.as_str(), &report)
                    ));
                    opts.sev_ek_cert = Some(der);
                    Some(p)
                }
            };
            let have_crl = !opts.sev_crls.is_empty()
                || qw_tee::evidence_collateral(&ev).is_ok_and(|c| !c.crls.is_empty());
            if !have_crl {
                let p = product.ok_or_else(|| {
                    anyhow::anyhow!(
                        "cannot tell which AMD product (Milan, Genoa, Turin) the report is \
                         from, so cannot fetch its KDS CRL; pass --sev-crl"
                    )
                })?;
                let crl = fetch::fetch_kds_crl(&get, p, cache, now)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                notes.push(format!(
                    "AMD KDS CRL of {p} ({})",
                    qw_tee::sev::kds_crl_url(p)
                ));
                opts.sev_crls.push(crl);
            }
        }
        qw_tee::PLATFORM_TDX if a.fetch_tdx_collateral => {
            let pck = qw_tee::tdx::pck_info(&raw).map_err(|e| anyhow::anyhow!("{e}"))?;
            let c = fetch::fetch_tdx_collateral(&get, &pck, cache, now)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            notes.push(format!(
                "Intel PCS collateral for FMSPC {} ({} PCK CA): TCB Info, TD QE Identity, \
                 PCK CRL, Root CA CRL",
                pck.fmspc.to_ascii_uppercase(),
                pck.ca
            ));
            opts.tdx_collateral
                .get_or_insert_with(Collateral::default)
                .merge(c);
        }
        _ => {}
    }
    if let (Some(c), false) = (cache, notes.is_empty()) {
        notes.push(format!("cache: {}", c.display()));
    }
    Ok(notes)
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

fn crl_line(c: &qw_tee::crl::CrlInfo) -> String {
    format!(
        "issued by '{}', thisUpdate {}, nextUpdate {}, {} entr{}{}",
        c.issuer,
        qw_tee::time::format_rfc3339(c.this_update),
        qw_tee::time::format_rfc3339(c.next_update),
        c.entries,
        if c.entries == 1 { "y" } else { "ies" },
        c.number
            .as_deref()
            .map(|n| format!(", CRL number {n}"))
            .unwrap_or_default()
    )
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
            match &v.revocation {
                Some(c) => println!(
                    "  Revocation:    ASK and {} not revoked — AMD KDS CRL {}",
                    v.signing_key,
                    crl_line(c)
                ),
                None => println!("  Revocation:    NOT CHECKED (no AMD KDS CRL)"),
            }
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
            match &v.tcb {
                None => println!(
                    "  TCB status:    {} (no Intel PCS collateral)",
                    v.tcb_status
                ),
                Some(t) => {
                    println!("  TCB status:    {} (accepted by policy)", t.status);
                    println!(
                        "  TCB levels:    platform {} (tcbDate {}), TDX module {}, QE {}",
                        t.platform_status,
                        t.tcb_date,
                        match (&t.tdx_module_identity, t.tdx_module_status) {
                            (Some(id), Some(s)) => format!("{id} {s}"),
                            _ => "n/a (TEE_TCB_SVN major version 0)".into(),
                        },
                        t.qe_status
                    );
                    println!(
                        "  Advisories:    {}",
                        if t.advisory_ids.is_empty() {
                            "none".into()
                        } else {
                            t.advisory_ids.join(", ")
                        }
                    );
                    println!(
                        "  TCB Info:      FMSPC {}, evaluation data number {}, issued {}, next \
                         update {} (signed by '{}')",
                        t.fmspc,
                        t.tcb_evaluation_data_number,
                        t.tcb_info_issue_date,
                        t.tcb_info_next_update,
                        t.tcb_signer
                    );
                    println!(
                        "  QE Identity:   evaluation data number {}, issued {}, next update {}",
                        t.qe_identity_tcb_evaluation_data_number,
                        t.qe_identity_issue_date,
                        t.qe_identity_next_update
                    );
                    println!(
                        "  PCK CRL:       PCK not revoked — {}",
                        crl_line(&t.pck_crl)
                    );
                    println!(
                        "  Root CA CRL:   PCK CA not revoked — {}",
                        crl_line(&t.root_ca_crl)
                    );
                }
            }
            if let Some(f) = &v.fmspc {
                println!(
                    "  FMSPC:         {f} ({} PCK CA; selects the Intel PCS TCB Info)",
                    v.pck_ca.unwrap_or("unknown")
                );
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
        for n in v.not_evaluated() {
            println!("  NOT EVALUATED: {n}");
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
             an AMD SEV-SNP report signed by a {} certified by AMD ({}). {} Compare the launch \
             measurement above with your guest image's; the reported TCB was not judged.",
            s.signing_key,
            s.product_root,
            if s.revocation.is_some() {
                "Its ASK was checked against AMD's KDS CRL and is not revoked."
            } else {
                "Revocation was not checked (no AMD KDS CRL)."
            }
        ),
        TeeVerdict::Tdx(t) => format!(
            "VERIFIED — the CBOM is authentically attested (ML-DSA-65), unmodified, and bound to \
             an Intel TDX quote whose PCK certificate chains to the Intel SGX Root CA. {} \
             Compare MRTD and the RTMRs above with your TD image's.",
            match &t.tcb {
                Some(e) => format!(
                    "The platform's TCB status is {} per signed Intel PCS collateral (TCB \
                     evaluation data number {}), and its PCK certificate chain is not revoked.",
                    e.status, e.tcb_evaluation_data_number
                ),
                None => "The platform's TCB status was not evaluated against Intel PCS \
                         collateral."
                    .into(),
            }
        ),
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
            collateral: vec![],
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
            collateral: vec![],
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
        let mut opts = options(&TeeArgs {
            sev_vcek: Some(vcek),
            sev_chain: Some(chain),
            ..Default::default()
        })
        .unwrap();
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
            collateral: vec![],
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
        let mut opts = options(&TeeArgs {
            tdx_chain: Some(chain),
            ..Default::default()
        })
        .unwrap();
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

    fn tdx_att(pki: &testpki::IntelPki, payload: &[u8]) -> serde_json::Value {
        let digest = qw_tpm::sha256(payload);
        let spec = testpki::QuoteSpec::new(testpki::padded(&digest));
        let ev = qw_tee::TeeEvidence {
            platform: "intel-tdx".into(),
            evidence: hex::encode(testpki::tdx_quote(pki, &spec)),
            certs: vec![],
            collateral: vec![],
        };
        let mrtd = hex::encode(testpki::TDX_MRTD);
        attestation(
            &[("tee-platform", "intel-tdx"), ("tdx-mrtd", &mrtd)],
            Some(ev),
        )
    }

    fn test_tdx_trust(opts: &mut VerifyOptions, pki: &testpki::IntelPki) {
        opts.tdx.root_sha256 = vec![testpki::sha256(&pki.root)];
        opts.tdx.certs.push(pki.root.clone());
        opts.tdx.qe_mrsigner = testpki::TEST_QE_MRSIGNER;
        opts.tdx.tcb_signer_cn = testpki::TEST_TCB_SIGNER_CN.into();
    }

    #[test]
    fn tdx_collateral_directory_evaluates_the_tcb_status() {
        let pki = testpki::intel_pki();
        let payload = b"digest|nonce|tee-platform=intel-tdx|collateral";
        let att = tdx_att(&pki, payload);
        let at = 1_800_000_000;
        let dir = std::env::temp_dir().join(format!("qw-tee-cli-coll-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (i, b) in testpki::intel_collateral(&pki, at)
            .to_blobs()
            .iter()
            .enumerate()
        {
            std::fs::write(dir.join(format!("{i}.bin")), b).unwrap();
        }
        let args = TeeArgs {
            tdx_collateral: vec![dir.clone()],
            ..Default::default()
        };
        let mut opts = options(&args).unwrap();
        test_tdx_trust(&mut opts, &pki);
        opts.tdx_at = Some(at);
        let r = verify(&att, payload, &opts);
        let Some(Ok(TeeVerdict::Tdx(v))) = &r else {
            panic!("{r:?}")
        };
        assert_eq!(v.tcb_status, qw_tee::tdx::TcbStatus::UpToDate);
        let msg = verified_message(r.as_ref().unwrap().as_ref().unwrap());
        assert!(msg.contains("TCB status is UpToDate"), "{msg}");
        // Collateral past its nextUpdate fails unless the policy allows it.
        opts.tdx_at = Some(at + 60 * 86_400);
        let e = verify(&att, payload, &opts).unwrap().unwrap_err();
        assert!(e.contains("stale"), "{e}");
        let mut lax = options(&TeeArgs {
            allow_stale_collateral: true,
            ..args.clone()
        })
        .unwrap();
        test_tdx_trust(&mut lax, &pki);
        lax.tdx_at = Some(at + 60 * 86_400);
        assert!(matches!(verify(&att, payload, &lax), Some(Ok(_))));
        // A policy that does not accept UpToDate rejects it, with the reason.
        let mut odd = options(&TeeArgs {
            tdx_accept_tcb: Some("OutOfDate, SWHardeningNeeded".into()),
            ..args.clone()
        })
        .unwrap();
        test_tdx_trust(&mut odd, &pki);
        odd.tdx_at = Some(at);
        let e = verify(&att, payload, &odd).unwrap().unwrap_err();
        assert!(e.contains("not accepted by policy"), "{e}");
        assert!(options(&TeeArgs {
            tdx_accept_tcb: Some("Fine".into()),
            ..Default::default()
        })
        .is_err());
        // Without collateral the status is reported as not evaluated, and
        // --tdx-require-collateral turns that into a failure.
        let mut none = VerifyOptions::default();
        test_tdx_trust(&mut none, &pki);
        none.tdx_at = Some(at);
        let r = verify(&att, payload, &none).unwrap().unwrap();
        assert!(verified_message(&r).contains("was not evaluated"));
        assert!(!r.not_evaluated().is_empty());
        none.tdx_policy.require_collateral = true;
        assert!(verify(&att, payload, &none).unwrap().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sev_crl_file_checks_revocation() {
        let pki = testpki::amd_pki();
        let payload = b"digest|nonce|tee-platform=amd-sev-snp|crl";
        let digest = qw_tpm::sha256(payload);
        let ev = qw_tee::TeeEvidence {
            platform: "amd-sev-snp".into(),
            evidence: hex::encode(testpki::snp_report(&pki, &testpki::padded(&digest))),
            certs: vec![hex::encode(&pki.vcek)],
            collateral: vec![],
        };
        let m = hex::encode([0x5A; 48]);
        let att = attestation(
            &[("tee-platform", "amd-sev-snp"), ("sev-snp-measurement", &m)],
            Some(ev),
        );
        let at = 1_800_000_000;
        let dir = std::env::temp_dir().join(format!("qw-tee-cli-crl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.crl");
        std::fs::write(
            &good,
            testpki::amd_crl("ARK-Test", at - 86_400, at + 86_400, &[]),
        )
        .unwrap();
        let revoked = dir.join("revoked.crl");
        std::fs::write(
            &revoked,
            testpki::amd_crl("ARK-Test", at - 86_400, at + 86_400, &[&pki.ask]),
        )
        .unwrap();
        let run = |args: TeeArgs| {
            let mut o = options(&args).unwrap();
            o.sev.ark_sha256 = vec![testpki::sha256(&pki.ark)];
            o.sev.certs = vec![pki.ask.clone(), pki.ark.clone()];
            o.sev_at = Some(at);
            verify(&att, payload, &o).unwrap()
        };
        // No CRL: verified, revocation reported as not checked.
        let v = run(TeeArgs::default()).unwrap();
        assert!(verified_message(&v).contains("Revocation was not checked"));
        // --sev-require-crl without a CRL fails.
        assert!(run(TeeArgs {
            sev_require_crl: true,
            ..Default::default()
        })
        .is_err());
        let v = run(TeeArgs {
            sev_crl: vec![good.clone()],
            sev_require_crl: true,
            ..Default::default()
        })
        .unwrap();
        assert!(verified_message(&v).contains("is not revoked"));
        let e = run(TeeArgs {
            sev_crl: vec![revoked],
            ..Default::default()
        })
        .unwrap_err();
        assert!(e.starts_with("Revoked"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fetching_is_opt_in() {
        // Without --fetch-* nothing is fetched (and no client is built).
        let att = attestation(&[], None);
        let mut opts = VerifyOptions::default();
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let notes = rt
            .block_on(fetch_online(&att, &mut opts, &TeeArgs::default()))
            .unwrap();
        assert!(notes.is_empty());
        assert!(opts.tdx_collateral.is_none() && opts.sev_crls.is_empty());
    }
}
