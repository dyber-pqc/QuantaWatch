use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

mod assurance;
mod emulate;
mod migration;
mod pin;
mod tee;
mod tpm_ca;

#[derive(Parser)]
#[command(
    name = "qw",
    about = "QuantaWatch CLI - Post-quantum security for AI agents"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Verify audit chain integrity
    Verify {
        /// Path to audit log file or directory
        #[arg(default_value = "./audit/audit.jsonl")]
        path: PathBuf,

        /// Path to gateway public key
        #[arg(long, default_value = "./keys/gateway_public.key")]
        public_key: PathBuf,
    },
    /// Inspect an audit log file (print entries as formatted JSON)
    Inspect {
        /// Path to audit log file
        #[arg(default_value = "./audit/audit.jsonl")]
        path: PathBuf,

        /// Show only the last N entries
        #[arg(short = 'n', long)]
        last: Option<usize>,

        /// Filter by session ID
        #[arg(long)]
        session: Option<String>,

        /// Filter by event type
        #[arg(long)]
        event_type: Option<String>,
    },
    /// Generate PQC key pair
    Keygen {
        /// Output directory for keys
        #[arg(short, long, default_value = "./keys")]
        output: PathBuf,
    },
    /// Scan a target for cryptographic assets and PQC readiness
    Scan {
        /// What to scan: tls, deps, code, cert, image, binary, keystore,
        /// firmware (UEFI capsules and flash images, signed EFI binaries,
        /// U-Boot FIT images, embedded-Linux archives),
        /// model (AI/ML model files), ai (an AI service endpoint), jose (JWKS,
        /// OIDC documents, JWT configuration and literals in a directory) or
        /// oidc (an OpenID Connect issuer's published algorithms and keys)
        kind: String,
        /// Target: host[:port] for tls, file path for deps/cert, directory for
        /// code / jose, issuer URL for oidc; for image a `docker save` tarball, OCI layout dir, or registry
        /// ref (registry auth from QW_REGISTRY_AUTH="user:pass"); for binary
        /// and keystore a file or directory (keystore passwords are tried from
        /// QW_KEYSTORE_PASSWORD and the --keystore-password-* options).
        target: String,
        /// Environment variable holding a candidate keystore password, tried on
        /// PKCS#12 containers and JKS / JCEKS key entries in addition to
        /// QW_KEYSTORE_PASSWORD; repeatable. The password itself is never
        /// accepted on the command line (it would show in process listings and
        /// shell history), and it is never printed or stored.
        #[arg(long = "keystore-password-env", value_name = "VAR")]
        keystore_password_env: Vec<String>,
        /// File whose first line is a candidate keystore password (e.g. a
        /// mounted secret); repeatable. Never printed or stored.
        #[arg(long = "keystore-password-file", value_name = "PATH")]
        keystore_password_file: Vec<PathBuf>,
    },
    /// Compute cryptographic posture score for a directory
    Posture {
        /// Directory to assess (scans dependency files and source code)
        #[arg(default_value = ".")]
        path: PathBuf,
    },
    /// AI-BOM: inventory AI/ML model files (safetensors, GGUF, ONNX, pickle
    /// checkpoints, Keras) and AI service endpoints (Ollama, OpenAI-compatible
    /// servers, TGI, Triton, vector DBs, MCP servers) as CycloneDX 1.6
    /// `machine-learning-model` components and services, with their
    /// signatures, unsafe formats and transport crypto
    Aibom {
        /// Model file or directory to inventory
        path: Option<PathBuf>,
        /// AI service endpoint to probe (host:port or URL); repeatable
        #[arg(long = "endpoint")]
        endpoints: Vec<String>,
        /// Output file (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Byte-reproducible output (stable ids and timestamps)
        #[arg(long)]
        deterministic: bool,
        #[command(flatten)]
        trust: ModelTrustArgs,
    },
    /// Verify an OpenSSF model-signing / Sigstore signature: the signature,
    /// the signer (a public key or CA you supply, or Sigstore keyless against
    /// the public-good trusted root) and every file of the model. Exits 0 only
    /// when the model is verified
    VerifyModel {
        /// Model directory (or the single signed file of a blob signature)
        path: PathBuf,
        /// Signature bundle (default: <path>/model.sig, else <path>.sig)
        #[arg(long)]
        signature: Option<PathBuf>,
        #[command(flatten)]
        trust: ModelTrustArgs,
        /// Print the result as JSON
        #[arg(long)]
        json: bool,
    },
    /// Export a CycloneDX CBOM for a directory
    Cbom {
        #[command(subcommand)]
        action: CbomAction,
    },
    /// Hash a password (Argon2id) or generate an API key for the auth config
    HashPassword {
        /// The password to hash (omit when using --api-key)
        password: Option<String>,
        /// Generate a random API key and print it with its config hash
        #[arg(long)]
        api_key: bool,
        /// Minimum password length policy (SOC2 CC6.1). Default 12.
        #[arg(long, default_value_t = 12)]
        min_length: usize,
        /// Bypass the minimum-length policy (not recommended).
        #[arg(long)]
        allow_weak: bool,
    },
    /// Independently verify a QuantaWatch evidence pack's ML-DSA-65 signature
    VerifyEvidence {
        /// Path to the evidence pack JSON
        path: PathBuf,
        /// The gateway's ML-DSA-65 public key (keys/gateway_public.key, raw or
        /// hex). Without it, or --fingerprint, the check proves only that the
        /// file is unmodified, not who signed it
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// The gateway's SHA3-256 key fingerprint (`identity.fingerprint` from
        /// GET /api/config), as an alternative to --public-key
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Verify a CBOM's embedded ML-DSA-65 attestation quote
    VerifyAttestation {
        /// Path to the CBOM JSON (from /api/cbom or /api/cbom/download)
        path: PathBuf,
        /// The gateway's ML-DSA-65 public key (keys/gateway_public.key, raw or
        /// hex). Without it, or --fingerprint, the check proves only that the
        /// file is unmodified, not who signed it
        #[arg(long)]
        public_key: Option<PathBuf>,
        /// The gateway's SHA3-256 key fingerprint (`identity.fingerprint` from
        /// GET /api/config), as an alternative to --public-key
        #[arg(long)]
        fingerprint: Option<String>,
        /// TPM enrollment record from `qw tpm-enroll`: require the TPM quote to
        /// come from that certified attestation key, and compare its PCRs to
        /// the PCR baseline recorded at enrollment (drift fails verification
        /// unless --allow-pcr-drift)
        #[arg(long)]
        enrollment: Option<PathBuf>,
        /// JSON policy of acceptable SHA-256 digests per PCR, e.g.
        /// {"pcrs": {"0": ["<hex>", "<hex>"], "7": "<hex>"}}. Every listed PCR
        /// must hold one of its listed values; unlisted PCRs are not checked
        #[arg(long)]
        pcr_policy: Option<PathBuf>,
        /// Report PCR drift from the enrollment baseline without failing
        /// (a --pcr-policy mismatch still fails)
        #[arg(long)]
        allow_pcr_drift: bool,
        /// AMD SEV-SNP: this chip's VCEK (or VLEK) certificate, DER or PEM,
        /// when the CBOM does not carry one (fetch it from AMD KDS)
        #[arg(long)]
        sev_vcek: Option<PathBuf>,
        /// AMD SEV-SNP: extra ASK/ASVK certificates (a KDS cert_chain file).
        /// The ARK must still be one of the pinned AMD roots.
        #[arg(long)]
        sev_chain: Option<PathBuf>,
        /// Intel TDX: extra Intel PCK CA certificates, DER or PEM, for quotes
        /// that do not embed their intermediate. The root must still be the
        /// pinned Intel SGX Root CA.
        #[arg(long)]
        tdx_chain: Option<PathBuf>,
        /// AMD SEV-SNP: an AMD KDS CRL (`/vcek/v1/{Milan|Genoa|Turin}/crl`,
        /// DER or PEM) to check the ASK / VCEK against; repeatable. Its
        /// signature (by the pinned ARK) and freshness are verified
        #[arg(long)]
        sev_crl: Vec<PathBuf>,
        /// AMD SEV-SNP: fail when no KDS CRL is available, instead of
        /// reporting revocation as not checked
        #[arg(long)]
        sev_require_crl: bool,
        /// AMD SEV-SNP: fetch this chip's VCEK from AMD KDS when the CBOM and
        /// --sev-vcek do not supply one, and the product's KDS CRL when no
        /// --sev-crl is given (network access; cached in --tee-cache)
        #[arg(long)]
        fetch_vcek: bool,
        /// Intel TDX: Intel PCS collateral, a directory or file (repeatable):
        /// TCB Info and TD QE Identity JSON, the TCB signing chain
        /// (TCB-Info-Issuer-Chain), the PCK CRL and the Intel SGX Root CA
        /// CRL. Signatures and freshness are verified against the pinned root
        #[arg(long)]
        tdx_collateral: Vec<PathBuf>,
        /// Intel TDX: fetch the quote's collateral from Intel PCS v4 (TCB Info
        /// for its FMSPC, TD QE Identity, PCK CRL, Root CA CRL; network
        /// access; cached in --tee-cache)
        #[arg(long)]
        fetch_tdx_collateral: bool,
        /// Intel TDX: TCB statuses to accept, comma-separated (default
        /// UpToDate). Revoked never passes
        #[arg(long, value_name = "STATUS,...")]
        tdx_accept_tcb: Option<String>,
        /// Intel TDX: fail when no collateral is available, instead of
        /// reporting the TCB status as not evaluated
        #[arg(long)]
        tdx_require_collateral: bool,
        /// Accept Intel collateral / AMD CRLs past their nextUpdate, with a
        /// warning (default: stale collateral fails verification)
        #[arg(long)]
        allow_stale_collateral: bool,
        /// Cache directory for fetched VCEKs, CRLs and Intel collateral
        /// (default: the OS user cache directory)
        #[arg(long)]
        tee_cache: Option<PathBuf>,
    },
    /// Certify a gateway's TPM attestation key: verify the TPM's endorsement-key
    /// (EK) certificate against TPM vendor CAs, then prove with credential
    /// activation that the AK lives in that TPM. Writes an enrollment record
    /// for `qw verify-attestation --enrollment`.
    TpmEnroll {
        /// Gateway admin API base URL (e.g. https://gateway:9091), for a
        /// gateway running with attestation.provider: tpm2
        #[arg(long)]
        gateway: Option<String>,
        /// Or enroll a local TPM directly: auto, tbs, /dev/tpmrm0, swtpm:HOST:PORT
        #[arg(long)]
        device: Option<String>,
        /// TPM vendor CA certificates (file or directory, DER or PEM): e.g. a
        /// bundle built by `qw tpm-ca import TrustedTpm.cab`
        #[arg(long)]
        ek_roots: PathBuf,
        /// EK certificate to use when the TPM holds none in NV (firmware TPMs)
        #[arg(long)]
        ek_cert: Option<PathBuf>,
        /// Enroll with this EK template only: rsa (L-1), ecc (L-2), rsa2048-h1,
        /// ecc-p256-h2, ecc-p384-h3, ecc-p521-h4, sm2-p256-h5, rsa3072-h6,
        /// rsa4096-h7 (or the template ID, e.g. H-3). Default: the first EK with
        /// a trusted certificate
        #[arg(long)]
        ek_kind: Option<String>,
        /// Admin API token (or set QW_API_TOKEN)
        #[arg(long)]
        token: Option<String>,
        /// Accept a self-signed gateway TLS certificate
        #[arg(long)]
        insecure: bool,
        /// Where to write the enrollment record
        #[arg(short, long, default_value = "tpm-enrollment.json")]
        output: PathBuf,
    },
    /// TPM vendor CA bundle for EK certificate verification (`tpm-enroll
    /// --ek-roots`): import Microsoft's TrustedTpm.cab or vendor CA files.
    TpmCa {
        #[command(subcommand)]
        action: tpm_ca::TpmCaAction,
    },
    /// Sign a file with ML-DSA-65 (post-quantum). Signs the file's SHA3-256
    /// digest; writes a hex signature and prints the signer's public key.
    Sign {
        /// File to sign
        path: PathBuf,
        /// Directory holding the signing identity (gateway_seed.key)
        #[arg(long, default_value = "./keys")]
        key_dir: PathBuf,
        /// ENV var holding a hex 32-byte seed (overrides key_dir; use in CI)
        #[arg(long)]
        seed_env: Option<String>,
        /// Output path for the signature (defaults to <path>.sig)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Also write the signer's public key here (publish it as the trust anchor)
        #[arg(long)]
        pubkey_out: Option<PathBuf>,
    },
    /// Verify an ML-DSA-65 signature over a file, against a published public key.
    VerifyFile {
        /// File that was signed
        path: PathBuf,
        /// Signature file (hex). Defaults to <path>.sig
        #[arg(long)]
        signature: Option<PathBuf>,
        /// Public key file (hex or raw bytes) — the release trust anchor
        #[arg(long)]
        public_key: PathBuf,
    },
    /// Operator recovery for locked-out accounts (run on the server).
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
    /// Vendor-neutral procurement (RFP) requirements for a device class:
    /// CNSA 2.0 algorithms, FIPS 203/204 validated modules, crypto-agile
    /// firmware, hybrid protocols, measured PQC performance
    HardwareRequirements {
        /// Device class: server, workstation, laptop, virtual_machine, bmc,
        /// network_device, vpn_gateway, hsm, storage, embedded, other
        #[arg(long)]
        class: String,
        /// Output format: md or json
        #[arg(long, default_value = "md")]
        format: String,
        /// Rules file to use instead of the built-in rules
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Output file (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Assess host-agent report(s) offline: can the hardware's crypto be fixed
    /// in software, or must the device be replaced (and by when)?
    HardwareAssess {
        /// Agent report JSON file(s) (written with QW_OUT=<file>)
        #[arg(required = true)]
        reports: Vec<PathBuf>,
        /// Rules file to use instead of the built-in rules
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Optional product catalog (capability id -> products you qualified)
        #[arg(long)]
        catalog: Option<PathBuf>,
        /// Device in-service date (YYYY-MM-DD), for refresh timing
        #[arg(long)]
        in_service: Option<String>,
        /// Output format: text or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Post-quantum migration program: interop canary, waves, M-23-02 export.
    Migration {
        #[command(subcommand)]
        action: migration::MigrationAction,
    },
    /// FIPS 140 / Common Criteria / EUCC validation status of a crypto
    /// library, module or HSM (offline snapshot; --online re-checks NIST).
    Assurance(assurance::AssuranceArgs),
    /// Run a firmware image on the emulated product it comes from (a UEFI
    /// platform twin with the image's Secure Boot keys and DXE drivers, or
    /// an embedded-Linux device twin) on QuantaVirt QEMU, and measure what
    /// it does with cryptography
    Emulate(emulate::EmulateArgs),
    /// Show version and build info
    Version,
}

#[derive(Subcommand)]
enum AdminAction {
    /// Clear a user's 2FA so they re-enroll on next login (lost authenticator).
    Reset2fa {
        /// Username to reset.
        username: String,
        /// Data directory holding quantawatch.db.
        #[arg(long, default_value = "./data")]
        data: PathBuf,
    },
    /// Set a new password for a user (lost password).
    ResetPassword {
        /// Username to reset.
        username: String,
        /// The new password (min 12 chars). Consider your shell history.
        #[arg(long)]
        password: String,
        /// Data directory holding quantawatch.db.
        #[arg(long, default_value = "./data")]
        data: PathBuf,
    },
}

#[derive(Subcommand)]
enum CbomAction {
    /// Scan a directory and export a CBOM document
    Export {
        /// Directory to inventory
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Output file (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Inventory dependency manifests only, skipping the source-code
        /// scanner. Use this for a *self*-CBOM of a crypto project: the code
        /// scanner would otherwise match the project's own detection patterns
        /// and test fixtures as false positives.
        #[arg(long)]
        deps_only: bool,
        /// Recurse into subdirectories to find every manifest (skips
        /// target/, node_modules/, .git/).
        #[arg(long)]
        recursive: bool,
        /// Emit byte-reproducible output: stable ordering, content-derived
        /// identifiers, pinned timestamps, and normalized paths. Use this for a
        /// CBOM you commit, so CI can detect drift by diffing it.
        #[arg(long)]
        deterministic: bool,
        /// Facts only: omit the lifecycle judgements (dated policy
        /// annotations: deprecated / forbidden / replace-with / replace-by),
        /// so each consumer can add its own under its own crypto policy.
        #[arg(long)]
        facts_only: bool,
        /// Claim conformance to this profile (`baseline`, `pqc-migration`,
        /// ... see `qw cbom profiles`): the document is validated and, only if
        /// it conforms, names the profile in `metadata.properties`
        /// (`quantawatch:profileClaim`). A document that does not conform is
        /// still written, without the claim, and the failed rules are listed.
        #[arg(long)]
        profile: Option<String>,
    },
    /// Validate a CBOM (any producer) against a profile: PASS / FAIL per
    /// named rule of the PKI Consortium CBOM WG draft rules, then CONFORMS /
    /// DOES NOT CONFORM. Exit 0 conforms, 1 does not conform, 4 refused
    /// (carrier version below the profile's minimum).
    Validate {
        /// The CBOM to validate (CycloneDX 1.6 / 1.7 / 2.0 JSON)
        input: PathBuf,
        /// Profile name (`qw cbom profiles`) or path to a `.rules.json` file
        #[arg(long, default_value = "baseline")]
        profile: String,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
    },
    /// List the built-in CBOM profiles
    Profiles,
    /// One row per cryptographic interface in a CBOM: key-exchange and
    /// authentication capability, next step, who acts, blocker, owner
    Interfaces {
        /// The CBOM
        input: PathBuf,
        /// Output format: text, csv or json
        #[arg(long, default_value = "text")]
        format: String,
    },
    /// Normalize an external CycloneDX CBOM/SBOM or SPDX 2.x JSON SBOM (e.g.
    /// IBM cbomkit output) into a QuantaWatch CBOM, with provenance
    Import {
        /// The document to import
        input: PathBuf,
        /// Provenance label recorded on every imported asset (default: file stem)
        #[arg(long)]
        label: Option<String>,
        /// Output file (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Byte-reproducible output
        #[arg(long)]
        deterministic: bool,
    },
    /// Merge CBOMs / SBOMs into one inventory: the same asset in several
    /// documents becomes one component listing every occurrence
    Merge {
        /// Documents to merge (QuantaWatch CBOMs, CycloneDX, SPDX)
        #[arg(required = true, num_args = 1..)]
        inputs: Vec<PathBuf>,
        /// Output file (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Byte-reproducible output
        #[arg(long)]
        deterministic: bool,
    },
    /// Show crypto assets added / removed / changed between two CBOMs, and
    /// the posture delta
    Diff {
        /// The earlier CBOM
        base: PathBuf,
        /// The later CBOM
        head: PathBuf,
        /// Output format: text (Markdown) or json
        #[arg(long, default_value = "text")]
        format: String,
        /// Exit with status 1 on `regression` (new weak / quantum-vulnerable
        /// assets, worsened PQC status) or on `any` change
        #[arg(long)]
        fail_on: Option<String>,
    },
}

/// Read a JSON document, tolerating a UTF-8 BOM (PowerShell 5.1 writes one).
fn read_json_doc(path: &std::path::Path) -> Result<serde_json::Value> {
    let text =
        std::fs::read_to_string(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
}

fn file_label(path: &std::path::Path) -> String {
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("import")
        .to_string()
}

/// Record in `metadata.properties` that the document conforms to `p`.
fn claim_profile(cbom: &mut qw_cbom::CryptoBom, p: &qw_cbom::profile::Profile) {
    use qw_cbom::profile::{CLAIM_BASIS_PROPERTY, CLAIM_PROPERTY};
    let props = &mut cbom.metadata.properties;
    props.retain(|x| x.name != CLAIM_PROPERTY && x.name != CLAIM_BASIS_PROPERTY);
    props.push(qw_cbom::Property::new(CLAIM_PROPERTY, p.claim_value()));
    let basis = match p.implements() {
        Some(i) => format!(
            "implements PKIC CBOM WG DRAFT {}@{} (pkic/cbom@{}); not an official release",
            i["profileId"].as_str().unwrap_or("?"),
            i["version"].as_str().unwrap_or("?"),
            &qw_cbom::profile::WG_SOURCE_COMMIT[..7]
        ),
        None => format!(
            "PKIC CBOM WG DRAFT rules (pkic/cbom@{}); not an official release",
            &qw_cbom::profile::WG_SOURCE_COMMIT[..7]
        ),
    };
    props.push(qw_cbom::Property::new(CLAIM_BASIS_PROPERTY, basis));
}

/// The Interfaces table as text.
fn print_interfaces(rows: &[qw_cbom::interfaces::InterfaceRow]) {
    let w = rows
        .iter()
        .map(|r| r.name.chars().count())
        .max()
        .unwrap_or(9)
        .max(9);
    println!(
        "{:<w$}  {:<14} {:<14} {:<16} {:<15} {:<12} {:<16} next step",
        "interface", "key exchange", "authentication", "enablement", "who acts", "blocker", "owner"
    );
    for r in rows {
        println!(
            "{:<w$}  {:<14} {:<14} {:<16} {:<15} {:<12} {:<16} {}",
            r.name,
            r.key_exchange,
            r.authentication,
            r.enablement,
            r.who_acts.as_deref().unwrap_or("-"),
            r.blocker,
            r.owner.join(", "),
            r.next_step_text.as_deref().unwrap_or("-"),
        );
    }
}

fn write_cbom(
    cbom: &mut qw_cbom::CryptoBom,
    deterministic: bool,
    output: Option<PathBuf>,
) -> Result<()> {
    if deterministic {
        qw_cbom::make_deterministic(cbom);
    }
    let json = serde_json::to_string_pretty(cbom)?;
    match output {
        Some(out) => {
            std::fs::write(&out, &json)?;
            eprintln!("CBOM written to {}", out.display());
        }
        None => println!("{json}"),
    }
    Ok(())
}

fn main() -> Result<()> {
    // ML-DSA-65 / ML-KEM-768 keygen and signing use large stack arrays that can
    // overflow the OS main-thread stack (~1 MB on Windows). RUST_MIN_STACK only
    // affects spawned threads, not `main`, so run the whole CLI on a thread with
    // a generous stack.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(16 * 1024 * 1024)
                .build()?
                .block_on(async_main())
        })?
        .join()
        .map_err(|_| anyhow::anyhow!("CLI thread panicked"))?
}

/// Load an audit export for verification: either a JSON bundle
/// `{"entries":[...],"checkpoints":[...]}` (from `GET /api/audit/export?format=bundle`)
/// or a JSONL file of raw `AuditEntry` records (checkpoints empty — each
/// per-writer chain still verifies, just without the global anchor).
fn load_audit_export(
    path: &std::path::Path,
) -> Result<(Vec<qw_audit::AuditEntry>, Vec<qw_audit::AuditCheckpoint>)> {
    let content = std::fs::read_to_string(path)?;
    if content.trim_start().starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(&content)?;
        let empty = serde_json::Value::Array(Vec::new());
        let entries = serde_json::from_value(v.get("entries").cloned().unwrap_or(empty.clone()))?;
        let checkpoints = serde_json::from_value(v.get("checkpoints").cloned().unwrap_or(empty))?;
        Ok((entries, checkpoints))
    } else {
        let entries = content
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter_map(|l| serde_json::from_str::<qw_audit::AuditEntry>(l).ok())
            .collect();
        Ok((entries, Vec::new()))
    }
}

/// `qw tpm-enroll`: certify a TPM attestation key against the TPM's EK
/// certificate, over the gateway admin API or directly on a local TPM.
#[allow(clippy::too_many_arguments)]
async fn tpm_enroll(
    gateway: Option<String>,
    device: Option<String>,
    ek_roots: PathBuf,
    ek_cert: Option<PathBuf>,
    ek_kind: Option<String>,
    token: Option<String>,
    insecure: bool,
    output: PathBuf,
) -> Result<()> {
    let only = match &ek_kind {
        Some(k) => Some(qw_tpm::EkKind::parse(k).ok_or_else(|| {
            anyhow::anyhow!(
                "unknown EK kind '{k}' (expected one of: {})",
                qw_tpm::EkKind::ALL
                    .iter()
                    .map(|k| k.id())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })?),
        None => None,
    };
    println!("QuantaWatch TPM Enrollment");
    println!("==========================");
    let store = qw_tpm::EkTrustStore::load(&ek_roots).map_err(|e| anyhow::anyhow!(e))?;
    println!(
        "  Trust store:   {} root CA(s), {} intermediate CA(s) from {}",
        store.roots.len(),
        store.intermediates.len(),
        ek_roots.display()
    );
    let ek_cert = match &ek_cert {
        Some(p) => Some(
            qw_tpm::ek::certs_from_bytes(&std::fs::read(p)?)
                .into_iter()
                .next()
                .ok_or_else(|| anyhow::anyhow!("{}: no certificate found", p.display()))?,
        ),
        None => None,
    };

    // The machine under enrollment: a gateway (admin API) or a local TPM.
    let token = token.or_else(|| std::env::var("QW_API_TOKEN").ok());
    let remote = match (&gateway, &device) {
        (Some(url), None) => Some((
            reqwest::Client::builder()
                .danger_accept_invalid_certs(insecure)
                .build()?,
            url.trim_end_matches('/').to_string(),
        )),
        (None, Some(_)) => None,
        _ => anyhow::bail!("pass exactly one of --gateway URL or --device SPEC"),
    };
    async fn api<T: serde::de::DeserializeOwned>(
        req: reqwest::RequestBuilder,
        token: &Option<String>,
    ) -> Result<T> {
        let req = match token {
            Some(t) => req.bearer_auth(t),
            None => req,
        };
        let resp = req.send().await?;
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        if !status.is_success() {
            anyhow::bail!(
                "{status}: {}",
                body["error"].as_str().unwrap_or("request failed")
            );
        }
        Ok(serde_json::from_value(body)?)
    }

    let (info, source): (qw_tpm::EkInfo, String) = match (&remote, &device) {
        (Some((client, base)), _) => (
            api(
                client.get(format!("{base}/api/cbom/tpm/endorsement")),
                &token,
            )
            .await?,
            base.clone(),
        ),
        (None, Some(dev)) => (
            qw_tpm::read_endorsement(dev).map_err(|e| anyhow::anyhow!("{e}"))?,
            dev.clone(),
        ),
        _ => unreachable!(),
    };
    println!("  Machine:       {source} (TPM via {})", info.device);
    println!(
        "  TPM vendor:    {}",
        info.manufacturer.as_deref().unwrap_or("unknown")
    );
    let ak_fp = hex::encode(qw_tpm::sha256(
        &hex::decode(&info.ak_public).map_err(|_| anyhow::anyhow!("bad akPublic"))?,
    ));
    println!("  AK:            {ak_fp} ({} hierarchy)", info.hierarchy);
    for ek in &info.endorsement_keys {
        let desc = match &ek.certificate {
            Some(c) => qw_tpm::ek::describe_certificate(&hex::decode(c).unwrap_or_default()),
            None => "no certificate in TPM NV".into(),
        };
        println!(
            "  EK:            {} (NV 0x{:08x}): {desc}",
            ek.kind,
            ek.kind.nv_cert_index()
        );
    }

    let (challenge, pending) =
        qw_tpm::begin_enrollment_with(&info, &store, ek_cert.as_deref(), &source, only)
            .map_err(|e| anyhow::anyhow!("EK certificate check failed: {e}"))?;
    println!(
        "  EK cert:       VALID ({} EK) — chain: {}",
        challenge.ek_kind,
        pending.ek_certificate().chain.join(" -> ")
    );
    let response: qw_tpm::ActivationResponse = match (&remote, &device) {
        (Some((client, base)), _) => {
            api(
                client
                    .post(format!("{base}/api/cbom/tpm/activate"))
                    .json(&challenge),
                &token,
            )
            .await?
        }
        (None, Some(dev)) => qw_tpm::ActivationResponse {
            secret: hex::encode(
                qw_tpm::activate_credential(dev, &challenge)
                    .map_err(|e| anyhow::anyhow!("credential activation: {e}"))?,
            ),
        },
        _ => unreachable!(),
    };
    let mut record =
        qw_tpm::finish_enrollment(pending, &response).map_err(|e| anyhow::anyhow!(e))?;
    record.enrolled_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    println!("  Activation:    OK — the AK is resident in the TPM that owns this EK");

    // PCR baseline: a fresh quote (our nonce) by the AK just certified.
    let nonce = qw_tpm::sha256(qw_crypto::random_token(32).as_bytes());
    let quote: Result<qw_tpm::TpmQuote> = match (&remote, &device) {
        (Some((client, base)), _) => {
            api(
                client
                    .post(format!("{base}/api/cbom/tpm/quote"))
                    .json(&serde_json::json!({ "nonce": hex::encode(nonce) })),
                &token,
            )
            .await
        }
        (None, Some(dev)) => qw_tpm::produce_quote(dev, &nonce).map_err(|e| anyhow::anyhow!("{e}")),
        _ => unreachable!(),
    };
    match quote {
        Ok(q) => {
            let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            record
                .set_pcr_baseline(&q, &nonce, &at)
                .map_err(|e| anyhow::anyhow!("PCR baseline quote rejected: {e}"))?;
            let idx: Vec<u8> = q.pcrs.iter().map(|p| p.index).collect();
            println!(
                "  PCR baseline:  PCRs {} ({}) recorded from a fresh quote by this AK",
                qw_tpm::pcr::format_indices(&idx),
                q.pcr_bank
            );
        }
        // An older gateway without the quote endpoint: enroll without one.
        Err(e) => println!(
            "  PCR baseline:  NOT RECORDED ({e}); verify-attestation will not detect PCR drift"
        ),
    }
    std::fs::write(&output, serde_json::to_string_pretty(&record)? + "\n")?;
    println!();
    println!(
        "ENROLLED — AK {} is certified by a TPM EK certificate chaining to '{}'.",
        record.ak_fingerprint,
        record
            .ek_certificate
            .chain
            .last()
            .map(String::as_str)
            .unwrap_or("?")
    );
    println!(
        "Record written to {}; verify CBOMs with `qw verify-attestation <cbom.json> --enrollment {}`.",
        output.display(),
        output.display()
    );
    Ok(())
}

/// Print the PCR comparison lines of `qw verify-attestation` and return the
/// one-line PCR summary for the verdict (None when no TPM quote is involved
/// and no PCR reference was requested).
fn print_pcr_section(
    report: &Option<Result<qw_tpm::PcrReport, String>>,
    enrollment: Option<&qw_tpm::TpmEnrollment>,
    policy: Option<(&str, &qw_tpm::PcrPolicy)>,
    allow_drift: bool,
    have_quote: bool,
) -> Option<String> {
    // "PCR 7" / "PCRs 0-7".
    let idx = |v: &[u8]| match v {
        [one] => format!("PCR {one}"),
        _ => format!("PCRs {}", qw_tpm::pcr::format_indices(v)),
    };
    let short = |v: &str| format!("{}..", &v[..v.len().min(16)]);
    let no_baseline_note = matches!(enrollment, Some(e) if e.pcr_baseline.is_none());
    if no_baseline_note && have_quote {
        println!(
            "  PCR baseline:  none — this enrollment record predates PCR baselines; \
             re-run `qw tpm-enroll` to record one"
        );
    }
    let r =
        match report {
            None if have_quote => return Some(
                "PCRs: the quoted values are signed and reported, but were NOT compared to any \
                 reference value (no enrollment baseline, no --pcr-policy)."
                    .into(),
            ),
            None => return None,
            Some(Err(e)) => {
                println!("  PCR check:     NOT PERFORMED — {e}");
                return Some(format!("PCRs: not compared ({e})."));
            }
            Some(Ok(r)) => r,
        };
    let mut summary = Vec::new();
    if r.has_baseline {
        let when = enrollment
            .and_then(|e| e.pcr_baseline.as_ref())
            .map(|b| b.captured_at.as_str())
            .unwrap_or("?");
        let compared = r.baseline_compared();
        let drifted = r.drifted();
        if drifted.is_empty() {
            println!(
                "  PCR baseline:  MATCH — {} unchanged since enrollment ({when})",
                idx(&compared)
            );
            summary.push(format!(
                "match the enrollment baseline ({})",
                idx(&compared)
            ));
        } else {
            let unexplained = r.unexplained_drift();
            let (short_state, state) = if unexplained.is_empty() {
                ("accepted by the PCR policy", "accepted by the PCR policy")
            } else if allow_drift {
                (
                    "allowed by --allow-pcr-drift",
                    "allowed by --allow-pcr-drift",
                )
            } else {
                (
                    "not allowed",
                    "FAILS verification (pass --allow-pcr-drift, or list the new values in a \
                     --pcr-policy)",
                )
            };
            println!(
                "  PCR baseline:  DRIFT — {} changed since enrollment \
                 ({when}); {} of {} match; drift {state}",
                idx(&drifted),
                compared.len() - drifted.len(),
                compared.len()
            );
            summary.push(format!(
                "DRIFTED from the enrollment baseline on {} ({short_state})",
                idx(&drifted)
            ));
        }
    }
    if let Some((name, p)) = policy {
        let compared = r.policy_compared();
        let violations = r.policy_violations();
        let desc = p
            .description
            .as_deref()
            .map(|d| format!(" \"{d}\""))
            .unwrap_or_default();
        if violations.is_empty() {
            println!(
                "  PCR policy:    MATCH — accepted values for {} ({name}{desc})",
                idx(&compared)
            );
            summary.push(format!("satisfy the PCR policy ({})", idx(&compared)));
        } else {
            println!(
                "  PCR policy:    VIOLATED — no accepted value for {} ({name}{desc})",
                idx(&violations)
            );
            summary.push(format!("VIOLATE the PCR policy on {}", idx(&violations)));
        }
    }
    for row in &r.rows {
        let b = row.baseline_result();
        let p = row.policy_result();
        let bad_b = matches!(b, Some(c) if c != qw_tpm::pcr::Compare::Match);
        let bad_p = matches!(p, Some(c) if c != qw_tpm::pcr::Compare::Match);
        if !bad_b && !bad_p {
            continue;
        }
        let now = row.value.as_deref().map_or("not quoted".into(), short);
        let mut parts = vec![format!("now {now}")];
        if bad_b {
            parts.push(format!(
                "enrollment {}",
                short(row.baseline.as_deref().unwrap_or(""))
            ));
        }
        match p {
            Some(qw_tpm::pcr::Compare::Match) => parts.push("accepted by policy".into()),
            Some(_) => parts.push(format!(
                "policy accepts {}",
                row.allowed
                    .as_ref()
                    .map(|a| a.iter().map(|v| short(v)).collect::<Vec<_>>().join(" | "))
                    .unwrap_or_default()
            )),
            None => {}
        }
        println!("    PCR {:<2}       {}", row.index, parts.join("; "));
    }
    let unchecked = r.unchecked();
    if !unchecked.is_empty() {
        println!(
            "  Unchecked:     {} (no baseline or policy value)",
            idx(&unchecked)
        );
    }
    Some(format!("PCRs: quoted values {}.", summary.join("; ")))
}

async fn async_main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Verify { path, public_key } => {
            println!("QuantaWatch Audit Verifier");
            println!("========================");
            println!("Log:    {}", path.display());
            println!("Key:    {}", public_key.display());
            println!();

            let pk_bytes = std::fs::read(&public_key)?;
            let (entries, checkpoints) = load_audit_export(&path)?;
            let result = qw_audit::verify_sharded(&entries, &checkpoints, &pk_bytes);

            if result.valid {
                println!("VERIFIED");
                println!("  Entries checked:    {}", result.entries_checked);
                println!("  Writers checked:    {}", result.writers_checked);
                println!("  Checkpoints checked:{}", result.checkpoints_checked);
                println!("  Signatures valid:   {}", result.signatures_valid);
                println!("  Chain intact:       {}", result.chain_intact);
                println!("  Merkle roots valid: {}", result.merkle_roots_valid);
            } else {
                println!("VERIFICATION FAILED");
                println!("  Entries checked:  {}", result.entries_checked);
                println!("  Writers checked:  {}", result.writers_checked);
                println!("  Signatures valid: {}", result.signatures_valid);
                println!("  Chain intact:     {}", result.chain_intact);
                for error in &result.errors {
                    println!("  ERROR: {error}");
                }
                std::process::exit(1);
            }
        }
        Commands::Inspect {
            path,
            last,
            session,
            event_type,
        } => {
            println!("QuantaWatch Audit Inspector");
            println!("==========================");
            println!("Log: {}", path.display());
            println!();

            let content = std::fs::read_to_string(&path)?;
            let mut entries: Vec<serde_json::Value> = content
                .lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect();

            // Apply filters
            if let Some(ref sid) = session {
                entries.retain(|e| {
                    e.get("session_id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s.contains(sid.as_str()))
                });
            }
            if let Some(ref et) = event_type {
                entries.retain(|e| {
                    e.get("event")
                        .and_then(|v| v.as_str())
                        .or_else(|| e.get("event_type").and_then(|v| v.as_str()))
                        .is_some_and(|s| s.eq_ignore_ascii_case(et))
                });
            }

            // Take last N
            if let Some(n) = last {
                let skip = entries.len().saturating_sub(n);
                entries = entries.into_iter().skip(skip).collect();
            }

            if entries.is_empty() {
                println!("No matching entries found.");
            } else {
                println!("Showing {} entries:\n", entries.len());
                for entry in &entries {
                    println!("{}", serde_json::to_string_pretty(entry)?);
                    println!("---");
                }
            }
        }
        Commands::Keygen { output } => {
            println!("Generating ML-DSA-65 key pair...");
            let identity = qw_crypto::GatewayIdentity::load_or_generate(&output)?;
            println!("Keys written to: {}", output.display());
            println!("Fingerprint: {}", identity.fingerprint);
        }
        Commands::Scan {
            kind,
            target,
            keystore_password_env,
            keystore_password_file,
        } => {
            let passwords = KeystorePasswords {
                env: keystore_password_env,
                files: keystore_password_file,
            };
            if matches!(kind.as_str(), "firmware" | "fw") {
                // Firmware gets a per-image summary (formats, unpacked
                // regions, what could not be unpacked) before the findings.
                let cfg = qw_scanner::FirmwareScannerConfig::default();
                let path = std::path::PathBuf::from(&target);
                if !path.exists() {
                    anyhow::bail!("path not found: {target}");
                }
                let reports = tokio::task::spawn_blocking(move || {
                    qw_scanner::scanners::firmware::analyze_path(&path, &cfg)
                })
                .await?;
                if reports.is_empty() {
                    eprintln!("No firmware images found at {target}");
                }
                for r in &reports {
                    eprintln!("Firmware: {}", r.summary());
                }
                let now = chrono::Utc::now();
                let results = vec![qw_scanner::ScanResult {
                    scanner_id: "firmware".into(),
                    target_id: target.clone(),
                    started_at: now,
                    completed_at: now,
                    findings: reports
                        .iter()
                        .flat_map(qw_scanner::scanners::firmware::findings)
                        .collect(),
                    status: qw_scanner::ScanStatus::Completed,
                    error: None,
                }];
                print_findings(&results);
                return Ok(());
            }
            let results = run_scan(&kind, &target, &passwords).await?;
            print_findings(&results);
        }
        Commands::Posture { path } => {
            let results = scan_directory(&path, false, false).await?;
            let summary = qw_cbom::PostureEngine::summarize(&results, &[]);
            print_posture(&summary);
        }
        Commands::Aibom {
            path,
            endpoints,
            output,
            deterministic,
            trust,
        } => {
            if path.is_none() && endpoints.is_empty() {
                anyhow::bail!("give a model path and/or --endpoint <host:port|url>");
            }
            let verify_cfg = trust.to_config();
            // Fail now on unreadable trust files rather than inside the scan.
            qw_scanner::scanners::ai_model::verify::Policy::from_config(&verify_cfg)?;
            let registry = scanners_with(|c| c.ai_model.verify = verify_cfg.clone());
            let mut results = Vec::new();
            if let Some(p) = &path {
                let t = qw_scanner::ScanTarget::model_path(&p.to_string_lossy());
                results.extend(registry.scan_all(&t).await);
            }
            for e in &endpoints {
                let t = qw_scanner::ScanTarget::ai_endpoint(e);
                results.extend(registry.scan_all(&t).await);
            }
            for r in &results {
                if let Some(err) = &r.error {
                    eprintln!("  {}: {err}", r.scanner_id);
                }
            }
            let findings: usize = results.iter().map(|r| r.findings.len()).sum();
            let summary = qw_cbom::PostureEngine::summarize(&results, &[]);
            let mut builder = qw_cbom::CbomBuilder::new();
            builder.set_crypto_policy(qw_cbom::default_policy());
            builder.ingest_scan_results(&results);
            let mut cbom = builder.build_with_posture("cli", summary);
            let models = cbom
                .components
                .iter()
                .filter(|c| c.component_type == "machine-learning-model")
                .count();
            eprintln!(
                "AI-BOM: {models} model(s), {} service(s), {findings} finding(s)",
                cbom.services.len()
            );
            write_cbom(&mut cbom, deterministic, output)?;
        }
        Commands::Cbom { action } => match action {
            CbomAction::Export {
                path,
                output,
                deps_only,
                recursive,
                deterministic,
                facts_only,
                profile,
            } => {
                // Dedupe before scoring so the posture summary describes exactly
                // the components the document lists (a library used by ten
                // crates is one library, not ten).
                let raw = scan_directory(&path, deps_only, recursive).await?;
                let results = qw_cbom::dedupe_scan_results(&raw);
                let summary = qw_cbom::PostureEngine::summarize(&results, &[]);
                let mut builder = qw_cbom::CbomBuilder::new();
                if !facts_only {
                    // Judged under the built-in policy, attributed to the
                    // "QuantaWatch policy evaluation" service.
                    builder.set_crypto_policy(qw_cbom::default_policy());
                }
                // The builder correlates rather than drops: every manifest a
                // library appears in becomes one of its occurrences.
                builder.ingest_scan_results(&raw);
                // One record per interface found (keystores, data at rest,
                // endpoints), with the directory as the subject.
                let dir = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                let dir_name = dir
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "directory".into());
                builder.set_interface_context(qw_cbom::interfaces::InterfaceContext {
                    subject: Some(qw_cbom::interfaces::SubjectInfo {
                        identifier: format!(
                            "tag:quantawatch.local,2026:directory/{}",
                            qw_cbom::correlate::slug(&dir_name)
                        ),
                        name: dir_name,
                        description: None,
                    }),
                    // Q5 from the embedded qw-assurance snapshot.
                    assurance: Some(std::sync::Arc::new(
                        qw_cbom::interfaces::SnapshotAssurance::embedded(),
                    )),
                    ..Default::default()
                });
                let mut cbom = builder.build_with_posture("cli", summary);
                if deterministic {
                    qw_cbom::make_deterministic(&mut cbom);
                }
                if let Some(name) = profile {
                    let p = qw_cbom::profile::load(&name).map_err(|e| anyhow::anyhow!(e))?;
                    let report = qw_cbom::profile::validate(&cbom.to_cyclonedx_value(), &p);
                    if report.conforms {
                        claim_profile(&mut cbom, &p);
                        if deterministic {
                            qw_cbom::make_deterministic(&mut cbom);
                        }
                        eprintln!("Conforms to {}: claim recorded.", p.claim_value());
                    } else {
                        let failed = report.failed_must();
                        eprintln!(
                            "Does not conform to {} ({} MUST rule(s) failed); no claim recorded. Run `qw cbom validate` for the report.",
                            p.claim_value(),
                            failed.len()
                        );
                        for f in failed.iter().take(20) {
                            eprintln!("  FAIL {f}");
                        }
                    }
                }
                let json = serde_json::to_string_pretty(&cbom)?;
                match output {
                    Some(out) => {
                        std::fs::write(&out, &json)?;
                        println!("CBOM written to {}", out.display());
                    }
                    None => println!("{json}"),
                }
            }
            CbomAction::Import {
                input,
                label,
                output,
                deterministic,
            } => {
                let doc = read_json_doc(&input)?;
                let label = label.unwrap_or_else(|| file_label(&input));
                let imported =
                    qw_cbom::import_document(&doc, &label).map_err(|e| anyhow::anyhow!(e))?;
                let r = &imported.report;
                eprintln!(
                    "Imported {} ({:?}, producer: {}): {} crypto assets, {} crypto libraries, {} non-crypto skipped -> {} components",
                    input.display(),
                    r.kind,
                    r.producer.as_deref().unwrap_or("unknown"),
                    r.crypto_assets,
                    r.libraries,
                    r.skipped,
                    r.components
                );
                for w in &r.warnings {
                    eprintln!("  warning: {w}");
                }
                let mut bom = imported.bom;
                write_cbom(&mut bom, deterministic, output)?;
            }
            CbomAction::Merge {
                inputs,
                output,
                deterministic,
            } => {
                let mut boms = Vec::new();
                for path in &inputs {
                    let doc = read_json_doc(path)?;
                    let bom = qw_cbom::interop::to_cbom(&doc, &file_label(path))
                        .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
                    boms.push(bom);
                }
                let mut merged = qw_cbom::merge_cboms(&boms, "cli");
                eprintln!(
                    "Merged {} documents -> {} components",
                    inputs.len(),
                    merged.components.len()
                );
                write_cbom(&mut merged, deterministic, output)?;
            }
            CbomAction::Validate {
                input,
                profile,
                json,
            } => {
                let doc = read_json_doc(&input)?;
                let p = qw_cbom::profile::load(&profile).map_err(|e| anyhow::anyhow!(e))?;
                let report = qw_cbom::profile::validate(&doc, &p);
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    print!("{}", report.render_text(&input.display().to_string()));
                }
                let code = report.exit_code();
                if code != 0 {
                    std::process::exit(code);
                }
            }
            CbomAction::Profiles => {
                for b in qw_cbom::profile::BUILTIN {
                    let p =
                        qw_cbom::profile::load_builtin(b.name).map_err(|e| anyhow::anyhow!(e))?;
                    println!("{:<28} {:<42} {}", b.name, p.claim_value(), b.summary);
                }
                println!(
                    "\nPKI Consortium CBOM Profiles WG DRAFT rules (pkic/cbom@{}); not an official PKIC release.",
                    &qw_cbom::profile::WG_SOURCE_COMMIT[..7]
                );
            }
            CbomAction::Interfaces { input, format } => {
                let doc = read_json_doc(&input)?;
                let rows = qw_cbom::interfaces::rows(&doc);
                match format.as_str() {
                    "json" => println!("{}", serde_json::to_string_pretty(&rows)?),
                    "csv" => print!("{}", qw_cbom::interfaces::rows_to_csv(&rows)),
                    _ => print_interfaces(&rows),
                }
            }
            CbomAction::Diff {
                base,
                head,
                format,
                fail_on,
            } => {
                let d = qw_cbom::diff_documents(&read_json_doc(&base)?, &read_json_doc(&head)?)
                    .map_err(|e| anyhow::anyhow!(e))?;
                match format.as_str() {
                    "json" => println!("{}", serde_json::to_string_pretty(&d)?),
                    _ => print!("{}", qw_cbom::diff::to_markdown(&d)),
                }
                let fail = match fail_on.as_deref() {
                    Some("regression") => d.regressions > 0,
                    Some("any") => !d.is_empty(),
                    Some(other) => {
                        anyhow::bail!("--fail-on must be regression or any, not {other}")
                    }
                    None => false,
                };
                if fail {
                    eprintln!(
                        "CBOM diff gate failed (--fail-on {}).",
                        fail_on.unwrap_or_default()
                    );
                    std::process::exit(1);
                }
            }
        },
        Commands::HashPassword {
            password,
            api_key,
            min_length,
            allow_weak,
        } => {
            if api_key {
                let key = format!("qw_{}", qw_crypto::random_token(24));
                let hash = qw_crypto::sha3_256_hex(key.as_bytes());
                println!("API key (give this to the client, store it nowhere else):");
                println!("  {key}");
                println!("\nConfig entry (quantawatch.yaml under auth.api_keys):");
                println!("  - name: my-key");
                println!("    key_hash: \"{hash}\"");
                println!("    role: operator");
            } else {
                let password = password
                    .ok_or_else(|| anyhow::anyhow!("provide a password, or use --api-key"))?;
                if !allow_weak && password.chars().count() < min_length {
                    return Err(anyhow::anyhow!(
                        "password is {} chars; policy requires at least {min_length} \
                         (override with --allow-weak, or set --min-length)",
                        password.chars().count()
                    ));
                }
                let hash =
                    qw_crypto::hash_password(&password).map_err(|e| anyhow::anyhow!("{e}"))?;
                println!("Config entry (quantawatch.yaml under auth.users):");
                println!("  - username: admin");
                println!("    password_hash: \"{hash}\"");
                println!("    role: admin");
            }
        }
        Commands::VerifyModel {
            path,
            signature,
            trust,
            json,
        } => {
            if !verify_model_cmd(&path, signature.as_deref(), &trust, json)? {
                std::process::exit(1);
            }
        }
        Commands::VerifyEvidence {
            path,
            public_key,
            fingerprint,
        } => {
            let key_pin = pin::load(public_key.as_deref(), fingerprint.as_deref())?;
            println!("QuantaWatch Evidence Pack Verifier");
            println!("==================================");
            let content = std::fs::read_to_string(&path)?;
            let pack: serde_json::Value = serde_json::from_str(&content)?;
            let body = pack
                .get("evidencePack")
                .ok_or_else(|| anyhow::anyhow!("missing 'evidencePack'"))?;
            let sig = pack
                .get("signature")
                .ok_or_else(|| anyhow::anyhow!("missing 'signature'"))?;

            let claimed_digest = sig["digest"].as_str().unwrap_or_default();
            let pubkey = hex::decode(sig["publicKey"].as_str().unwrap_or_default())
                .map_err(|_| anyhow::anyhow!("bad publicKey hex"))?;
            let signature = hex::decode(sig["value"].as_str().unwrap_or_default())
                .map_err(|_| anyhow::anyhow!("bad signature hex"))?;

            // Recompute the digest over the canonical body exactly as the gateway did.
            let canonical = serde_json::to_vec(body)?;
            let digest = qw_crypto::sha3_256_hex(&canonical);
            let digest_ok = digest == claimed_digest;
            let sig_ok = qw_crypto::verify(&pubkey, digest.as_bytes(), &signature).unwrap_or(false);

            // The fingerprint of the key that actually signed, not the one the
            // pack claims. The signed body names the gateway's fingerprint, so
            // a pack re-signed with another key disagrees with itself.
            let signer_fp = qw_crypto::sha3_256_hex(&pubkey);
            let named_fp = body["gatewayFingerprint"].as_str();
            let named_ok = named_fp.is_none_or(|f| f.eq_ignore_ascii_case(&signer_fp));
            let pin_result = pin::check(key_pin.as_ref(), &signer_fp);

            println!(
                "  Tenant:        {}",
                body["tenant"].as_str().unwrap_or("?")
            );
            println!(
                "  Generated:     {}",
                body["generatedAt"].as_str().unwrap_or("?")
            );
            println!("  Signer (fp):   {signer_fp}");
            if !named_ok {
                println!(
                    "  Named signer:  MISMATCH — the pack names gateway {} but was signed by another key",
                    named_fp.unwrap_or("?")
                );
            }
            println!(
                "  Signer key:    {}",
                pin::describe(&pin_result, key_pin.as_ref())
            );
            println!(
                "  Algorithm:     {}",
                sig["algorithm"].as_str().unwrap_or("?")
            );
            println!(
                "  Attack paths:  {} ({} critical)",
                body["attackPaths"]["total"].as_u64().unwrap_or(0),
                body["attackPaths"]["critical"].as_u64().unwrap_or(0)
            );
            println!(
                "  Audit chain:   valid={}",
                body["auditChain"]["valid"].as_bool().unwrap_or(false)
            );
            println!();
            println!(
                "  Digest match:  {}",
                if digest_ok { "OK" } else { "MISMATCH" }
            );
            println!(
                "  Signature:     {}",
                if sig_ok {
                    "VALID (ML-DSA-65)"
                } else {
                    "INVALID"
                }
            );
            println!();
            if digest_ok && sig_ok && named_ok && pin_result.ok() {
                if pin_result.pinned() {
                    println!(
                        "VERIFIED — this evidence pack is unmodified and was signed by the pinned \
                         gateway key."
                    );
                } else {
                    println!(
                        "VERIFIED (integrity only) — this evidence pack is unmodified and \
                         self-consistent, but its signer key was not pinned. Pass --public-key \
                         (the gateway's keys/gateway_public.key) or --fingerprint (identity.fingerprint \
                         from GET /api/config) to prove which gateway signed it."
                    );
                }
            } else {
                println!(
                    "VERIFICATION FAILED — the pack has been tampered with or is not authentic."
                );
                std::process::exit(1);
            }
        }
        Commands::TpmEnroll {
            gateway,
            device,
            ek_roots,
            ek_cert,
            ek_kind,
            token,
            insecure,
            output,
        } => {
            tpm_enroll(
                gateway, device, ek_roots, ek_cert, ek_kind, token, insecure, output,
            )
            .await?;
        }
        Commands::VerifyAttestation {
            path,
            enrollment,
            pcr_policy,
            allow_pcr_drift,
            sev_vcek,
            sev_chain,
            tdx_chain,
            sev_crl,
            sev_require_crl,
            fetch_vcek,
            tdx_collateral,
            fetch_tdx_collateral,
            tdx_accept_tcb,
            tdx_require_collateral,
            allow_stale_collateral,
            tee_cache,
            public_key,
            fingerprint,
        } => {
            let key_pin = pin::load(public_key.as_deref(), fingerprint.as_deref())?;
            let pcr_policy = match &pcr_policy {
                Some(p) => Some((
                    p.display().to_string(),
                    qw_tpm::PcrPolicy::load(p).map_err(|e| anyhow::anyhow!("PCR policy {e}"))?,
                )),
                None => None,
            };
            let tee_args = tee::TeeArgs {
                sev_vcek,
                sev_chain,
                sev_crl,
                sev_require_crl,
                fetch_vcek,
                tdx_chain,
                tdx_collateral,
                fetch_tdx_collateral,
                tdx_accept_tcb,
                tdx_require_collateral,
                allow_stale_collateral,
                tee_cache,
            };
            let mut tee_opts = tee::options(&tee_args)?;
            let enrollment: Option<qw_tpm::TpmEnrollment> = match &enrollment {
                Some(p) => {
                    let text = std::fs::read_to_string(p)?;
                    let e: qw_tpm::TpmEnrollment =
                        serde_json::from_str(text.trim_start_matches('\u{feff}'))
                            .map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?;
                    if e.format != qw_tpm::ek::ENROLLMENT_FORMAT {
                        anyhow::bail!("{}: not a QuantaWatch TPM enrollment record", p.display());
                    }
                    Some(e)
                }
                None => None,
            };
            println!("QuantaWatch CBOM Attestation Verifier");
            println!("=====================================");
            let content = std::fs::read_to_string(&path)?;
            // Tolerate a UTF-8 BOM (Windows tools such as PowerShell 5.1 add one).
            let mut cbom: serde_json::Value =
                serde_json::from_str(content.trim_start_matches('\u{feff}'))?;
            let att = cbom
                .as_object_mut()
                .and_then(|o| o.remove("x-quantawatch-attestation"))
                .ok_or_else(|| anyhow::anyhow!("CBOM has no attestation"))?;

            let claimed_digest = att["bomDigest"].as_str().unwrap_or_default();
            let nonce = att["nonce"].as_str().unwrap_or_default();
            let pubkey = hex::decode(att["publicKey"].as_str().unwrap_or_default())
                .map_err(|_| anyhow::anyhow!("bad publicKey hex"))?;
            let signature = hex::decode(att["signature"].as_str().unwrap_or_default())
                .map_err(|_| anyhow::anyhow!("bad signature hex"))?;

            // Recompute the BOM digest over the CBOM *without* the attestation
            // (which is exactly how the gateway computed it).
            let canonical = serde_json::to_vec(&cbom)?;
            let recomputed = qw_crypto::sha3_256_hex(&canonical);
            let digest_ok = recomputed == claimed_digest;

            // Reconstruct the signed quote payload: digest|nonce|name=value;...
            let measure_str = att["measurements"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|m| {
                    format!(
                        "{}={}",
                        m["name"].as_str().unwrap_or(""),
                        m["value"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join(";");
            let quote = format!("{claimed_digest}|{nonce}|{measure_str}");
            let sig_ok = qw_crypto::verify(&pubkey, quote.as_bytes(), &signature).unwrap_or(false);

            // Fingerprint of the key that actually signed the quote; the
            // attestation's own `signerFingerprint` must agree with it, and a
            // pin (--public-key / --fingerprint) must match it.
            let signer_fp = qw_crypto::sha3_256_hex(&pubkey);
            let named_fp = att["signerFingerprint"].as_str();
            let named_ok = named_fp.is_none_or(|f| f.eq_ignore_ascii_case(&signer_fp));
            let pin_result = pin::check(key_pin.as_ref(), &signer_fp);

            // If the attestation carries a certificate chain (hardware-rooted
            // providers), verify it chains the quote-signing key up to a
            // self-signed root. Software attestations have no chain.
            let ak_hex = att["publicKey"].as_str().unwrap_or_default();
            let chain_result: Option<Result<String, String>> = att
                .get("certChain")
                .and_then(|c| c.as_array())
                .filter(|a| !a.is_empty())
                .map(|_| {
                    let chain: Vec<qw_cbom::AttestationCert> =
                        serde_json::from_value(att["certChain"].clone()).unwrap_or_default();
                    qw_cbom::verify_cert_chain(&chain, ak_hex)
                });
            let chain_ok = !matches!(chain_result, Some(Err(_)));

            // Hardware quote (provider tpm2): a TPM 2.0 quote whose nonce is the
            // SHA-256 of the exact payload the ML-DSA-65 signature covers.
            let tpm_quote: Option<Result<qw_tpm::TpmQuote, String>> =
                att.get("tpmQuote").filter(|v| !v.is_null()).map(|v| {
                    serde_json::from_value::<qw_tpm::TpmQuote>(v.clone())
                        .map_err(|e| format!("malformed tpmQuote: {e}"))
                });
            let tpm_result: Option<Result<qw_tpm::QuoteVerdict, String>> =
                tpm_quote.as_ref().map(|q| {
                    q.clone()
                        .and_then(|q| qw_tpm::verify_quote(&q, &qw_tpm::sha256(quote.as_bytes())))
                });
            // The ML-DSA-signed measurements name the TPM AK. That closes two
            // holes the nonce alone leaves open: stripping the hardware quote
            // (downgrade to a software attestation) and attaching a quote from a
            // *different* TPM over the same, publicly computable, payload.
            let signed_ak = att["measurements"]
                .as_array()
                .and_then(|ms| {
                    ms.iter()
                        .find(|m| m["name"].as_str() == Some("tpm-ak-fingerprint"))
                })
                .and_then(|m| m["value"].as_str())
                .map(str::to_string);
            let tpm_result = match (tpm_result, &signed_ak) {
                (None, Some(_)) => Some(Err(
                    "signed measurements name a TPM attestation key but the TPM quote is missing \
                     (stripped / downgraded)"
                        .to_string(),
                )),
                (Some(Ok(v)), Some(ak)) if &v.ak_fingerprint != ak => Some(Err(format!(
                    "quote was made by TPM AK {} but the signed measurements name AK {ak}",
                    v.ak_fingerprint
                ))),
                (Some(Ok(_)), None) => Some(Err(
                    "TPM quote present but its AK is not named in the signed measurements".into(),
                )),
                (r, _) => r,
            };
            let tpm_ok = !matches!(tpm_result, Some(Err(_)));
            // With an enrollment record, the quote must come from the AK that
            // was certified against the TPM's EK certificate.
            let enroll_result: Option<Result<(), String>> =
                enrollment.as_ref().map(|e| match &tpm_result {
                    Some(Ok(v)) if v.ak_fingerprint == e.ak_fingerprint => Ok(()),
                    Some(Ok(v)) => Err(format!(
                        "quote was made by TPM AK {} but the enrolled AK is {}",
                        v.ak_fingerprint, e.ak_fingerprint
                    )),
                    Some(Err(_)) => Err("the TPM quote did not verify".into()),
                    None => Err("the CBOM carries no TPM quote".into()),
                });
            let enroll_ok = !matches!(enroll_result, Some(Err(_)));
            // Confidential-computing evidence (providers nitro, sev-snp, tdx): bound
            // to SHA-256 of the same payload, and declared in the signed
            // measurements so it cannot be stripped or swapped.
            let tee_fetched = tee::fetch_online(&att, &mut tee_opts, &tee_args).await?;
            let tee_result = tee::verify(&att, quote.as_bytes(), &tee_opts);
            let tee_ok = !matches!(tee_result, Some(Err(_)));

            // PCR reference values: the enrollment baseline (only meaningful
            // for the enrolled AK) and/or the operator's policy, compared with
            // the PCR values of a quote that verified.
            let baseline = enrollment
                .as_ref()
                .filter(|_| enroll_ok)
                .and_then(|e| e.pcr_baseline.as_ref());
            let verified_quote = match (&tpm_quote, &tpm_result) {
                (Some(Ok(q)), Some(Ok(_))) if tpm_ok => Some(q),
                _ => None,
            };
            let pcr_report: Option<Result<qw_tpm::PcrReport, String>> =
                if baseline.is_some() || pcr_policy.is_some() {
                    Some(match verified_quote {
                        Some(q) => qw_tpm::PcrReport::new(
                            &q.pcr_bank,
                            &q.pcrs,
                            baseline,
                            pcr_policy.as_ref().map(|(_, p)| p),
                        ),
                        None => Err("there is no verified TPM quote to compare".into()),
                    })
                } else {
                    None
                };
            let pcr_ok = match &pcr_report {
                None => true,
                Some(Ok(r)) => r.passes(allow_pcr_drift),
                Some(Err(_)) => false,
            };

            println!(
                "  Type:          {}",
                att["attestationType"].as_str().unwrap_or("?")
            );
            println!(
                "  Algorithm:     {}",
                att["algorithm"].as_str().unwrap_or("?")
            );
            println!("  Signer (fp):   {signer_fp}");
            if !named_ok {
                println!(
                    "  Named signer:  MISMATCH — the attestation names {} but was signed by another key",
                    named_fp.unwrap_or("?")
                );
            }
            println!(
                "  Signer key:    {}",
                pin::describe(&pin_result, key_pin.as_ref())
            );
            println!("  Measurements:  {measure_str}");
            println!();
            println!(
                "  BOM digest:    {}",
                if digest_ok {
                    "OK (CBOM unmodified)"
                } else {
                    "MISMATCH"
                }
            );
            println!(
                "  Quote sig:     {}",
                if sig_ok {
                    "VALID (ML-DSA-65)"
                } else {
                    "INVALID"
                }
            );
            match &chain_result {
                None if tee_result.is_some() => {
                    println!("  Trust chain:   TEE hardware evidence (below)")
                }
                None if tpm_result.is_some() => {
                    println!("  Trust chain:   TPM 2.0 hardware quote (below)")
                }
                None => println!("  Trust chain:   none (software self-attested)"),
                Some(Ok(root)) => println!(
                    "  Trust chain:   VALID — rooted at {}",
                    &root[..root.len().min(16)]
                ),
                Some(Err(e)) => println!("  Trust chain:   INVALID — {e}"),
            }
            match &tpm_result {
                None => println!("  TPM quote:     none"),
                Some(Ok(v)) => {
                    println!(
                        "  TPM quote:     VALID — TPM 2.0 quote of PCRs {:?} (SHA-256) bound to this quote",
                        v.pcr_indices
                    );
                    println!("  TPM AK (pin):  {}", v.ak_fingerprint);
                    println!(
                        "  TPM boot:      reset count {}, restart count {}",
                        v.reset_count, v.restart_count
                    );
                }
                Some(Err(e)) => println!("  TPM quote:     INVALID — {e}"),
            }
            tee::print(&tee_result);
            for n in &tee_fetched {
                println!("  Fetched:       {n}");
            }
            match (&enroll_result, &enrollment) {
                (Some(Ok(())), Some(e)) => {
                    let c = &e.ek_certificate;
                    println!(
                        "  TPM AK cert:   CERTIFIED — enrolled {} via the {} EK; certificate chains to '{}'",
                        e.enrolled_at,
                        e.ek_kind,
                        c.chain.last().map(String::as_str).unwrap_or("?")
                    );
                    if let Some(m) = &c.tpm_model {
                        println!(
                            "  TPM model:     {m} ({})",
                            c.tpm_manufacturer.as_deref().unwrap_or("?")
                        );
                    }
                }
                (Some(Err(err)), _) => println!("  TPM AK cert:   NOT ENROLLED — {err}"),
                _ => {}
            }
            let pcr_summary = print_pcr_section(
                &pcr_report,
                enrollment.as_ref(),
                pcr_policy.as_ref().map(|(n, p)| (n.as_str(), p)),
                allow_pcr_drift,
                verified_quote.is_some(),
            );
            println!();
            if digest_ok
                && sig_ok
                && named_ok
                && pin_result.ok()
                && chain_ok
                && tpm_ok
                && enroll_ok
                && pcr_ok
                && tee_ok
            {
                if let Some(Ok(v)) = &tee_result {
                    println!("{}", tee::verified_message(v));
                    return Ok(());
                }
                if matches!(tpm_result, Some(Ok(_))) {
                    if enrollment.is_some() {
                        println!(
                            "VERIFIED — the CBOM is authentically attested (ML-DSA-65), unmodified, \
                             and bound to a TPM 2.0 quote from an attestation key certified against \
                             the TPM vendor's endorsement-key certificate."
                        );
                    } else {
                        println!(
                            "VERIFIED — the CBOM is authentically attested (ML-DSA-65), unmodified, \
                             and bound to a genuine TPM 2.0 quote. Pin the TPM AK fingerprint above, \
                             or certify it with `qw tpm-enroll` and pass --enrollment."
                        );
                    }
                    if let Some(s) = pcr_summary {
                        println!("{s}");
                    }
                    return Ok(());
                }
                let rooted = matches!(chain_result, Some(Ok(_)));
                let chain_note = if rooted {
                    ", and its quote key chains to the attestation root above"
                } else {
                    ""
                };
                if pin_result.pinned() {
                    println!(
                        "VERIFIED — the CBOM is unmodified and its attestation was signed \
                         (ML-DSA-65) by the pinned key{chain_note}."
                    );
                } else {
                    println!(
                        "VERIFIED (integrity only) — the CBOM is unmodified and its attestation is \
                         self-consistent{chain_note}, but the signer key was not pinned and there \
                         is no hardware evidence. Pass --public-key (the gateway's \
                         keys/gateway_public.key) or --fingerprint (identity.fingerprint from \
                         GET /api/config) to prove which gateway signed it."
                    );
                }
            } else {
                println!("VERIFICATION FAILED.");
                if !pcr_ok {
                    if let Some(s) = pcr_summary {
                        println!("{s}");
                    }
                }
                std::process::exit(1);
            }
        }
        Commands::Sign {
            path,
            key_dir,
            seed_env,
            output,
            pubkey_out,
        } => {
            // Load the signing identity. Never silently generate one for signing:
            // a throwaway key produces a signature nobody can verify.
            let identity = match seed_env {
                Some(var) => {
                    // Strict: --seed-env means "use this seed". An unset or
                    // malformed var is an error, not a cue to mint a random key.
                    let seed_hex = std::env::var(&var)
                        .map_err(|_| anyhow::anyhow!("--seed-env {var} is not set"))?;
                    let raw = hex::decode(seed_hex.trim())
                        .map_err(|_| anyhow::anyhow!("${var} is not valid hex"))?;
                    let seed: [u8; 32] = raw
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("${var} must decode to 32 bytes"))?;
                    qw_crypto::GatewayIdentity::from_seed(&seed)
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                }
                None => {
                    if !key_dir.join("gateway_seed.key").exists() {
                        anyhow::bail!(
                            "no signing key at {}/gateway_seed.key — run `qw keygen` or pass --seed-env",
                            key_dir.display()
                        );
                    }
                    qw_crypto::GatewayIdentity::load_or_generate(&key_dir)
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                }
            };

            let bytes = std::fs::read(&path)?;
            let digest = qw_crypto::sha3_256(&bytes);
            let sig = identity
                .sign(&digest)
                .map_err(|e| anyhow::anyhow!("signing failed: {e}"))?;

            let sig_path = output.unwrap_or_else(|| path.with_extension("sig"));
            std::fs::write(&sig_path, hex::encode(&sig))?;

            let pubkey = identity.public_key_bytes();
            if let Some(pk_path) = pubkey_out {
                std::fs::write(&pk_path, hex::encode(&pubkey))?;
                println!("Public key written to {}", pk_path.display());
            }

            println!("Signed {} with ML-DSA-65 (FIPS 204).", path.display());
            println!("  Digest (SHA3-256): {}", hex::encode(digest));
            println!("  Signature:         {}", sig_path.display());
            println!("  Signer public key: {}", hex::encode(&pubkey));
            println!("  Signer fingerprint: {}", identity.fingerprint);
        }
        Commands::VerifyFile {
            path,
            signature,
            public_key,
        } => {
            println!("QuantaWatch File Signature Verifier");
            println!("===================================");

            let sig_path = signature.unwrap_or_else(|| path.with_extension("sig"));
            let sig = hex::decode(std::fs::read_to_string(&sig_path)?.trim())
                .map_err(|_| anyhow::anyhow!("signature file is not valid hex"))?;

            // Accept the public key as hex text or raw bytes.
            let pk_raw = std::fs::read(&public_key)?;
            let pubkey = match hex::decode(String::from_utf8_lossy(&pk_raw).trim()) {
                Ok(b) if b.len() == 1952 => b, // ML-DSA-65 verifying key length
                _ => pk_raw,
            };

            let bytes = std::fs::read(&path)?;
            let digest = qw_crypto::sha3_256(&bytes);
            let ok = qw_crypto::verify(&pubkey, &digest, &sig).unwrap_or(false);

            println!("  File:        {}", path.display());
            println!("  Signature:   {}", sig_path.display());
            println!("  Public key:  {}", public_key.display());
            println!("  Digest:      {}", hex::encode(digest));
            println!();
            if ok {
                println!("VERIFIED — the file is authentic and unmodified (ML-DSA-65).");
            } else {
                println!("VERIFICATION FAILED — wrong key, or the file/signature was modified.");
                std::process::exit(1);
            }
        }
        Commands::Admin { action } => match action {
            AdminAction::Reset2fa { username, data } => {
                let store = qw_store::Store::open(&data.join("quantawatch.db"))?;
                let mut user = store
                    .get_user(&username)
                    .ok_or_else(|| anyhow::anyhow!("no such user: {username}"))?;
                user.totp_secret = None;
                user.totp_enabled = false;
                user.backup_code_hashes.clear();
                store.upsert_user(&user);
                println!("2FA cleared for '{username}'. They will re-enroll on next login.");
            }
            AdminAction::ResetPassword {
                username,
                password,
                data,
            } => {
                if password.chars().count() < 12 {
                    anyhow::bail!("password must be at least 12 characters");
                }
                let store = qw_store::Store::open(&data.join("quantawatch.db"))?;
                let mut user = store
                    .get_user(&username)
                    .ok_or_else(|| anyhow::anyhow!("no such user: {username}"))?;
                user.password_hash = qw_crypto::hash_password(&password)?;
                store.upsert_user(&user);
                println!("Password reset for '{username}'.");
            }
        },
        Commands::HardwareRequirements {
            class,
            format,
            rules,
            output,
        } => hardware_requirements(&class, &format, rules, output)?,
        Commands::HardwareAssess {
            reports,
            rules,
            catalog,
            in_service,
            format,
        } => hardware_assess(&reports, rules, catalog, in_service, &format)?,
        Commands::Migration { action } => migration::run(action).await?,
        Commands::TpmCa { action } => tpm_ca::run(action)?,
        Commands::Emulate(args) => {
            let code = emulate::run(args).await?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Assurance(args) => {
            let code = assurance::run(args).await?;
            if code != 0 {
                std::process::exit(code);
            }
        }
        Commands::Version => {
            println!("QuantaWatch CLI v{}", env!("CARGO_PKG_VERSION"));
            println!("PQC: ML-DSA-65 (FIPS 204), ML-KEM-768 (FIPS 203)");
            println!("Hash: SHA3-256");
        }
    }

    Ok(())
}

/// Build a scanner registry with every scanner enabled.
fn all_scanners() -> qw_scanner::ScannerRegistry {
    scanners_with(|_| {})
}

/// The CLI's scanner registry, with a final adjustment to its configuration.
fn scanners_with(
    adjust: impl FnOnce(&mut qw_scanner::ScannerConfig),
) -> qw_scanner::ScannerRegistry {
    let mut config = qw_scanner::ScannerConfig::default();
    config.code.enabled = true;
    // An operator running `qw scan image <ref>` is asking for the pull.
    config.image.allow_registry_pull = true;
    config.image.registry_auth_env = Some("QW_REGISTRY_AUTH".to_string());
    config.keystore.password_env = vec!["QW_KEYSTORE_PASSWORD".to_string()];
    adjust(&mut config);
    qw_scanner::build_scanner_registry(&config)
}

/// Trust inputs for model-signature verification (`qw aibom`, `qw verify-model`).
#[derive(clap::Args, Debug, Clone, Default)]
struct ModelTrustArgs {
    /// PEM public key of a trusted model signer (`model_signing sign key`); repeatable
    #[arg(long = "model-key", value_name = "PEM")]
    keys: Vec<PathBuf>,
    /// PEM CA root certificate(s) for certificate-signed models; repeatable
    #[arg(long = "model-ca", value_name = "PEM")]
    cas: Vec<PathBuf>,
    /// Sigstore trusted_root.json to use instead of the bundled public-good root
    #[arg(long = "sigstore-trusted-root", value_name = "JSON")]
    sigstore_trusted_root: Option<PathBuf>,
    /// Do not trust the Sigstore public-good instance
    #[arg(long = "no-sigstore")]
    no_sigstore: bool,
    /// Accepted signer identity (certificate SAN email / URI); repeatable
    #[arg(long = "model-identity", value_name = "ID")]
    identities: Vec<String>,
    /// Accepted OIDC issuer of a Sigstore signer; repeatable
    #[arg(long = "model-issuer", value_name = "URL")]
    issuers: Vec<String>,
    /// Hash at most this many bytes of the model's signed files (0 = no limit)
    #[arg(long = "model-max-bytes", value_name = "BYTES", default_value_t = 64 * 1024 * 1024 * 1024)]
    max_bytes: u64,
    /// X.509 CRL (PEM or DER) for certificate-signed models; repeatable. A
    /// current CRL from the signer's issuer is then required. Not used for
    /// Sigstore: Fulcio certificates are short-lived and have no CRL
    #[arg(long = "model-crl", value_name = "CRL")]
    crls: Vec<PathBuf>,
    /// Do not require a verified Certificate Transparency SCT in Sigstore
    /// certificates (an unverifiable SCT is then only noted)
    #[arg(long = "no-require-sct")]
    no_require_sct: bool,
}

impl ModelTrustArgs {
    fn to_config(&self) -> qw_scanner::ModelVerifyConfig {
        let s = |p: &PathBuf| p.to_string_lossy().to_string();
        qw_scanner::ModelVerifyConfig {
            enabled: true,
            public_keys: self.keys.iter().map(s).collect(),
            ca_roots: self.cas.iter().map(s).collect(),
            sigstore_trusted_root: self.sigstore_trusted_root.as_ref().map(s),
            sigstore_public_good: !self.no_sigstore,
            identities: self.identities.clone(),
            issuers: self.issuers.clone(),
            max_bytes: self.max_bytes,
            crls: self.crls.iter().map(s).collect(),
            require_sct: !self.no_require_sct,
        }
    }
}

/// `qw verify-model`: verify one model signature and print the verdict.
fn verify_model_cmd(
    path: &std::path::Path,
    signature: Option<&std::path::Path>,
    trust: &ModelTrustArgs,
    json: bool,
) -> Result<bool> {
    use qw_scanner::scanners::ai_model::verify;
    let policy = verify::Policy::from_config(&trust.to_config())?;
    let sig = match signature {
        Some(s) => s.to_path_buf(),
        None => {
            let inside = path.join("model.sig");
            let beside = std::path::PathBuf::from(format!("{}.sig", path.display()));
            if path.is_dir() && inside.is_file() {
                inside
            } else if beside.is_file() {
                beside
            } else {
                anyhow::bail!(
                    "no signature found at {} or {}; pass --signature",
                    inside.display(),
                    beside.display()
                );
            }
        }
    };
    let v = verify::verify_bundle(&sig, path, &policy);
    if json {
        let out = serde_json::json!({
            "result": v.outcome.as_str(),
            "reason": v.reason,
            "method": v.method,
            "signer": v.signer,
            "issuer": v.issuer,
            "rekorLogIndex": v.log_index,
            "integratedTime": v.integrated_time,
            "signingTime": v.signing_time,
            "timeSources": v.time_sources,
            "sctLog": v.sct_log,
            "filesChecked": v.files_checked,
            "modified": v.mismatched,
            "missing": v.missing,
            "unsigned": v.extra,
            "signature": sig.to_string_lossy(),
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
    } else {
        println!("QuantaWatch Model Signature Verifier");
        println!("====================================");
        println!("  Model:     {}", path.display());
        println!("  Signature: {}", sig.display());
        if let Some(m) = v.method {
            println!("  Method:    {m}");
        }
        if let Some(s) = &v.signer {
            println!("  Signer:    {s}");
        }
        if let Some(i) = &v.issuer {
            println!("  Issuer:    {i}");
        }
        if let Some(i) = v.log_index {
            println!("  Rekor:     log index {i}");
        }
        for t in &v.time_sources {
            println!("  Time:      {t}");
        }
        if let Some(l) = &v.sct_log {
            println!("  CT log:    {l} (SCT verified)");
        }
        println!("  Files:     {} checked", v.files_checked);
        for (label, list) in [
            ("Modified", &v.mismatched),
            ("Missing", &v.missing),
            ("Unsigned", &v.extra),
        ] {
            for f in list.iter().take(50) {
                println!("  {label}:  {f}");
            }
        }
        let mark = match v.outcome {
            verify::Outcome::Verified => "VERIFIED",
            verify::Outcome::Failed => "FAILED",
            verify::Outcome::Unverifiable => "NOT VERIFIED",
        };
        println!();
        println!("  [{mark}] {}", v.reason);
    }
    Ok(v.outcome == verify::Outcome::Verified)
}

/// Extra keystore password sources from the command line (names and paths,
/// never values).
#[derive(Debug, Default)]
struct KeystorePasswords {
    env: Vec<String>,
    files: Vec<PathBuf>,
}

impl KeystorePasswords {
    /// Add these sources to the scanner configuration; QW_KEYSTORE_PASSWORD
    /// stays first.
    fn apply(&self, c: &mut qw_scanner::KeystoreScannerConfig) {
        for e in &self.env {
            if !c.password_env.contains(e) {
                c.password_env.push(e.clone());
            }
        }
        c.password_files
            .extend(self.files.iter().map(|p| p.to_string_lossy().to_string()));
    }
}

/// Run a single scan of the given kind against the target.
async fn run_scan(
    kind: &str,
    target: &str,
    passwords: &KeystorePasswords,
) -> Result<Vec<qw_scanner::ScanResult>> {
    let registry = scanners_with(|c| passwords.apply(&mut c.keystore));
    let scan_target = match kind {
        "tls" => qw_scanner::ScanTarget::tls(target),
        "deps" | "dependency" => qw_scanner::ScanTarget::dependency_file(target),
        "code" => qw_scanner::ScanTarget::code_directory(target),
        "cert" | "certificate" => qw_scanner::ScanTarget::certificate(target),
        "image" | "container" => qw_scanner::ScanTarget::container_image(target),
        "binary" | "bin" => qw_scanner::ScanTarget::binary(target),
        "keystore" | "keys" => qw_scanner::ScanTarget::keystore(target),
        "firmware" | "fw" => qw_scanner::ScanTarget::firmware(target),
        "model" | "models" | "ai_model" => qw_scanner::ScanTarget::model_path(target),
        "ai" | "ai_endpoint" | "mcp" => qw_scanner::ScanTarget::ai_endpoint(target),
        "jose" | "jwt" => qw_scanner::ScanTarget::code_directory(target),
        "oidc" | "issuer" => qw_scanner::ScanTarget::oidc_issuer(target),
        other => anyhow::bail!(
            "Unknown scan kind '{other}' (expected: tls, deps, code, cert, image, binary, keystore, firmware, model, ai, jose, oidc)"
        ),
    };
    Ok(registry.scan_all(&scan_target).await)
}

/// Scan a directory: every dependency manifest plus the source tree.
const MANIFESTS: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "requirements.txt",
    "go.mod",
    "pom.xml",
    "Gemfile",
    "composer.json",
];

/// Collect dependency-manifest paths under `dir`. When `recursive`, walk the
/// tree (bounded depth), skipping build/output/VCS directories that only
/// contain vendored or generated files.
fn collect_manifests(
    dir: &std::path::Path,
    recursive: bool,
    depth: usize,
    out: &mut Vec<std::path::PathBuf>,
) {
    for name in MANIFESTS {
        let p = dir.join(name);
        if p.is_file() {
            out.push(p);
        }
    }
    if !recursive || depth == 0 {
        return;
    }
    let skip = [
        "target",
        "node_modules",
        ".git",
        "dist",
        ".vite",
        "__pycache__",
    ];
    if let Ok(entries) = std::fs::read_dir(dir) {
        // read_dir yields entries in filesystem order, which differs across
        // platforms (NTFS vs ext4) - sort so the traversal, and therefore which
        // manifest a multi-location dependency is first sourced from, is identical
        // everywhere. Without this the `--deterministic` CBOM is not reproducible
        // between a Windows dev box and Linux CI.
        let mut subdirs: Vec<std::path::PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .filter(|p| {
                let base = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                !skip.contains(&base) && !base.starts_with('.')
            })
            .collect();
        subdirs.sort();
        for path in subdirs {
            collect_manifests(&path, recursive, depth - 1, out);
        }
    }
}

async fn scan_directory(
    dir: &std::path::Path,
    deps_only: bool,
    recursive: bool,
) -> Result<Vec<qw_scanner::ScanResult>> {
    let registry = all_scanners();
    let mut results = Vec::new();

    let mut manifests = Vec::new();
    collect_manifests(dir, recursive, 8, &mut manifests);
    for p in manifests {
        let t = qw_scanner::ScanTarget::dependency_file(&p.to_string_lossy());
        results.extend(registry.scan_all(&t).await);
    }

    // The code scanner matches crypto patterns in source. For a *self*-CBOM of
    // a crypto project it produces false positives (the project's own detection
    // regexes and test fixtures), so deps_only skips it.
    if !deps_only {
        let code_target = qw_scanner::ScanTarget::code_directory(&dir.to_string_lossy());
        results.extend(registry.scan_all(&code_target).await);
    }

    Ok(results)
}

fn print_findings(results: &[qw_scanner::ScanResult]) {
    let total: usize = results.iter().map(|r| r.findings.len()).sum();
    println!("QuantaWatch Scan Results");
    println!("========================");
    println!("Scanners run: {}", results.len());
    println!("Findings:     {total}\n");

    for result in results {
        if let Some(err) = &result.error {
            println!("[{}] ERROR: {err}", result.scanner_id);
            continue;
        }
        for f in &result.findings {
            let loc = f
                .asset
                .location
                .line
                .map(|l| format!("{}:{}", f.asset.location.path, l))
                .unwrap_or_else(|| f.asset.location.path.clone());
            println!("[{:?}] {} ({})", f.severity, f.title, f.pqc_status);
            println!("    {loc}");
        }
    }
}

fn print_posture(summary: &qw_cbom::PostureSummary) {
    println!("QuantaWatch Cryptographic Posture");
    println!("=================================");
    println!("Overall score: {:.1} / 100", summary.overall_score);
    println!("Total assets:  {}\n", summary.total_assets);

    println!("By category:");
    for cat in &summary.by_category {
        println!(
            "  {:<20} {:.1}  ({} assets)",
            cat.category, cat.score, cat.asset_count
        );
    }

    if !summary.by_status.is_empty() {
        println!("\nBy PQC status:");
        for (status, count) in &summary.by_status {
            println!("  {status:<18} {count}");
        }
    }
}

fn hardware_engine(
    rules: Option<PathBuf>,
    catalog: Option<PathBuf>,
) -> Result<qw_hardware::Engine> {
    let cfg = qw_hardware::HardwareConfig {
        rules_path: rules.map(|p| p.to_string_lossy().into_owned()),
        catalog_path: catalog.map(|p| p.to_string_lossy().into_owned()),
        ..Default::default()
    };
    qw_hardware::Engine::from_config(&cfg)
}

fn hardware_requirements(
    class: &str,
    format: &str,
    rules: Option<PathBuf>,
    output: Option<PathBuf>,
) -> Result<()> {
    let engine = hardware_engine(rules, None)?;
    let doc = engine.requirements(class, chrono::Utc::now().date_naive())?;
    let text = match format {
        "md" | "markdown" => doc.to_markdown(),
        "json" => serde_json::to_string_pretty(&doc)?,
        other => anyhow::bail!("--format must be md or json, not '{other}'"),
    };
    match output {
        Some(p) => {
            std::fs::write(&p, text)?;
            eprintln!("wrote {}", p.display());
        }
        None => print!("{text}"),
    }
    Ok(())
}

fn hardware_assess(
    reports: &[PathBuf],
    rules: Option<PathBuf>,
    catalog: Option<PathBuf>,
    in_service: Option<String>,
    format: &str,
) -> Result<()> {
    let engine = hardware_engine(rules, catalog)?;
    let today = chrono::Utc::now().date_naive();
    let over = match in_service {
        Some(d) => Some(qw_hardware::DeviceOverride {
            in_service_date: Some(
                chrono::NaiveDate::parse_from_str(&d, "%Y-%m-%d")
                    .map_err(|e| anyhow::anyhow!("--in-service {d}: {e}"))?,
            ),
            ..Default::default()
        }),
        None => None,
    };
    let mut out = Vec::new();
    for path in reports {
        let raw: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path)?)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let host = raw["hostname"].as_str().unwrap_or("host").to_string();
        let dev = qw_hardware::facts::from_agent_inventory(&host, &host, &raw);
        out.push(engine.assess(&dev, over.as_ref(), today));
    }
    if format == "json" {
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(());
    }
    for a in &out {
        println!(
            "{} [{}] - {} - {}",
            a.name,
            a.class_label,
            a.verdict.as_str().to_uppercase(),
            a.summary
        );
        let lc = &a.lifecycle;
        println!(
            "  priority {}  action by {}  replace before {}  (CNSA 2.0: {})",
            lc.priority,
            lc.action_by
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".into()),
            lc.replace_before
                .map(|d| d.to_string())
                .unwrap_or_else(|| "-".into()),
            lc.cnsa_category_label
        );
        println!("  {}", lc.rationale);
        for f in &a.findings {
            println!(
                "  - [{}{}] {}: {}",
                f.verdict.as_str(),
                if f.advisory { ", advisory" } else { "" },
                f.title,
                f.reason
            );
            if let Some(fix) = &f.fix {
                println!("      fix: {fix}");
            }
            for s in &f.sources {
                println!("      source: {} <{}>", s.title, s.url);
            }
        }
        for r in &a.recommendations {
            println!(
                "  requirement ({}): {} - {}",
                r.kind, r.title, r.requirement
            );
            for c in &r.catalog_matches {
                println!("      catalog: {}", c.name);
            }
        }
        println!();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_keystore_password_sources() {
        let cli = Cli::try_parse_from([
            "qw",
            "scan",
            "keystore",
            "/etc/app",
            "--keystore-password-env",
            "APP_KS_PW",
            "--keystore-password-env",
            "QW_KEYSTORE_PASSWORD",
            "--keystore-password-file",
            "/run/secrets/ks",
        ])
        .unwrap();
        let Commands::Scan {
            keystore_password_env,
            keystore_password_file,
            ..
        } = cli.command
        else {
            panic!("not a scan command");
        };
        let p = KeystorePasswords {
            env: keystore_password_env,
            files: keystore_password_file,
        };
        let mut c = qw_scanner::KeystoreScannerConfig {
            password_env: vec!["QW_KEYSTORE_PASSWORD".to_string()],
            ..Default::default()
        };
        p.apply(&mut c);
        assert_eq!(c.password_env, vec!["QW_KEYSTORE_PASSWORD", "APP_KS_PW"]);
        assert_eq!(c.password_files, vec!["/run/secrets/ks"]);
        // No flag takes the password value itself.
        assert!(
            Cli::try_parse_from(["qw", "scan", "keystore", ".", "--keystore-password", "x"])
                .is_err()
        );
    }
}
