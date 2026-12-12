# Changelog

All notable changes to QuantaWatch will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

QuantaWatch is pre-1.0. This section summarizes the capabilities on `main`;
per-release changes are listed below.

### Cryptographic Posture Management

- **Scanners** — TLS endpoints, X.509 certificates, dependency manifests
  (`Cargo.toml`, `package.json`, `requirements.txt`, `go.mod`, `pom.xml`,
  `Gemfile`, `composer.json`), and code; algorithm OIDs resolved to
  human-readable names.
- **CBOM** — CycloneDX cryptographic bill of materials with posture scoring.
- **Compliance** — mapping to CNSA 2.0 / NIST IR 8547 / FIPS 203–204 with
  deadline-aware prioritization.
- **Quantum attack-path graph** — harvest-now-decrypt-later toxic combinations.
- **Migration planner** — concrete per-finding plans (target algorithm,
  P0/P1/P2 priority, steps, proposed patch) that can be filed as tickets or
  opened as GitHub pull requests.
- **Agentless onboarding scan** — `POST /api/onboarding/scan` for an immediate
  post-quantum exposure report with no gateway in the data path.

### In-path AI gateway

- Transparent proxy for Anthropic, OpenAI, Ollama, Azure OpenAI, Cohere, and
  any OpenAI-compatible provider.
- YAML policy engine (default-deny, per-agent model/tool/provider ACLs).
- Threat detection: regex patterns plus model-free heuristics (obfuscation,
  encoded payloads, paraphrased instruction-overrides).
- Data-path resilience: per-request timeouts, retry-on-transport-error, and a
  per-provider circuit breaker.
- Tamper-evident audit log: ML-DSA-65 signed, SHA3-256 hash-chained, with
  Merkle batching; independently verifiable via `qw verify`.

### Trust & governance

- **Attestation** — pluggable provider: `software` (self-signed),
  `synthetic-tpm` (demonstrates a hardware-style AK → platform-CA certificate
  chain) and `tpm2` (real TPM 2.0 quote over the signed CBOM; `qw tpm-enroll`
  certifies the AK against the TPM vendor's EK certificate).
- **Signed evidence packs** and a board report; independent CLI verifiers
  (`qw verify-evidence`, `qw verify-attestation`).
- **SLOs as code** with a CI gate; alerting; Prometheus `/metrics`; SIEM export
  (JSONL/CEF); air-gapped mode.
- **Auth & multi-tenancy** — Argon2id passwords, session tokens, API keys,
  RBAC, OIDC/SSO, per-tenant isolation.
- **Stable signing identity** — persisted as a 32-byte FIPS 204 seed
  (`gateway_seed.key`) so the audit chain and attestation survive restarts;
  shareable across replicas via `identity.seed_env`.

### Platform

- Rust workspace (14 crates), React 19 dashboard, Python and TypeScript SDKs.
- Tenant-scoped persistence: embedded SQLite (single replica) or a shared
  PostgreSQL / FortressQL store for multiple replicas.
- Docker, Helm chart, and Terraform deployment artifacts.
- CLI: `verify`, `inspect`, `keygen`, `scan`, `posture`, `cbom`,
  `verify-evidence`, `verify-attestation`, `tpm-enroll`, `version`.

## [0.1.21] - 2026-12-12

### Added
- Secure Boot twins probe the firmware's verifier with LMS (HSS,
  LMS_SHA256_M32_H5 / LMOTS_SHA256_N32_W8) and XMSS (XMSS-SHA2_10_256)
  signatures, the stateful hash-based algorithms CNSA 2.0 requires for
  firmware signing. A rejection is reported with a firmware-update or
  replacement recommendation. The signers are QuantaWatch's own (RFC 8554,
  RFC 8391), with keys for one run; CI verifies their signatures with
  pyhsslms and the XMSS reference implementation.
- Secure Boot twins ask the image's own verifier as well: the image's
  security driver (SecurityStubDxe with the vendor's image verification
  library) is loaded into the twin and its Security2 `FileAuthentication`
  judges every control and probe, reported as `imageVerifier` with its own
  findings. `qw emulate --verifier-from <image>` takes the driver from
  another image; `--no-image-verifier` skips it.
- Linux twins read what the device is configured to serve (OpenSSH,
  Dropbear, uhttpd, lighttpd, nginx: ports, TLS / SSH settings) and compare
  it with what listened. A daemon that needs the vendor's hardware and does
  not start is reported as not started, and broken or deprecated algorithms
  in its configuration are findings whether or not it ran.
- Default Secure Boot keys stored as firmware files (raw signature lists,
  as Phoenix, Insyde and AMI firmware keep them) are found and enrolled in
  the Secure Boot twin as PK / KEK / db / dbx defaults; the plan lists them.
  So are keys in Phoenix SecureCore Technology variable-store records
  (Lenovo ThinkPads), whose role is read from what they hold.
- `qw emulate --driver-budget <seconds>` sets the time for driver emulation.
- A vendor firmware case study: Lenovo's ThinkPad X1 Carbon 12th Gen system
  firmware 1.51, downloaded from the LVFS in CI
  (docs/case-studies/thinkpad-x1-carbon-12th-gen.md).

### Fixed
- Driver emulation restarts the twin when a driver changes how the platform
  judges images (its own image verifier or variable services), instead of
  reporting every later driver as refused.

## [0.1.20] - 2026-12-11

### Added

- **MIPS device twins:** `qw emulate` runs MIPS embedded-Linux devices
  (routers and IoT) on QuantaVirt QEMU's Malta board: products `linux-mips`,
  `linux-mipsel`, `linux-mips64` and `linux-mips64el`, chosen from the
  root file system's ELF class and byte order. Emulation kernels for all
  four are released as `quantawatch-emu-kernel-mips`, `-mipsel`, `-mips64`
  and `-mips64el`. CI boots OpenWrt's release root file systems for the four
  variants and measures their Dropbear SSH and uhttpd HTTPS services.
- **AArch64 Secure Boot on QuantaVirt QEMU's own firmware:** the `uefi-aarch64`
  twin now boots `edk2-aarch64-secure-code.fd` from QuantaVirt QEMU 11.1.4-3
  (built reproducibly from the pinned EDK II), so AArch64 policy twins no
  longer need a distribution's AAVMF. CI also emulates that image's own DXE
  drivers on AArch64.

### Fixed

- **Firmware volumes with pad files:** a pad file's unset (all 0xff) name was
  read as the end of the volume, so ArmVirt / AAVMF images showed two files
  and no drivers, and `qw emulate` found no product for AArch64 UEFI images.
- **32-bit user space on emulation kernels:** the kernels lacked the 32-bit
  `time_t` syscalls, so 32-bit programs' `sleep` failed at once; a twin whose
  device exposes nothing now reports its console tail.

## [0.1.19] - 2026-12-11

### Added

- **Firmware emulation** (`qw emulate`, new crate `qw-emu`): a firmware image
  runs on the emulated product its origin calls for, on QuantaVirt QEMU
  (`uefi-x86_64`, `uefi-aarch64`, `linux-x86_64`, `linux-aarch64`);
  `--plan` lists the products without running anything.
  - **Secure Boot twin:** the image's own PK / KEK / db / dbx are enrolled in
    an EDK II variable store; a `no_std` UEFI probe harness (shipped prebuilt,
    rebuilt bit for bit in CI) submits unsigned and untrusted controls,
    RSA-2048/3072/4096, ECDSA P-256/P-384 and ML-DSA-65 probes (certificates
    enrolled for the run) and `--candidate` images to the firmware's
    verifier. Findings when the policy admits unverified code, and when the
    verifier cannot accept ML-DSA signatures.
  - **Driver emulation:** the image's DXE drivers run one at a time under a
    watchdog, restarting the machine after hangs and faults; protocol
    lookups and installs are traced, and drivers providing or using hashing,
    PKCS#7, image verification, TLS, RNG, TPM and variable services are
    reported.
  - **Embedded-Linux twins:** a SquashFS or cpio root file system boots with
    its own init on a QuantaWatch emulation kernel (kernel.org 6.18 LTS);
    its listening services are forwarded out of the emulator (network
    restricted to the emulator) and measured with the TLS and SSH scanners.
  - Emulation kernels are released as `quantawatch-emu-kernel-x86_64` and
    `quantawatch-emu-kernel-aarch64`, covered by `SHA256SUMS` and its
    signatures. A new CI workflow runs every product against Ubuntu's
    Microsoft-key variable store, signed shim and GRUB, OVMF's drivers and
    Alpine-based test devices.
- **Firmware unpacking:** Tiano / EFI 1.1 compression (GUID-defined Tiano
  sections and `EFI_SECTION_COMPRESSION`, matching the EDK II reference
  byte for byte), EDK II Brotli sections, and SquashFS 4.0 root file systems
  (gzip, LZMA, xz, zstd) whose files are analysed under their paths. On a
  ThinkPad BIOS capsule this doubles the unpacked sections (13 to 26).
- An FFS walker that names each DXE driver, PEIM and application in a
  firmware image with its PE image.

## [0.1.18] - 2026-12-11

### Added

- **Firmware image analysis** (`qw scan firmware`, scanner `firmware`):
  UEFI capsules and flash images, signed EFI binaries, U-Boot FIT images and
  embedded-Linux archives. LZMA / LZMA-x86 firmware-volume sections, xz, gzip
  and cpio are unpacked within size and depth budgets. Reports the Secure
  Boot key stores a platform ships (PK / KEK / db / dbx, with deleted copies
  ignored), PKfail test platform keys (CVE-2024-8105), Authenticode, capsule
  and FIT signatures with their keys, embedded certificates, public and
  private keys (fingerprints only) and crypto libraries, including the
  OpenSSL release line of EDK II builds (inferred from build markers).
  Findings feed the CBOM (new `firmware` coverage scope) and the scheduler
  (`scanner.firmware.paths`).
- **Measured Secure Boot keys from the host agents:** the Windows and POSIX
  agents send the `PK`, `KEK`, `db` and `dbx` variables when readable; the
  gateway parses them on ingest and stores a summary instead of the raw data.
  Endpoint posture and the hardware engine use the measured key algorithms.
  New facts `secure_boot.keys_measured`, `secure_boot.anchor_algorithms`,
  `secure_boot.pk.algorithm`, `secure_boot.classical_anchor`,
  `secure_boot.pqc_anchor`, `secure_boot.test_key`, and new rules
  `secure-boot-test-pk` (PKfail; NVD and CERT/CC cited) and
  `secure-boot-classical-anchors-measured`. CI now measures the real key
  stores of its Windows Server and Ubuntu runners (Hyper-V VMs) when it
  classifies their agent reports.

### Changed

- `secure-boot-classical-chain` (the assumed RSA-2048 chain) no longer fires
  when the key stores were measured.

## [0.1.17] - 2026-12-09

### Verified on real hardware and accounts

- **AWS Nitro Enclaves:** an attestation document from a production
  (non-debug) enclave on EC2 verified against the pinned AWS Nitro root with
  no warnings; its PCR0 equals the image's build measurement. TPM, Nitro,
  SEV-SNP and TDX have now all run on real hardware.
- **Cloud load balancers:** AWS ALB listeners and CloudFront, an Azure
  Application Gateway (uploaded and Key Vault listener certificates, a backend
  trusted root) and GCP SSL policies with HTTPS and SSL proxies were
  discovered and classified in real accounts (post-quantum and legacy TLS
  policies told apart).

### Added

- `QW_LIVE_<AWS|AZURE|GCP>_EXPECT`: the live cloud check fails unless each
  listed asset kind is found and classified.
- Native-language evaluation of the prompt-injection classifier (Mosscap,
  Japanese injection probes, Aya, ArsGuard, CheezOne, Hinglish; pinned by
  revision and SHA-256) and `--evaluate` in the training script.

### Changed

- The classifier's model card, the README and the trust page report its much
  lower recall on natively written Russian, Chinese and Japanese attacks. A
  retrain on natively written training data was rejected (more false
  positives); the shipped weights are unchanged.

## [0.1.16] - 2026-12-09

### Changed — packages

- The TypeScript SDK is published to npmjs.com as `@dyber/quantawatch-sdk`
  (with npm provenance). GitHub Packages keeps `@dyber-pqc/quantawatch-sdk`.
- The library crates and the `qw` verifier CLI are on crates.io
  (`cargo install qw-cli`), first published at 0.1.15.
- The prompt-injection classifier is on the Hugging Face Hub
  (`dyber-pqc/quantawatch-prompt-injection`), with a demo Space.

## [0.1.15] - 2026-12-09

### Fixed — cloud connectors (found by the first run against real accounts)

- Azure Key Vault keys were listed by identifier only, so every key was
  reported as `pqc=unknown`. Each key is now read for its type, RSA modulus
  size or curve and HSM protection, and keys that back a certificate are
  tagged `managed:certificate`. Vault certificates are reported as
  `certificate` rows, classified from their public part. Paging is followed,
  within the vault only.
- AWS KMS key addresses lacked the account ID; the ARN from DescribeKey is
  used.
- The live cloud check now fails when a provider returns assets but
  classifies none of them.

### Tested

- AWS, Azure and GCP discovery against dedicated real accounts through the
  `Live integrations` workflow (GitHub OIDC for AWS and GCP Workload
  Identity; an Azure service principal), scheduled weekly.
- AMD SEV-SNP and Intel TDX evidence collected and verified on real hardware,
  in Google Cloud confidential VMs: SEV-SNP with the VCEK and CRL fetched
  from AMD KDS, TDX with Intel PCS collateral fetched and TCB status
  UpToDate.

## [0.1.14] - 2026-12-08

### Fixed — TPM

- EK certificate chains signed with ECDSA P-521 (with SHA-256, SHA-384 or
  SHA-512) now verify. TPM vendors' ECC roots commonly use P-521 / SHA-512
  (STMicro STSAFE ECC Root CA 02, Infineon OPTIGA ECC Root CA 2 and 3,
  Nuvoton NPCTxxx ECC521, Nations Technologies, Qualcomm), so ECC EK
  certificates from those TPMs were rejected, and `qw tpm-ca import` stored
  those roots as intermediates.

### Tested

- `qw tpm-enroll --device tbs` run end to end on a physical
  STMicroelectronics ST33KTPM2X under Windows: RSA 2048, ECC P-256 and
  ECC P-384 EK certificates verified to STMicro's roots from Microsoft's
  `TrustedTpm.cab`, credential activation succeeded with each EK, and a PCR
  baseline was recorded from a fresh quote.

## [0.1.13] - 2026-12-08

### Changed — prompt-injection classifier: Japanese and Hindi

- The bundled classifier is retrained to catch Japanese and Hindi
  injections: recall on machine-translated held-out attacks rose from
  0.04 / 0.03 to 0.777 / 0.814 (Japanese is just under the internal 0.80
  target). Russian 0.785 -> 0.798, Chinese 0.833 -> 0.814, Arabic
  0.802 -> 0.815; the six original attack sets pooled: 0.911 -> 0.920.
- False positives on ordinary prompts fell from 1.4% to 1.1% across 26
  languages (English 1.8% -> 1.6%; real Japanese prompts 0 of 52).
  Attack-like benign texts are flagged more often (pooled 4.8% -> 5.3%,
  jackhhao 1.5% -> 3.5%), as are machine-translated ordinary prompts
  (2.5% -> 4.2%); real Arabic prompts flagged went from 1 of 14 to 2 of 14.
- The Japanese and Hindi data are machine translations made with pinned
  OPUS-MT models (Helsinki-NLP/opus-tatoeba-en-ja and opus-mt-en-hi,
  Apache-2.0). The Japanese model is weak (colloquial, sometimes wrong), so
  the Japanese numbers rest on imperfect translations; the model card gives
  examples, the release gates and how often the held-out sets were scored.
- The model is about three times larger (4.81M parameters, 9.6 MB, was
  3.4 MB). The file format (`qw-pi-hash-v2`) and configuration are
  unchanged.

### Added — attestation collateral and revocation

- Intel TDX: Intel PCS collateral (from files, or fetched with
  `--fetch-tdx-collateral` / `attestation.tdx_fetch_collateral`) is
  signature-checked against the pinned Intel SGX Root CA; the PCK chain is
  checked against Intel's PCK and Root CA CRLs; and the TCB level is evaluated
  the way Intel's QVL does it, reporting the status, advisory IDs and
  collateral dates. Revoked platforms and stale collateral fail; only
  UpToDate passes by default (`--tdx-accept-tcb`). Without collateral the
  verdict still says `tcb_status: not_evaluated`.
- AMD SEV-SNP: the VCEK can be fetched from AMD KDS (`--fetch-vcek`, Milan,
  Genoa and Turin) with an on-disk cache, and the ASK / VCEK are checked
  against the ARK-signed KDS CRL (`--sev-crl`, `--sev-require-crl`). The
  gateway can fetch the same documents at startup (never when air-gapped),
  checks its own evidence and ships them with every quote.
- Tested with real Intel PCS and AMD KDS documents fetched on 2026-12-08 and
  with generated quotes; not yet run on real TEE hardware.

### Added — model-signature verification

- Keyless verification checks the Fulcio certificate's CT SCT against the
  trusted root's CT logs, RFC 3161 signed timestamps against its TSAs (at
  least one verified signing time is required, per the Sigstore client spec)
  and Rekor v2 (rekor-tiles) entries: the rebuilt canonical body, inclusion
  proof and signed checkpoint. `--no-require-sct` relaxes the SCT check.
- Certificate-signed models can be checked against your CA's CRLs
  (`--model-crl`, `ai_model.verify.crls`). Fulcio certificates have no CRL.
- Tested against 40 sigstore-conformance cases (Apache-2.0).

### Added — module assurance: FIPS-build signals

- Scanners and host agents report FIPS-build evidence: the OpenSSL 3 FIPS
  provider (file, version, `openssl.cnf` / `fipsmodule.cnf`), the OpenSSL
  1.0.x FIPS Object Module, BoringCrypto, Go boringcrypto and Go 1.24+ FIPS
  140-3, AWS-LC FIPS, wolfSSL FIPS, NSS FIPS mode, Bouncy Castle FIPS and
  SunPKCS11-NSS-FIPS, each labelled measured or inferred
  (`quantawatch:fips:signal`). Agents report the OS FIPS policy.
- A certificate match is established only with an exact version and a
  measured signal from the module itself; an OS policy flag alone never
  upgrades a module.

### Added — discovery

- RPM databases (SQLite `rpmdb.sqlite`, Berkeley DB `Packages`, NDB
  `Packages.db`) are read in pure Rust by the image and binary scanners.
- Installed npm packages under `node_modules` (scoped, nested, workspace and
  pnpm layouts), with 23 npm crypto libraries in the knowledge base.
- JKS / JCEKS private-key entries are decrypted with configured passwords
  (`password_env`, `password_files`, `--keystore-password-env`,
  `--keystore-password-file`); passwords are never logged or stored.
- Passive TLS records whether each server's key-exchange group was measured
  (Zeek `ssl.log` `curve`) or inferred (`kex_evidence`); Zeek TSV escapes are
  decoded correctly.
- Code analysis resolves constants across files (Python, JS/TS, Java, Go,
  C/C++, C#), naming the defining file and line; disagreeing candidates are
  reported as unresolved. C and C++ get syntax-aware call-site analysis.
- JWS/JWT discovery (`jose` scanner, `qw scan jose|oidc`): JWKS files, saved
  OIDC discovery documents, JWT library configuration and literal JWT headers
  in code, and live OIDC issuers' advertised algorithms and keys. `alg: none`
  is flagged; the ML-DSA / ML-KEM JOSE drafts are recognised.
- Azure Application Gateway certificates: key algorithm, size, signature
  algorithm and expiry from `publicCertData` and Key Vault references, plus
  trusted root and client certificates.
- Interface records fill the implementing library from evidence, labelled
  declared / measured / inferred; only declared and measured values satisfy
  `implementationPurl`.

### Added — migration program

- `qw migration backfill` / `POST /api/migration/backfill` rebuild burn-down
  points from stored scans taken before snapshots began; points are marked
  derived, kept apart from real snapshots, idempotent, and written only for
  dates the stored data reproduces exactly.
- Optional per-wave interop-canary entry gate
  (`migration.waves.<id>.entry.require_canary`): a gated wave can't start
  while a target's canary is failing, stale or never run. Admins can grant
  time-limited, audited overrides with a reason. Advisory by default.

### Added — TPM

- `qw tpm-ca import` builds an EK CA bundle from Microsoft's `TrustedTpm.cab`
  (MSZIP or uncompressed), a directory or certificate files. The cabinet
  itself is not redistributed.
- TCG EK Credential Profile high-range SM2 P-256 template H-5
  (`--ek-kind sm2-p256-h5`) with SM3 / SM4 credential activation, checked
  against the spec values in unit tests; swtpm can't create it, so it has not
  run against a TPM.

### Fixed

- The PowerShell agent recognises SQL Server 2022+ on unrecognised ports:
  those versions accept TLS first (TDS 8.0), so a successful direct TLS
  handshake is now confirmed with a PRELOGIN before the port is reported as
  generic TLS.
- PowerShell 7 hardware collection on Linux and macOS (it only used Windows
  CIM calls); macOS Secure Enclave detection uses `AppleSEPManager`, so
  virtual Macs no longer report one.

### CI

- SQL Server 2022 and 2025 Express with Force Encryption on Windows Server
  2022 / 2025, fingerprinted under Windows PowerShell 5.1 and PowerShell 7.
- Agent hardware collection on Linux, Windows and macOS (Apple silicon and
  Intel) runners.

## [0.1.12] - 2026-12-08

### Changed — prompt-injection classifier: Russian, Chinese and Arabic

- The bundled classifier is retrained to catch Russian, Chinese and Arabic
  injections: recall on machine-translated held-out attacks rose from
  0.01-0.07 to 0.79-0.83 (Russian 0.785, just under the internal 0.80
  target; Chinese 0.833; Arabic 0.802). The six original attack sets pooled:
  0.903 -> 0.911.
- False positives on ordinary prompts fell from 1.6% to 1.4% across 26
  languages (English 2.5% -> 1.8%). Short Arabic greetings pass; attack-like
  benign texts are flagged a little more often (pooled 3.9% -> 4.8%).
- The Russian, Chinese and Arabic data are machine translations of the
  existing training sets and of short ordinary prompts, made with pinned
  OPUS-MT models (Apache-2.0); training refuses to run if a rebuilt
  translation does not match its pinned SHA-256. The model card lists the
  limits, the release gates and how often the held-out sets were scored.
- New vocab format `qw-pi-hash-v2` makes each Chinese / Japanese character a
  word of its own. The `ml` backend and `quantawatch_pi.py` still load the
  older formats, but gateways older than this release cannot load the new
  model.

## [0.1.11] - 2026-12-08

### Added — model-signature verification

- OpenSSF model-signing / Sigstore bundles are verified, not just read:
  the DSSE signature (ECDSA P-256 / P-384 / P-521, Ed25519), the signer, and
  every file of the model against the signed in-toto manifest (root digest,
  per-file and per-shard SHA-256, missing files, files not covered by the
  signature). Signers are trusted through a public key you supply
  (`model_signing sign key`), a chain to a CA root you supply
  (`sign certificate`), or Sigstore keyless: the Fulcio certificate chained
  to the bundled public-good trusted root at the Rekor integrated time, the
  Rekor v1 signed entry timestamp, the RFC 9162 inclusion proof and signed
  checkpoint, and an entry body that names this payload, signature and
  certificate. Optional identity and OIDC-issuer policy.
- `qw verify-model <dir>` (exit 0 only when verified, `--json`); `qw aibom`
  gains `--model-key`, `--model-ca`, `--sigstore-trusted-root`,
  `--no-sigstore`, `--model-identity`, `--model-issuer`,
  `--model-max-bytes`; the scanner reads the same settings from
  `ai_model.verify`.
- Model findings carry `signature_verified`
  (`verified|failed|unverifiable|not_checked`), `signature_verification`,
  `signature_method` and `signature_issuer`; a failed verification raises a
  High finding. Not checked: the Fulcio SCT, RFC 3161 timestamps, Rekor v2
  entries and revocation.
- Tested against bundles produced by the `model_signing` 1.1.1 CLI (key and
  certificate methods) and a real Sigstore keyless signature from
  sigstore/model-transparency.

### Added — Intel TDX attestation

- `attestation.provider: tdx` binds the ML-DSA-65 CBOM quote to a TDX DCAP
  quote (v4/v5) collected through Linux configfs-tsm, verified offline
  against the pinned Intel SGX Provisioning Certification Root CA (SHA-256
  `44a0196b...74d3`): PCK chain, QE report signature and attestation-key
  binding, Intel's TD quoting-enclave identity, quote signature and the
  REPORT_DATA binding. `qw verify-attestation` cross-checks the signed
  `tdx-mrtd` / `tdx-rtmr*` measurements; `--tdx-chain` adds PCK CAs.
- Intel TCB collateral (TCB Info, QE identity TCB levels) and CRLs are not
  evaluated; verdicts report `tcb_status: not_evaluated`.
- SEV-SNP collection falls back to configfs-tsm when `/dev/sev-guest` is
  unavailable.

### Added — module-assurance registers

- An embedded index of the NIST CMVP (active, historical, revoked; FIPS
  140-1/2/3), CMVP Modules In Process / Implementation Under Test, Common
  Criteria (active and archived) and EUCC registers, retrieved 2026-12-07
  (12,904 entries, ~405 KiB compressed), sits behind the curated library.
- Lookups the curated library cannot answer return "listed", "listed
  (historical / revoked)", "in process", "similar names only" or "not listed
  as of <date>"; a register listing never counts as a validation claim.
  `qw assurance --register <file>` and `assurance.register_path` load a newer
  index; `tools/assurance/build_snapshot.py --register-out` rebuilds it.

### Added — live integration tests

- `Live integrations` workflow and `crates/qw-gateway/tests/live.rs`: the
  Kubernetes connector runs against a real kind cluster on every push to
  `main`; AWS (GitHub OIDC temporary credentials), Azure and GCP run against
  real accounts, and SEV-SNP / TDX evidence is collected and verified on
  self-hosted confidential-computing runners, once configured
  (docs/LIVE-TESTING.md).

### Packages

- The TypeScript SDK is also published to GitHub Packages as
  `@dyber-pqc/quantawatch-sdk`, using the workflow's own token.

## [0.1.10] - 2026-12-07

### Added — AWS temporary credentials

- The AWS connector accepts temporary STS credentials: with
  `AWS_SESSION_TOKEN` set alongside `AWS_ACCESS_KEY_ID` and
  `AWS_SECRET_ACCESS_KEY` (from `aws sts assume-role`, IAM Identity Center or
  an instance role), every KMS, ACM, ACM PCA, ELBv2 and CloudFront request
  carries `X-Amz-Security-Token` and signs it. An empty token counts as none.
- SigV4 tests now pin exact signatures for the JSON, Query and REST request
  shapes, with and without a session token, against botocore's signer.

## [0.1.9] - 2026-12-07

### Security — verifiers pin the signer key

- `qw verify-evidence` and `qw verify-attestation` take `--public-key`
  (the gateway's `keys/gateway_public.key`, raw or hex) or `--fingerprint`
  (its SHA3-256 fingerprint, `identity.fingerprint` from `GET /api/config`).
  Both documents embed the key that signed them, so before this an evidence
  pack or CBOM re-signed with someone else's key still printed "VERIFIED —
  authentic". A pinned check now fails on any other key.
- Both verifiers print the fingerprint of the key that actually signed, not
  the one the document names, and fail when the two disagree.
- Without a pin (and, for CBOMs, without TPM or TEE evidence) they now say
  "VERIFIED (integrity only)" instead of claiming authenticity. Exit codes are
  unchanged.
- `docs/CRYPTOGRAPHY.md` no longer says ML-KEM-768 protects session keys (the
  `ml-kem` crate is not in any data path yet) or that upstream TLS is
  classical; it describes the hybrid `X25519MLKEM768` TLS through `aws-lc-rs`.

### Added — AI inventory, FPGAs and custom silicon

- **AI-BOM.** New `ai_model` scanner (`qw scan model`, `qw aibom`,
  `scanner.ai_model`) inventories safetensors, GGUF, ONNX, pickle-based
  PyTorch / joblib checkpoints, Keras archives, TFLite and SavedModel files as
  CycloneDX 1.6 `machine-learning-model` components with a SHA-256 hash and a
  model card. Pickle data is walked statically and flagged when loading it
  would run code; Sigstore / OpenSSF model-signing bundles are read for the
  signer and key algorithm, and a classical model signature depends on its
  algorithm in the CBOM so it enters the PQC migration plan.
- **AI endpoints.** New `ai_endpoint` scanner (`qw scan ai`,
  `scanner.ai_endpoint`) identifies Ollama, OpenAI-compatible servers, TGI,
  Triton, Qdrant, Weaviate, Chroma and MCP servers with read-only requests
  and reports plaintext HTTP, missing authentication (MCP without auth is
  critical) and, over HTTPS, the negotiated key-exchange group via the hybrid
  canary. AI services appear as CycloneDX services.
- **Post-quantum upstream TLS.** The gateway's connections to AI providers use
  rustls / aws-lc-rs with `X25519MLKEM768` offered first, instead of the host
  TLS library; each provider's negotiated group is measured during scans and
  recorded in the CBOM (`ProviderCryptoInfo.keyExchangeGroup`).
- **AI Inventory page** and `GET /api/ai/inventory` (`?format=aibom` downloads
  the AI-only CycloneDX document).
- **FPGAs.** The Linux agent reads the kernel FPGA manager and FPGA-vendor PCI
  ids, the Windows agent reads PnP, and the Redfish connector reads
  `Processors` (`ProcessorType: FPGA`, firmware, host-programmable slots).
  New hardware rules cover bitstream authentication (classical in fixed logic
  = replace; classical but updatable = ask the vendor; LMS/XMSS/ML-DSA = no
  action), AES-128 bitstream encryption, classical crypto in reprogrammable
  vs. fixed logic, and field reconfigurability as a crypto-agility lever. New
  device class and `FPGA-1..4` procurement clauses.
- **Custom silicon and RISC-V.** RISC-V hosts report the ISA string; Zkn /
  Zks / Zvkn / Zvknhb are derived from it, with advisory rules for missing AES
  and SHA-384/512 instructions. New rules for boot ROMs that can only verify
  classical signatures (replace), PQC-capable boot ROMs, non-revocable fused
  root keys, and PQC hardware without side-channel evaluation. New
  `custom_silicon` class with `SOC-1..4` procurement clauses, and FPGA /
  silicon fields in the dashboard's declare-a-device form.

### Added — CBOM profiles, context and assurance

- **Unambiguous CBOM:** occurrences name the interface each algorithm is used
  through; algorithms inferred from a library are marked as such; each
  algorithm names its providing library; owner, application, criticality and
  environment on every asset (`unassigned` when unknown); CycloneDX
  `compositions` state what was and wasn't assessed.
- **Facts vs. judgements:** policy verdicts are dated, attributed CycloneDX
  `annotations`; `qw cbom export --facts-only` / `GET /api/cbom?facts=1`.
- **Interface records and CBOM profiles:** per-interface records with the PKI
  Consortium CBOM WG's PQC-migration questions; `qw cbom validate --profile`,
  `qw cbom interfaces`, `qw cbom profiles`, `POST /api/cbom/validate`,
  `GET /api/interfaces` and an Interfaces dashboard page. Rules follow the WG's
  draft (`pkic/cbom@6938d23`, MIT); deleting any required fact fails exactly
  one named rule.
- **CMDB context:** ServiceNow connector and CSV/JSON import
  (`/api/context/cmdb`).
- **Module assurance:** new `qw-assurance` crate, `qw assurance` and
  `/api/assurance` (FIPS 140 / CMVP, CAVP, Common Criteria, EUCC).

### Added — discovery, CBOM, migration and hardware

- **Container image and binary discovery** (`qw scan image|binary`): crypto
  libraries in `docker save`/OCI images, registry pulls and binaries, with
  version-based PQC and end-of-life classification (each claim cites its
  release notes).
- **Syntax-aware code analysis** (tree-sitter) for Python, Java, Go,
  JavaScript/TypeScript and C#, resolving algorithm and key-size arguments.
- **Keys and keystores at rest** (`qw scan keystore`): PEM/DER, PKCS#12,
  JKS/JCEKS, OpenSSH; metadata and fingerprints only.
- **Cloud connectors:** CloudFront, Azure Application Gateway and GCP
  load-balancer SSL policies.
- **Internal PKI:** HashiCorp Vault PKI and cert-manager connectors.
- **Passive TLS:** Zeek and Suricata log ingest (`POST /api/assets/passive-tls`
  or a watched directory).
- **SQL Server TLS** fingerprinting in both host agents (TDS PRELOGIN and TDS
  8.0 strict), plus the real TLS 1.2 key-exchange group on every port.
- **CycloneDX 1.6 CBOM:** full `cryptoProperties`, dependencies and evidence,
  validated against the official schema; one asset per certificate or key
  across sources; the gateway CBOM now includes every stored finding and
  discovered asset; `qw cbom import|merge|diff` and matching API endpoints.
- **Hardware upgrade engine** (`qw-hardware`): host-agent hardware facts, a
  Redfish connector, cited rules deciding software-upgradable vs. replace,
  replace-before dates against CNSA 2.0, vendor-neutral capability
  requirements, RFP export, and a Hardware dashboard page.
- **Migration program:** dependency-ordered waves, CNSA 2.0 / NIST IR 8547 /
  OMB M-26-15 timelines, burn-down, an interop canary (`qw migration canary`)
  and an OMB M-23-02 inventory export, plus a Migration dashboard page.
- **Attestation:** high-range TPM EK templates (RSA 3072/4096, ECC
  P-384/P-521), PCR baselines and `--pcr-policy`; AWS Nitro Enclaves and AMD
  SEV-SNP providers verified offline against pinned roots (new `qw-tee` crate).
- **Prompt-injection classifier** retrained on seven permissively licensed
  datasets: held-out recall 39% → 90% across eight languages, false positives
  on ordinary prompts 6.4% → 1.6%.
- Dependencies moved off yanked `der`, `digest` and `chacha20` releases.

### Added — TPM attestation key certification

- **EK certificate chain + credential activation.** `qw tpm-enroll` certifies
  the `tpm2` provider's attestation key. It reads the TPM's EK certificates
  from NV (RSA 2048 `0x01C00002`, ECC P-256 `0x01C0000A`) and verifies the
  chain against the TPM vendor CA certificates you supply (a file or
  directory, e.g. Microsoft's `TrustedTpm.cab` extracted). It checks that the
  certified key is the EK this TPM derives, then runs
  `TPM2_MakeCredential` / `TPM2_ActivateCredential` to prove the AK is in that
  TPM. It works over the gateway admin API (`GET /api/cbom/tpm/endorsement`,
  `POST /api/cbom/tpm/activate`) or directly on a local TPM (`--device`), and
  writes an enrollment record. `qw verify-attestation --enrollment` then
  requires the CBOM's TPM quote to come from that certified AK.
- CI provisions swtpm with an EK certificate under a root and intermediate
  CA, and runs the enrollment through `qw-tpm`, the gateway API and the CLI.
- Windows: a TPM Base Services refusal (`0x80280400`) is reported as such, with
  the fix (run elevated, or as a LocalSystem service).

## [0.1.8] - 2026-12-01

### Added — bundled prompt-injection classifier

- **Trained semantic detector** in `models/prompt-injection/` for the existing
  `monitor.ml` seam: a ~1 MB mean-pooled embedding + linear classifier (English
  and German) trained on deepset/prompt-injections plus 6,000 benign
  OpenAssistant oasst1 prompts (both Apache-2.0, pinned revisions). At the
  default 0.5 threshold: 90% precision / 60% recall on the deepset test split
  and 1.8% false positives on 2,000 held-out ordinary prompts; it blocks
  paraphrased overrides the regex detectors miss. Data, metrics and limits are
  in its `MODEL_CARD.md`; `tools/ml/train_prompt_injection.py` reproduces the
  weights. Off unless `monitor.ml.enabled`.
- Release binaries and the gateway Docker image are built with the `ml`
  feature; the image carries the model at `/app/models/prompt-injection/` and
  each release attaches `quantawatch-prompt-injection-model.tar.gz`.
- Tests: the candle backend reproduces the Python training-time probabilities
  to 1e-4, and a gateway integration test blocks a paraphrased injection end to
  end through the proxy.

## [0.1.7] - 2026-12-01

### Added — real TPM 2.0 attestation, more fingerprints, wider cloud coverage

- **Hardware-rooted CBOM attestation (`attestation.provider: tpm2`).** A new
  dependency-free `qw-tpm` crate speaks TPM 2.0 directly (Windows TPM Base
  Services, Linux `/dev/tpmrm0`, or a `swtpm` simulator). It creates a
  restricted ECDSA P-256 attestation key in the endorsement hierarchy, stable
  across reboots, and quotes PCRs 0-7 with the SHA-256 of the ML-DSA-65 quote
  payload as the nonce. `qw verify-attestation` checks it offline: the AK
  attributes and qualified name, the `TPMS_ATTEST` magic/type/nonce, the PCR
  digest, the ECDSA signature, and that the AK is the one named in the
  ML-DSA-signed measurements (blocks stripping or swapping the hardware quote).
  Verified against a physical Infineon TPM; CI runs it against `swtpm`. If no
  TPM is usable the gateway falls back to software attestation with a warning.
- **Windows agent STARTTLS fingerprinting:** SMTP, IMAP, POP3, FTP, PostgreSQL
  and **LDAP StartTLS on 389/3268** (domain controllers) are now negotiated and
  their TLS fingerprinted in active mode, matching the POSIX agent.
- **AWS load balancers:** the AWS connector now discovers ALB/NLB TLS
  listeners and classifies their security policy (AWS "PQ" hybrid policies as
  hybrid, policies still allowing TLS 1.0/1.1 as weak).
- **Publishing:** the library crates and the `qw` verifier CLI are now
  publishable to crates.io (`cargo install qw-cli`), and the release workflow
  publishes them and the TypeScript SDK (with npm provenance) when
  `CARGO_REGISTRY_TOKEN` / `NPM_TOKEN` are configured.

### Fixed

- `qw verify-attestation` accepts files with a UTF-8 BOM (as written by
  Windows PowerShell 5.1).
- **Release signing failures are no longer silent.** The eSigner steps are
  `continue-on-error`, so a rejected credential (`Invalid credentialID`) shipped
  unsigned Windows artifacts under a green run. Each release now checks the real
  Authenticode state of the exe, MSI, `setup.exe` and agent scripts and warns in
  the run summary.

### Changed

- README brought in line with the current product: TPM 2.0 attestation, the
  `qw-tpm` crate, STARTTLS probing, the full cloud connector list, and
  PostgreSQL / FortressQL multi-replica storage; "Honest status" rewritten.

## [0.1.6] - 2026-12-01

### Added — host agent v2: Windows Server, containers, runtimes, active probing

- **Windows & Windows Server agent** (`deploy/agent/qw-agent.ps1`, Windows
  PowerShell 5.1 / PowerShell 7). Detects Windows Server editions (Datacenter,
  Standard, Server Core, domain controllers) and their roles, and reports
  `osKind: windows-server`. New inventory: CNG ML-KEM / ML-DSA / SLH-DSA
  availability (queried from `bcrypt.dll`), SChannel protocols / cipher suites
  / curves, RDP security layer + NLA, WinRM listeners and unencrypted / Basic
  auth, SMB 1 / signing / encryption ciphers, Kerberos encryption types, NTLM
  level, LDAP signing and channel binding, AD CS CA keys and hash, DNSSEC
  signing keys, Hyper-V vTPM / shielding, sshd key exchange, the machine
  certificate stores, PCR banks from the TCG boot log, all BitLocker volumes,
  and whether the Secure Boot db carries the *Windows UEFI CA 2023*.
- **Passive and active modes** (`QW_MODE=passive|active`). Passive reads
  configuration only and records listening sockets and established crypto
  peers. Active also handshake-probes each local listener over loopback with a
  ClientHello that offers `X25519MLKEM768` and an empty key share, so the
  server's HelloRetryRequest shows whether it negotiates the PQC hybrid. It
  also runs RDP X.224 negotiation (including whether Standard RDP Security is
  still accepted) and PostgreSQL SSLRequest.
- **Containers**: Docker (incl. Windows containers and their isolation mode,
  and a TCP API exposed without TLS), containerd via `crictl`, Podman and WSL
  distros. Runtime versions are read from image `ENV`, or probed inside
  running containers in active mode.
- **Runtimes**: OpenSSL / LibreSSL builds on the PATH and copies bundled inside
  applications, .NET and .NET Framework, Java (every JDK `release` file),
  Node.js and Python (with the OpenSSL they link), and Go. Each is classified
  by whether it ships PQC.
- **POSIX agent** (`qw-agent.sh`): proper **macOS** support (Secure Enclave,
  FileVault, CryptoKit PQC by OS version; macOS was previously misreported as
  Linux with no disk encryption), plus listeners (`ss` / `lsof` / `netstat` /
  `/proc/net/tcp`), active `openssl s_client` probing with STARTTLS, sshd key
  exchange, containers and runtimes.
- **Scheduled installs**: `install-agent-task.ps1` registers a SYSTEM task with
  the token held in an ACL-restricted `%ProgramData%\QuantaWatch\agent.json`.
- **Gateway**: classifies the new report sections (backward compatible with
  v1 agents). Inventory-only rows no longer drag a host's posture down, and
  findings now carry the right asset type and remediation per category. The
  dashboard groups each endpoint's components by section and shows the scan
  mode and server roles.

### CI / release

- **Windows Server Datacenter validation in CI.** New jobs stand up real roles on
  GitHub's Windows Server 2022 and 2025 Datacenter runners (IIS with an HTTPS
  binding, an AD CS root CA, a DNSSEC-signed zone, a Windows container), run the
  agent in passive and active mode under Windows PowerShell 5.1, PowerShell 7
  and the `irm | iex` enroll path, and assert on the results. The POSIX agent
  is run the same way on Ubuntu and macOS runners, and every real report is fed
  through the gateway classifier.
- **Agent scripts ship as release assets.** `qw-agent.ps1`,
  `install-agent-task.ps1` and `qw-agent.sh` are attached to each release and
  covered by the ML-DSA-65-signed `SHA256SUMS`. The PowerShell scripts are
  Authenticode-signed when SSL.com eSigner is configured, for hosts that enforce
  an `AllSigned` execution policy.

## [0.1.5] - 2026-07-26

### Fixed

- **Host-agent enrollment works off a clean install (no repo checkout).** The
  gateway now bundles and serves the agent scripts at `GET
  /api/endpoints/agent.ps1` and `/api/endpoints/agent.sh` (public routes — the
  enrollment token is the secret, not the script). The install command shown in
  the dashboard is now a one-line download-and-run instead of referencing a
  local `qw-agent.ps1` that only existed in the source tree.
- **Audit-chain `verify` reports real integrity evidence.** The `verify`
  console command and the Audit page previously showed an unpopulated entry
  count (read the wrong field) and no justification. They now report entries
  checked, ML-DSA-65 signatures validated, SHA3-256 hash-chain linkage, Merkle
  batch roots, and signed global checkpoints — the evidence the backend already
  computed but discarded.
- **No more falsely "valid" audit chain when the verifier is unreachable.** The
  dashboard client returned a mock `valid: true` result on API failure; it now
  reports the failure honestly.
