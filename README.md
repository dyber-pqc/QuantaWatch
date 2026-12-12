<p align="center">
  <img src="docs/assets/logo.svg" alt="QuantaWatch Logo" width="120" />
</p>

<h1 align="center">QuantaWatch</h1>

<p align="center">
  <strong>Post-quantum Cryptographic Posture Management &mdash; with an in-path AI gateway</strong>
</p>

<p align="center">
  <a href="https://github.com/dyber-pqc/QuantaWatch/actions/workflows/ci.yml"><img src="https://github.com/dyber-pqc/QuantaWatch/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="License" /></a>
</p>

<p align="center">
  <a href="#what-it-does">What it does</a> &bull;
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="#architecture">Architecture</a> &bull;
  <a href="#honest-status">Honest status</a> &bull;
  <a href="docs/openapi.yaml">API</a> &bull;
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

QuantaWatch discovers the cryptography your infrastructure and AI agents actually
use, scores its exposure to a future quantum computer, and produces concrete,
cryptographically-signed evidence and migration plans. It has two halves that
share one PQC core:

- **Cryptographic Posture Management (CPM)** &mdash; scan TLS endpoints,
  certificates, and dependency manifests; build a CycloneDX **CBOM**; score
  post-quantum readiness against **CNSA 2.0 / NIST** timelines; and generate
  concrete migration plans (which can be opened as pull requests).
- **In-path AI gateway** &mdash; sit between your agents and LLM providers to
  enforce policy, detect prompt injection / exfiltration / PII in real time, and
  write a post-quantum-signed, hash-chained **audit log** that anyone can verify
  independently.

Everything is signed with NIST-standardized post-quantum algorithms, and the
verifiers (`qw verify`, `qw verify-attestation`, `qw verify-evidence`) work
**without trusting the gateway** &mdash; they check the math.

## What it does

### Discover
- **TLS scanner** &mdash; connects to endpoints, extracts protocol version,
  cipher suite, and certificate signature algorithms, and classifies each as
  PQC-ready / hybrid / classical / weak. Algorithm OIDs are resolved to
  human-readable names (`1.2.840.10045.4.3.2` &rarr; `ECDSA-SHA256`).
- **Dependency scanner** &mdash; parses `Cargo.toml`, `package.json`,
  `requirements.txt`, `go.mod`, `pom.xml`, `Gemfile`, and `composer.json` and
  flags crypto libraries by PQC status.
- **Certificate scanner** &mdash; X.509 algorithm/key-size/expiry checks.
- **Code analysis** &mdash; syntax-aware (tree-sitter) call-site analysis for
  Python, Java, Go, JavaScript/TypeScript and C#: finds crypto API calls,
  resolves literal algorithm and key-size arguments (`initialize(1024)` &rarr;
  RSA-1024), and flags hard-coded algorithms as an agility signal. Other
  languages fall back to regex detection of hardcoded keys and weak primitives.
- **Container images & binaries** &mdash; inspects `docker save` tarballs, OCI
  layouts and registry images (`qw scan image`), and binaries on disk
  (`qw scan binary`): OpenSSL / LibreSSL / BoringSSL / wolfSSL / GnuTLS / NSS
  (including statically linked copies), Go build info (toolchain, crypto
  modules, `tlsmlkem=0`), Bouncy Castle / Conscrypt jars, .NET and Python
  packages. Each library version is classified for PQC support and
  end-of-life, with the source cited.
- **Keys & keystores at rest** &mdash; PEM/DER keys and certificates,
  PKCS#12, JKS/JCEKS and OpenSSH keys (`qw scan keystore`); flags unencrypted
  private keys. Only fingerprints and metadata are recorded, never key material.
- **Firmware images** &mdash; UEFI capsules and SPI flash dumps, signed EFI
  binaries, U-Boot FIT images and embedded-Linux archives (`qw scan firmware`).
  Unpacks LZMA (incl. x86-BCJ), Tiano / EFI-compressed and Brotli
  firmware-volume sections, SquashFS root file systems, xz, gzip and cpio,
  then reports the Secure Boot keys a platform ships (PK / KEK / db / dbx
  signature lists in the NV store, with test "DO NOT TRUST" platform keys
  flagged as PKfail), Authenticode and capsule signatures, FIT signature and
  verified-boot keys, embedded certificates and private keys (fingerprints
  only) and crypto libraries, including the OpenSSL release line of EDK II
  builds that strip the version string.
- **Firmware emulation** &mdash; `qw emulate` runs an image on the emulated
  product its origin calls for, on [QuantaVirt QEMU](https://github.com/dyber-pqc/qemu):
  a UEFI platform twin enrolled with the image's own PK / KEK / db / dbx
  that submits unsigned, untrusted, RSA, ECDSA, ML-DSA, LMS and
  XMSS-signed probes
  and your candidate bootloaders to the firmware's verifier; the image's DXE
  drivers run one by one with the cryptographic protocols they use and
  provide recorded; and embedded-Linux device twins (x86-64, AArch64 and
  MIPS routers, 32/64-bit, both byte orders) whose live HTTPS and SSH
  services are measured with the TLS and SSH scanners
  ([crates/qw-emu](crates/qw-emu/)).
- **AI inventory (AI-BOM)** &mdash; finds model files (safetensors, GGUF,
  ONNX, pickle-based PyTorch / joblib checkpoints, Keras) and records them as
  CycloneDX 1.6 `machine-learning-model` components with their SHA-256,
  architecture, parameters and license (`qw aibom`, `qw scan model`). Pickle
  checkpoints are walked opcode by opcode, never unpickled, and flagged when
  loading them would run code (`os.system`, `eval`, ...). OpenSSF model-signing
  / Sigstore bundles are verified (`qw verify-model`, and on every model scan):
  the DSSE signature, the signer (a public key or CA root you supply, or a
  Sigstore keyless certificate checked against the Fulcio CA and its Rekor
  transparency-log entry), and every file of the model against the signed
  manifest, with modified, missing and unsigned files reported. The signer's
  key algorithm is recorded too, so a classical (ECDSA/RSA) model signature
  joins the PQC migration like any other signature. AI endpoints (Ollama,
  OpenAI-compatible servers such as vLLM, TGI, Triton, Qdrant, Weaviate,
  Chroma, MCP servers) are identified with read-only requests and flagged
  when they serve plaintext HTTP, answer without authentication, or
  negotiate a classical TLS key exchange (`qw scan ai`). The dashboard's
  **AI Inventory** page shows models, services and providers together.
- **Cloud connectors** &mdash; AWS KMS, ACM, ACM Private CA, ALB/NLB TLS
  listener policies and **CloudFront** distributions (viewer security policy
  and origin protocol), Azure Key Vault and **Application Gateway** SSL
  policies, GCP Cloud KMS and **load-balancer SSL policies** (including Google's
  post-quantum key-exchange setting), and Kubernetes TLS secrets, discovered
  from configured credentials. AWS accepts a long-lived key pair or temporary
  STS credentials (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
  `AWS_SESSION_TOKEN`), e.g. from `aws sts assume-role` or IAM Identity Center.
- **Internal PKI** &mdash; HashiCorp **Vault PKI** (issuers, roles and their
  allowed key types, optionally issued certificates) and **cert-manager**
  (`Certificate`, `Issuer`, `ClusterIssuer`).
- **Passive TLS observation** &mdash; ingest Zeek `ssl.log`/`x509.log` and
  Suricata `eve.json` (upload via `POST /api/assets/passive-tls` or a watched
  directory) to see the TLS versions, ciphers, key-exchange groups (including
  hybrid ML-KEM) and certificates actually negotiated on the wire, without
  probing anything.
- **CMDB context** &mdash; a ServiceNow connector (or a CSV/JSON export from any
  CMDB or architecture tool) fills in owner, application, business service,
  environment and criticality for discovered assets, with provenance; anything
  set in `assets:` config wins.
- **Hardware facts** &mdash; a Redfish connector reads BMC and system firmware
  inventory, CPU instruction sets and FPGAs (`ProcessorType: FPGA`, firmware,
  host-programmable reconfiguration slots); the host agent reports CPU crypto
  extensions (x86, Arm, and the RISC-V Zkn / Zvkn extensions from the ISA
  string), FPGAs (Linux FPGA manager and FPGA-vendor PCI ids, Windows PnP),
  PCI encryption controllers, firmware, TPM and Secure Boot state (see
  *Hardware upgrade engine* below).
- **Host agent** ([`deploy/agent`](deploy/agent/)) &mdash; a read-only script
  for **Windows 10/11, Windows Server 2016&ndash;2025 (incl. Datacenter and
  Server Core), Linux and macOS** that reports the crypto only visible from
  inside a host: TPM / Secure Enclave, Secure Boot (incl. the 2023 CA
  rollover and, when elevated, the enrolled PK / KEK / db / dbx keys, whose
  algorithms are then measured rather than assumed), BitLocker / LUKS / FileVault, the OS crypto provider's ML-KEM /
  ML-DSA support, the SChannel / OpenSSL TLS policy, RDP / WinRM / SMB /
  Kerberos / NTLM / LDAP / AD CS / DNSSEC / Hyper-V / sshd settings,
  certificate stores, listening services, container engines and their images,
  and language runtimes &mdash; including OpenSSL copies bundled inside
  applications. **Passive** mode reads configuration only; **active** mode also
  handshake-probes the host's own services over loopback (detecting
  `X25519MLKEM768`) &mdash; direct TLS, RDP, SSH, and STARTTLS for SMTP / IMAP /
  POP3 / FTP / LDAP / PostgreSQL, and SQL Server TLS inside TDS (PRELOGIN and
  TDS 8.0 strict) &mdash; and looks inside running containers.

### Prioritize
- **Posture engine** &mdash; a 0&ndash;100 score weighted across TLS, certs,
  and dependencies.
- **Compliance** &mdash; maps findings to CNSA 2.0 / NIST IR 8547 / FIPS
  203&ndash;204 with deadline-aware prioritization.
- **Quantum attack-path graph** &mdash; surfaces harvest-now-decrypt-later
  (HNDL) toxic combinations, not just isolated findings.
- **Hardware upgrade engine** &mdash; decides, per device, whether its crypto
  can be fixed in software (firmware, OS or library update) or the hardware
  must be **replaced** (for example a TPM 1.2 fixed to RSA and SHA-1, or a
  classical boot-root key fused in silicon), using a rules file in which every
  rule cites its public source. Combines each device's refresh cycle with the
  CNSA 2.0 deadlines into a replace-before date and a P0&ndash;P3 priority.
  Recommendations are **vendor-neutral capability requirements**, with an
  RFP-language export (`qw hardware-requirements`, `GET /api/hardware/requirements`)
  and an optional user-supplied product catalog. It also covers **FPGAs**
  (bitstream authentication and encryption, field reconfigurability as a
  crypto-agility lever, the crypto a loaded design implements) and **custom
  silicon** (whether the immutable boot ROM can verify LMS/XMSS, ML-DSA or
  SLH-DSA, revocable root-key slots, side-channel evaluation of PQC engines,
  RISC-V crypto extensions), with procurement clauses for both.

### Remediate
- **Migration planner** &mdash; turns a finding into a concrete plan: target
  algorithm (classical signature &rarr; ML-DSA-65, key exchange &rarr; hybrid
  X25519 + ML-KEM-768, weak cipher &rarr; AES-256-GCM, exposed key &rarr;
  rotate to a KMS/HSM), a P0/P1/P2 priority, ordered steps, and a proposed
  patch.
- **Closed-loop** &mdash; file the plan as a ticket, or have the GitHub
  integration open a pull request with the migration playbook.
- **Migration program** &mdash; groups findings into waves in dependency order
  (PKI and key management first, clients and libraries able to negotiate
  hybrid before servers require it, leaf certificates after their CA), with
  owners, effort estimates and entry/exit criteria. Tracks progress against
  **CNSA 2.0**, **NIST IR 8547** (final) or **OMB M-26-15** timelines with a
  burn-down and projected completion, flags waves that can't finish in time,
  and exports the **OMB M-23-02** inventory (CSV/JSON).
- **Interop canary** &mdash; before a server requires hybrid key exchange,
  `qw migration canary` tests the path with classical, split hybrid and
  hybrid-only ClientHellos, detecting resets, timeouts and middleboxes that
  break on large handshakes.

### Govern
- **CycloneDX 1.6 CBOM** &mdash; full `cryptoProperties` for algorithms,
  certificates, protocols and keys, with `dependencies` and evidence
  occurrences, validated against the official CycloneDX 1.6 schema in CI. The
  same certificate or key seen through different sources (endpoint, Kubernetes
  secret, ACM, keystore, host agent) becomes one asset with every sighting
  listed. `qw cbom import | merge | diff` (and the matching API) ingest other
  tools' CBOMs and CycloneDX/SPDX SBOMs and fail CI on crypto regressions.
- **Facts and judgements kept apart** &mdash; the CBOM records observed facts:
  the interface each algorithm is used through, the library that provides it,
  the asset's owner and context, and a CycloneDX `compositions` statement of
  what was and wasn't assessed, so a missing item reads as "not assessed", not
  "absent". Policy verdicts (deprecated, replace with ML-DSA-65 by a date,
  migration wave) are dated, attributed CycloneDX `annotations`;
  `--facts-only` exports a pure-fact CBOM a supplier can publish.
- **Per-interface migration profile** &mdash; one record per interface (TLS,
  SSH, PKCS#11, keys at rest, ...) answering the PKI Consortium CBOM Profiles
  Working Group's questions: PQC capability per purpose, how to enable it,
  what blocks it, peer constraints, module assurance and key generation. The
  dashboard's Interfaces page and `qw cbom interfaces` show next step and who
  acts (you, you then peers, supplier, hardware). `qw cbom validate --profile
  baseline|pqc-migration` checks a CBOM rule by rule against the working
  group's **draft** profiles and fails a named rule for each missing fact.
- **Module assurance** &mdash; `qw assurance` and `GET /api/assurance` match the
  crypto libraries and HSMs QuantaWatch finds to FIPS 140-2/140-3 (CMVP), CAVP,
  Common Criteria and EUCC certificates, claiming validation only on an exact
  version / FIPS-build / platform match.
- **Signed CBOM + attestation** &mdash; the CBOM carries an ML-DSA-65
  attestation quote, optionally bound to a hardware root of trust:
  - a **TPM 2.0 quote** of the host's boot measurements (`tpm2`). `qw tpm-enroll`
    certifies the attestation key against the TPM vendor's EK certificate
    (RSA 2048&ndash;4096 and ECC P-256/P-384/P-521 EK templates, including the
    high-range ones) and records a PCR baseline; `qw verify-attestation`
    fails on PCR drift or a `--pcr-policy` mismatch;
  - an **AWS Nitro Enclaves** attestation document (`nitro`) or an **AMD
    SEV-SNP** report (`sev-snp`), verified offline against the pinned AWS and
    AMD roots.
- **Signed evidence packs** and a **board report** for auditors.
- **SLOs as code** &mdash; `GET /api/slos?gate=1` returns HTTP 422 when a
  policy objective is breached, so a CI job fails on posture regressions.
- **Auth, RBAC, multi-tenancy, OIDC/SSO**, per-tenant isolation, alerting,
  Prometheus `/metrics`, SIEM export (JSONL/CEF), and an **air-gapped mode**.

### In-path enforcement
- Transparent proxy for **Anthropic, OpenAI, Ollama, Azure OpenAI, Cohere**, and
  any OpenAI-compatible provider (Mistral / Groq / DeepSeek / Together via
  `openai-compat`).
- YAML **policy engine** (default-deny, per-agent model/tool/provider ACLs).
- **Threat detection** on requests and responses: regex patterns plus
  model-free heuristics (invisible-character and homoglyph obfuscation, encoded
  payloads, and paraphrased instruction-overrides), and an optional bundled
  **multilingual classifier** ([`models/prompt-injection`](models/prompt-injection/MODEL_CARD.md),
  also on [Hugging Face](https://huggingface.co/dyber-pqc/quantawatch-prompt-injection))
  that catches reworded overrides the patterns miss.
- **Post-quantum upstream TLS** &mdash; the gateway's connections to AI
  providers run on rustls / aws-lc-rs and offer the hybrid **X25519MLKEM768**
  group first, so forwarded prompts get a post-quantum key exchange wherever
  the provider supports it, regardless of the host's TLS library. Each
  provider's negotiated group is measured and recorded in the CBOM.
- **Data-path resilience** &mdash; per-request timeouts, retry-on-transport-error,
  and a per-provider circuit breaker.
- **Tamper-evident audit log** &mdash; every event is ML-DSA-65 signed and linked
  in a SHA3-256 hash chain with Merkle batching, so any modification is
  detectable by an independent verifier.

## Quick Start

Install a published release ([all releases](https://github.com/dyber-pqc/QuantaWatch/releases)):

```bash
# Python SDK — on PyPI
pip install quantawatch

# TypeScript SDK — on npm
npm install @dyber/quantawatch-sdk

# The `qw` verifier CLI — on crates.io
cargo install qw-cli

# Container images — gateway + admin API, and the dashboard
docker pull ghcr.io/dyber-pqc/quantawatch:latest
docker pull ghcr.io/dyber-pqc/quantawatch-dashboard:latest

# Desktop app — download the Windows MSI (or Inno setup.exe) from a release
```

Or run the whole stack locally:

### Docker Compose

```bash
git clone https://github.com/dyber-pqc/QuantaWatch.git
cd QuantaWatch

cp quantawatch.yaml.example quantawatch.yaml   # then edit
export ANTHROPIC_API_KEY=sk-ant-...

docker compose up -d
```

- Gateway proxy: `http://localhost:9090`
- Admin API: `http://localhost:9091`
- Dashboard: `http://localhost:3000`

### From source

```bash
# Prerequisites: Rust 1.82+, Node 22+
git clone https://github.com/dyber-pqc/QuantaWatch.git
cd QuantaWatch

cp quantawatch.yaml.example quantawatch.yaml
cargo run -p qw-gateway -- quantawatch.yaml

# Dashboard (separate terminal)
cd dashboard && npm install && npm run dev
```

### Try it without deploying anything

Point the agentless onboarding scan at a few hostnames for an immediate
post-quantum exposure report &mdash; no gateway in the data path, no agents:

```bash
curl -s -X POST http://localhost:9091/api/onboarding/scan \
  -H 'content-type: application/json' \
  -d '{"domains":["example.com","api.example.com"]}'
```

## Architecture

![QuantaWatch architecture: AI agents → gateway → LLM providers, with the admin API, dashboard and store behind it](docs/assets/architecture.png)

<details>
<summary>📟 Plain-text version</summary>

```text
╔═════════════╗      ╔════════════════════════════════════════════════╗      ╔═════════════════╗
║ AI agents   ║━━━━━►║ QuantaWatch gateway (:9090)                    ║━━━━━►║ LLM providers   ║
╚═════════════╝      ║ identity · policy · monitor · resilience       ║      ╚═════════════════╝
                     ║ tamper-evident audit (ML-DSA-65 + SHA3 chain)  ║
                     ╚═══════════════════════╤════════════════════════╝
                                             ┃
                                             ▼
                     ╔════════════════════════════════════════════════╗
                     ║ Admin API + dashboard (:9091 / :3000)          ║
                     ║ scanners · CBOM · posture · compliance         ║
                     ║ attack-path graph · remediation · attestation  ║
                     ╚═══════════════════════╤════════════════════════╝
                                             ┃
                                             ▼
                     ╔════════════════════════════════════════════════╗
                     ║ SQLite store (per-tenant)                      ║
                     ║ signed evidence / SIEM export                  ║
                     ╚════════════════════════════════════════════════╝
```

</details>

<details>
<summary>🧜 Mermaid source</summary>

```mermaid
%%{init: {"theme":"base","themeVariables":{"fontFamily":"Segoe UI, Roboto, Helvetica Neue, Helvetica, Arial, sans-serif","primaryColor":"#2e1065","primaryTextColor":"#fdf4ff","primaryBorderColor":"#f0abfc","lineColor":"#22d3ee","textColor":"#fdf4ff","edgeLabelBackground":"#1e1b4b","clusterBkg":"#140b2e","clusterBorder":"#c084fc","titleColor":"#f5d0fe"},"flowchart":{"curve":"basis","padding":16,"nodeSpacing":45,"rankSpacing":70}}}%%
flowchart LR
  n0("🧠 <b>AI agents</b>")
  n1{{"🛡️ <b>QuantaWatch gateway (:9090)</b><br/>identity · policy · monitor · resilience<br/>tamper-evident audit (ML-DSA-65 + SHA3 chain)"}}
  n2("🧠 <b>LLM providers</b>")
  n3("👤 <b>Admin API + dashboard (:9091 / :3000)</b><br/>scanners · CBOM · posture · compliance<br/>attack-path graph · remediation · attestation")
  n4[("🗄️ <b>SQLite store (per-tenant)</b><br/>signed evidence / SIEM export")]
  n0 --> n1
  n1 --> n2
  n1 --> n3
  n3 --> n4
  classDef leaf fill:#2e1065,stroke:#f0abfc,color:#fdf4ff,stroke-width:2px
  classDef info fill:transparent,stroke:#a855f7,color:#e9d5ff,stroke-dasharray:4 3
  classDef note fill:#1e1b4b,stroke:#f472b6,color:#fdf4ff,stroke-dasharray:2 2
  class n0,n1,n2,n3,n4 leaf
  linkStyle 0 stroke:#22d3ee,stroke-width:2px,color:#fdf4ff
  linkStyle 1 stroke:#f472b6,stroke-width:2px,color:#fdf4ff
  linkStyle 2 stroke:#a3e635,stroke-width:2px,color:#fdf4ff
  linkStyle 3 stroke:#facc15,stroke-width:2px,color:#fdf4ff
```

</details>

### Crates

| Crate | Purpose |
|-------|---------|
| [`qw-crypto`](crates/qw-crypto/) | ML-DSA-65 signing (FIPS 204), ML-KEM-768 (FIPS 203), SHA3-256, Merkle trees, Argon2id |
| [`qw-policy`](crates/qw-policy/) | YAML policy engine, per-agent ACLs, default-deny |
| [`qw-monitor`](crates/qw-monitor/) | Threat detection: regex + model-free heuristics, optional semantic classifier (`ml` feature) |
| [`qw-audit`](crates/qw-audit/) | Append-only, PQC-signed, hash-chained audit log with Merkle batching |
| [`qw-scanner`](crates/qw-scanner/) | TLS, SSH, dependency, certificate, code, image, binary, keystore, firmware, AI model and AI endpoint scanners; OID resolution; hybrid-TLS canary |
| [`qw-cbom`](crates/qw-cbom/) | CycloneDX CBOM, posture scoring, compliance, migration planner |
| [`qw-integrations`](crates/qw-integrations/) | GitHub / GitLab / Jira / Linear connectors |
| [`qw-store`](crates/qw-store/) | Tenant-scoped persistence: embedded SQLite, or shared PostgreSQL / FortressQL for multiple replicas |
| [`qw-graph`](crates/qw-graph/) | Quantum attack-path engine: crypto security graph + HNDL kill-chains |
| [`qw-pki`](crates/qw-pki/) | Local hybrid CA: Ed25519 X.509 leaf + ML-DSA-65 binding |
| [`qw-tpm`](crates/qw-tpm/) | Minimal TPM 2.0 client (Windows TBS, Linux `/dev/tpmrm0`, swtpm), offline quote verifier, EK certificate chain check (low- and high-range templates), credential activation and PCR reference values |
| [`qw-tee`](crates/qw-tee/) | AWS Nitro Enclaves, AMD SEV-SNP and Intel TDX evidence collection and offline verification against pinned vendor roots and vendor collateral |
| [`qw-assurance`](crates/qw-assurance/) | FIPS 140 (CMVP), CAVP, Common Criteria and EUCC lookup for crypto modules, from a cited, versioned snapshot |
| [`qw-hardware`](crates/qw-hardware/) | Vendor-neutral hardware upgrade engine: cited rules, replace-before timing, capability requirements and RFP export |
| [`qw-gateway`](crates/qw-gateway/) | Axum proxy + admin API, middleware, attestation, resilience, metrics |
| [`qw-emu`](crates/qw-emu/) | Firmware emulation on QuantaVirt QEMU: UEFI Secure Boot policy twins (x86-64, AArch64), DXE driver protocol tracing, embedded-Linux device twins (x86-64, AArch64, MIPS); emulation kernels |
| [`qw-cli`](crates/qw-cli/) | `verify`, `inspect`, `keygen`, `scan` (incl. `image`, `binary`, `keystore`, `firmware`, `model`, `ai`, `jose`, `oidc`), `emulate`, `aibom`, `verify-model`, `posture`, `cbom` (export/import/merge/diff/validate/interfaces/profiles), `assurance`, `verify-evidence`, `verify-attestation`, `tpm-enroll`, `tpm-ca`, `hardware-assess`, `hardware-requirements`, `migration` (incl. `backfill`, `gate`) |
| [`qw-desktop`](crates/qw-desktop/) | Native (egui) offline desktop app — see [docs/desktop.md](docs/desktop.md) |

| Package | Purpose |
|---------|---------|
| [`dashboard/`](dashboard/) | React 19 + Vite + Tailwind monitoring UI |
| [`sdk/python/`](sdk/python/) | Python SDK with a `protect()` wrapper |
| [`sdk/typescript/`](sdk/typescript/) | Zero-dependency TypeScript SDK |

### Desktop app

A native, browser-free, offline-first build of the dashboard for air-gapped and
high-assurance use. Download the Windows MSI (or Inno `setup.exe`) from a
[release](https://github.com/dyber-pqc/QuantaWatch/releases), or build it:

```bash
cargo run -p qw-desktop -- ./data
```

Full guide, page tour, and the web↔desktop parity matrix:
**[docs/desktop.md](docs/desktop.md)**.

## Post-Quantum Cryptography

The post-quantum primitives are pure-Rust [RustCrypto](https://github.com/RustCrypto)
implementations (no C dependency for the PQC itself; the wider system does use
`ring` for classical TLS and bundled SQLite):

| Algorithm | Standard | Purpose |
|-----------|----------|---------|
| **ML-DSA-65** | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | Signatures (audit log, evidence, attestation) |
| **ML-KEM-768** | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | Key encapsulation (session keys) |
| **SHA3-256** | [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) | Hashing (audit chain, Merkle tree, digests) |

We publish QuantaWatch's own cryptographic inventory &mdash; generated by
QuantaWatch scanning itself &mdash; in [`docs/CRYPTOGRAPHY.md`](docs/CRYPTOGRAPHY.md)
and as a CycloneDX CBOM at [`docs/quantawatch.cbom.json`](docs/quantawatch.cbom.json).

## Verify it yourself

The verifiers don't trust the gateway &mdash; they recompute and check signatures.

```bash
# Audit chain: signatures + hash-chain + Merkle roots
cargo run -p qw-cli -- verify ./audit/audit.jsonl --public-key ./keys/gateway_public.key

# CBOM attestation: re-hash the CBOM and check the ML-DSA-65 quote; with the
# tpm2 provider, also the TPM 2.0 quote (AK, nonce, PCR digest, ECDSA signature)
# and that its AK matches the one named in the signed measurements. Pin the
# gateway's key (keys/gateway_public.key, or identity.fingerprint from
# GET /api/config) to prove which gateway signed it, not just that it's intact
cargo run -p qw-cli -- verify-attestation ./cbom.json --public-key ./keys/gateway_public.key

# TPM attestation key certification (tpm2 provider): check the TPM's EK
# certificate against vendor CAs, prove the AK is in that TPM, and keep the
# record; then require every CBOM quote to come from that AK
cargo run -p qw-cli -- tpm-enroll --gateway https://gateway:9091 --ek-roots ./tpm-vendor-cas/
cargo run -p qw-cli -- verify-attestation ./cbom.json --enrollment tpm-enrollment.json \
  --pcr-policy ./pcr-policy.json      # fail on PCR drift / unexpected boot state

# Nitro / SEV-SNP evidence in the CBOM is checked against the pinned AWS / AMD
# roots; for SEV-SNP pass the chip's VCEK if the CBOM doesn't carry it
cargo run -p qw-cli -- verify-attestation ./cbom.json --sev-vcek ./vcek.der

# CBOM diff in CI: exit 1 when a weak or quantum-vulnerable asset appears
cargo run -p qw-cli -- cbom diff base.cbom.json head.cbom.json --fail-on regression

# Signed evidence pack, pinned to the gateway's key (without --public-key or
# --fingerprint the verifier reports "integrity only")
cargo run -p qw-cli -- verify-evidence ./evidence.json --fingerprint <identity.fingerprint>

# Any file signed with ML-DSA-65 (e.g. a release SHA256SUMS)
cargo run -p qw-cli -- verify-file SHA256SUMS --signature SHA256SUMS.sig --public-key docs/release-signing-key.pub
```

Releases are reproducible and Sigstore-signed; when a release signing seed is
configured, they additionally carry QuantaWatch's own post-quantum ML-DSA-65
signature. See [`docs/RELEASES.md`](docs/RELEASES.md) to verify a release or
reproduce a build.

## Configuration

QuantaWatch is configured with a single YAML file passed as an argument
(`cargo run -p qw-gateway -- quantawatch.yaml`). Minimal example:

```yaml
gateway:
  listen: "0.0.0.0:9090"
  admin_listen: "0.0.0.0:9091"

providers:
  anthropic:
    upstream: "https://api.anthropic.com"
    protocol: anthropic
    api_key_env: ANTHROPIC_API_KEY

# Per-agent policy (default-deny).
policy:
  default: deny
agents:
  support-bot:
    description: "Customer support agent"
    allowed_models: ["claude-sonnet-*", "gpt-4o"]
    blocked_tools: ["code_execution", "file_delete"]

identity:
  key_dir: "./keys"        # 32-byte FIPS 204 seed persisted here (stable across restarts)

audit:
  path: "./audit"
  merkle_batch_size: 64

scanner:
  store_path: "./data"
  auto_scan_on_start: true
```

See [`quantawatch.yaml.example`](quantawatch.yaml.example) for the complete,
annotated reference (resilience, attestation, air-gapped mode, auth, SLOs,
alerts, integrations, cloud connectors).

## Deployment

```bash
# Docker
docker compose up -d

# Kubernetes (Helm)
helm install quantawatch ./deploy/helm/quantawatch \
  --set-string secretEnv.ANTHROPIC_API_KEY=$ANTHROPIC_API_KEY

# Terraform (wraps the Helm chart)
cd deploy/terraform && terraform init && terraform apply
```

The gateway persists its signing identity, store, and audit log to a volume.
The default embedded SQLite store is single-replica; for multiple replicas,
point every replica at a shared PostgreSQL / FortressQL store and share the
identity seed via `identity.seed_env` (a Kubernetes Secret / KMS value) so every
replica signs as the same gateway (see [Honest status](#honest-status)). Full
deployment guide: [`deploy/README.md`](deploy/README.md).

## Performance

The design keeps the request path cheap: audit signing is asynchronous
(non-blocking on the response), policy and monitor checks are in-memory, and the
PQC primitives are fast. We don't publish specific latency figures here because
they depend heavily on hardware, payload size, and configuration &mdash; measure
your own:

```bash
cargo bench -p qw-crypto      # ML-DSA / ML-KEM / SHA3 / Merkle microbenchmarks
```

By default the proxy **buffers** each upstream response, scans it, then forwards
— so it can block a bad response before any byte reaches the client. Set
`monitor.stream_responses: true` to instead stream chunks through with
incremental scanning and **cut the stream off** on detection (lower latency, at
the cost that already-forwarded bytes can't be recalled — detect-and-cutoff, not
pre-send block).

## Honest status

QuantaWatch is pre-1.0. In the interest of being auditable, here is what is
**not** yet what it will be:

- **Hardware roots of trust: TPM, AWS Nitro Enclaves, AMD SEV-SNP and Intel
  TDX have all run on real hardware.**
  - *TPM 2.0:* EK certification and credential activation cover the TCG
    low-range templates and the high-range RSA 2048/3072/4096, ECC
    P-256/P-384/P-521 and SM2 P-256 (H-5) templates. CI runs it end to end
    against swtpm, including the P-384 EK; RSA 4096 and H-5 are untested end
    to end because swtpm can't create them (H-5 is checked against the TCG
    spec values in unit tests). On real hardware, enrollment has run end to
    end on an STMicroelectronics ST33KTPM2X (firmware 9.258) under Windows
    TBS: its RSA 2048, ECC P-256 and ECC P-384 EK certificates verified to
    STMicro's roots (the ECC root is ECDSA P-521 / SHA-512), credential
    activation succeeded with each EK, and a PCR baseline was recorded from a
    fresh quote. Reading an Infineon SLB 9672's EK certificates is also
    verified. Other vendors' TPMs, Linux `/dev/tpmrm0` on real hardware and the
    high-range P-521, RSA 3072/4096 and SM2 EKs haven't run on a physical TPM.
    No TPM vendor CA bundle ships, but
    `qw tpm-ca import TrustedTpm.cab` builds one from Microsoft's published
    cabinet (check its Authenticode signature first); firmware TPMs often keep
    no EK certificate in NV (pass `--ek-cert`); on Windows the gateway must run
    elevated or as LocalSystem for activation. PCR values are compared against
    the enrollment baseline and an optional `--pcr-policy`.
  - *AWS Nitro, AMD SEV-SNP and Intel TDX:* collection and offline
    verification against the pinned AWS, AMD and Intel roots are tested with
    generated quotes and real Intel and AMD collateral. On real hardware,
    fresh evidence has been collected and verified in a production AWS Nitro
    Enclave (PCR0 matching the image's build measurement), a Google Cloud
    SEV-SNP guest (AMD Milan: VCEK fetched from AMD KDS, ASK checked against
    AMD's CRL) and a Google Cloud TDX guest (Intel PCS collateral fetched, TCB
    status UpToDate). SEV-SNP on Azure or on AWS (which uses a VLEK) hasn't
    run on real hardware yet
    ([docs/LIVE-TESTING.md](docs/LIVE-TESTING.md)). For TDX, Intel's TCB Info
    and QE Identity are signature-checked, the PCK chain is checked against
    Intel's CRLs, and the TCB level is evaluated (only UpToDate passes by
    default; Revoked never does) when collateral is supplied or fetched
    (`--fetch-tdx-collateral`); without it the verdict says
    `tcb_status: not_evaluated`. For SEV-SNP the VCEK can be fetched from AMD
    KDS (`--fetch-vcek`) and the ASK is checked against AMD's CRL; SEV-SNP TCB
    levels are shown but not judged, and no minimum Intel TCB evaluation data
    number is enforced. The AWS VLEK still needs its chain passed with
    `--sev-chain`. Every provider reports its actual type.
- **The bundled classifier adds coverage; it is not a large model.** A 9.6 MB
  model trained on seven permissively licensed datasets plus machine
  translations of them, it catches 92% of held-out attacks in English,
  German, French, Spanish, Italian, Portuguese, Romanian and Turkish, and
  78-82% of machine-translated attacks in Russian, Chinese, Arabic, Japanese
  and Hindi (Japanese, 0.777, and Russian, 0.798, are just under the 0.80
  release target). It flags 1.1% of ordinary prompts across 26 languages
  (1.6% for English). The five translated languages' numbers come from
  machine-translated test data, not native-written attacks, and the Japanese
  translation model is weak; it is weaker on the deepset test split (47%
  recall), flags 13-16% of attack-like but benign translated texts, and
  other languages are not covered. **On attacks people wrote natively it does
  much worse:** it flags 18% of Russian, 52% of Chinese and 37% of Japanese
  prompts typed by players of Lakera's Mosscap game (32% of the Latin-script
  ones under the same rule), and 4.3% (Russian), 7.4% (Arabic) and 10.9%
  (Hindi) of ordinary native-written prompts. A retrain on natively written
  training data was tried and rejected because it raised false positives. It
  is off until `monitor.ml.enabled`; see the
  [model card](models/prompt-injection/MODEL_CARD.md).
- **Storage tiers.** The single-node default is embedded SQLite (a
  `ReadWriteOnce` volume). For **horizontal scale-out**, point every replica at a
  shared PostgreSQL / FortressQL store and share the signing identity
  (`identity.seed_env`) — sessions, lockouts, and the audit chain are all
  replica-aware, and active/active has been verified with multiple replicas
  behind one store.
- **Cloud connectors run against real accounts, with small test estates.**
  Kubernetes runs against a real cluster (kind) on every push to `main`, and
  the Vault PKI connector was run against a real Vault. AWS, Azure and GCP
  run weekly against dedicated real accounts through the `Live integrations`
  workflow, with short-lived credentials where the cloud offers them (GitHub
  OIDC for AWS and GCP Workload Identity; an Azure service principal):
  AWS KMS keys and ACM certificates, Azure Key Vault keys (type, size, curve)
  and certificates, and GCP Cloud KMS keys are discovered and classified, and
  the check fails if a provider returns assets it can't classify. AWS
  Application Load Balancer listeners and CloudFront, an Azure Application
  Gateway (uploaded and Key Vault listener certificates, a backend trusted
  root) and GCP SSL policies with HTTPS and SSL proxies have also been run
  against real resources, with post-quantum and legacy TLS policies classified
  correctly. The ALB and the Application Gateway were deleted after that run,
  so the weekly run covers CloudFront and the GCP load-balancer policies but
  not those two. cert-manager and Redfish are still tested only against
  recorded API responses ([docs/LIVE-TESTING.md](docs/LIVE-TESTING.md)).
- **Discovery depth has edges.** The image and binary scanners read apk, dpkg
  and RPM databases (SQLite, Berkeley DB and NDB, without librpm) and
  `node_modules`, but not Yarn Plug'n'Play caches or an un-checkpointed rpm
  SQLite WAL, and end-of-life verdicts use upstream versions without modelling
  distribution backports. Code analysis follows constants across files through
  imports and includes (Python, JS/TS, Java, Go, C/C++, C#) within the scan's
  file budgets, but not into third-party packages, system headers, build-time
  defines, or Kotlin, Rust and Ruby sources; when candidates disagree it
  reports the value as unresolved rather than picking one. JKS / JCEKS key
  entries are decrypted only with a password you configure (the JKS fixtures
  are synthetic and haven't been checked against `keytool` output). Passive
  TLS can't see certificates in TLS 1.3 traffic (they're encrypted); Zeek's
  `ssl.log` gives the measured key-exchange group, while for Suricata it is
  inferred and labelled as such.
- **Firmware analysis inventories; it does not verify.** Signatures are
  parsed and attributed to their certificates but not cryptographically
  checked, and Secure Boot variables are recognised by their names in
  the NV store (lists without a name are reported as possibly default or
  revoked entries, not as trust anchors). The OpenSSL release line of EDK II
  builds is inferred from build markers and labelled as inferred. The
  Tiano / EFI decompressor matches the EDK II reference byte for byte on 121
  streams. Validated on a real ThinkPad BIOS capsule (34 MB; 26 compressed
  sections unpacked, 634 EFI images, 51 certificates), Windows' boot manager and Microsoft's Secure Boot
  update payloads. The agents' Secure Boot key export (it needs elevation) runs
  in CI on Windows Server and Ubuntu runners, where every PK / KEK / db / dbx
  variable parses (a Hyper-V RSA-4096 PK, RSA-2048 Microsoft 2011 and 2023
  CAs); those are virtual machines, and it hasn't run on a physical one yet.
- **Emulation runs the image on EDK II, not on the vendor's board.** A UEFI
  twin is QuantaVirt QEMU's (or a given) EDK II build with the image's keys
  enrolled and its drivers loaded. When the image carries its own security
  driver (SecurityStubDxe with the vendor's image verification library),
  the twin loads it and asks it about the same probes, so the report has
  the vendor verifier's verdicts beside EDK II's; a vendor verifier that
  needs services the twin lacks reports no verdict rather than a guess.
  Other drivers that expect the real chipset hang or reset the machine
  (each is reported as such). Linux twins boot the device's own init on
  QuantaWatch's kernel; daemons that need the vendor's hardware may not
  start, so a twin also reads each daemon's configuration (ports, TLS / SSH
  settings), lists configured services that did not listen, and reports
  weak configured algorithms either way. In CI, with Ubuntu's Microsoft-key variable store
  enrolled, the twin admitted Ubuntu's signed shim and rejected its GRUB,
  unsigned and untrusted images; EDK II admitted RSA-2048/3072/4096 probes
  and rejected ECDSA P-256/P-384 and ML-DSA-65 ones on x86-64 and AArch64.
  LMS and XMSS probes (the stateful hash-based signatures CNSA 2.0 requires
  for firmware signing) are signed by QuantaWatch's own RFC 8554 / RFC 8391
  signers, checked in CI against pyhsslms and the XMSS reference code.
  109 of OVMF's own DXE drivers ran (101 returned, 6 hung, 2 reset the
  machine); 30 of QuantaVirt QEMU's own AArch64 drivers ran under TCG. AArch64
  policy twins boot QuantaVirt QEMU's Secure Boot EDK II build (11.1.4-3 on);
  with an older QuantaVirt QEMU the twin says Secure Boot is inactive rather than
  judge the keys. Linux twins run x86-64, AArch64 and MIPS (32/64-bit, both
  byte orders) devices; PowerPC and RISC-V devices are reported as not
  runnable. Alpine-based test devices and OpenWrt's MIPS release images
  booted their own init and had their SSH and HTTPS services measured. The
  published vendor case study runs Lenovo's ThinkPad X1 Carbon 12th Gen
  firmware 1.51 from the LVFS: with Lenovo's own keys enrolled, Lenovo's
  own verifier admits RSA and rejects ML-DSA-65, LMS and XMSS, and all 420
  of its DXE drivers ran
  ([docs/case-studies](docs/case-studies/thinkpad-x1-carbon-12th-gen.md)).
  No vendor router or IoT image has been run yet.
- **The hardware engine says "unknown" rather than guess.** Rules only encode
  facts with a public source, so many devices (e.g. TPM 2.0 below library
  v1.85, BMC firmware) come back unknown until you add facts or overrides.
  The agents' hardware collection runs in CI under Windows PowerShell 5.1,
  PowerShell 7 and POSIX sh on Linux, Windows and macOS (Apple silicon and
  Intel) — GitHub-hosted virtual machines, not physical hardware.
- **CBOM profiles track a draft.** The PKI Consortium CBOM Profiles Working
  Group's rules are unreleased drafts (we follow `pkic/cbom@6938d23`); our
  profiles are implementations of those drafts, and our `pqc-migration`
  profile also accepts deployment-stage records. Each interface's
  implementing library is filled from evidence and labelled declared,
  measured or inferred; only declared and measured values count toward
  `implementationPurl`, there is no TLS stack fingerprinting (JA3S/JARM), and
  with no evidence the answer stays "unknown", so tenant CBOMs often won't
  conform yet. JWS/JWT discovery covers JWKS files, OIDC issuers and JWT
  library configuration.
- **Module assurance: curated matches plus the full public registers.** A
  curated library of 74 certificates across 31 module families gives
  version-matched, high-confidence answers. Behind it, an embedded index of
  every NIST CMVP certificate (active, historical and revoked), the CMVP
  Modules In Process and Implementation Under Test lists, and every Common
  Criteria and EUCC certificate (12,904 entries, retrieved 2026-12-07) answers
  "listed", "in process" or "not listed as of 2026-12-07". The registers carry
  no module versions, so a register listing is reported as a candidate, never
  as a validation of the version you run. A validation is claimed only with an
  exact version match and a measured FIPS-build signal from the module itself
  (provider binary, active provider, FIPS build markers); an OS FIPS switch is
  context, never proof. BoringCrypto, wolfSSL and NSS FIPS builds carry no
  version, so they stay candidates. The ServiceNow connector is tested
  against a mock instance, not a live one.
- **FPGAs and custom silicon are mostly declared, not measured.** Discovery
  proves an FPGA is present (and Redfish reports its firmware), but bitstream
  authentication, bitstream encryption and the crypto inside a loaded design
  can't be read from the host, nor can a SoC's boot-ROM algorithms; they come
  from operator-declared facts, and the engine says "unknown" until they're
  entered. The agents' FPGA and RISC-V paths haven't run on real FPGA or
  RISC-V hardware yet.
- **AI inventory reads metadata; model signatures are verified.** Sigstore
  keyless, key- and certificate-based model-signing bundles are verified end
  to end: the DSSE signature, the Fulcio chain at a verified signing time
  (RFC 3161 timestamp or Rekor SET), the certificate's CT SCT, Rekor v1 and v2
  inclusion proofs and checkpoints, identity and issuer policy, and every
  file's digest, tested against the sigstore-conformance suite, the OpenSSF
  `model_signing` tool and a real Sigstore keyless signature. Certificate-
  signed models can be checked against your CA's CRLs; Fulcio certificates
  have no CRL. A key- or certificate-signed model is reported as unverifiable
  until you supply its public key or CA root (`--model-key`, `--model-ca`,
  `ai_model.verify`). OCSP, delta CRLs and checkpoint witness cosignatures
  aren't checked. Pickle scanning is static and allowlist-based, so an
  unusual but benign global is reported as unknown. Endpoint identification
  covers the services listed above; other AI servers are only found if they
  expose an OpenAI-compatible `/v1/models` or MCP endpoint.
- **Migration program.** Burn-down points rebuilt from scans taken before
  snapshots began are marked derived and written only for dates the stored
  data reproduces exactly; on most installs rescans overwrite history, so
  little can be recovered. The interop canary can be made a hard gate on a
  wave's entry (`entry.require_canary`), with audited, time-limited admin
  overrides; it stays advisory by default, and only the gateway's canary (not
  `qw migration canary`) satisfies the gate.
- **Host-agent coverage varies by platform.** The Windows agent is the most
  complete and is exercised in CI on Windows Server 2022 and 2025 Datacenter
  runners (IIS, AD CS, DNSSEC, and SQL Server 2022 / 2025 Express with Force
  Encryption); the POSIX agent runs in CI on Ubuntu and macOS. Some facts are
  inferred rather than measured and are labelled as such in the report:
  SChannel protocol defaults by OS build, TPM algorithm lists, and macOS PQC
  support by OS version. SQL Server TLS is fingerprinted on Windows and Linux;
  on POSIX hosts it needs `perl`.
- **Windows artifacts are not yet code-signed.** Authenticode signing through
  SSL.com eSigner is wired into the release workflow (desktop exe, MSI,
  `setup.exe` and the PowerShell agent scripts), but eSigner cloud signing is
  not yet enrolled on our EV certificate (pending with SSL.com), so releases
  ship unsigned and SmartScreen shows an "unknown publisher" warning. Each
  release run reports the real signature state of every Windows artifact. The
  integrity of every artifact is still covered by the ML-DSA-65 and
  Sigstore-signed `SHA256SUMS`.
- **Packages.** Every release publishes the Python SDK to PyPI, the
  TypeScript SDK to npm (`@dyber/quantawatch-sdk`) and GitHub Packages, the
  library crates and the `qw` verifier to crates.io (`cargo install qw-cli`),
  and public gateway and dashboard images to GHCR. The prompt-injection
  classifier is on the Hugging Face Hub.

## Development

```bash
cargo test --workspace                       # full test suite
cargo fmt --check && cargo clippy --workspace -- -D warnings
cd dashboard && npm run build                # dashboard
cd sdk/python && pip install -e ".[dev]" && pytest
cd sdk/typescript && npm ci && npm test
```

## License

Licensed under the [Apache License 2.0](LICENSE).

## Contributing & Security

Contributions welcome &mdash; see [CONTRIBUTING.md](CONTRIBUTING.md). For
vulnerability reports see [SECURITY.md](SECURITY.md); please do **not** open
public issues for security vulnerabilities.

---

<p align="center">
  Built by <a href="https://dyber.org">Dyber, Inc.</a>
</p>
