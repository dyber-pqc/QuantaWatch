# Changelog

All notable changes to QuantaWatch will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

QuantaWatch is pre-1.0 and has not yet cut a tagged release. This section
describes the current state of `main`.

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

- **Attestation** — pluggable provider: `software` (self-signed) and
  `synthetic-tpm` (demonstrates a hardware-style AK → platform-CA certificate
  chain). No real hardware root of trust yet.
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

- Rust workspace (10 crates), React 19 dashboard, Python and TypeScript SDKs.
- SQLite persistence (tenant-scoped); currently single-replica.
- Docker, Helm chart, and Terraform deployment artifacts.
- CLI: `verify`, `inspect`, `keygen`, `scan`, `posture`, `cbom`,
  `verify-evidence`, `verify-attestation`, `version`.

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
