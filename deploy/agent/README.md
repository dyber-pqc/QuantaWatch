# QuantaWatch host agent

A read-only collector that reports the cryptography you can only see from
**inside** a host: the firmware and boot chain, the OS crypto provider and TLS
stack, crypto-bearing services, what every listening port actually negotiates,
container engines and images, and language runtimes. It POSTs one JSON report to
the gateway, which classifies its post-quantum posture.

| Platform | Script | Notes |
|---|---|---|
| Windows 10 / 11 | `qw-agent.ps1` | Windows PowerShell 5.1 or PowerShell 7+ |
| Windows Server 2016 / 2019 / 2022 / 2025 | `qw-agent.ps1` | Standard, Datacenter, Azure Edition, **Server Core**, domain controllers |
| Windows Server 2012 R2 | `qw-agent.ps1` | best effort, needs WMF 5.1 |
| Linux | `qw-agent.sh` | POSIX sh + curl; uses openssl, ss, docker / podman / crictl when present |
| macOS 12+ | `qw-agent.sh` | Apple silicon and Intel (T2) |

## Passive vs active

| | **passive** (default) | **active** (`QW_MODE=active`) |
|---|---|---|
| Network traffic | none, apart from the report | loopback handshakes to **this host's own** listeners |
| Firmware / boot chain | TPM / Secure Enclave, Secure Boot (+ Windows UEFI CA 2023), PCR banks, BitLocker / LUKS / FileVault | same |
| OS crypto | CNG / OpenSSL / CryptoKit ML-KEM & ML-DSA availability | same |
| TLS stack | SChannel protocols, cipher suites, curves · OpenSSL groups | same |
| Services | RDP, WinRM, SMB, Kerberos, NTLM, LDAP, AD CS, DNSSEC, Hyper-V, sshd | same |
| Listeners | every listening TCP port, its process, loopback vs exposed | **+ TLS / RDP / STARTTLS / SQL Server (TDS) / SSH fingerprint**, including whether `X25519MLKEM768` is negotiated |
| Peers | established connections to TLS / SSH ports | same |
| Containers | engines, running containers, runtime versions from image `ENV` | **+ read-only version probe inside running containers** (`QW_CONTAINER_EXEC=0` to skip) |
| Runtimes | OpenSSL (incl. copies bundled in apps), .NET, Java, Node.js, Python, Go | same |
| FIPS | OS FIPS policy (`/proc/sys/crypto/fips_enabled`, RHEL `crypto-policies`, Windows `FipsAlgorithmPolicy`), `openssl list -providers`, the FIPS lines of `openssl.cnf` / `fipsmodule.cnf`, the FIPS provider file | same |

Active mode never touches another host. Remote targets are scanned by the
gateway's own network / TLS / SSH scanners, scoped to authorized targets.

### SQL Server

Port 1433, any port a `sqlservr` process listens on, and any silent non-TLS
port that answers a TDS PRELOGIN (SQL Server behind `docker-proxy` /
`wslrelay`, the DAC port) are probed as SQL Server. The agent never logs in.

- **TDS 7.x**: a PRELOGIN that does not ask for encryption, so the reply is
  the server's own setting: `off` (supported but not forced: clients that
  don't ask get only the login encrypted), `required` (Force Encryption) or
  `not_supported`. The TLS handshake then runs *inside* PRELOGIN packets: a
  small C# stream wrapper (`Add-Type`) on Windows, a Perl relay in front of
  `openssl s_client` on Linux / macOS.
- **TDS 8.0 strict** (TLS first, ALPN `tds/8.0`): `tdsStrict: true`; a
  Force Strict Encryption server reports `tdsEncryption: "strict"`.

Recorded: TLS version, cipher, key-exchange group, certificate key /
signature / expiry, `tdsEncryption`, `tdsStrict` and the PRELOGIN server
version. Without `perl`, `qw-agent.sh` fingerprints strict-mode servers only
and records other SQL Server listeners as not fingerprinted.
`test/probe-listener.ps1` runs the PowerShell probe against one port. CI
checks it against SQL Server 2022 and 2025 Linux containers, and against SQL
Server 2022 Express on Windows Server 2022 and 2025 Express on Windows Server
2025 (`test/setup-sqlserver-windows.ps1`): TCP on a fixed port, Force
Encryption with a self-signed RSA 2048 certificate from the machine store,
whose private key the SQL Server service account can read. There the probe
must report `required`, TLS 1.2 or 1.3, an AEAD cipher suite and exactly that
certificate, under Windows PowerShell 5.1 and PowerShell 7.

## Hardware facts

The `hardware` section (CPU vendor / model / crypto extensions, memory,
system and firmware) and the `tpm` and `osCrypto` sections feed the upgrade
engine. Where they come from:

| | Source |
|---|---|
| Windows (5.1 and 7) | CIM (`Win32_Processor`, `Win32_ComputerSystem`, `Win32_BIOS`), `IsProcessorFeaturePresent`; under PowerShell 7 also the .NET hardware intrinsics (AES-NI, PCLMULQDQ, SHA, VAES, AVX2, Arm AES / SHA) |
| Linux (`qw-agent.sh`, or the PowerShell functions under `pwsh`) | `/proc/cpuinfo` flags (`lscpu` fallback), `/proc/meminfo`, DMI in `/sys/class/dmi/id`, `/sys/class/tpm` |
| macOS | `sysctl` (`machdep.cpu.*`, `hw.optional.arm.FEAT_*`, `hw.memsize`, `hw.model`), `system_profiler`; Secure Enclave from the `AppleSEPManager` IOKit service |

A Mac reports a Secure Enclave only if `AppleSEPManager` is present (Apple
silicon, or an Intel Mac with a T2 chip). Virtual Macs, including CI runners,
have none and report `"present": false, "kind": "secure-enclave"`.

CI runs the collection on GitHub-hosted **CI virtual machines, not physical
hardware**: Linux x86-64, Windows Server x86-64 (Windows PowerShell 5.1 and
PowerShell 7), macOS on Apple silicon (`macos-latest`) and macOS on Intel
(`macos-15-intel`). The POSIX agent, the PowerShell agent and the PowerShell
hardware functions on their own under `pwsh` (`test/hardware-facts.ps1`) must
agree with what the runner itself reports (architecture, TPM / Secure Enclave
presence, macOS version) and carry the must-have fields
(`test/validate-hardware.ps1`). Physical-machine quirks (real TPMs, T2 Macs,
Arm servers) are not covered by CI.

## Enroll

In the dashboard: **Endpoints → Enroll an agent** shows ready-to-copy commands
with your enrollment token, or:

    curl -H "Authorization: Bearer <admin-token>" https://<gateway>:9091/api/endpoints/enroll

The token only allows submitting reports. It can't read or change anything else.

## Run once

Windows / Windows Server (elevated PowerShell):

    $env:QW_URL='https://<gateway>:9091'; $env:QW_TOKEN='<token>'; $env:QW_MODE='active'; .\qw-agent.ps1

Linux / macOS (root recommended):

    QW_URL=https://<gateway>:9091 QW_TOKEN=<token> QW_MODE=active sh qw-agent.sh

To inspect the report without sending it, set `QW_DRYRUN=1` (and `QW_OUT=report.json`
to save it).

| Variable | Default | Meaning |
|---|---|---|
| `QW_URL`, `QW_TOKEN` | — | gateway admin URL and enrollment token |
| `QW_MODE` | `passive` | `passive` or `active` |
| `QW_DRYRUN` | `0` | `1` = print the report, don't POST |
| `QW_OUT` | — | also write the report JSON to this file |
| `QW_MAX_PROBES` | `64` | cap on listeners probed in active mode |
| `QW_CONTAINER_EXEC` | `1` | `0` = never exec inside containers |
| `QW_SKIP_BUNDLED` | `0` | `1` = skip the scan for app-bundled OpenSSL (faster) |
| `QW_INSECURE` | `0` | `1` = accept an untrusted gateway certificate (labs only) |

On Windows the same keys can live in `%ProgramData%\QuantaWatch\agent.json`
(`url`, `token`, `mode`, `insecure`, ...).

## Schedule it

**Windows / Windows Server** registers a SYSTEM scheduled task. The token goes
into `agent.json` with an ACL that allows only SYSTEM and Administrators, never
onto the task's command line:

    .\install-agent-task.ps1 -Url https://<gateway>:9091 -Token <token> -Mode active -Every Daily -At 03:00 -RunNow
    .\install-agent-task.ps1 -Uninstall

A SYSTEM task sees machine-wide engines (Docker Engine / containerd on Windows
Server, Hyper-V) but not per-user ones (Docker Desktop, WSL distros). To cover
those, run the agent interactively or as that user.

**Linux** (cron, as root):

    0 3 * * * QW_URL=https://<gateway>:9091 QW_TOKEN=<token> QW_MODE=active sh /opt/quantawatch/qw-agent.sh >/dev/null 2>&1

**macOS**: run the same command from a `launchd` daemon (`/Library/LaunchDaemons`)
with `StartCalendarInterval`.

## Privileges

Everything is read-only. Without elevation the agent still runs, but it skips
what the OS reserves for administrators (TPM, BitLocker, Secure Boot variables,
the measured-boot log, `sshd -T`, other users' process names) and says so in
the report's `warnings`. PowerShell **Constrained Language Mode** (AppLocker /
WDAC) blocks the .NET calls behind the CNG PQC check and active handshakes.
Those are reported as unavailable, and the rest of the inventory still works.

## What is inferred rather than measured

- **SChannel protocol state** when the registry has no explicit setting comes
  from the OS build defaults (TLS 1.0/1.1 off from 24H2 / Server 2025; TLS 1.3
  on from Server 2022 / Windows 11). Such rows are marked `"source": "default"`.
- **TPM algorithm lists** are the TPM 2.0 / 1.2 baseline; the PCR banks are
  read from the TCG boot log.
- **macOS PQC support** (CryptoKit ML-KEM / ML-DSA, hybrid TLS in
  Network.framework) is inferred from the macOS version (26+).
- **Bundled OpenSSL 3.x** found only by file name (no version resource) is
  reported without a version rather than guessed.
- **FIPS**: the OS policy flag is read, but it only says the OS asks for FIPS
  mode; it does not show which module (or version) a process uses, so it never
  upgrades a module's assurance on its own. The OpenSSL FIPS provider counts as
  measured when `openssl list -providers` reports it active; a `fips.so` /
  `fips.dll` file alone is inferred. macOS has no FIPS mode switch, and the
  report says so instead of guessing.

## Which library implements an interface

The gateway uses the report to fill each interface's implementing library
(`docs/CBOM-PROFILES.md`, "declared, measured or inferred"):

- **measured**: the `sshd` version (`serviceConfig.sshd.version`) and an SSH
  probe's banner name the SSH server; a listener's optional
  `tlsLibrary` field (the TLS library the listening process has loaded, e.g.
  `"OpenSSL 3.0.13 30 Jan 2024"`) names the TLS implementation of
  `<hostname>:<port>`. The current scripts do not fill `tlsLibrary` yet; a
  collector that reads the process's loaded modules can.
- **inferred**: the TLS libraries of the container that publishes a port
  (`containers.items[].runtimes[]`), of the runtime the listening process is
  (`listeners[].process` = `runtimes[].name`, e.g. `node` and its bundled
  OpenSSL), and the host's OpenSSL / LibreSSL / BoringSSL runtimes. These
  are reported as inferred and never stated as the CBOM's
  `implementationPurl`.

Evidence is keyed by the hostname in the report, so it meets an interface the
gateway scanned only when the scan used the same name.
