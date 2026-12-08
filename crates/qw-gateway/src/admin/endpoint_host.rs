//! Host-agent report v2: the OS, service, listener, container and runtime crypto
//! an agent collects *inside* a host, and how each piece is classified.
//!
//! v1 agents reported only the firmware / boot chain (TPM, Secure Boot, measured
//! boot, disk encryption, SSH host keys). v2 agents (qw-agent/2.x) add:
//!
//! - `platform`     — OS family/edition (Windows Server Datacenter, macOS, ...),
//!   server roles, Server Core, privilege and the scan mode used.
//! - `osCrypto`     — whether the OS crypto provider (Windows CNG, OpenSSL,
//!   Apple CoreCrypto) exposes ML-KEM / ML-DSA.
//! - `tlsConfig`    — the system TLS stack's enabled protocols, cipher suites
//!   and key-exchange groups (SChannel on Windows, OpenSSL policy on Unix).
//! - `serviceConfig`— crypto-bearing OS services: RDP, WinRM, SMB, Kerberos,
//!   NTLM, LDAP, AD CS, DNSSEC, Hyper-V, sshd.
//! - `listeners`    — every listening TCP socket; in *active* mode each one is
//!   handshake-probed (TLS / RDP / SSH) over loopback.
//! - `containers`   — container engines (Docker, containerd, Podman, WSL) and
//!   the containers they run, with the crypto runtimes found inside.
//! - `runtimes`     — language runtimes and crypto libraries on the host
//!   (OpenSSL, .NET, Java, Node, Python, Go, ...).
//!
//! Every field is optional, so a v1 report still deserializes unchanged and a
//! v2 agent can omit anything it could not read (no privilege, constrained
//! language mode, feature not installed).

use serde::Deserialize;

use qw_store::EndpointComponent;

pub(crate) fn comp(
    category: &str,
    name: &str,
    detail: String,
    algorithm: Option<String>,
    pqc: &str,
    sev: &str,
) -> EndpointComponent {
    EndpointComponent {
        category: category.to_string(),
        name: name.to_string(),
        detail,
        algorithm,
        pqc_status: pqc.to_string(),
        severity: sev.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------

/// The v2 sections of an endpoint report (flattened into `EndpointReport`).
#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct HostSections {
    #[serde(default)]
    pub scan_mode: Option<String>,
    #[serde(default)]
    pub platform: Option<Platform>,
    #[serde(default)]
    pub os_crypto: Option<OsCrypto>,
    #[serde(default)]
    pub tls_config: Option<TlsConfig>,
    #[serde(default)]
    pub service_config: Option<ServiceConfig>,
    #[serde(default)]
    pub listeners: Vec<Listener>,
    #[serde(default)]
    pub connections: Vec<Connection>,
    #[serde(default)]
    pub containers: Option<Containers>,
    #[serde(default)]
    pub runtimes: Vec<Runtime>,
    /// FIPS facts only the host can read (absent from older agents): the OS FIPS policy and
    /// the OpenSSL FIPS provider as the host's `openssl` reports it.
    #[serde(default)]
    pub fips: Option<FipsSection>,
    /// Non-fatal collection problems the agent wants surfaced (e.g. "not
    /// elevated: BitLocker/TPM skipped").
    #[serde(default)]
    pub warnings: Vec<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Platform {
    #[serde(default)]
    pub family: Option<String>,
    #[serde(default)]
    pub edition: Option<String>,
    #[serde(default)]
    pub build: Option<String>,
    /// workstation | server | domain_controller
    #[serde(default)]
    pub product_type: Option<String>,
    #[serde(default)]
    pub server_core: Option<bool>,
    #[serde(default)]
    pub virtual_machine: Option<bool>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub elevated: Option<bool>,
    #[serde(default)]
    pub language_mode: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct OsCrypto {
    /// CNG | OpenSSL | CoreCrypto | ...
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub ml_kem: Option<bool>,
    #[serde(default)]
    pub ml_dsa: Option<bool>,
    #[serde(default)]
    pub slh_dsa: Option<bool>,
    #[serde(default)]
    pub detail: Option<String>,
}

/// `fips`: what the agent read about FIPS on the host. The agent sends raw
/// facts (registry value, `fips_enabled`, `openssl list -providers` output,
/// the FIPS-relevant lines of `openssl.cnf`); the gateway parses them with the
/// scanners' parsers (`qw_scanner::scanners::fips`).
#[derive(Deserialize, Default, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct FipsSection {
    #[serde(default)]
    pub os_policy: Option<OsFipsPolicy>,
    /// Raw `openssl list -providers` output.
    #[serde(default)]
    pub openssl_providers: Option<String>,
    /// FIPS-relevant lines of `openssl.cnf` / `fipsmodule.cnf`.
    #[serde(default)]
    pub openssl_config: Vec<ConfigText>,
    /// FIPS provider module files present (`fips.so` / `fips.dll` /
    /// `fips.dylib` in the OpenSSL modules directory).
    #[serde(default)]
    pub provider_files: Vec<String>,
}

#[derive(Deserialize, Default, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct OsFipsPolicy {
    /// linux | windows | macos
    #[serde(default)]
    pub platform: Option<String>,
    /// `None`: not readable, or the OS has no such switch.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Where it was read (`/proc/sys/crypto/fips_enabled`,
    /// `HKLM\...\FipsAlgorithmPolicy\Enabled`).
    #[serde(default)]
    pub source: Option<String>,
    /// The raw value read.
    #[serde(default)]
    pub value: Option<String>,
    /// RHEL-family system-wide crypto policy (`FIPS`, `DEFAULT`, ...).
    #[serde(default)]
    pub crypto_policy: Option<String>,
    /// `false`: the OS has no FIPS mode switch (macOS).
    #[serde(default)]
    pub configurable: Option<bool>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, Default, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ConfigText {
    pub path: String,
    #[serde(default)]
    pub text: String,
}

/// The FIPS signals an agent's `fips` section carries.
pub(crate) fn fips_signals(f: &FipsSection) -> Vec<qw_scanner::scanners::fips::FipsSignal> {
    use qw_scanner::scanners::fips::{self, FipsSignal};
    let mut out: Vec<FipsSignal> = Vec::new();
    if let Some(p) = &f.os_policy {
        let source = p.source.clone().unwrap_or_else(|| "os".into());
        if p.configurable == Some(false) {
            out.push(FipsSignal::os_policy(
                None,
                &source,
                p.note
                    .clone()
                    .unwrap_or_else(|| "the OS has no FIPS mode switch to read".into()),
            ));
        } else if p.enabled.is_some() {
            out.push(FipsSignal::os_policy(
                p.enabled,
                &source,
                format!(
                    "OS FIPS policy {}{}",
                    if p.enabled == Some(true) {
                        "enabled"
                    } else {
                        "disabled"
                    },
                    p.value
                        .as_deref()
                        .map(|v| format!(" ({source} = {v})"))
                        .unwrap_or_default()
                ),
            ));
        }
        if let Some(cp) = p.crypto_policy.as_deref().filter(|c| !c.trim().is_empty()) {
            out.extend(fips::crypto_policies("/etc/crypto-policies/config", cp));
        }
    }
    if let Some(t) = &f.openssl_providers {
        out.extend(fips::openssl_list_providers(t));
    }
    for c in &f.openssl_config {
        // `OPENSSL_CONF` may name the file anything; read it as openssl.cnf.
        if fips::is_config_path(&c.path) {
            out.extend(fips::config_signals(&c.path, &c.text));
        } else {
            out.extend(fips::openssl_cnf(&c.path, &c.text));
        }
    }
    let has_provider = out
        .iter()
        .any(|s| s.kind == fips::kind::OPENSSL_PROVIDER && s.is_measured());
    if !has_provider {
        for p in &f.provider_files {
            let base = p.rsplit(['/', '\\']).next().unwrap_or(p);
            if fips::is_openssl_provider_name(base) {
                let mut s = fips::openssl_provider(p, b"");
                s.evidence = format!("FIPS provider module file present at {p} (not loaded by `openssl list -providers`)");
                out.push(s);
            }
        }
    }
    out
}

fn classify_fips(h: &HostSections, out: &mut Vec<EndpointComponent>) {
    use qw_scanner::scanners::fips::{Basis, Scope};
    let Some(f) = &h.fips else { return };
    let signals = fips_signals(f);
    let basis = |b: Basis| match b {
        Basis::Measured => "measured",
        Basis::Inferred => "inferred",
    };
    for s in &signals {
        if s.scope == Scope::OsPolicy {
            let state = match s.enabled {
                Some(true) => "enabled",
                Some(false) => "disabled",
                None => "not configurable",
            };
            out.push(comp(
                "fips_policy",
                &format!("OS FIPS mode: {state}"),
                format!(
                    "{} ({}). An OS policy flag alone does not show that a validated module is in use: module assurance needs a measured signal from the module itself.",
                    s.evidence,
                    basis(s.basis)
                ),
                None,
                "unknown",
                "info",
            ));
        } else {
            let name = s.name.clone().unwrap_or_else(|| s.kind.clone());
            out.push(comp(
                "fips_module",
                &match &s.version {
                    Some(v) => format!("{name} {v}"),
                    None => name,
                },
                format!("{} ({}).", s.evidence, basis(s.basis)),
                None,
                "unknown",
                "info",
            ));
        }
    }
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TlsConfig {
    /// SChannel | OpenSSL | SecureTransport
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(default)]
    pub protocols: Vec<TlsProtocol>,
    #[serde(default)]
    pub cipher_suites: Vec<String>,
    /// Key-exchange groups / curves offered (X25519, NistP256, X25519MLKEM768 ...).
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TlsProtocol {
    pub name: String,
    pub enabled: bool,
    /// "registry" (explicitly configured) | "default" (OS default for the build)
    #[serde(default)]
    pub source: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ServiceConfig {
    #[serde(default)]
    pub rdp: Option<Rdp>,
    #[serde(default)]
    pub winrm: Option<WinRm>,
    #[serde(default)]
    pub smb: Option<Smb>,
    #[serde(default)]
    pub kerberos: Option<Kerberos>,
    #[serde(default)]
    pub ntlm: Option<Ntlm>,
    #[serde(default)]
    pub ldap: Option<Ldap>,
    #[serde(default)]
    pub adcs: Vec<CertAuthority>,
    #[serde(default)]
    pub dnssec: Vec<DnssecKey>,
    #[serde(default)]
    pub hyperv: Option<HyperV>,
    #[serde(default)]
    pub sshd: Option<Sshd>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Rdp {
    pub enabled: bool,
    /// rdp | negotiate | tls
    #[serde(default)]
    pub security_layer: Option<String>,
    #[serde(default)]
    pub nla: Option<bool>,
    #[serde(default)]
    pub min_encryption_level: Option<u32>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct WinRm {
    #[serde(default)]
    pub listeners: Vec<WinRmListener>,
    #[serde(default)]
    pub allow_unencrypted: Option<bool>,
    #[serde(default)]
    pub basic_auth: Option<bool>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct WinRmListener {
    /// HTTP | HTTPS
    pub transport: String,
    #[serde(default)]
    pub port: Option<u16>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Smb {
    #[serde(default)]
    pub smb1: Option<bool>,
    #[serde(default)]
    pub encrypt_data: Option<bool>,
    #[serde(default)]
    pub require_signing: Option<bool>,
    #[serde(default)]
    pub ciphers: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Kerberos {
    /// The msDS-SupportedEncryptionTypes-style bitmask from policy, if set.
    #[serde(default)]
    pub supported_encryption_types: Option<u32>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Ntlm {
    #[serde(default)]
    pub lm_compatibility_level: Option<u32>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Ldap {
    /// 0/1 = signing not required, 2 = required.
    #[serde(default)]
    pub server_integrity: Option<u32>,
    /// 0 = never, 1 = when supported, 2 = always.
    #[serde(default)]
    pub channel_binding: Option<u32>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CertAuthority {
    pub name: String,
    #[serde(default)]
    pub hash_algorithm: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub key_algorithm: Option<String>,
    #[serde(default)]
    pub key_bits: Option<u32>,
    #[serde(default)]
    pub not_after: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DnssecKey {
    pub zone: String,
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub key_type: Option<String>,
    #[serde(default)]
    pub key_length: Option<u32>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct HyperV {
    #[serde(default)]
    pub vms: Vec<HyperVVm>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct HyperVVm {
    pub name: String,
    #[serde(default)]
    pub vtpm: Option<bool>,
    #[serde(default)]
    pub shielded: Option<bool>,
    #[serde(default)]
    pub encrypt_state: Option<bool>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Sshd {
    #[serde(default)]
    pub kex_algorithms: Vec<String>,
    #[serde(default)]
    pub version: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Listener {
    pub port: u16,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub process: Option<String>,
    /// Bound to a wildcard / non-loopback address.
    #[serde(default)]
    pub exposed: Option<bool>,
    /// Container that publishes this port, if any.
    #[serde(default)]
    pub container: Option<String>,
    /// TLS library the listening process has loaded ("OpenSSL 3.0.13"),
    /// when the agent can read the process's modules. Optional: it makes
    /// the interface's implementing library a measured fact.
    #[serde(default)]
    pub tls_library: Option<String>,
    #[serde(default)]
    pub probe: Option<Probe>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Probe {
    /// tls | rdp | ssh | none
    pub kind: String,
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub tls_version: Option<String>,
    #[serde(default)]
    pub cipher: Option<String>,
    #[serde(default)]
    pub key_exchange: Option<String>,
    #[serde(default)]
    pub cert_subject: Option<String>,
    #[serde(default)]
    pub cert_signature_algorithm: Option<String>,
    #[serde(default)]
    pub cert_key_algorithm: Option<String>,
    #[serde(default)]
    pub cert_key_bits: Option<u32>,
    #[serde(default)]
    pub cert_not_after: Option<String>,
    /// RDP: standard | tls | credssp
    #[serde(default)]
    pub rdp_security: Option<String>,
    /// SSH identification string.
    #[serde(default)]
    pub banner: Option<String>,
    /// In-band upgrade the probe ran first: smtp | imap | ... | postgres |
    /// tds (SQL Server: TLS inside TDS PRELOGIN packets, or TDS 8.0 strict).
    #[serde(default)]
    pub start_tls: Option<String>,
    /// SQL Server's PRELOGIN ENCRYPTION answer to a client that does not ask
    /// for encryption: off | on | required | not_supported | strict.
    #[serde(default)]
    pub tds_encryption: Option<String>,
    /// SQL Server accepted a TDS 8.0 (strict, TLS-first) connection.
    #[serde(default)]
    pub tds_strict: Option<bool>,
    /// SQL Server version from the PRELOGIN response.
    #[serde(default)]
    pub server_version: Option<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub remote: String,
    #[serde(default)]
    pub process: Option<String>,
    #[serde(default)]
    pub count: Option<u32>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Containers {
    #[serde(default)]
    pub engines: Vec<ContainerEngine>,
    #[serde(default)]
    pub items: Vec<Container>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ContainerEngine {
    /// docker | containerd | podman | wsl | hyperv
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    /// linux | windows
    #[serde(default)]
    pub os_type: Option<String>,
    /// process | hyperv
    #[serde(default)]
    pub isolation: Option<String>,
    /// Remote API endpoint the engine listens on (tcp://0.0.0.0:2375).
    #[serde(default)]
    pub remote_api: Option<String>,
    #[serde(default)]
    pub remote_api_tls: Option<bool>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Container {
    pub name: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub runtimes: Vec<Runtime>,
}

#[derive(Deserialize, Default, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Runtime {
    /// openssl | libressl | boringssl | dotnet | dotnet-framework | java | node
    /// | python | go | ...
    pub name: String,
    #[serde(default)]
    pub version: Option<String>,
    /// The TLS library the runtime links (e.g. "OpenSSL 3.0.13 30 Jan 2024").
    #[serde(default)]
    pub tls_library: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    /// path | bundled | image-env | exec | registry
    #[serde(default)]
    pub source: Option<String>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Parse the first dotted version number out of a string ("OpenSSL 3.0.13 30
/// Jan 2024" -> (3,0,13); "go1.24.1" -> (1,24,1); "21.0.2+13" -> (21,0,2)).
pub(crate) fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let rest = &s[i..];
            let token: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            let mut it = token.split('.').filter(|p| !p.is_empty());
            let a = it.next()?.parse().ok()?;
            let b = it.next().and_then(|p| p.parse().ok()).unwrap_or(0);
            let c = it.next().and_then(|p| p.parse().ok()).unwrap_or(0);
            return Some((a, b, c));
        }
        i += 1;
    }
    None
}

fn lc(s: &str) -> String {
    s.to_ascii_lowercase()
}

fn has_pqc_group(s: &str) -> bool {
    let l = lc(s);
    l.contains("mlkem") || l.contains("ml-kem") || l.contains("kyber") || l.contains("sntrup")
}

fn is_weak_hash(s: &str) -> bool {
    let l = lc(s);
    l.contains("md5") || l.contains("md2") || l.contains("sha1") || l.contains("sha-1")
}

/// Verdict for one runtime / crypto library: (pqc_status, severity, explanation).
pub(crate) fn runtime_verdict(r: &Runtime) -> (&'static str, &'static str, String) {
    let name = lc(&r.name);
    let ver = r.version.as_deref().unwrap_or("");
    let v = parse_version(ver);

    // Language runtimes whose TLS comes from a linked OpenSSL: judge the library.
    if matches!(name.as_str(), "node" | "python" | "ruby" | "php") {
        if let Some(lib) = &r.tls_library {
            let lib_rt = Runtime {
                name: if lc(lib).contains("libressl") {
                    "libressl".into()
                } else {
                    "openssl".into()
                },
                version: Some(lib.clone()),
                ..Default::default()
            };
            let (p, s, why) = runtime_verdict(&lib_rt);
            return (p, s, format!("TLS via {lib}: {why}"));
        }
        return (
            "unknown",
            "low",
            "TLS library version not reported — PQC capability depends on the OpenSSL it links (3.5+ ships ML-KEM).".into(),
        );
    }

    match name.as_str() {
        "openssl" => match v {
            Some((maj, min, _)) if maj > 3 || (maj == 3 && min >= 5) => (
                "pqc_ready",
                "info",
                "OpenSSL 3.5+ ships ML-KEM, ML-DSA and SLH-DSA natively and offers X25519MLKEM768 by default in TLS 1.3.".into(),
            ),
            Some((3, _, _)) => (
                "classical_secure",
                "medium",
                "OpenSSL 3.0–3.4 has no native PQC and is past upstream end-of-life (distro builds may still be patched). Upgrade to the 3.5 LTS for ML-KEM / ML-DSA.".into(),
            ),
            Some((1, 1, _)) => (
                "classical_weak",
                "high",
                "OpenSSL 1.1.1 reached end-of-life in Sept 2023 — no security fixes and no PQC. Upgrade to 3.5 LTS.".into(),
            ),
            Some((maj, _, _)) if maj <= 1 => (
                "classical_weak",
                "high",
                "OpenSSL 1.0.x or older — long end-of-life, known-broken defaults, no PQC. Replace with 3.5 LTS.".into(),
            ),
            _ => ("unknown", "low", "Unrecognised OpenSSL version.".into()),
        },
        "libressl" => (
            "classical_secure",
            "low",
            "LibreSSL — confirm this build negotiates the X25519MLKEM768 hybrid group; older releases are classical-only.".into(),
        ),
        "boringssl" => (
            "pqc_ready",
            "info",
            "BoringSSL supports the X25519MLKEM768 hybrid key exchange.".into(),
        ),
        "go" => match v {
            Some((1, min, _)) if min >= 24 => (
                "pqc_ready",
                "info",
                "Go 1.24+ ships crypto/mlkem and enables X25519MLKEM768 by default in crypto/tls.".into(),
            ),
            Some((1, 23, _)) => (
                "hybrid",
                "low",
                "Go 1.23 negotiates the pre-standard X25519Kyber768Draft00 hybrid; upgrade to 1.24+ for the final ML-KEM group.".into(),
            ),
            Some(_) => (
                "classical_secure",
                "medium",
                "This Go toolchain predates PQC in crypto/tls — binaries built with it negotiate classical key exchange only. Rebuild with Go 1.24+.".into(),
            ),
            None => ("unknown", "low", "Unrecognised Go version.".into()),
        },
        "java" => match v {
            // Java 8 reports "1.8.0_x".
            Some((1, min, _)) if min < 8 => (
                "classical_weak",
                "high",
                "Pre-Java-8 runtime — unsupported, weak TLS defaults, no PQC.".into(),
            ),
            Some((maj, _, _)) if maj >= 24 => (
                "classical_secure",
                "low",
                "Java 24+ provides ML-KEM and ML-DSA in the JCA (JEP 496/497), but TLS still negotiates classical key exchange by default — PQC is available, not yet on.".into(),
            ),
            Some(_) => (
                "classical_secure",
                "medium",
                "No PQC algorithms in this Java runtime — ML-KEM / ML-DSA arrive in JDK 24+.".into(),
            ),
            None => ("unknown", "low", "Unrecognised Java version.".into()),
        },
        "dotnet" => match v {
            Some((maj, _, _)) if maj >= 10 => (
                "classical_secure",
                "low",
                ".NET 10+ exposes MLKem / MLDsa / SlhDsa APIs (backed by Windows CNG PQC or OpenSSL 3.5), but TLS key exchange is still classical unless the OS stack enables a hybrid group.".into(),
            ),
            Some((maj, _, _)) if maj < 8 => (
                "classical_secure",
                "medium",
                "End-of-life .NET runtime with no PQC APIs. Move to .NET 10 (LTS).".into(),
            ),
            Some(_) => (
                "classical_secure",
                "medium",
                "No PQC APIs before .NET 10 (LTS).".into(),
            ),
            None => ("unknown", "low", "Unrecognised .NET version.".into()),
        },
        "dotnet-framework" => (
            "classical_secure",
            "info",
            ".NET Framework uses the OS TLS stack (SChannel) — its PQC posture follows the OS crypto provider.".into(),
        ),
        _ => ("unknown", "info", "Inventory only.".into()),
    }
}

fn runtime_label(r: &Runtime) -> String {
    let pretty = match lc(&r.name).as_str() {
        "openssl" => "OpenSSL",
        "libressl" => "LibreSSL",
        "boringssl" => "BoringSSL",
        "dotnet" => ".NET",
        "dotnet-framework" => ".NET Framework",
        "java" => "Java",
        "node" => "Node.js",
        "python" => "Python",
        "go" => "Go",
        "ruby" => "Ruby",
        "php" => "PHP",
        _ => r.name.as_str(),
    }
    .to_string();
    match &r.version {
        Some(v) if !v.is_empty() => {
            let short = parse_version(v)
                .map(|(a, b, c)| format!("{a}.{b}.{c}"))
                .unwrap_or_else(|| v.clone());
            format!("{pretty} {short}")
        }
        _ => pretty,
    }
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

pub fn classify_host(h: &HostSections, out: &mut Vec<EndpointComponent>) {
    classify_os_crypto(h, out);
    classify_fips(h, out);
    classify_tls_config(h, out);
    if let Some(sc) = &h.service_config {
        classify_services(sc, out);
    }
    classify_listeners(h, out);
    classify_containers(h, out);
    classify_runtimes(&h.runtimes, out);
    if !h.connections.is_empty() {
        let n: u32 = h.connections.iter().map(|c| c.count.unwrap_or(1)).sum();
        let peers: Vec<&str> = h
            .connections
            .iter()
            .take(5)
            .map(|c| c.remote.as_str())
            .collect();
        out.push(comp(
            "network_peer",
            "Outbound crypto peers",
            format!(
                "Passively observed {n} established outbound connection(s) to {} distinct TLS/SSH peer(s), e.g. {}. Add the ones you own as scan targets to fingerprint their key exchange.",
                h.connections.len(),
                peers.join(", ")
            ),
            None,
            "unknown",
            "info",
        ));
    }
}

fn classify_os_crypto(h: &HostSections, out: &mut Vec<EndpointComponent>) {
    let Some(oc) = &h.os_crypto else { return };
    let provider = oc.provider.clone().unwrap_or_else(|| "OS crypto".into());
    let mut algs = Vec::new();
    if oc.ml_kem == Some(true) {
        algs.push("ML-KEM");
    }
    if oc.ml_dsa == Some(true) {
        algs.push("ML-DSA");
    }
    if oc.slh_dsa == Some(true) {
        algs.push("SLH-DSA");
    }
    let extra = oc
        .detail
        .as_deref()
        .map(|d| format!(" {d}"))
        .unwrap_or_default();
    if oc.ml_kem == Some(true) && oc.ml_dsa == Some(true) {
        out.push(comp(
            "os_crypto",
            &format!("{provider} PQC"),
            format!(
                "The OS crypto provider exposes {} to applications.{extra}",
                algs.join(", ")
            ),
            Some(algs.join(", ")),
            "pqc_ready",
            "info",
        ));
    } else if oc.ml_kem.is_none() && oc.ml_dsa.is_none() {
        // Agent could not determine it — say nothing rather than guess.
    } else {
        out.push(comp(
            "os_crypto",
            &format!("{provider} PQC"),
            format!(
                "The OS crypto provider does not expose {} — apps that use the platform crypto API cannot do post-quantum key exchange or signatures yet.{extra}",
                if algs.is_empty() { "ML-KEM or ML-DSA".to_string() } else { format!("the full set (only {})", algs.join(", ")) }
            ),
            if algs.is_empty() { None } else { Some(algs.join(", ")) },
            "classical_secure",
            "medium",
        ));
    }
}

fn classify_tls_config(h: &HostSections, out: &mut Vec<EndpointComponent>) {
    let Some(t) = &h.tls_config else { return };
    let stack = t.stack.clone().unwrap_or_else(|| "System TLS".into());

    let enabled: Vec<&str> = t
        .protocols
        .iter()
        .filter(|p| p.enabled)
        .map(|p| p.name.as_str())
        .collect();
    let is = |p: &TlsProtocol, needle: &str| lc(&p.name).replace(' ', "").contains(needle);
    let ssl = t
        .protocols
        .iter()
        .filter(|p| p.enabled && (is(p, "ssl2") || is(p, "ssl3")))
        .map(|p| p.name.clone())
        .collect::<Vec<_>>();
    let legacy_tls = t
        .protocols
        .iter()
        .filter(|p| p.enabled && (is(p, "tls1.0") || is(p, "tls1.1")))
        .map(|p| p.name.clone())
        .collect::<Vec<_>>();
    if !ssl.is_empty() {
        out.push(comp(
            "tls_config",
            &format!("{stack} protocols"),
            format!(
                "{} enabled — broken protocols (POODLE/DROWN). Disable them.",
                ssl.join(", ")
            ),
            Some(ssl.join(", ")),
            "classical_weak",
            "high",
        ));
    }
    if !legacy_tls.is_empty() {
        out.push(comp(
            "tls_config",
            &format!("{stack} legacy TLS"),
            format!(
                "{} enabled — deprecated by RFC 8996 (SHA-1/MD5 handshake MACs, no AEAD). Disable and require TLS 1.2+.",
                legacy_tls.join(", ")
            ),
            Some(legacy_tls.join(", ")),
            "classical_weak",
            "medium",
        ));
    }
    let tls13 = t.protocols.iter().any(|p| p.enabled && is(p, "tls1.3"));
    if !t.protocols.is_empty() && !tls13 {
        out.push(comp(
            "tls_config",
            &format!("{stack} TLS 1.3"),
            "TLS 1.3 is not enabled — the PQC hybrid key-exchange groups (X25519MLKEM768) are only defined for TLS 1.3.".into(),
            None,
            "classical_secure",
            "medium",
        ));
    } else if ssl.is_empty() && legacy_tls.is_empty() && !enabled.is_empty() {
        out.push(comp(
            "tls_config",
            &format!("{stack} protocols"),
            format!("Enabled: {}.", enabled.join(", ")),
            Some(enabled.join(", ")),
            "classical_secure",
            "info",
        ));
    }

    // Cipher suites. SChannel lists NULL suites in its default order but only
    // negotiates them when an application explicitly asks for them, so on
    // SChannel they are a low-severity note, not a broken-cipher finding.
    let schannel = lc(&stack) == "schannel";
    let is_null = |c: &String| lc(c).contains("_null_");
    let null_suites: Vec<&String> = t.cipher_suites.iter().filter(|c| is_null(c)).collect();
    let weak: Vec<&String> = t
        .cipher_suites
        .iter()
        .filter(|c| {
            let l = lc(c);
            l.contains("rc4")
                || l.contains("_des_")
                || l.contains("3des")
                || (is_null(c) && !schannel)
                || l.contains("export")
                || l.contains("_anon_")
                || l.contains("_md5")
        })
        .collect();
    if schannel && !null_suites.is_empty() {
        out.push(comp(
            "tls_config",
            &format!("{stack} NULL cipher suites"),
            format!(
                "{} NULL (no encryption) suite(s) are in the SChannel list, e.g. {}. SChannel negotiates them only when an application explicitly requests them; remove them from the cipher-suite order to be certain.",
                null_suites.len(),
                null_suites.iter().take(2).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ),
            Some("NULL".into()),
            "classical_secure",
            "low",
        ));
    }
    let static_rsa: Vec<&String> = t
        .cipher_suites
        .iter()
        .filter(|c| {
            let l = lc(c);
            l.starts_with("tls_rsa_with")
                || l.starts_with("rsa-")
                || l.starts_with("aes") && !l.contains("dhe")
        })
        .filter(|c| !weak.contains(c) && !is_null(c))
        .collect();
    if !weak.is_empty() {
        out.push(comp(
            "tls_config",
            &format!("{stack} weak cipher suites"),
            format!(
                "{} broken cipher suite(s) enabled (RC4/DES/3DES/NULL/EXPORT/anon), e.g. {}. Remove them from the cipher-suite order.",
                weak.len(),
                weak.iter().take(3).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ),
            Some(weak.first().map(|s| s.to_string()).unwrap_or_default()),
            "classical_weak",
            "high",
        ));
    }
    if !static_rsa.is_empty() {
        out.push(comp(
            "tls_config",
            &format!("{stack} static-RSA suites"),
            format!(
                "{} cipher suite(s) use static RSA key transport (no forward secrecy), e.g. {}. Recorded traffic is decryptable by anyone who later recovers — or quantum-factors — the server key: the purest harvest-now-decrypt-later exposure.",
                static_rsa.len(),
                static_rsa.iter().take(2).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ),
            Some("RSA key transport".into()),
            "classical_weak",
            "medium",
        ));
    }

    // Key-exchange groups.
    if !t.groups.is_empty() {
        let pqc: Vec<&String> = t.groups.iter().filter(|g| has_pqc_group(g)).collect();
        if pqc.is_empty() {
            out.push(comp(
                "tls_config",
                &format!("{stack} key exchange"),
                format!(
                    "Key-exchange groups are classical only ({}). Every TLS session this host negotiates through {stack} is harvest-now-decrypt-later exposed until a hybrid group (X25519MLKEM768) is enabled.",
                    t.groups.iter().take(4).map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
                ),
                Some(t.groups.join(", ")),
                "classical_secure",
                "medium",
            ));
        } else {
            // Name the hybrids (classical + ML-KEM) first: they are what TLS
            // clients and servers actually negotiate today.
            let is_hybrid = |g: &str| {
                let l = lc(g);
                l.contains("x25519") || l.contains("secp") || l.contains("p256")
            };
            let mut shown: Vec<&str> = pqc
                .iter()
                .map(|s| s.as_str())
                .filter(|g| is_hybrid(g))
                .collect();
            if shown.is_empty() {
                shown = pqc.iter().map(|s| s.as_str()).collect();
            }
            out.push(comp(
                "tls_config",
                &format!("{stack} key exchange"),
                format!(
                    "The TLS stack offers post-quantum hybrid key-exchange groups: {}. Peers that also support them get a harvest-now-decrypt-later-resistant session.",
                    shown.join(", ")
                ),
                Some(shown.join(", ")),
                "hybrid",
                "info",
            ));
        }
    }
}

fn classify_services(sc: &ServiceConfig, out: &mut Vec<EndpointComponent>) {
    if let Some(r) = &sc.rdp {
        if r.enabled {
            let layer = r
                .security_layer
                .clone()
                .unwrap_or_else(|| "negotiate".into());
            match lc(&layer).as_str() {
                "rdp" => out.push(comp(
                    "service",
                    "RDP security layer",
                    "RDP uses Standard RDP Security (RC4 + proprietary RSA, no server authentication). Set SecurityLayer=2 (TLS) and require NLA.".into(),
                    Some("RDP Standard Security (RC4)".into()),
                    "classical_weak",
                    "high",
                )),
                _ => {
                    let nla = r.nla.unwrap_or(true);
                    out.push(comp(
                        "service",
                        "RDP security layer",
                        format!(
                            "RDP is protected by {} with classical TLS key exchange{}.",
                            if lc(&layer) == "tls" { "TLS" } else { "negotiated TLS/CredSSP" },
                            if nla { " and Network Level Authentication" } else { " — NLA is OFF, so the logon screen is reachable before authentication" }
                        ),
                        Some(if lc(&layer) == "tls" { "TLS".into() } else { "Negotiate".into() }),
                        if nla { "classical_secure" } else { "classical_weak" },
                        if nla { "medium" } else { "high" },
                    ))
                }
            }
        }
    }

    if let Some(w) = &sc.winrm {
        if w.allow_unencrypted == Some(true) {
            out.push(comp(
                "service",
                "WinRM AllowUnencrypted",
                "WinRM service accepts unencrypted traffic — remote-management payloads (and with Basic auth, credentials) cross the wire in clear.".into(),
                None,
                "classical_weak",
                "high",
            ));
        }
        let http = w.listeners.iter().any(|l| lc(&l.transport) == "http");
        let https = w.listeners.iter().any(|l| lc(&l.transport) == "https");
        if w.basic_auth == Some(true) && http {
            out.push(comp(
                "service",
                "WinRM Basic auth",
                "Basic authentication is enabled with an HTTP listener — credentials are only as protected as the transport.".into(),
                None,
                "classical_weak",
                "high",
            ));
        }
        if http && !https {
            out.push(comp(
                "service",
                "WinRM HTTP listener",
                "WinRM listens on HTTP only; payloads rely on Kerberos/NTLM message encryption (classical, NTLM is RC4/HMAC-MD5-based). Add an HTTPS (5986) listener and retire HTTP.".into(),
                Some("Kerberos/NTLM SASL".into()),
                "classical_secure",
                "medium",
            ));
        } else if https {
            out.push(comp(
                "service",
                "WinRM HTTPS listener",
                "WinRM listens on HTTPS — classical TLS via SChannel.".into(),
                Some("TLS".into()),
                "classical_secure",
                "info",
            ));
        }
    }

    if let Some(s) = &sc.smb {
        if s.smb1 == Some(true) {
            out.push(comp(
                "service",
                "SMB 1.0",
                "SMBv1 is enabled — MD5-based signing, no encryption, and the EternalBlue attack surface. Remove the SMB1 feature.".into(),
                Some("SMB1".into()),
                "classical_weak",
                "high",
            ));
        }
        if s.require_signing == Some(false) {
            out.push(comp(
                "service",
                "SMB signing",
                "SMB signing is not required — sessions are open to relay / tampering.".into(),
                None,
                "classical_weak",
                "medium",
            ));
        }
        let ciphers = s.ciphers.clone().unwrap_or_default();
        if s.encrypt_data == Some(true) {
            let aes256 = lc(&ciphers).contains("256") || ciphers.is_empty();
            out.push(comp(
                "service",
                "SMB encryption",
                format!(
                    "SMB 3 encryption is required{}. AES is symmetric — {}.",
                    if ciphers.is_empty() {
                        String::new()
                    } else {
                        format!(" ({ciphers})")
                    },
                    if aes256 {
                        "AES-256 stays quantum-safe"
                    } else {
                        "prefer AES-256-GCM so it stays ~128-bit under Grover"
                    }
                ),
                Some(if ciphers.is_empty() {
                    "AES".into()
                } else {
                    ciphers
                }),
                "classical_secure",
                if aes256 { "info" } else { "low" },
            ));
        } else if s.encrypt_data == Some(false) {
            out.push(comp(
                "service",
                "SMB encryption",
                "Server-wide SMB encryption is off (shares may still opt in). File traffic not encrypted per-share crosses the network in clear.".into(),
                None,
                "classical_weak",
                "low",
            ));
        }
    }

    if let Some(k) = &sc.kerberos {
        match k.supported_encryption_types {
            Some(mask) => {
                let mut weak = Vec::new();
                if mask & 0x1 != 0 || mask & 0x2 != 0 {
                    weak.push("DES");
                }
                if mask & 0x4 != 0 {
                    weak.push("RC4-HMAC");
                }
                if weak.is_empty() {
                    out.push(comp(
                        "service",
                        "Kerberos encryption types",
                        "Kerberos is restricted to AES encryption types. Symmetric tickets are quantum-resilient; the PKINIT / smart-card path remains classical RSA/ECDH.".into(),
                        Some("AES".into()),
                        "classical_secure",
                        "info",
                    ));
                } else {
                    out.push(comp(
                        "service",
                        "Kerberos encryption types",
                        format!("Kerberos permits {} — crackable tickets (Kerberoasting) and broken ciphers. Restrict SupportedEncryptionTypes to AES128/AES256.", weak.join(" and ")),
                        Some(weak.join(", ")),
                        "classical_weak",
                        "high",
                    ));
                }
            }
            None => out.push(comp(
                "service",
                "Kerberos encryption types",
                "SupportedEncryptionTypes is not set by policy, so the OS default applies — on older patch levels that still allows RC4-HMAC. Set it explicitly to AES only.".into(),
                None,
                "unknown",
                "low",
            )),
        }
    }

    if let Some(n) = &sc.ntlm {
        let lvl = n.lm_compatibility_level.unwrap_or(3);
        if lvl < 3 {
            out.push(comp(
                "service",
                "NTLM compatibility",
                format!("LmCompatibilityLevel={lvl}: LM / NTLMv1 responses are still sent — DES-based and trivially cracked. Set level 5 (NTLMv2 only, refuse LM & NTLM)."),
                Some("LM/NTLMv1".into()),
                "classical_weak",
                "high",
            ));
        } else if lvl < 5 {
            out.push(comp(
                "service",
                "NTLM compatibility",
                format!("LmCompatibilityLevel={lvl}: clients send NTLMv2 but the host still accepts legacy responses. Set 5, and plan NTLM retirement in favour of Kerberos."),
                Some("NTLMv2 (HMAC-MD5)".into()),
                "classical_secure",
                "low",
            ));
        }
    }

    if let Some(l) = &sc.ldap {
        if l.server_integrity.unwrap_or(1) < 2 {
            out.push(comp(
                "service",
                "LDAP signing",
                "The domain controller does not require LDAP signing — simple binds and unsigned LDAP are accepted (relay / tampering).".into(),
                None,
                "classical_weak",
                "medium",
            ));
        }
        if l.channel_binding.unwrap_or(0) == 0 {
            out.push(comp(
                "service",
                "LDAPS channel binding",
                "LDAP channel binding is not enforced (LdapEnforceChannelBinding=0).".into(),
                None,
                "classical_secure",
                "low",
            ));
        }
    }

    for ca in &sc.adcs {
        let key_alg = ca.key_algorithm.clone().unwrap_or_else(|| "RSA".into());
        let bits = ca.key_bits.unwrap_or(0);
        let hash = ca.hash_algorithm.clone().unwrap_or_default();
        let alg = if bits > 0 {
            format!("{key_alg}-{bits}")
        } else {
            key_alg.clone()
        };
        let la = lc(&key_alg);
        if la.contains("ml-dsa") || la.contains("mldsa") || la.contains("slh-dsa") {
            out.push(comp(
                "adcs",
                &format!("CA {}", ca.name),
                format!("Certificate authority signs with {alg} ({hash})."),
                Some(alg),
                "pqc_ready",
                "info",
            ));
        } else if is_weak_hash(&hash) || (la.contains("rsa") && bits > 0 && bits < 2048) {
            out.push(comp(
                "adcs",
                &format!("CA {}", ca.name),
                format!("Certificate authority signs with {alg} / {hash} — classically weak today. Every certificate it issues inherits this. Re-key the CA (RSA-3072+/SHA-256 now, ML-DSA when your relying parties accept it)."),
                Some(alg),
                "classical_weak",
                "critical",
            ));
        } else {
            out.push(comp(
                "adcs",
                &format!("CA {}", ca.name),
                format!(
                    "Certificate authority signs with {alg}{}. A CA key is the highest-value forge-later target: once it can be broken, every certificate it ever issued — and every one an attacker mints — validates. Plan a PQC (ML-DSA) or hybrid CA hierarchy and CA re-key.",
                    if hash.is_empty() { String::new() } else { format!(" / {hash}") }
                ),
                Some(alg),
                "classical_secure",
                "high",
            ));
        }
    }

    for k in &sc.dnssec {
        let alg = k.algorithm.clone().unwrap_or_default();
        let la = lc(&alg);
        let (pqc, sev, why) = if la.contains("sha1") {
            ("classical_weak", "medium", "SHA-1-based DNSSEC algorithm — deprecated (RFC 8624). Roll to ECDSAP256SHA256 or RSASHA256.")
        } else {
            ("classical_secure", "low", "Classical DNSSEC signature — no PQC DNSSEC algorithm is standardized yet; track the IETF work.")
        };
        out.push(comp(
            "dnssec",
            format!(
                "DNSSEC {} {}",
                k.zone,
                k.key_type.clone().unwrap_or_default()
            )
            .trim(),
            why.to_string(),
            Some(match k.key_length {
                Some(b) if b > 0 => format!("{alg}-{b}"),
                _ => alg,
            }),
            pqc,
            sev,
        ));
    }

    if let Some(hv) = &sc.hyperv {
        let total = hv.vms.len();
        let unprotected: Vec<&HyperVVm> = hv
            .vms
            .iter()
            .filter(|v| v.shielded != Some(true) && v.encrypt_state != Some(true))
            .collect();
        let no_vtpm = hv.vms.iter().filter(|v| v.vtpm == Some(false)).count();
        if total > 0 {
            out.push(comp(
                "virtualization",
                "Hyper-V guests",
                format!(
                    "{total} VM(s); {} without state/migration encryption{}{}.",
                    unprotected.len(),
                    if no_vtpm > 0 {
                        format!(", {no_vtpm} without a virtual TPM")
                    } else {
                        String::new()
                    },
                    if unprotected.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " (e.g. {})",
                            unprotected
                                .iter()
                                .take(3)
                                .map(|v| v.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    }
                ),
                None,
                if unprotected.is_empty() {
                    "classical_secure"
                } else {
                    "classical_weak"
                },
                if unprotected.is_empty() {
                    "info"
                } else {
                    "medium"
                },
            ));
        }
    }

    if let Some(s) = &sc.sshd {
        if !s.kex_algorithms.is_empty() {
            let pqc: Vec<&String> = s
                .kex_algorithms
                .iter()
                .filter(|k| has_pqc_group(k))
                .collect();
            if pqc.is_empty() {
                out.push(comp(
                    "service",
                    "sshd key exchange",
                    "sshd offers only classical key exchange — sessions are harvest-now-decrypt-later exposed. Add mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512.".into(),
                    Some(s.kex_algorithms.first().cloned().unwrap_or_default()),
                    "classical_secure",
                    "medium",
                ));
            } else {
                out.push(comp(
                    "service",
                    "sshd key exchange",
                    format!(
                        "sshd offers hybrid PQC key exchange: {}.",
                        pqc.iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                    Some(pqc[0].clone()),
                    "hybrid",
                    "info",
                ));
            }
        }
    }
}

fn classify_listeners(h: &HostSections, out: &mut Vec<EndpointComponent>) {
    if h.listeners.is_empty() {
        return;
    }
    let exposed = h
        .listeners
        .iter()
        .filter(|l| l.exposed == Some(true))
        .count();
    let probed = h
        .listeners
        .iter()
        .filter(|l| l.probe.as_ref().map(|p| p.ok).unwrap_or(false))
        .count();
    let active = h.scan_mode.as_deref() == Some("active");
    out.push(comp(
        "listener",
        "Listening services",
        format!(
            "{} listening TCP port(s), {exposed} network-exposed, {probed} crypto-fingerprinted.{}",
            h.listeners.len(),
            if active {
                ""
            } else {
                " Run the agent in active mode (QW_MODE=active) to handshake-probe each one."
            }
        ),
        None,
        "unknown",
        "info",
    ));

    for l in &h.listeners {
        let Some(p) = &l.probe else { continue };
        if !p.ok {
            continue;
        }
        let who = match (&l.process, &l.container) {
            (_, Some(c)) => format!(" (container {c})"),
            (Some(pr), None) if !pr.is_empty() => format!(" ({pr})"),
            _ => String::new(),
        };
        let exposure = if l.exposed == Some(true) {
            "network-exposed"
        } else {
            "loopback-only"
        };
        match lc(&p.kind).as_str() {
            "tls" | "rdp" => {
                let ver = p.tls_version.clone().unwrap_or_default();
                let kx = p.key_exchange.clone().unwrap_or_default();
                let lv = lc(&ver).replace(' ', "");
                let sig = p.cert_signature_algorithm.clone().unwrap_or_default();
                let key = match (&p.cert_key_algorithm, p.cert_key_bits) {
                    (Some(a), Some(b)) if b > 0 => format!("{a}-{b}"),
                    (Some(a), _) => a.clone(),
                    _ => String::new(),
                };
                let rdp_std = lc(p.rdp_security.as_deref().unwrap_or("")) == "standard";
                let rsa_short = lc(p.cert_key_algorithm.as_deref().unwrap_or("")).contains("rsa")
                    && p.cert_key_bits.map(|b| b > 0 && b < 2048).unwrap_or(false);
                let tds = lc(p.start_tls.as_deref().unwrap_or("")) == "tds";
                let tds_enc = lc(p.tds_encryption.as_deref().unwrap_or(""));
                let (pqc, sev, why) = if rdp_std {
                    (
                        "classical_weak",
                        "high",
                        "Standard RDP Security (RC4) was negotiated.".to_string(),
                    )
                } else if tds && tds_enc == "not_supported" {
                    (
                        "classical_weak",
                        "high",
                        "SQL Server does not support encryption (ENCRYPT_NOT_SUP): logins and queries travel in plaintext.".to_string(),
                    )
                } else if lv.contains("ssl")
                    || lv.contains("tls1.0")
                    || lv.contains("tls1.1")
                    || lv.ends_with("tls1")
                {
                    (
                        "classical_weak",
                        "high",
                        format!("Negotiated {ver} — deprecated protocol."),
                    )
                } else if is_weak_hash(&sig) || rsa_short {
                    (
                        "classical_weak",
                        "medium",
                        format!("Certificate is weak ({sig} {key})."),
                    )
                } else if tds && tds_enc == "off" {
                    (
                        "classical_weak",
                        "medium",
                        "SQL Server does not force encryption (ENCRYPT_OFF): a client that doesn't ask for it gets only the login encrypted, then queries and results in plaintext.".to_string(),
                    )
                } else if has_pqc_group(&kx) {
                    (
                        "hybrid",
                        "info",
                        format!("Hybrid PQC key exchange negotiated ({kx})."),
                    )
                } else {
                    (
                        "classical_secure",
                        if l.exposed == Some(true) {
                            "medium"
                        } else {
                            "low"
                        },
                        format!(
                            "Classical key exchange{} — HNDL-exposed.",
                            if kx.is_empty() {
                                String::new()
                            } else {
                                format!(" ({kx})")
                            }
                        ),
                    )
                };
                let cert = if sig.is_empty() && key.is_empty() {
                    String::new()
                } else {
                    format!(
                        " Cert{}: {}{}.",
                        p.cert_subject
                            .as_deref()
                            .map(|s| format!(" {s}"))
                            .unwrap_or_default(),
                        if key.is_empty() {
                            String::new()
                        } else {
                            key.clone()
                        },
                        if sig.is_empty() {
                            String::new()
                        } else {
                            format!(" signed {sig}")
                        }
                    )
                };
                // SQL Server: version, encryption setting, TDS 8.0 strict support.
                let sql = if tds {
                    format!(
                        " SQL Server{}{}{}.",
                        p.server_version
                            .as_deref()
                            .map(|v| format!(" {v}"))
                            .unwrap_or_default(),
                        if tds_enc.is_empty() {
                            String::new()
                        } else {
                            format!(", encryption {tds_enc}")
                        },
                        if p.tds_strict == Some(true) {
                            ", TDS 8.0 strict accepted"
                        } else {
                            ""
                        }
                    )
                } else {
                    String::new()
                };
                out.push(comp(
                    "listener",
                    &format!(
                        "{}:{}{who}",
                        if lc(&p.kind) == "rdp" {
                            "RDP"
                        } else if tds {
                            "SQL Server"
                        } else {
                            "TLS"
                        },
                        l.port
                    ),
                    format!(
                        "{} {exposure} service — {}{}{}{}",
                        if !ver.is_empty() {
                            ver.clone()
                        } else if tds && tds_enc == "not_supported" {
                            "Plaintext".to_string()
                        } else {
                            "TLS".to_string()
                        },
                        p.cipher
                            .clone()
                            .map(|c| format!("{c}. "))
                            .unwrap_or_default(),
                        why,
                        cert,
                        sql
                    ),
                    Some(if !kx.is_empty() {
                        kx
                    } else if ver.is_empty() && tds {
                        "plaintext".to_string()
                    } else {
                        ver
                    }),
                    pqc,
                    sev,
                ));
            }
            "ssh" => {
                let banner = p.banner.clone().unwrap_or_else(|| "SSH".into());
                out.push(comp(
                    "listener",
                    &format!("SSH:{}{who}", l.port),
                    format!("{exposure} SSH service ({banner}). Fingerprint its key exchange with the SSH scanner or check sshd_config for mlkem768x25519-sha256."),
                    Some(banner),
                    "unknown",
                    "info",
                ));
            }
            _ => {}
        }
    }
}

fn classify_containers(h: &HostSections, out: &mut Vec<EndpointComponent>) {
    let Some(c) = &h.containers else { return };
    for e in &c.engines {
        let name = match lc(&e.name).as_str() {
            "docker" => "Docker",
            "containerd" => "containerd",
            "podman" => "Podman",
            "wsl" => "WSL",
            "hyperv" => "Hyper-V",
            _ => e.name.as_str(),
        };
        let label = format!(
            "{name}{}",
            e.version
                .as_deref()
                .map(|v| format!(" {v}"))
                .unwrap_or_default()
        );
        if let Some(api) = &e.remote_api {
            if e.remote_api_tls != Some(true) {
                let local_only = api.contains("localhost") || api.contains("127.0.0.1");
                out.push(comp(
                    "container_engine",
                    &format!("{label} remote API"),
                    format!(
                        "The {name} API is exposed on {api} without TLS — {} gets root-equivalent control of the host, in plaintext. Bind it to a local pipe/socket or require mutual TLS.",
                        if local_only { "any local process (or a browser page via DNS rebinding)" } else { "anyone who can reach it" }
                    ),
                    Some("plaintext".into()),
                    "classical_weak",
                    if local_only { "high" } else { "critical" },
                ));
            } else {
                out.push(comp(
                    "container_engine",
                    &format!("{label} remote API"),
                    format!("The {name} API is exposed on {api} with TLS (classical)."),
                    Some("TLS".into()),
                    "classical_secure",
                    "low",
                ));
            }
        }
        out.push(comp(
            "container_engine",
            &label,
            format!(
                "Container engine{}{}.",
                e.os_type
                    .as_deref()
                    .map(|o| format!(", {o} containers"))
                    .unwrap_or_default(),
                e.isolation
                    .as_deref()
                    .filter(|i| !i.is_empty())
                    .map(|i| format!(", {i} isolation"))
                    .unwrap_or_default()
            ),
            None,
            "unknown",
            "info",
        ));
    }

    for item in &c.items {
        let image = item.image.clone().unwrap_or_default();
        let name = format!("container {}", item.name);
        if item.runtimes.is_empty() {
            out.push(comp(
                "container",
                &name,
                format!(
                    "Image {image}{} — crypto libraries not identified (passive mode reads image metadata only; active mode probes inside running containers).",
                    item.ports.as_deref().filter(|p| !p.is_empty()).map(|p| format!(", ports {p}")).unwrap_or_default()
                ),
                None,
                "unknown",
                "info",
            ));
            continue;
        }
        // Worst runtime inside the container decides its posture.
        let mut worst: Option<(&'static str, &'static str, String, String)> = None;
        let mut seen = Vec::new();
        for r in &item.runtimes {
            let (p, s, why) = runtime_verdict(r);
            seen.push(runtime_label(r));
            let rank = |p: &str| match p {
                "classical_weak" => 0,
                "classical_secure" => 1,
                "unknown" => 2,
                "hybrid" => 3,
                _ => 4,
            };
            if worst.as_ref().map(|w| rank(p) < rank(w.0)).unwrap_or(true) {
                worst = Some((p, s, why, runtime_label(r)));
            }
        }
        if let Some((p, s, why, lbl)) = worst {
            out.push(comp(
                "container",
                &name,
                format!(
                    "Image {image}; runtimes: {}. Weakest — {lbl}: {why}",
                    seen.join(", ")
                ),
                Some(lbl),
                p,
                s,
            ));
        }
    }
}

fn classify_runtimes(rts: &[Runtime], out: &mut Vec<EndpointComponent>) {
    // Collapse identical (name, version) pairs, keeping a count of locations —
    // a host with the same bundled libcrypto in 12 apps is one finding.
    let mut groups: Vec<(String, &Runtime, Vec<String>)> = Vec::new();
    for r in rts {
        let label = runtime_label(r);
        let loc = r.path.clone().unwrap_or_default();
        if let Some(g) = groups.iter_mut().find(|g| g.0 == label) {
            if !loc.is_empty() {
                g.2.push(loc);
            }
        } else {
            groups.push((label, r, if loc.is_empty() { vec![] } else { vec![loc] }));
        }
    }
    for (label, r, locs) in groups {
        let (p, s, why) = runtime_verdict(r);
        let where_ = match locs.len() {
            0 => String::new(),
            1 => format!(" Found at {}.", locs[0]),
            n => format!(" Found in {n} locations, e.g. {}.", locs[0]),
        };
        let tls = r
            .tls_library
            .as_deref()
            .filter(|_| !matches!(lc(&r.name).as_str(), "node" | "python" | "ruby" | "php"))
            .map(|t| format!(" TLS: {t}."))
            .unwrap_or_default();
        out.push(comp(
            "runtime",
            &label,
            format!("{why}{tls}{where_}"),
            r.tls_library.clone().or_else(|| r.version.clone()),
            p,
            s,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(name: &str, ver: &str) -> Runtime {
        Runtime {
            name: name.into(),
            version: Some(ver.into()),
            ..Default::default()
        }
    }

    #[test]
    fn fips_section_classifies_and_labels_basis() {
        // SYNTHETIC agent `fips` sections.
        let h: HostSections = serde_json::from_value(serde_json::json!({
            "fips": {
                "osPolicy": {
                    "platform": "windows",
                    "enabled": true,
                    "source": "HKLM\\System\\CurrentControlSet\\Control\\Lsa\\FipsAlgorithmPolicy\\Enabled",
                    "value": "1"
                },
                "opensslProviders": "Providers:\n  fips\n    name: OpenSSL FIPS Provider\n    version: 3.0.9\n    status: active\n",
                "providerFiles": ["C:\\Program Files\\OpenSSL\\lib\\ossl-modules\\fips.dll"]
            }
        }))
        .unwrap();
        let mut out = Vec::new();
        classify_host(&h, &mut out);
        let policy = out.iter().find(|c| c.category == "fips_policy").unwrap();
        assert_eq!(policy.name, "OS FIPS mode: enabled");
        assert!(policy.detail.contains("does not show"), "{}", policy.detail);
        assert_eq!(policy.severity, "info");
        let module = out.iter().find(|c| c.category == "fips_module").unwrap();
        assert_eq!(module.name, "OpenSSL FIPS Provider 3.0.9");
        assert!(module.detail.contains("(measured)"), "{}", module.detail);
        // The file is not repeated once `openssl` reported the provider.
        assert_eq!(
            out.iter().filter(|c| c.category == "fips_module").count(),
            1
        );

        // macOS: no switch to read; said so, not guessed.
        let h: HostSections = serde_json::from_value(serde_json::json!({
            "fips": { "osPolicy": { "platform": "macos", "configurable": false, "source": "macos" } }
        }))
        .unwrap();
        let mut out = Vec::new();
        classify_host(&h, &mut out);
        let policy = out.iter().find(|c| c.category == "fips_policy").unwrap();
        assert_eq!(policy.name, "OS FIPS mode: not configurable");

        // A provider file alone is inferred.
        let s = fips_signals(&FipsSection {
            provider_files: vec!["/usr/lib64/ossl-modules/fips.so".into()],
            ..Default::default()
        });
        assert_eq!(s.len(), 1);
        assert!(!s[0].is_measured());
    }

    #[test]
    fn parses_versions() {
        assert_eq!(
            parse_version("OpenSSL 3.0.13 30 Jan 2024"),
            Some((3, 0, 13))
        );
        assert_eq!(parse_version("go1.24.1"), Some((1, 24, 1)));
        assert_eq!(parse_version("21.0.2+13-LTS"), Some((21, 0, 2)));
        assert_eq!(parse_version("1.8.0_402"), Some((1, 8, 0)));
        assert_eq!(parse_version("v24.13.1"), Some((24, 13, 1)));
        assert_eq!(parse_version("none"), None);
    }

    #[test]
    fn runtime_rules() {
        assert_eq!(runtime_verdict(&rt("openssl", "3.5.1")).0, "pqc_ready");
        assert_eq!(
            runtime_verdict(&rt("openssl", "OpenSSL 3.0.13")).0,
            "classical_secure"
        );
        assert_eq!(
            runtime_verdict(&rt("openssl", "1.1.1w")).0,
            "classical_weak"
        );
        assert_eq!(
            runtime_verdict(&rt("openssl", "1.0.2u")).0,
            "classical_weak"
        );
        assert_eq!(runtime_verdict(&rt("go", "go1.24.0")).0, "pqc_ready");
        assert_eq!(runtime_verdict(&rt("go", "go1.23.4")).0, "hybrid");
        assert_eq!(runtime_verdict(&rt("go", "go1.21.0")).0, "classical_secure");
        assert_eq!(runtime_verdict(&rt("java", "1.8.0_402")).1, "medium");
        assert_eq!(runtime_verdict(&rt("java", "25.0.1")).1, "low");
        assert_eq!(runtime_verdict(&rt("dotnet", "10.0.0")).1, "low");
        assert_eq!(runtime_verdict(&rt("dotnet", "6.0.36")).1, "medium");
        // Node/Python are judged by the OpenSSL they link.
        let node = Runtime {
            name: "node".into(),
            version: Some("24.13.1".into()),
            tls_library: Some("3.5.4".into()),
            ..Default::default()
        };
        assert_eq!(runtime_verdict(&node).0, "pqc_ready");
        let py = Runtime {
            name: "python".into(),
            version: Some("3.12.1".into()),
            tls_library: Some("OpenSSL 1.1.1w  11 Sep 2023".into()),
            ..Default::default()
        };
        assert_eq!(runtime_verdict(&py).0, "classical_weak");
    }

    fn classify_json(j: &str) -> Vec<EndpointComponent> {
        let h: HostSections = serde_json::from_str(j).unwrap();
        let mut out = vec![];
        classify_host(&h, &mut out);
        out
    }

    fn find<'a>(c: &'a [EndpointComponent], name: &str) -> &'a EndpointComponent {
        c.iter().find(|x| x.name.contains(name)).unwrap_or_else(|| {
            panic!(
                "no component named {name}: {:?}",
                c.iter().map(|x| &x.name).collect::<Vec<_>>()
            )
        })
    }

    #[test]
    fn schannel_config_is_classified() {
        let c = classify_json(
            r#"{"tlsConfig":{"stack":"SChannel",
                "protocols":[{"name":"TLS 1.0","enabled":true},{"name":"TLS 1.2","enabled":true},{"name":"TLS 1.3","enabled":true}],
                "cipherSuites":["TLS_AES_256_GCM_SHA384","TLS_RSA_WITH_AES_256_GCM_SHA384","TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
                "groups":["curve25519","NistP256"]}}"#,
        );
        assert_eq!(find(&c, "legacy TLS").pqc_status, "classical_weak");
        assert_eq!(find(&c, "weak cipher").severity, "high");
        assert_eq!(find(&c, "static-RSA").pqc_status, "classical_weak");
        assert_eq!(find(&c, "key exchange").pqc_status, "classical_secure");

        let c = classify_json(
            r#"{"tlsConfig":{"stack":"SChannel","groups":["X25519MLKEM768","curve25519"]}}"#,
        );
        assert_eq!(find(&c, "key exchange").pqc_status, "hybrid");

        // Stock SChannel lists NULL suites but won't negotiate them unasked.
        let c = classify_json(
            r#"{"tlsConfig":{"stack":"SChannel","cipherSuites":["TLS_AES_256_GCM_SHA384","TLS_RSA_WITH_NULL_SHA256"]}}"#,
        );
        assert!(c.iter().all(|x| !x.name.contains("weak cipher")));
        assert_eq!(find(&c, "NULL cipher").severity, "low");
        let c = classify_json(
            r#"{"tlsConfig":{"stack":"OpenSSL","cipherSuites":["TLS_RSA_WITH_NULL_SHA256"]}}"#,
        );
        assert_eq!(find(&c, "weak cipher").severity, "high");
    }

    #[test]
    fn windows_server_services() {
        let c = classify_json(
            r#"{"serviceConfig":{
                "rdp":{"enabled":true,"securityLayer":"rdp","nla":false},
                "winrm":{"listeners":[{"transport":"HTTP","port":5985}],"allowUnencrypted":true,"basicAuth":true},
                "smb":{"smb1":true,"encryptData":false,"requireSigning":false},
                "kerberos":{"supportedEncryptionTypes":28},
                "ntlm":{"lmCompatibilityLevel":2},
                "ldap":{"serverIntegrity":1,"channelBinding":0},
                "adcs":[{"name":"Corp-Root","hashAlgorithm":"SHA1","keyAlgorithm":"RSA","keyBits":2048},
                        {"name":"Corp-Issuing","hashAlgorithm":"SHA256","keyAlgorithm":"RSA","keyBits":4096}],
                "dnssec":[{"zone":"corp.example","algorithm":"RsaSha1","keyType":"KSK","keyLength":2048}],
                "hyperv":{"vms":[{"name":"db01","vtpm":false,"shielded":false,"encryptState":false}]}
            }}"#,
        );
        assert_eq!(find(&c, "RDP security").severity, "high");
        assert_eq!(find(&c, "AllowUnencrypted").pqc_status, "classical_weak");
        assert_eq!(find(&c, "Basic auth").severity, "high");
        assert_eq!(find(&c, "SMB 1.0").severity, "high");
        assert_eq!(find(&c, "Kerberos").pqc_status, "classical_weak");
        assert_eq!(find(&c, "NTLM").severity, "high");
        assert_eq!(find(&c, "LDAP signing").severity, "medium");
        assert_eq!(find(&c, "Corp-Root").severity, "critical");
        assert_eq!(find(&c, "Corp-Issuing").severity, "high");
        assert_eq!(find(&c, "DNSSEC").pqc_status, "classical_weak");
        assert_eq!(find(&c, "Hyper-V").severity, "medium");
    }

    #[test]
    fn hardened_server_is_quiet() {
        let c = classify_json(
            r#"{"serviceConfig":{
                "rdp":{"enabled":true,"securityLayer":"tls","nla":true},
                "winrm":{"listeners":[{"transport":"HTTPS","port":5986}],"allowUnencrypted":false,"basicAuth":false},
                "smb":{"smb1":false,"encryptData":true,"requireSigning":true,"ciphers":"AES_256_GCM"},
                "kerberos":{"supportedEncryptionTypes":24},
                "ntlm":{"lmCompatibilityLevel":5}
            }}"#,
        );
        assert!(c.iter().all(|x| x.pqc_status != "classical_weak"), "{c:?}");
        assert!(c.iter().all(|x| x.severity != "high"));
    }

    #[test]
    fn listeners_and_containers() {
        let c = classify_json(
            r#"{"scanMode":"active",
                "listeners":[
                  {"port":443,"exposed":true,"process":"w3wp","probe":{"kind":"tls","ok":true,"tlsVersion":"TLS 1.2","keyExchange":"ECDHE","certSignatureAlgorithm":"sha256RSA","certKeyAlgorithm":"RSA","certKeyBits":2048}},
                  {"port":8443,"exposed":false,"probe":{"kind":"tls","ok":true,"tlsVersion":"TLS 1.3","keyExchange":"X25519MLKEM768"}},
                  {"port":3389,"exposed":true,"probe":{"kind":"rdp","ok":true,"rdpSecurity":"standard"}},
                  {"port":135,"exposed":true}
                ],
                "containers":{"engines":[{"name":"docker","version":"29.2.0","osType":"windows","isolation":"process","remoteApi":"tcp://0.0.0.0:2375","remoteApiTls":false}],
                  "items":[{"name":"web","image":"nginx:1.25","runtimes":[{"name":"openssl","version":"3.0.11"}]},
                           {"name":"legacy","image":"python:2.7","runtimes":[{"name":"openssl","version":"1.1.1n"},{"name":"python","version":"2.7.18"}]}]}}"#,
        );
        assert_eq!(find(&c, "TLS:443").pqc_status, "classical_secure");
        assert_eq!(find(&c, "TLS:443").severity, "medium");
        assert_eq!(find(&c, "TLS:8443").pqc_status, "hybrid");
        assert_eq!(find(&c, "RDP:3389").pqc_status, "classical_weak");
        assert_eq!(find(&c, "remote API").severity, "critical");
        assert_eq!(find(&c, "container web").pqc_status, "classical_secure");
        assert_eq!(find(&c, "container legacy").pqc_status, "classical_weak");
    }

    #[test]
    fn sql_server_tds_listeners() {
        // Shapes produced by qw-agent's TDS probe against real SQL Server
        // 2022 / 2025 containers (deploy/agent/test/probe-listener.ps1).
        let c = classify_json(
            r#"{"scanMode":"active","listeners":[
                {"port":1433,"exposed":true,"process":"sqlservr","probe":{"kind":"tls","ok":true,"startTls":"tds","service":"sqlserver",
                  "tdsEncryption":"off","serverVersion":"16.0.4325","tdsStrict":false,"tlsVersion":"TLS 1.2","keyExchange":"X25519",
                  "cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","certSignatureAlgorithm":"sha256RSA","certKeyAlgorithm":"RSA","certKeyBits":3072}},
                {"port":14330,"exposed":false,"process":"sqlservr","probe":{"kind":"tls","ok":true,"startTls":"tds",
                  "tdsEncryption":"required","serverVersion":"16.0.4325","tlsVersion":"TLS 1.2","keyExchange":"X25519",
                  "certSignatureAlgorithm":"sha256ECDSA","certKeyAlgorithm":"ECC","certKeyBits":384}},
                {"port":14331,"exposed":false,"process":"sqlservr","probe":{"kind":"tls","ok":true,"startTls":"tds",
                  "tdsEncryption":"strict","tdsStrict":true,"tlsVersion":"TLS 1.3","keyExchange":"X25519MLKEM768"}},
                {"port":14332,"exposed":true,"process":"sqlservr","probe":{"kind":"tls","ok":true,"startTls":"tds",
                  "tdsEncryption":"not_supported","serverVersion":"15.0.2000"}},
                {"port":14333,"exposed":true,"process":"sqlservr","probe":{"kind":"tls","ok":true,"startTls":"tds",
                  "tdsEncryption":"required","tlsVersion":"TLS 1.0","keyExchange":"ECDHE"}}
            ]}"#,
        );
        let off = find(&c, "SQL Server:1433");
        assert_eq!(off.pqc_status, "classical_weak");
        assert_eq!(off.severity, "medium");
        assert!(off.detail.contains("encryption off"), "{}", off.detail);
        let req = find(&c, "SQL Server:14330");
        assert_eq!(req.pqc_status, "classical_secure");
        assert_eq!(req.severity, "low");
        assert!(req
            .detail
            .contains("SQL Server 16.0.4325, encryption required"));
        let strict = find(&c, "SQL Server:14331");
        assert_eq!(strict.pqc_status, "hybrid");
        assert!(strict.detail.contains("TDS 8.0 strict accepted"));
        let plain = find(&c, "SQL Server:14332");
        assert_eq!(plain.pqc_status, "classical_weak");
        assert_eq!(plain.severity, "high");
        assert_eq!(plain.algorithm.as_deref(), Some("plaintext"));
        assert!(plain.detail.starts_with("Plaintext"), "{}", plain.detail);
        assert_eq!(find(&c, "SQL Server:14333").severity, "high");
        assert!(c.iter().all(|x| !x.name.starts_with("TLS:")));
    }

    #[test]
    fn runtimes_are_grouped() {
        let c = classify_json(
            r#"{"runtimes":[
                {"name":"openssl","version":"1.1.1k","path":"C:/A/libcrypto-1_1-x64.dll","source":"bundled"},
                {"name":"openssl","version":"1.1.1k","path":"C:/B/libcrypto-1_1-x64.dll","source":"bundled"},
                {"name":"go","version":"go1.24.2"}]}"#,
        );
        let ossl: Vec<_> = c.iter().filter(|x| x.name.starts_with("OpenSSL")).collect();
        assert_eq!(ossl.len(), 1);
        assert!(ossl[0].detail.contains("2 locations"));
        assert_eq!(find(&c, "Go 1.24.2").pqc_status, "pqc_ready");
    }

    #[test]
    fn os_crypto_unknown_is_silent() {
        assert!(classify_json(r#"{"osCrypto":{"provider":"CNG"}}"#).is_empty());
        let c = classify_json(r#"{"osCrypto":{"provider":"CNG","mlKem":true,"mlDsa":true}}"#);
        assert_eq!(c[0].pqc_status, "pqc_ready");
        let c = classify_json(r#"{"osCrypto":{"provider":"CNG","mlKem":false,"mlDsa":false}}"#);
        assert_eq!(c[0].pqc_status, "classical_secure");
    }

    #[test]
    fn v1_report_has_no_host_sections() {
        assert!(classify_json(r#"{"hostname":"x","tpm":{"present":true}}"#).is_empty());
    }
}
