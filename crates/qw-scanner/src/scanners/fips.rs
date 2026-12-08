//! FIPS-build and FIPS-mode signals.
//!
//! Module assurance (`qw-assurance`) only claims a FIPS 140 validation when
//! the deployment is known to run the validated *build* of a module (the
//! OpenSSL FIPS provider, BoringCrypto, the Go Cryptographic Module, ...), not
//! just a library of the same name. This module reads the evidence for that
//! from the artifacts the binary, image and dependency scanners already open,
//! and from the text a host agent reports:
//!
//! | Signal (`kind`) | Detected from | Basis |
//! |---|---|---|
//! | `openssl-fips-provider` | `fips.so` / `fips.dll` / `fips.dylib` containing the provider's name string ("OpenSSL FIPS Provider", or a vendor's, e.g. "Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider"); version from the provider's standalone version string | measured (name only: inferred) |
//! | `openssl-fips-provider` | `openssl list -providers` output (name, version, `status: active`) | measured (inactive: inferred) |
//! | `openssl-fips-config` | `openssl.cnf` that includes `fipsmodule.cnf` and lists / activates the `fips` provider | measured |
//! | `openssl-fips-default-properties` | `default_properties = fips=yes` in `openssl.cnf` | measured |
//! | `openssl-fips-module-config` | `fipsmodule.cnf` with a `module-mac` (the output of `openssl fipsinstall`) | measured |
//! | `openssl-fips-object-module` | "OpenSSL FIPS Object Module x.y.z" in a 1.0.x build (measured); `FIPS_mode_set` without it, or a `-fips` version suffix (inferred) | measured / inferred |
//! | `boringcrypto` | BoringSSL FIPS module symbols / self-test markers (`BORINGSSL_bcm_power_on_self_test`, `BORINGSSL_integrity_test`, `BORINGSSL_FIPS…`) | measured |
//! | `go-boringcrypto` | Go build info `GOEXPERIMENT=boringcrypto`, or the `crypto/internal/boring/sig.BoringCrypto` marker | measured |
//! | `go-fips140` | Go build info `GOFIPS140=v1.0.0` (the frozen Go Cryptographic Module), a `crypto/internal/fips140/v1.0.0…` package path, `DefaultGODEBUG` `fips140=on|only` | measured |
//! | `aws-lc-fips` | "AWS-LC FIPS x.y.z" version string, the `aws_lc_fips_…` symbol prefix of the `aws-lc-fips-sys` crate (measured); `aws-lc-fips-sys` in `Cargo.lock` (inferred) | measured / inferred |
//! | `wolfssl-fips` | wolfCrypt FIPS API symbols (`wolfCrypt_GetStatus_fips`, …) and the in-core integrity error string | measured |
//! | `nss-fips-mode` | an NSS `pkcs11.txt` whose internal module is "NSS Internal FIPS PKCS #11 Module" / has the `fips` flag | measured |
//! | `bc-fips` / `bctls-fips` | `org.bouncycastle:bc-fips` / `bctls-fips` jar metadata (measured); the artifact in a `pom.xml` (inferred) | measured / inferred |
//! | `sunpkcs11-nss-fips` | `java.security` registering SunPKCS11 with `nss.fips.cfg` (measured); RHEL's `fips.provider.N` lines, which apply only in OS FIPS mode (inferred) | measured / inferred |
//! | `os-fips-policy` | `/proc/sys/crypto/fips_enabled`, `/etc/crypto-policies/config`, Windows `FipsAlgorithmPolicy\Enabled` (host agents) | measured, OS scope |
//!
//! An OS policy signal has [`Scope::OsPolicy`]: it is recorded, but module
//! assurance never treats it as evidence that a module is the validated build.

use regex::bytes::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

/// Finding metadata key: the signals for the finding's module, as a JSON
/// array of [`FipsSignal`]. Also kept in a stored finding's evidence trail.
pub const META_KEY: &str = crate::types::FIPS_SIGNALS_KEY;
/// Detection `extra` key: one signal, as JSON.
pub(crate) const EXTRA_KEY: &str = "fips_signal";
/// Detection component of an OS policy signal (not a library).
pub const OS_POLICY_COMPONENT: &str = "os-fips-policy";

/// Signal kinds.
pub mod kind {
    pub const OPENSSL_PROVIDER: &str = "openssl-fips-provider";
    pub const OPENSSL_CONFIG: &str = "openssl-fips-config";
    pub const OPENSSL_DEFAULT_PROPERTIES: &str = "openssl-fips-default-properties";
    pub const OPENSSL_MODULE_CONFIG: &str = "openssl-fips-module-config";
    pub const OPENSSL_FOM: &str = "openssl-fips-object-module";
    pub const BORINGCRYPTO: &str = "boringcrypto";
    pub const GO_BORINGCRYPTO: &str = "go-boringcrypto";
    pub const GO_FIPS140: &str = "go-fips140";
    pub const AWS_LC_FIPS: &str = "aws-lc-fips";
    pub const WOLFSSL_FIPS: &str = "wolfssl-fips";
    pub const NSS_FIPS_MODE: &str = "nss-fips-mode";
    pub const BC_FIPS: &str = "bc-fips";
    pub const BCTLS_FIPS: &str = "bctls-fips";
    pub const SUNPKCS11_NSS_FIPS: &str = "sunpkcs11-nss-fips";
    pub const OS_POLICY: &str = "os-fips-policy";
}

/// Read directly, or deduced (same JSON as `qw_assurance::SignalBasis`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Basis {
    Measured,
    #[default]
    Inferred,
}

/// One module, or the OS policy (same JSON as `qw_assurance::SignalScope`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    #[default]
    Module,
    OsPolicy,
}

/// One FIPS signal. The JSON shape is the one `qw_assurance::FipsSignal`
/// reads.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(default)]
pub struct FipsSignal {
    pub kind: String,
    pub scope: Scope,
    /// Component id the signal is about (`openssl`, `go`, `boringssl`, ...).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// The module's own name, when the artifact states it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The module version the signal states.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub basis: Basis,
    pub evidence: String,
    /// File path, command or registry value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// OS policy: on / off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
}

impl FipsSignal {
    fn module(kind: &str, module: &str, basis: Basis, evidence: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            scope: Scope::Module,
            module: Some(module.into()),
            basis,
            evidence: evidence.into(),
            ..Default::default()
        }
    }
    fn at(mut self, source: &str) -> Self {
        self.source = Some(source.to_string());
        self
    }
    fn named(mut self, name: Option<String>) -> Self {
        self.name = name;
        self
    }
    fn version(mut self, v: Option<String>) -> Self {
        self.version = v;
        self
    }
    /// An OS FIPS policy reading.
    pub fn os_policy(enabled: Option<bool>, source: &str, evidence: impl Into<String>) -> Self {
        Self {
            kind: kind::OS_POLICY.into(),
            scope: Scope::OsPolicy,
            basis: Basis::Measured,
            evidence: evidence.into(),
            source: Some(source.into()),
            enabled,
            ..Default::default()
        }
    }
    pub fn is_measured(&self) -> bool {
        self.basis == Basis::Measured
    }
    /// One-line description for finding text.
    pub fn summary(&self) -> String {
        let mut s = format!(
            "{} ({})",
            self.kind,
            match self.basis {
                Basis::Measured => "measured",
                Basis::Inferred => "inferred",
            }
        );
        if let Some(v) = &self.version {
            s.push_str(&format!(" version {v}"));
        }
        s
    }
}

/// Signals as the JSON array stored under [`META_KEY`].
pub fn to_json(signals: &[FipsSignal]) -> String {
    serde_json::to_string(signals).unwrap_or_else(|_| "[]".into())
}

/// Parse a [`META_KEY`] value (unknown fields ignored; junk yields nothing).
pub fn from_json(text: &str) -> Vec<FipsSignal> {
    serde_json::from_str(text.trim()).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Binary markers
// ---------------------------------------------------------------------------

struct Patterns {
    provider_version: regex::Regex,
    aws_version: Regex,
    aws_crate: Regex,
    fom: Regex,
    go_module_path: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        provider_version: regex::Regex::new(
            r"^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z][0-9A-Za-z.+~]*)?$",
        )
        .expect("static regex"),
        aws_version: Regex::new(r"AWS-LC FIPS (\d+\.\d+\.\d+)").expect("static regex"),
        aws_crate: Regex::new(r"aws_lc_fips_(\d+)_(\d+)_(\d+)_[A-Za-z]").expect("static regex"),
        fom: Regex::new(r"OpenSSL FIPS Object Module (\d+\.\d+(?:\.\d+)?)").expect("static regex"),
        go_module_path: Regex::new(r"crypto/internal/fips140/v(\d+\.\d+\.\d+)")
            .expect("static regex"),
    })
}

fn has(data: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(data, needle).is_some()
}

/// NUL / control-delimited printable strings of `data` (like `strings`),
/// only those containing `needle` (case-sensitive) or, with `None`, all of
/// at least `min` bytes.
fn strings_with<'a>(data: &'a [u8], needle: Option<&[u8]>, min: usize) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, &b) in data.iter().chain(std::iter::once(&0u8)).enumerate() {
        let printable = (0x20..0x7f).contains(&b);
        match (printable, start) {
            (true, None) => start = Some(i),
            (false, Some(s)) => {
                let run = &data[s..i];
                if run.len() >= min && needle.is_none_or(|n| has(run, n)) {
                    if let Ok(t) = std::str::from_utf8(run) {
                        out.push(t);
                    }
                }
                start = None;
            }
            _ => {}
        }
    }
    out
}

/// Is this file an OpenSSL 3 provider module named like the FIPS provider?
pub fn is_openssl_provider_name(basename: &str) -> bool {
    matches!(
        basename.to_ascii_lowercase().as_str(),
        "fips.so" | "fips.dll" | "fips.dylib"
    )
}

/// The OpenSSL 3.x FIPS provider file (`fips.so` / `fips.dll` /
/// `fips.dylib`). Measured when the binary carries the provider's name
/// string; then the provider's own version is the standalone version string
/// (`OPENSSL_VERSION_STR` / `OPENSSL_FULL_VERSION_STR`, e.g. `3.1.2` or
/// RHEL's `3.0.7-cda111b5812c30d4`) when exactly one release appears.
pub fn openssl_provider(path: &str, data: &[u8]) -> FipsSignal {
    let names = strings_with(data, Some(b"OpenSSL FIPS Provider"), 21);
    let Some(name) = names.first().map(|n| n.trim().to_string()) else {
        return FipsSignal::module(
            kind::OPENSSL_PROVIDER,
            "openssl",
            Basis::Inferred,
            "provider module named like the FIPS provider, without the provider's name string",
        )
        .at(path);
    };
    let version = provider_version(data);
    let evidence = match &version {
        Some(v) => format!("provider binary names itself \"{name}\" and carries version {v}"),
        None => format!(
            "provider binary names itself \"{name}\"; its version string is absent or ambiguous"
        ),
    };
    FipsSignal::module(kind::OPENSSL_PROVIDER, "openssl", Basis::Measured, evidence)
        .named(Some(name))
        .version(version)
        .at(path)
}

fn provider_version(data: &[u8]) -> Option<String> {
    let re = &patterns().provider_version;
    let mut cands: Vec<&str> = strings_with(data, None, 5)
        .into_iter()
        .filter(|s| {
            re.captures(s)
                .and_then(|c| c.get(1)?.as_str().parse::<u32>().ok())
                .is_some_and(|major| major >= 3)
        })
        .collect();
    cands.sort_by_key(|s| std::cmp::Reverse(s.len()));
    cands.dedup();
    let longest = *cands.first()?;
    // OPENSSL_VERSION_STR and OPENSSL_FULL_VERSION_STR: one release, the
    // full string extending the short one.
    cands
        .iter()
        .all(|c| longest == *c || longest.starts_with(&format!("{c}-")))
        .then(|| longest.to_string())
}

/// FIPS markers inside an executable / shared object (other than the
/// OpenSSL 3 provider file). Each signal's `module` is the component id it
/// belongs to.
pub fn binary_markers(data: &[u8]) -> Vec<FipsSignal> {
    let mut out = Vec::new();

    // AWS-LC first: its FIPS module keeps BoringSSL's BORINGSSL_bcm_* names.
    let p = patterns();
    let aws_ver = p
        .aws_version
        .captures(data)
        .and_then(|c| c.get(1))
        .map(|m| String::from_utf8_lossy(m.as_bytes()).to_string());
    let aws_crate = p.aws_crate.captures(data).map(|c| {
        (1..=3)
            .filter_map(|i| c.get(i))
            .map(|m| String::from_utf8_lossy(m.as_bytes()).to_string())
            .collect::<Vec<_>>()
            .join(".")
    });
    let aws = aws_ver.is_some() || aws_crate.is_some();
    if let Some(v) = &aws_ver {
        out.push(
            FipsSignal::module(
                kind::AWS_LC_FIPS,
                "aws-lc",
                Basis::Measured,
                format!("version string \"AWS-LC FIPS {v}\" (only FIPS builds report it)"),
            )
            .version(Some(v.clone())),
        );
    }
    if let Some(cv) = &aws_crate {
        out.push(FipsSignal::module(
            kind::AWS_LC_FIPS,
            "aws-lc",
            Basis::Measured,
            format!("aws_lc_fips_{}_ symbol prefix of the aws-lc-fips-sys {cv} crate (the crate version is not the module version)", cv.replace('.', "_")),
        ));
    }

    // BoringSSL FIPS module (not AWS-LC, not Go's boringcrypto syso).
    const BORING: &[&str] = &[
        "BORINGSSL_bcm_power_on_self_test",
        "BORINGSSL_integrity_test",
        "BORINGSSL_bcm_text_hash",
        "BORINGSSL_FIPS",
    ];
    let go_boring = has(data, b"_goboringcrypto_") || has(data, b"crypto/internal/boring/sig.");
    if !aws && !go_boring {
        let hits: Vec<&str> = BORING
            .iter()
            .copied()
            .filter(|m| has(data, m.as_bytes()))
            .collect();
        if !hits.is_empty() {
            out.push(FipsSignal::module(
                kind::BORINGCRYPTO,
                "boringssl",
                Basis::Measured,
                format!("BoringSSL FIPS module markers: {}", hits.join(", ")),
            ));
        }
    }

    // wolfCrypt FIPS.
    const WOLF: &[&str] = &[
        "wolfCrypt_GetStatus_fips",
        "wolfCrypt_SetCb_fips",
        "wolfCrypt_GetVersion_fips",
        "In Core Integrity check FIPS error",
    ];
    let hits: Vec<&str> = WOLF
        .iter()
        .copied()
        .filter(|m| has(data, m.as_bytes()))
        .collect();
    if !hits.is_empty() {
        out.push(FipsSignal::module(
            kind::WOLFSSL_FIPS,
            "wolfssl",
            Basis::Measured,
            format!("wolfCrypt FIPS markers: {}", hits.join(", ")),
        ));
    }

    // OpenSSL 1.0.x with the FIPS Object Module (2.0.x).
    let fom = p
        .fom
        .captures(data)
        .and_then(|c| c.get(1))
        .map(|m| String::from_utf8_lossy(m.as_bytes()).to_string());
    if let Some(v) = fom {
        out.push(
            FipsSignal::module(
                kind::OPENSSL_FOM,
                "openssl",
                Basis::Measured,
                format!("\"OpenSSL FIPS Object Module {v}\" marker (FIPS_mode API linked)"),
            )
            .named(Some("OpenSSL FIPS Object Module".into()))
            .version(Some(v)),
        );
    } else if has(data, b"FIPS_mode_set") && has(data, b"FIPS_mode") {
        out.push(FipsSignal::module(
            kind::OPENSSL_FOM,
            "openssl",
            Basis::Inferred,
            "FIPS_mode / FIPS_mode_set API present without the FIPS Object Module marker (every 1.0.x build exports it)",
        ));
    }
    out
}

/// A `-fips` suffix on an OpenSSL version text ("OpenSSL 1.0.2k-fips  26 Jan
/// 2017"): a vendor FIPS-capable build. Inferred: the suffix does not show
/// FIPS mode is on.
pub fn openssl_version_suffix(version_text: &str) -> Option<FipsSignal> {
    let lower = version_text.to_ascii_lowercase();
    lower.contains("-fips").then(|| {
        FipsSignal::module(
            kind::OPENSSL_FOM,
            "openssl",
            Basis::Inferred,
            format!(
                "version text \"{}\" marks a FIPS-capable vendor build",
                version_text.trim()
            ),
        )
    })
}

/// Go build info (`settings` from `debug/buildinfo`) and the binary's
/// package paths. Returns `(boringcrypto, fips140)` signals.
pub fn go_signals(
    settings: &[(String, String)],
    data: &[u8],
) -> (Option<FipsSignal>, Option<FipsSignal>) {
    let get = |k: &str| {
        settings
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
    };
    let boring =
        if get("GOEXPERIMENT").is_some_and(|v| v.split(',').any(|e| e == "boringcrypto")) {
            Some("build setting GOEXPERIMENT=boringcrypto")
        } else if has(data, b"crypto/internal/boring/sig.BoringCrypto") {
            Some("crypto/internal/boring/sig.BoringCrypto marker")
        } else {
            None
        }
        .map(|why| {
            let mut ev = why.to_string();
            if has(data, b"crypto/internal/boring/sig.FIPSOnly") {
                ev.push_str("; crypto/tls/fipsonly linked (FIPS-only TLS)");
            }
            FipsSignal::module(kind::GO_BORINGCRYPTO, "boringssl", Basis::Measured, ev)
                .named(Some("BoringCrypto".into()))
        });

    let godebug_mode = get("DefaultGODEBUG").and_then(|g| {
        g.split(',')
            .find(|kv| kv.starts_with("fips140="))
            .map(str::to_string)
    });
    let gofips = get("GOFIPS140").filter(|v| !v.is_empty() && *v != "off");
    let path_ver = patterns()
        .go_module_path
        .captures(data)
        .and_then(|c| c.get(1))
        .map(|m| String::from_utf8_lossy(m.as_bytes()).to_string());
    // GOFIPS140=v1.0.0 (or v1.0.0-c2097c7c): a frozen, validated snapshot.
    let set_ver = gofips.and_then(|v| {
        let v = v.strip_prefix('v')?;
        let head = v.split('-').next().unwrap_or(v);
        (head.split('.').count() == 3 && head.split('.').all(|p| p.parse::<u32>().is_ok()))
            .then(|| head.to_string())
    });
    let fips140 = if gofips.is_some() || path_ver.is_some() || godebug_mode.is_some() {
        let mut ev = Vec::new();
        if let Some(v) = gofips {
            ev.push(format!("build setting GOFIPS140={v}"));
            if set_ver.is_none() {
                ev.push(
                    "not a frozen module snapshot: the in-tree module is not a validated version"
                        .into(),
                );
            }
        }
        if let Some(v) = &path_ver {
            ev.push(format!("package path crypto/internal/fips140/v{v}"));
        }
        if let Some(m) = &godebug_mode {
            ev.push(format!("DefaultGODEBUG {m}"));
        }
        let version = set_ver.or(path_ver);
        Some(
            FipsSignal::module(kind::GO_FIPS140, "go", Basis::Measured, ev.join("; "))
                .named(
                    version
                        .as_ref()
                        .map(|_| "Go Cryptographic Module".to_string()),
                )
                .version(version),
        )
    } else {
        None
    };
    (boring, fips140)
}

// ---------------------------------------------------------------------------
// Configuration files and command output
// ---------------------------------------------------------------------------

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Is `path` a configuration file one of the parsers below reads?
pub fn is_config_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    let name = basename(&lower);
    matches!(
        name,
        "openssl.cnf" | "openssl-fips.cnf" | "fipsmodule.cnf" | "java.security" | "pkcs11.txt"
    ) || lower.ends_with("crypto-policies/config")
        || lower.ends_with("proc/sys/crypto/fips_enabled")
}

/// Signals from one configuration file (see [`is_config_path`]).
pub fn config_signals(path: &str, text: &str) -> Vec<FipsSignal> {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    let name = basename(&lower);
    match name {
        "fipsmodule.cnf" => fipsmodule_cnf(path, text).into_iter().collect(),
        "openssl.cnf" | "openssl-fips.cnf" => openssl_cnf(path, text),
        "java.security" => java_security(path, text),
        "pkcs11.txt" => nss_pkcs11_txt(path, text).into_iter().collect(),
        "config" if lower.ends_with("crypto-policies/config") => {
            crypto_policies(path, text).into_iter().collect()
        }
        "fips_enabled" => fips_enabled(path, text).into_iter().collect(),
        _ => Vec::new(),
    }
}

/// `[section]` → `key = value` lines (comments and blanks dropped; keys
/// lowercase; `.include` lines kept under the key `.include`).
fn ini(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut sect = String::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sect = s.trim().to_string();
            continue;
        }
        if let Some(rest) = line.strip_prefix(".include") {
            let target = rest.trim().trim_start_matches('=').trim();
            out.push((sect.clone(), ".include".into(), target.to_string()));
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.push((
                sect.clone(),
                k.trim().to_ascii_lowercase(),
                v.trim().to_string(),
            ));
        }
    }
    out
}

fn truthy(v: &str) -> bool {
    matches!(
        v.trim().to_ascii_lowercase().as_str(),
        "1" | "yes" | "true" | "on"
    )
}

/// `openssl.cnf`: the FIPS provider included / listed / activated, and
/// `default_properties = fips=yes`.
pub fn openssl_cnf(path: &str, text: &str) -> Vec<FipsSignal> {
    let kv = ini(text);
    let mut out = Vec::new();
    let include = kv
        .iter()
        .find(|(_, k, v)| k == ".include" && v.to_ascii_lowercase().contains("fipsmodule.cnf"))
        .map(|(_, _, v)| v.clone());
    // `fips = fips_sect` in a provider list section.
    let listed = kv
        .iter()
        .find(|(_, k, _)| k == "fips")
        .map(|(s, _, v)| (s.clone(), v.clone()));
    let activated = listed.as_ref().is_some_and(|(_, sect)| {
        kv.iter()
            .any(|(s, k, v)| s == sect && k == "activate" && truthy(v))
    });
    if include.is_some() || listed.is_some() {
        let mut ev = Vec::new();
        if let Some(i) = &include {
            ev.push(format!(".include {i}"));
        }
        if let Some((s, v)) = &listed {
            ev.push(format!("[{s}] fips = {v}"));
        }
        if activated {
            ev.push("activate = 1".into());
        } else if include.is_some() {
            ev.push("activation from the included fipsmodule.cnf".into());
        }
        // Listed without the module config and without activation: the
        // provider is only named, not loaded.
        let basis = if activated || (include.is_some() && listed.is_some()) {
            Basis::Measured
        } else {
            Basis::Inferred
        };
        out.push(
            FipsSignal::module(kind::OPENSSL_CONFIG, "openssl", basis, ev.join("; ")).at(path),
        );
    }
    if let Some((s, _, v)) = kv.iter().find(|(_, k, v)| {
        k == "default_properties" && v.replace(' ', "").to_ascii_lowercase().contains("fips=yes")
    }) {
        out.push(
            FipsSignal::module(
                kind::OPENSSL_DEFAULT_PROPERTIES,
                "openssl",
                Basis::Measured,
                format!("[{s}] default_properties = {v}"),
            )
            .at(path),
        );
    }
    out
}

/// `fipsmodule.cnf` written by `openssl fipsinstall`: a `module-mac` means
/// the provider was installed and its integrity value recorded.
pub fn fipsmodule_cnf(path: &str, text: &str) -> Option<FipsSignal> {
    let kv = ini(text);
    let mac = kv.iter().any(|(_, k, _)| k == "module-mac");
    if !mac {
        return None;
    }
    let status = kv
        .iter()
        .find(|(_, k, _)| k == "install-status")
        .map(|(_, _, v)| format!("; install-status = {v}"))
        .unwrap_or_default();
    Some(
        FipsSignal::module(
            kind::OPENSSL_MODULE_CONFIG,
            "openssl",
            Basis::Measured,
            format!("fipsmodule.cnf with module-mac (openssl fipsinstall ran){status}"),
        )
        .at(path),
    )
}

/// `openssl list -providers` output. A FIPS provider that is listed as
/// active is measured; listed but not active is inferred.
pub fn openssl_list_providers(text: &str) -> Vec<FipsSignal> {
    let mut out = Vec::new();
    let mut cur: Option<(String, Option<String>, Option<String>)> = None;
    let mut flush = |c: Option<(String, Option<String>, Option<String>)>| {
        let Some((name, version, status)) = c else {
            return;
        };
        if !name.to_ascii_lowercase().contains("fips") {
            return;
        }
        let active = status.as_deref().map(str::to_ascii_lowercase) == Some("active".into());
        out.push(
            FipsSignal::module(
                kind::OPENSSL_PROVIDER,
                "openssl",
                if active {
                    Basis::Measured
                } else {
                    Basis::Inferred
                },
                format!(
                    "openssl list -providers: \"{name}\"{}, status {}",
                    version
                        .as_deref()
                        .map(|v| format!(" version {v}"))
                        .unwrap_or_default(),
                    status.as_deref().unwrap_or("not reported")
                ),
            )
            .named(Some(name))
            .version(version)
            .at("openssl list -providers"),
        );
    };
    for line in text.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("name:") {
            if let Some(c) = cur.as_mut() {
                c.0 = v.trim().to_string();
            }
        } else if let Some(v) = t.strip_prefix("version:") {
            if let Some(c) = cur.as_mut() {
                c.1 = Some(v.trim().to_string());
            }
        } else if let Some(v) = t.strip_prefix("status:") {
            if let Some(c) = cur.as_mut() {
                c.2 = Some(v.trim().to_string());
            }
        } else if !t.is_empty() && !t.ends_with(':') && !t.contains(':') {
            // A provider id line ("fips", "default").
            flush(cur.take());
            cur = Some((t.to_string(), None, None));
        }
    }
    flush(cur.take());
    out
}

/// `java.security`: SunPKCS11 configured with NSS in FIPS mode.
pub fn java_security(path: &str, text: &str) -> Vec<FipsSignal> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('#') {
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let (k, v) = (k.trim(), v.trim());
        let nss_fips = v.contains("SunPKCS11-NSS-FIPS")
            || (v.starts_with("SunPKCS11") && v.contains("nss.fips.cfg"));
        if !nss_fips {
            continue;
        }
        let (basis, why) = if k.starts_with("security.provider.") {
            (Basis::Measured, "registered as a security provider")
        } else if k.starts_with("fips.provider.") {
            (
                Basis::Inferred,
                "RHEL fips.provider list: applies only when the OS is in FIPS mode",
            )
        } else {
            continue;
        };
        out.push(
            FipsSignal::module(
                kind::SUNPKCS11_NSS_FIPS,
                "nss",
                basis,
                format!("{k}={v} ({why})"),
            )
            .at(path),
        );
        if basis == Basis::Measured {
            break;
        }
    }
    // One signal is enough: prefer the measured one.
    out.sort_by_key(|s| s.basis);
    out.truncate(1);
    out
}

/// NSS `pkcs11.txt`: the internal module in FIPS mode.
pub fn nss_pkcs11_txt(path: &str, text: &str) -> Option<FipsSignal> {
    let fips_name = text
        .lines()
        .any(|l| l.contains("NSS Internal FIPS PKCS #11 Module"));
    let fips_flag = text.lines().any(|l| {
        let l = l.trim();
        l.starts_with("NSS=")
            && l.to_ascii_lowercase()
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == "fips")
    });
    (fips_name || fips_flag).then(|| {
        FipsSignal::module(
            kind::NSS_FIPS_MODE,
            "nss",
            Basis::Measured,
            if fips_name {
                "NSS database's internal module is \"NSS Internal FIPS PKCS #11 Module\""
            } else {
                "NSS database's internal module carries the fips flag"
            },
        )
        .at(path)
    })
}

/// RHEL / Fedora `crypto-policies/config` (the policy `update-crypto-policies
/// --set` wrote). OS scope.
pub fn crypto_policies(path: &str, text: &str) -> Option<FipsSignal> {
    let policy = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))?;
    let on = policy.split(':').next() == Some("FIPS");
    Some(FipsSignal::os_policy(
        Some(on),
        path,
        format!("system-wide crypto policy {policy}"),
    ))
}

/// `/proc/sys/crypto/fips_enabled`. OS scope.
pub fn fips_enabled(path: &str, text: &str) -> Option<FipsSignal> {
    let v = text.trim();
    let on = match v {
        "1" => true,
        "0" => false,
        _ => return None,
    };
    Some(FipsSignal::os_policy(
        Some(on),
        path,
        format!("kernel FIPS mode fips_enabled = {v}"),
    ))
}

/// `Cargo.lock` packages that are FIPS builds: `(package, version, signal)`.
/// Inferred: a lockfile lists every package any feature could pull in.
pub fn cargo_lock(path: &str, text: &str) -> Vec<(String, Option<String>, FipsSignal)> {
    let mut out = Vec::new();
    for pkg in text.split("[[package]]").skip(1) {
        let get = |k: &str| {
            pkg.lines().find_map(|l| {
                let (key, v) = l.split_once('=')?;
                (key.trim() == k).then(|| v.trim().trim_matches('"').to_string())
            })
        };
        let (Some(name), version) = (get("name"), get("version")) else {
            continue;
        };
        if name == "aws-lc-fips-sys" {
            let sig = FipsSignal::module(
                kind::AWS_LC_FIPS,
                "aws-lc",
                Basis::Inferred,
                format!(
                    "Cargo.lock resolves aws-lc-fips-sys {} (a lockfile lists packages for every feature; the crate version is not the module version)",
                    version.as_deref().unwrap_or("?")
                ),
            )
            .at(path);
            out.push((name, version, sig));
        }
    }
    out
}

/// Bouncy Castle FIPS jars by Maven coordinates (`org.bouncycastle:bc-fips`,
/// `bctls-fips`). `measured`: read from the jar's own metadata.
pub fn bouncycastle_maven(
    group: &str,
    artifact: &str,
    version: Option<&str>,
    measured: bool,
) -> Option<FipsSignal> {
    if group != "org.bouncycastle" {
        return None;
    }
    let a = artifact.to_ascii_lowercase();
    let basis = if measured {
        Basis::Measured
    } else {
        Basis::Inferred
    };
    if a == "bc-fips" || a.starts_with("bc-fips-") {
        Some(
            FipsSignal::module(
                kind::BC_FIPS,
                "bouncycastle",
                basis,
                format!(
                    "{group}:{artifact}{} (the BC-FJA FIPS module jar)",
                    version.map(|v| format!(":{v}")).unwrap_or_default()
                ),
            )
            .version(version.map(str::to_string)),
        )
    } else if a == "bctls-fips" {
        // The FIPS JSSE provider runs on bc-fips; its own version is not the
        // module's.
        Some(FipsSignal::module(
            kind::BCTLS_FIPS,
            "bouncycastle",
            basis,
            format!(
                "{group}:{artifact}{} (TLS API for the BC-FJA module; not the module itself)",
                version.map(|v| format!(":{v}")).unwrap_or_default()
            ),
        ))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Configuration fixtures: synthetic files written for these tests, using
    // the directives and output format of the real tools (OpenSSL 3.x
    // `fipsinstall` / `list -providers`, RHEL crypto-policies, NSS, OpenJDK).
    const OPENSSL_CNF: &str = include_str!("../../tests/fixtures/fips/openssl.cnf");
    const OPENSSL_CNF_PROPS: &str =
        include_str!("../../tests/fixtures/fips/openssl-default-properties.cnf");
    const FIPSMODULE_CNF: &str = include_str!("../../tests/fixtures/fips/fipsmodule.cnf");
    const LIST_PROVIDERS: &str =
        include_str!("../../tests/fixtures/fips/openssl-list-providers.txt");
    const LIST_PROVIDERS_RHEL: &str =
        include_str!("../../tests/fixtures/fips/openssl-list-providers-rhel9.txt");
    const JAVA_SECURITY: &str = include_str!("../../tests/fixtures/fips/java.security");
    const PKCS11_TXT: &str = include_str!("../../tests/fixtures/fips/pkcs11.txt");
    const CRYPTO_POLICIES: &str = include_str!("../../tests/fixtures/fips/crypto-policies-config");
    const CARGO_LOCK: &str = include_str!("../../tests/fixtures/fips/Cargo.lock.fixture");

    /// Synthetic ELF blob: a header, then `body` (the real marker strings).
    fn elf(body: &[u8]) -> Vec<u8> {
        let mut v = b"\x7fELF\x02\x01\x01\0".to_vec();
        v.extend_from_slice(&[0u8; 56]);
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn openssl_provider_binary() {
        // Synthetic fips.so: the provider's name (FIPS_VENDOR) and
        // OPENSSL_VERSION_STR / OPENSSL_FULL_VERSION_STR as NUL-terminated
        // strings, among unrelated ones.
        let so = elf(
            b"\0fips\0OpenSSL FIPS Provider\0\x003.1.2\0\x003.1.2\0libc.so.6\0HMAC\0SHA2-256\0",
        );
        let s = openssl_provider("usr/lib64/ossl-modules/fips.so", &so);
        assert!(s.is_measured());
        assert_eq!(s.name.as_deref(), Some("OpenSSL FIPS Provider"));
        assert_eq!(s.version.as_deref(), Some("3.1.2"));
        assert_eq!(s.module.as_deref(), Some("openssl"));
        // RHEL 9 names its provider and carries a build-hash version.
        let rhel = elf(b"\0Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider\0\x003.0.7\0\x003.0.7-cda111b5812c30d4\0");
        let s = openssl_provider("usr/lib64/ossl-modules/fips.so", &rhel);
        assert_eq!(
            s.name.as_deref(),
            Some("Red Hat Enterprise Linux 9 - OpenSSL FIPS Provider")
        );
        assert_eq!(s.version.as_deref(), Some("3.0.7-cda111b5812c30d4"));
        // Two different releases: the version is ambiguous, not guessed.
        let two = elf(b"\0OpenSSL FIPS Provider\0\x003.0.9\0\x003.1.2\0");
        let s = openssl_provider("fips.so", &two);
        assert!(s.is_measured() && s.version.is_none());
        // A file merely named fips.so is inferred.
        let s = openssl_provider("fips.so", &elf(b"\0something else\0"));
        assert_eq!(s.basis, Basis::Inferred);
        assert!(is_openssl_provider_name("FIPS.DLL"));
        assert!(!is_openssl_provider_name("legacy.so"));
    }

    #[test]
    fn library_markers() {
        // Synthetic blobs with the real marker strings / symbol names.
        let boring = elf(b"\0BORINGSSL_bcm_power_on_self_test\0BORINGSSL_integrity_test\0");
        let s = binary_markers(&boring);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].kind, kind::BORINGCRYPTO);
        assert!(s[0].is_measured());

        let aws =
            elf(b"\0AWS-LC FIPS 3.0.0\0BORINGSSL_bcm_text_hash\0aws_lc_fips_0_13_7_EVP_sha256\0");
        let s = binary_markers(&aws);
        assert!(
            s.iter().all(|x| x.module.as_deref() == Some("aws-lc")),
            "{s:?}"
        );
        assert!(s.iter().any(|x| x.version.as_deref() == Some("3.0.0")));
        assert!(s
            .iter()
            .any(|x| x.evidence.contains("aws-lc-fips-sys 0.13.7")));

        let wolf = elf(b"\0wolfCrypt_GetStatus_fips\0In Core Integrity check FIPS error\0");
        assert_eq!(binary_markers(&wolf)[0].kind, kind::WOLFSSL_FIPS);

        let fom =
            elf(b"\0OpenSSL FIPS Object Module 2.0.16 6 Jun 2017\0FIPS_mode_set\0FIPS_mode\0");
        let s = binary_markers(&fom);
        assert_eq!(s[0].version.as_deref(), Some("2.0.16"));
        assert!(s[0].is_measured());
        // The FIPS_mode API alone is in every 1.0.x build.
        let api = elf(b"\0FIPS_mode_set\0FIPS_mode\0");
        assert_eq!(binary_markers(&api)[0].basis, Basis::Inferred);
        assert!(binary_markers(&elf(b"OpenSSL 3.0.13 30 Jan 2024")).is_empty());
        assert_eq!(
            openssl_version_suffix("OpenSSL 1.0.2k-fips  26 Jan 2017")
                .unwrap()
                .basis,
            Basis::Inferred
        );
    }

    #[test]
    fn go_build_settings() {
        let set = |kv: &[(&str, &str)]| -> Vec<(String, String)> {
            kv.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let (b, f) = go_signals(
            &set(&[
                ("GOFIPS140", "v1.0.0-c2097c7c"),
                ("DefaultGODEBUG", "fips140=on,tlsmlkem=1"),
            ]),
            b"",
        );
        assert!(b.is_none());
        let f = f.unwrap();
        assert_eq!(f.version.as_deref(), Some("1.0.0"));
        assert_eq!(f.name.as_deref(), Some("Go Cryptographic Module"));
        assert!(f.evidence.contains("fips140=on"));
        // GOFIPS140=latest: FIPS mode, but not a validated snapshot.
        let (_, f) = go_signals(&set(&[("GOFIPS140", "latest")]), b"");
        let f = f.unwrap();
        assert!(f.version.is_none() && f.name.is_none());
        assert!(f.evidence.contains("not a frozen module snapshot"));
        // The frozen module's package path.
        let (_, f) = go_signals(&[], b"..crypto/internal/fips140/v1.0.0-c2097c7c/aes.New..");
        assert_eq!(f.unwrap().version.as_deref(), Some("1.0.0"));
        // GOEXPERIMENT=boringcrypto.
        let (b, f) = go_signals(
            &set(&[("GOEXPERIMENT", "boringcrypto")]),
            b"crypto/internal/boring/sig.FIPSOnly",
        );
        let b = b.unwrap();
        assert_eq!(b.module.as_deref(), Some("boringssl"));
        assert!(b.evidence.contains("fipsonly"));
        assert!(f.is_none());
        // The in-tree crypto/internal/fips140 every Go 1.24+ binary links is
        // not a signal.
        let (b, f) = go_signals(&[], b"crypto/internal/fips140/aes.New");
        assert!(b.is_none() && f.is_none());
    }

    #[test]
    fn openssl_configuration() {
        let s = openssl_cnf("etc/ssl/openssl.cnf", OPENSSL_CNF);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].kind, kind::OPENSSL_CONFIG);
        assert!(s[0].is_measured());
        assert!(s[0].evidence.contains("fipsmodule.cnf"));
        let s = openssl_cnf("etc/ssl/openssl.cnf", OPENSSL_CNF_PROPS);
        assert!(s
            .iter()
            .any(|x| x.kind == kind::OPENSSL_DEFAULT_PROPERTIES && x.is_measured()));
        assert!(s
            .iter()
            .any(|x| x.kind == kind::OPENSSL_CONFIG && x.is_measured()));
        // The stock config (comments only) says nothing.
        assert!(openssl_cnf("x", "# .include fipsmodule.cnf\n# fips = fips_sect\n").is_empty());
        let m = fipsmodule_cnf("usr/local/ssl/fipsmodule.cnf", FIPSMODULE_CNF).unwrap();
        assert!(m.evidence.contains("INSTALL_SELF_TEST_KATS_RUN"));
        assert!(fipsmodule_cnf("x", "[fips_sect]\nactivate = 1\n").is_none());
        assert_eq!(
            config_signals("etc/ssl/fipsmodule.cnf", FIPSMODULE_CNF).len(),
            1
        );
    }

    #[test]
    fn openssl_list_providers_output() {
        let s = openssl_list_providers(LIST_PROVIDERS);
        assert_eq!(s.len(), 1, "{s:?}");
        assert_eq!(s[0].name.as_deref(), Some("OpenSSL FIPS Provider"));
        assert_eq!(s[0].version.as_deref(), Some("3.1.2"));
        assert!(s[0].is_measured());
        let s = openssl_list_providers(LIST_PROVIDERS_RHEL);
        assert_eq!(s[0].version.as_deref(), Some("3.0.7-cda111b5812c30d4"));
        assert!(s[0].name.as_deref().unwrap().starts_with("Red Hat"));
        // Only the default provider: no FIPS signal.
        let only_default = "Providers:\n  default\n    name: OpenSSL Default Provider\n    version: 3.5.4\n    status: active\n";
        assert!(openssl_list_providers(only_default).is_empty());
        let inactive = "Providers:\n  fips\n    name: OpenSSL FIPS Provider\n    version: 3.1.2\n    status: inactive\n";
        assert_eq!(openssl_list_providers(inactive)[0].basis, Basis::Inferred);
    }

    #[test]
    fn java_nss_and_os_policy() {
        let s = java_security(
            "usr/lib/jvm/java-17/conf/security/java.security",
            JAVA_SECURITY,
        );
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].kind, kind::SUNPKCS11_NSS_FIPS);
        assert!(s[0].is_measured(), "{s:?}");
        // RHEL's fips.provider list alone is conditional on OS FIPS mode.
        let rhel = "fips.provider.1=SunPKCS11 ${java.home}/conf/security/nss.fips.cfg\nsecurity.provider.1=SUN\n";
        assert_eq!(
            java_security("java.security", rhel)[0].basis,
            Basis::Inferred
        );
        let n = nss_pkcs11_txt("etc/pki/nssdb/pkcs11.txt", PKCS11_TXT).unwrap();
        assert_eq!(n.kind, kind::NSS_FIPS_MODE);
        assert!(nss_pkcs11_txt(
            "x",
            "library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,critical\n"
        )
        .is_none());
        let p = crypto_policies("etc/crypto-policies/config", CRYPTO_POLICIES).unwrap();
        assert_eq!(p.scope, Scope::OsPolicy);
        assert_eq!(p.enabled, Some(true));
        assert_eq!(
            crypto_policies("x", "DEFAULT:SHA1\n").unwrap().enabled,
            Some(false)
        );
        let k = fips_enabled("proc/sys/crypto/fips_enabled", "1\n").unwrap();
        assert_eq!((k.scope, k.enabled), (Scope::OsPolicy, Some(true)));
        assert!(fips_enabled("x", "maybe").is_none());
        assert!(is_config_path("etc/crypto-policies/config"));
        assert!(is_config_path(
            "C:\\Program Files\\Common Files\\SSL\\openssl.cnf"
        ));
        assert!(!is_config_path("etc/config"));
    }

    #[test]
    fn manifests_and_json() {
        let s = cargo_lock("Cargo.lock", CARGO_LOCK);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].0, "aws-lc-fips-sys");
        assert_eq!(s[0].1.as_deref(), Some("0.13.7"));
        assert_eq!(s[0].2.basis, Basis::Inferred);
        let bc = bouncycastle_maven("org.bouncycastle", "bc-fips", Some("2.1.1"), true).unwrap();
        assert_eq!(bc.version.as_deref(), Some("2.1.1"));
        let tls =
            bouncycastle_maven("org.bouncycastle", "bctls-fips", Some("2.1.20"), true).unwrap();
        assert!(tls.version.is_none());
        assert!(bouncycastle_maven("org.bouncycastle", "bcprov-jdk18on", None, true).is_none());
        let all = vec![bc, FipsSignal::os_policy(Some(true), "/proc", "x")];
        assert_eq!(from_json(&to_json(&all)), all);
        assert!(from_json("not json").is_empty());
    }
}
