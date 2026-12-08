//! Crypto-library version knowledge base: which release of a library first
//! ships post-quantum algorithms, whether they are on by default, and whether
//! the release line is end-of-life.
//!
//! Every threshold below was checked against the project's own release notes
//! or support policy; the URL is recorded next to the rule (and surfaced in
//! the finding's `citation` metadata) so a reviewer can re-verify it. Anything
//! we could not verify is classified `Unknown` rather than guessed.

use chrono::NaiveDate;

/// What a library version can do post-quantum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqcCapability {
    /// Hybrid PQ key exchange is negotiated by default (e.g. X25519MLKEM768).
    DefaultHybrid,
    /// Final FIPS 203/204 algorithms are available but must be opted into.
    Available,
    /// Only pre-standard drafts (Kyber/Dilithium) — not interoperable with
    /// ML-KEM peers and removed upstream.
    DraftOnly,
    /// No post-quantum algorithms in this version.
    None,
    /// We cannot tell (no version, or no verified data for this library).
    Unknown,
}

impl PqcCapability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DefaultHybrid => "default_hybrid",
            Self::Available => "available",
            Self::DraftOnly => "draft_only",
            Self::None => "none",
            Self::Unknown => "unknown",
        }
    }
}

/// Classification of one (library, version).
#[derive(Debug, Clone)]
pub struct LibAssessment {
    /// Human-facing library name ("OpenSSL").
    pub display: &'static str,
    pub pqc: PqcCapability,
    /// What the PQC support consists of ("ML-KEM, ML-DSA, SLH-DSA; X25519MLKEM768 default").
    pub pqc_detail: String,
    /// First version that reaches the next capability level, for remediation.
    pub upgrade_to: Option<&'static str>,
    /// Some(date) when the release line is past its end-of-support date.
    pub eol: Option<NaiveDate>,
    /// Official source(s) behind the classification.
    pub citation: &'static str,
}

/// Parse the leading numeric components of a version ("3.0.13" -> [3,0,13],
/// "1.1.1w" -> [1,1,1], "v0.31.0" -> [0,31,0], "go1.22.5" -> [1,22,5],
/// "3.0.11-1~deb12u2" -> [3,0,11]).
pub fn parse_version(v: &str) -> Vec<u32> {
    let s = v.trim();
    let s = s.strip_prefix("go").unwrap_or(s);
    let s = s.trim_start_matches(['v', 'V']);
    let mut out = Vec::new();
    for part in s.split('.') {
        let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
        if digits.is_empty() {
            break;
        }
        out.push(digits.parse().unwrap_or(0));
        if digits.len() != part.len() {
            // "1w", "11-1~deb12u2": stop after the numeric head.
            break;
        }
    }
    out
}

/// `a >= b` on parsed versions (missing components count as 0).
pub fn version_ge(a: &str, b: &str) -> bool {
    cmp_version(a, b) != std::cmp::Ordering::Less
}

pub fn cmp_version(a: &str, b: &str) -> std::cmp::Ordering {
    let (pa, pb) = (parse_version(a), parse_version(b));
    let n = pa.len().max(pb.len());
    for i in 0..n {
        let (x, y) = (
            pa.get(i).copied().unwrap_or(0),
            pb.get(i).copied().unwrap_or(0),
        );
        match x.cmp(&y) {
            std::cmp::Ordering::Equal => continue,
            o => return o,
        }
    }
    std::cmp::Ordering::Equal
}

fn date(y: i32, m: u32, d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(y, m, d).expect("valid date literal")
}

fn eol_if_past(eol: Option<NaiveDate>, today: NaiveDate) -> Option<NaiveDate> {
    eol.filter(|d| *d <= today)
}

/// Canonical component ids used across the artifact scanners.
pub mod ids {
    pub const OPENSSL: &str = "openssl";
    pub const LIBRESSL: &str = "libressl";
    pub const BORINGSSL: &str = "boringssl";
    pub const WOLFSSL: &str = "wolfssl";
    pub const GNUTLS: &str = "gnutls";
    pub const NSS: &str = "nss";
    pub const GO: &str = "go";
    pub const BOUNCYCASTLE: &str = "bouncycastle";
    pub const BOUNCYCASTLE_NET: &str = "bouncycastle-net";
    pub const CONSCRYPT: &str = "conscrypt";
    pub const JDK: &str = "jdk";
    pub const DOTNET: &str = "dotnet";
    pub const PY_CRYPTOGRAPHY: &str = "python-cryptography";
    pub const PYCRYPTODOME: &str = "pycryptodome";
    pub const PYCRYPTO: &str = "pycrypto";
    pub const NODE: &str = "nodejs";
    pub const LIBOQS: &str = "liboqs";
    /// The OpenSSL 3.x FIPS provider module (`fips.so`), versioned on its
    /// own: a 3.1.2 provider is commonly loaded by a newer libcrypto.
    pub const OPENSSL_FIPS_PROVIDER: &str = "openssl-fips-provider";
    /// The Go Cryptographic Module a binary was built with
    /// (`GOFIPS140=v1.0.0`), versioned apart from the Go toolchain.
    pub const GO_FIPS140: &str = "go-fips140";
    pub const AWS_LC: &str = "aws-lc";
}

/// Classify a library version as of `today`.
pub fn assess(component: &str, version: Option<&str>, today: NaiveDate) -> LibAssessment {
    let v = version.unwrap_or("");
    let has_v = !parse_version(v).is_empty();
    if let Some(lib) = component.strip_prefix(NPM_PREFIX).and_then(npm_lib) {
        return npm(lib, today);
    }
    match component {
        ids::OPENSSL => openssl(v, has_v, today),
        ids::LIBRESSL => {
            // https://github.com/libressl/portable/blob/master/ChangeLog —
            // 4.1.0 imports ML-KEM internally (not public API); 4.2.0 adds the
            // public ML-KEM API; 4.4.0 prefers X25519MLKEM768 in libtls.
            // Support: each stable branch ~1 year (libressl.org/releases.html),
            // no per-version dates published, so no EOL verdict here.
            let (pqc, detail, up) = if !has_v {
                (PqcCapability::Unknown, "version unknown", Some("4.2.0"))
            } else if version_ge(v, "4.2.0") {
                (
                    PqcCapability::Available,
                    "public ML-KEM API (4.2.0+); X25519MLKEM768 keyshare in TLS from 4.3/4.4",
                    None,
                )
            } else {
                (
                    PqcCapability::None,
                    "no public ML-KEM API before 4.2.0",
                    Some("4.2.0"),
                )
            };
            LibAssessment {
                display: "LibreSSL",
                pqc,
                pqc_detail: detail.into(),
                upgrade_to: up,
                eol: None,
                citation: "https://github.com/libressl/portable/blob/master/ChangeLog",
            }
        }
        ids::BORINGSSL => LibAssessment {
            display: "BoringSSL",
            pqc: PqcCapability::Unknown,
            pqc_detail: "BoringSSL is unversioned; PQC support depends on the vendored revision"
                .into(),
            upgrade_to: None,
            eol: None,
            citation: "https://boringssl.googlesource.com/boringssl/",
        },
        ids::WOLFSSL => {
            // https://github.com/wolfSSL/wolfssl/blob/master/ChangeLog.md —
            // 5.7.4: "Dilithium, Kyber: Update to final specification";
            // Kyber API from 5.5.1 (draft).
            let (pqc, detail, up) = if !has_v {
                (PqcCapability::Unknown, "version unknown", Some("5.7.4"))
            } else if version_ge(v, "5.7.4") {
                (
                    PqcCapability::Available,
                    "final ML-KEM / ML-DSA (build-time option)",
                    None,
                )
            } else if version_ge(v, "5.5.1") {
                (
                    PqcCapability::DraftOnly,
                    "pre-standard Kyber/Dilithium only",
                    Some("5.7.4"),
                )
            } else {
                (PqcCapability::None, "no PQC", Some("5.7.4"))
            };
            LibAssessment {
                display: "wolfSSL",
                pqc,
                pqc_detail: detail.into(),
                upgrade_to: up,
                eol: None,
                citation: "https://github.com/wolfSSL/wolfssl/blob/master/ChangeLog.md",
            }
        }
        ids::GNUTLS => {
            // https://gitlab.com/gnutls/gnutls/-/raw/master/NEWS — 3.8.7
            // experimental X25519Kyber768Draft00; 3.8.8 X25519MLKEM768 (needs
            // liboqs, later leancrypto); 3.8.9 experimental ML-DSA.
            let (pqc, detail, up) = if !has_v {
                (PqcCapability::Unknown, "version unknown", Some("3.8.8"))
            } else if version_ge(v, "3.8.8") {
                (
                    PqcCapability::Available,
                    "experimental X25519MLKEM768 (3.8.8+) / ML-DSA (3.8.9+); requires a liboqs/leancrypto build",
                    None,
                )
            } else if version_ge(v, "3.8.7") {
                (
                    PqcCapability::DraftOnly,
                    "experimental X25519Kyber768Draft00 only",
                    Some("3.8.8"),
                )
            } else {
                (PqcCapability::None, "no PQC", Some("3.8.8"))
            };
            LibAssessment {
                display: "GnuTLS",
                pqc,
                pqc_detail: detail.into(),
                upgrade_to: up,
                eol: None,
                citation: "https://gitlab.com/gnutls/gnutls/-/raw/master/NEWS",
            }
        }
        ids::NSS => {
            // NSS 3.105 release notes: mlkem768x25519 in libssl; NSS 3.118:
            // mlkem768x25519 enabled by default.
            let (pqc, detail, up) = if !has_v {
                (PqcCapability::Unknown, "version unknown", Some("3.118"))
            } else if version_ge(v, "3.118") {
                (
                    PqcCapability::DefaultHybrid,
                    "mlkem768x25519 enabled by default",
                    None,
                )
            } else if version_ge(v, "3.105") {
                (
                    PqcCapability::Available,
                    "mlkem768x25519 supported, not default",
                    Some("3.118"),
                )
            } else {
                (PqcCapability::None, "no ML-KEM", Some("3.105"))
            };
            LibAssessment {
                display: "NSS",
                pqc,
                pqc_detail: detail.into(),
                upgrade_to: up,
                eol: None,
                citation: "https://firefox-source-docs.mozilla.org/security/nss/releases/nss_3_105.html ; https://firefox-source-docs.mozilla.org/security/nss/releases/nss_3_118.html",
            }
        }
        ids::GO => go(v, has_v, today),
        ids::BOUNCYCASTLE => {
            // https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md —
            // 1.79: ML-KEM, ML-DSA, SLH-DSA; 1.72: Kyber/Dilithium (BCPQC).
            let (pqc, detail, up) = if !has_v {
                (PqcCapability::Unknown, "version unknown", Some("1.79"))
            } else if version_ge(v, "1.79") {
                (
                    PqcCapability::Available,
                    "ML-KEM, ML-DSA, SLH-DSA (FIPS 203/204/205)",
                    None,
                )
            } else if version_ge(v, "1.72") {
                (
                    PqcCapability::DraftOnly,
                    "pre-standard Kyber/Dilithium (BCPQC provider)",
                    Some("1.79"),
                )
            } else {
                (PqcCapability::None, "no ML-KEM / ML-DSA", Some("1.79"))
            };
            LibAssessment {
                display: "Bouncy Castle (Java)",
                pqc,
                pqc_detail: detail.into(),
                upgrade_to: up,
                eol: None,
                citation: "https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md",
            }
        }
        ids::BOUNCYCASTLE_NET => {
            // https://github.com/bcgit/bc-csharp/blob/master/crypto/Readme.html —
            // 2.5.0: ML-DSA, ML-KEM, SLH-DSA; 2.0.0: Kyber/Dilithium.
            let (pqc, detail, up) = if !has_v {
                (PqcCapability::Unknown, "version unknown", Some("2.5.0"))
            } else if version_ge(v, "2.5.0") {
                (PqcCapability::Available, "ML-KEM, ML-DSA, SLH-DSA", None)
            } else if version_ge(v, "2.0.0") {
                (
                    PqcCapability::DraftOnly,
                    "pre-standard Kyber/Dilithium",
                    Some("2.5.0"),
                )
            } else {
                (PqcCapability::None, "no PQC", Some("2.5.0"))
            };
            LibAssessment {
                display: "Bouncy Castle (.NET)",
                pqc,
                pqc_detail: detail.into(),
                upgrade_to: up,
                eol: None,
                citation: "https://github.com/bcgit/bc-csharp/blob/master/crypto/Readme.html",
            }
        }
        ids::CONSCRYPT => {
            // https://github.com/google/conscrypt/releases — 2.6.0 adds
            // ML-KEM/ML-DSA/SLH-DSA + X25519MLKEM768; 2.7.0 makes it default.
            let (pqc, detail, up) = if !has_v {
                (PqcCapability::Unknown, "version unknown", Some("2.7.0"))
            } else if version_ge(v, "2.7.0") {
                (
                    PqcCapability::DefaultHybrid,
                    "X25519MLKEM768 used by default in TLS",
                    None,
                )
            } else if version_ge(v, "2.6.0") {
                (
                    PqcCapability::Available,
                    "ML-KEM / ML-DSA / X25519MLKEM768 available",
                    Some("2.7.0"),
                )
            } else {
                (PqcCapability::None, "no PQC", Some("2.7.0"))
            };
            LibAssessment {
                display: "Conscrypt",
                pqc,
                pqc_detail: detail.into(),
                upgrade_to: up,
                eol: None,
                citation: "https://github.com/google/conscrypt/releases",
            }
        }
        ids::JDK => {
            // JEP 496 (ML-KEM) and JEP 497 (ML-DSA), delivered in JDK 24.
            let (pqc, detail, up) = if !has_v {
                (PqcCapability::Unknown, "version unknown", Some("24"))
            } else if version_ge(v, "24") {
                (
                    PqcCapability::Available,
                    "ML-KEM (JEP 496) and ML-DSA (JEP 497) providers",
                    None,
                )
            } else {
                (PqcCapability::None, "no ML-KEM / ML-DSA", Some("24"))
            };
            LibAssessment {
                display: "Java runtime (JDK/JRE)",
                pqc,
                pqc_detail: detail.into(),
                upgrade_to: up,
                // Java support windows are vendor-specific; no single EOL.
                eol: None,
                citation: "https://openjdk.org/jeps/496 ; https://openjdk.org/jeps/497",
            }
        }
        ids::DOTNET => dotnet(v, has_v, today),
        ids::PY_CRYPTOGRAPHY => {
            // https://cryptography.io/en/latest/changelog/ — 47.0.0 adds ML-KEM
            // and ML-DSA (AWS-LC/BoringSSL builds); 48.0.0 with OpenSSL 3.5+
            // (i.e. the PyPI wheels).
            let (pqc, detail, up) = if !has_v {
                (PqcCapability::Unknown, "version unknown", Some("48.0.0"))
            } else if version_ge(v, "48.0.0") {
                (
                    PqcCapability::Available,
                    "ML-KEM / ML-DSA APIs (OpenSSL 3.5+ backends)",
                    None,
                )
            } else if version_ge(v, "47.0.0") {
                (
                    PqcCapability::Available,
                    "ML-KEM / ML-DSA APIs only on AWS-LC/BoringSSL builds",
                    Some("48.0.0"),
                )
            } else {
                (
                    PqcCapability::None,
                    "no ML-KEM / ML-DSA API",
                    Some("48.0.0"),
                )
            };
            LibAssessment {
                display: "pyca/cryptography",
                pqc,
                pqc_detail: detail.into(),
                upgrade_to: up,
                eol: None,
                citation: "https://cryptography.io/en/latest/changelog/",
            }
        }
        ids::PYCRYPTODOME => LibAssessment {
            display: "PyCryptodome",
            pqc: PqcCapability::None,
            pqc_detail: "no ML-KEM / ML-DSA".into(),
            upgrade_to: None,
            eol: None,
            citation: "https://www.pycryptodome.org/src/changelog",
        },
        ids::PYCRYPTO => LibAssessment {
            display: "PyCrypto",
            pqc: PqcCapability::None,
            pqc_detail: "unmaintained; last release 2.6.1 (2013)".into(),
            upgrade_to: None,
            // Abandoned upstream: treat as end-of-life since its last release.
            eol: Some(date(2013, 10, 17)),
            citation: "https://pypi.org/project/pycrypto/#history",
        },
        ids::NODE => node(v, has_v, today),
        ids::OPENSSL_FIPS_PROVIDER => {
            // The provider's algorithms follow its OpenSSL release (the 3.5
            // provider adds ML-KEM / ML-DSA / SLH-DSA). Its support follows
            // its CMVP certificate, not the libcrypto release line, so no
            // EOL verdict here.
            let mut a = openssl(v, has_v, today);
            a.display = "OpenSSL FIPS provider";
            a.eol = None;
            if a.pqc == PqcCapability::DefaultHybrid {
                a.pqc = PqcCapability::Available;
                a.pqc_detail =
                    "ML-KEM, ML-DSA, SLH-DSA in the provider; TLS defaults belong to libssl".into();
            }
            a.citation = "https://openssl-library.org/news/openssl-3.5-notes/ ; https://openssl-library.org/source/fips-doc/";
            a
        }
        ids::GO_FIPS140 => LibAssessment {
            display: "Go Cryptographic Module",
            pqc: PqcCapability::Unknown,
            pqc_detail: "FIPS 140-3 module snapshot; PQC comes from the Go toolchain it ships with"
                .into(),
            upgrade_to: None,
            eol: None,
            citation: "https://go.dev/doc/security/fips140",
        },
        ids::AWS_LC => LibAssessment {
            display: "AWS-LC",
            pqc: PqcCapability::Unknown,
            pqc_detail: "no verified PQC data for this AWS-LC version".into(),
            upgrade_to: None,
            eol: None,
            citation: "https://github.com/aws/aws-lc",
        },
        ids::LIBOQS => LibAssessment {
            display: "liboqs",
            pqc: PqcCapability::Available,
            pqc_detail: "Open Quantum Safe PQC library".into(),
            upgrade_to: None,
            eol: None,
            citation: "https://github.com/open-quantum-safe/liboqs",
        },
        _ => LibAssessment {
            display: "crypto library",
            pqc: PqcCapability::Unknown,
            pqc_detail: "no verified PQC data for this library".into(),
            upgrade_to: None,
            eol: None,
            citation: "",
        },
    }
}

fn openssl(v: &str, has_v: bool, today: NaiveDate) -> LibAssessment {
    // PQC: https://openssl-library.org/news/openssl-3.5-notes/ — 3.5.0 adds
    // ML-KEM, ML-DSA, SLH-DSA; default TLS keyshares X25519MLKEM768 + X25519.
    // EOL: https://openssl-library.org/policies/releasestrat/ and
    // https://github.com/openssl/release-metadata/blob/main/data.json
    const EOL: &[(&str, (i32, u32, u32))] = &[
        ("1.0.2", (2019, 12, 31)),
        ("1.1.1", (2023, 9, 11)),
        ("3.0", (2026, 9, 7)),
        ("3.1", (2025, 3, 14)),
        ("3.2", (2025, 11, 23)),
        ("3.3", (2026, 4, 9)),
        ("3.4", (2026, 10, 22)),
        ("3.5", (2030, 4, 8)),
        ("3.6", (2026, 11, 1)),
        ("4.0", (2027, 5, 14)),
        ("4.1", (2027, 11, 23)),
    ];
    let pv = parse_version(v);
    let line_eol = EOL.iter().find_map(|(line, (y, m, d))| {
        let lp = parse_version(line);
        (pv.len() >= lp.len() && pv[..lp.len()] == lp[..]).then(|| date(*y, *m, *d))
    });
    // Every line older than 1.1.1 was out of support no later than 1.0.2's
    // end date.
    let line_eol =
        line_eol.or_else(|| (has_v && !version_ge(v, "1.1.1")).then(|| date(2019, 12, 31)));
    let (pqc, detail, up) = if !has_v {
        (PqcCapability::Unknown, "version unknown", Some("3.5.0"))
    } else if version_ge(v, "3.5.0") {
        (
            PqcCapability::DefaultHybrid,
            "ML-KEM, ML-DSA, SLH-DSA; X25519MLKEM768 in the default TLS keyshares",
            None,
        )
    } else {
        (
            PqcCapability::None,
            "no native ML-KEM / ML-DSA before 3.5.0",
            Some("3.5.0"),
        )
    };
    LibAssessment {
        display: "OpenSSL",
        pqc,
        pqc_detail: detail.into(),
        upgrade_to: up,
        eol: eol_if_past(line_eol, today),
        citation: "https://openssl-library.org/news/openssl-3.5-notes/ ; https://openssl-library.org/policies/releasestrat/",
    }
}

fn go(v: &str, has_v: bool, today: NaiveDate) -> LibAssessment {
    // PQC: https://go.dev/doc/go1.23 (X25519Kyber768Draft00 default),
    // https://go.dev/doc/go1.24 (crypto/mlkem, X25519MLKEM768 default,
    // GODEBUG tlsmlkem=0 reverts), https://go.dev/doc/go1.27 (crypto/mldsa).
    // EOL: https://go.dev/doc/devel/release — "Each major Go release is
    // supported until there are two newer major releases."
    const RELEASED: &[(u32, (i32, u32, u32))] = &[
        (20, (2023, 2, 1)),
        (21, (2023, 8, 8)),
        (22, (2024, 2, 6)),
        (23, (2024, 8, 13)),
        (24, (2025, 2, 11)),
        (25, (2025, 8, 12)),
        (26, (2026, 2, 10)),
        (27, (2026, 8, 19)),
    ];
    let pv = parse_version(v);
    let minor = (pv.first() == Some(&1))
        .then(|| pv.get(1).copied())
        .flatten();
    let eol = minor.and_then(|m| {
        if m < 20 {
            // Superseded twice before Go 1.21 shipped.
            return Some(date(2023, 8, 8));
        }
        RELEASED
            .iter()
            .find(|(n, _)| *n == m + 2)
            .map(|(_, (y, mo, d))| date(*y, *mo, *d))
    });
    let (pqc, detail, up) = match minor {
        None => (PqcCapability::Unknown, "version unknown", Some("1.24")),
        Some(m) if m >= 27 => (
            PqcCapability::DefaultHybrid,
            "crypto/mlkem + crypto/mldsa; X25519MLKEM768 default in crypto/tls",
            None,
        ),
        Some(m) if m >= 24 => (
            PqcCapability::DefaultHybrid,
            "crypto/mlkem; X25519MLKEM768 default in crypto/tls",
            None,
        ),
        Some(23) => (
            PqcCapability::DraftOnly,
            "X25519Kyber768Draft00 (pre-standard) default in crypto/tls",
            Some("1.24"),
        ),
        Some(_) => (
            PqcCapability::None,
            "no PQC in the standard library",
            Some("1.24"),
        ),
    };
    let _ = has_v;
    LibAssessment {
        display: "Go toolchain/stdlib",
        pqc,
        pqc_detail: detail.into(),
        upgrade_to: up,
        eol: eol_if_past(eol, today),
        citation: "https://go.dev/doc/go1.24 ; https://go.dev/doc/devel/release",
    }
}

fn dotnet(v: &str, has_v: bool, today: NaiveDate) -> LibAssessment {
    // PQC: https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries
    // (MLKem, MLDsa, SlhDsa; MLDsa/SlhDsa [Experimental]; needs OpenSSL 3.5+ or
    // PQC-capable Windows CNG).
    // EOL: https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core
    const EOL: &[(u32, (i32, u32, u32))] = &[
        (5, (2022, 5, 10)),
        (6, (2024, 11, 12)),
        (7, (2024, 5, 14)),
        (8, (2026, 11, 10)),
        (9, (2026, 11, 10)),
        (10, (2028, 11, 14)),
        (11, (2028, 11, 14)),
    ];
    let pv = parse_version(v);
    let major = pv.first().copied();
    let eol = major.and_then(|m| {
        if m < 5 {
            // .NET Core 1.x-3.1: all out of support by 2022-12-13.
            return Some(date(2022, 12, 13));
        }
        EOL.iter()
            .find(|(n, _)| *n == m)
            .map(|(_, (y, mo, d))| date(*y, *mo, *d))
    });
    let (pqc, detail, up) = match major {
        _ if !has_v => (PqcCapability::Unknown, "version unknown", Some("10")),
        Some(m) if m >= 10 => (
            PqcCapability::Available,
            "System.Security.Cryptography MLKem / MLDsa / SlhDsa",
            None,
        ),
        _ => (
            PqcCapability::None,
            "no MLKem / MLDsa before .NET 10",
            Some("10"),
        ),
    };
    LibAssessment {
        display: ".NET runtime",
        pqc,
        pqc_detail: detail.into(),
        upgrade_to: up,
        eol: eol_if_past(eol, today),
        citation: "https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries ; https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core",
    }
}

fn node(v: &str, has_v: bool, today: NaiveDate) -> LibAssessment {
    // PQC: https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V24.md
    // — 24.6.0 ML-DSA, 24.7.0 ML-KEM (crypto.encapsulate/decapsulate).
    // EOL: https://github.com/nodejs/Release (schedule.json).
    const EOL: &[(u32, (i32, u32, u32))] = &[
        (16, (2023, 9, 11)),
        (18, (2025, 4, 30)),
        (20, (2026, 4, 30)),
        (22, (2027, 4, 30)),
        (24, (2028, 4, 30)),
        (25, (2026, 6, 1)),
        (26, (2029, 4, 30)),
    ];
    let pv = parse_version(v);
    let major = pv.first().copied();
    let eol = major.and_then(|m| {
        if m < 16 || m == 17 || m == 19 || m == 21 || m == 23 {
            // Older lines and the odd (non-LTS) lines before v25 all ended
            // before v20's end date.
            return Some(date(2025, 6, 1));
        }
        EOL.iter()
            .find(|(n, _)| *n == m)
            .map(|(_, (y, mo, d))| date(*y, *mo, *d))
    });
    let (pqc, detail, up) = if !has_v {
        (PqcCapability::Unknown, "version unknown", Some("24.7.0"))
    } else if version_ge(v, "24.7.0") {
        (
            PqcCapability::Available,
            "ML-KEM (crypto.encapsulate) and ML-DSA in node:crypto",
            None,
        )
    } else {
        (
            PqcCapability::None,
            "no ML-KEM in node:crypto before 24.7.0",
            Some("24.7.0"),
        )
    };
    LibAssessment {
        display: "Node.js",
        pqc,
        pqc_detail: detail.into(),
        upgrade_to: up,
        eol: eol_if_past(eol, today),
        citation: "https://github.com/nodejs/node/blob/main/doc/changelogs/CHANGELOG_V24.md ; https://github.com/nodejs/Release",
    }
}

// ---- npm packages (node_modules) -------------------------------------------

/// Component ids of npm packages are `npm:<package name>`.
pub const NPM_PREFIX: &str = "npm:";

/// The component id for an npm package name.
pub fn npm_component(name: &str) -> String {
    format!("{NPM_PREFIX}{name}")
}

/// What an npm crypto package is, as far as we have verified it.
#[derive(Debug, Clone, Copy)]
pub struct NpmLib {
    pub name: &'static str,
    pub pqc: PqcCapability,
    pub detail: &'static str,
    /// Hashes / MACs / KDFs / symmetric ciphers / password hashing only: no
    /// public-key algorithm, so nothing for a quantum computer to break.
    pub symmetric_only: bool,
    /// Upstream declared the project discontinued, as of this date.
    pub abandoned: Option<(i32, u32, u32)>,
    pub citation: &'static str,
}

const fn npm_entry(
    name: &'static str,
    pqc: PqcCapability,
    detail: &'static str,
    citation: &'static str,
) -> NpmLib {
    NpmLib {
        name,
        pqc,
        detail,
        symmetric_only: false,
        abandoned: None,
        citation,
    }
}

const fn npm_symmetric(name: &'static str, detail: &'static str, citation: &'static str) -> NpmLib {
    NpmLib {
        name,
        pqc: PqcCapability::None,
        detail,
        symmetric_only: true,
        abandoned: None,
        citation,
    }
}

/// npm crypto packages recognised in `node_modules`. Capability is only
/// claimed where the project's own documentation shows it; libraries whose
/// PQC status we could not verify are `Unknown`, not guessed.
pub const NPM_LIBS: &[NpmLib] = &[
    npm_entry(
        "@noble/post-quantum",
        PqcCapability::Available,
        "ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) in pure JavaScript",
        "https://github.com/paulmillr/noble-post-quantum",
    ),
    npm_entry(
        "@noble/curves",
        PqcCapability::None,
        "classical elliptic curves only (secp256k1, P-256/384/521, Ed25519/X25519, Ed448/X448, BLS); ML-KEM / ML-DSA live in @noble/post-quantum",
        "https://github.com/paulmillr/noble-curves",
    ),
    npm_entry(
        "@noble/ed25519",
        PqcCapability::None,
        "Ed25519 signatures only",
        "https://github.com/paulmillr/noble-ed25519",
    ),
    npm_entry(
        "@noble/secp256k1",
        PqcCapability::None,
        "secp256k1 ECDSA / Schnorr only",
        "https://github.com/paulmillr/noble-secp256k1",
    ),
    npm_symmetric(
        "@noble/hashes",
        "hash functions, MACs and KDFs only (SHA-2, SHA-3, BLAKE, HMAC, HKDF, PBKDF2, scrypt, Argon2)",
        "https://github.com/paulmillr/noble-hashes",
    ),
    npm_symmetric(
        "@noble/ciphers",
        "symmetric ciphers only (AES, ChaCha20-Poly1305, Salsa20)",
        "https://github.com/paulmillr/noble-ciphers",
    ),
    npm_entry(
        "node-forge",
        PqcCapability::None,
        "pure-JavaScript RSA, X.509, PKCS#7/#12 and TLS; no ML-KEM / ML-DSA",
        "https://github.com/digitalbazaar/forge",
    ),
    npm_entry(
        "jsonwebtoken",
        PqcCapability::None,
        "JWT with HS*/RS*/PS*/ES* algorithms; no ML-DSA",
        "https://github.com/auth0/node-jsonwebtoken",
    ),
    npm_entry(
        "jose",
        PqcCapability::Unknown,
        "JOSE/JWT library; recent 6.x releases document ML-DSA JWS, but the first supporting version is not verified here",
        "https://github.com/panva/jose/releases",
    ),
    npm_entry(
        "node-jose",
        PqcCapability::None,
        "JOSE with RSA / EC / symmetric keys",
        "https://github.com/cisco/node-jose",
    ),
    npm_entry(
        "jsrsasign",
        PqcCapability::None,
        "RSA / ECDSA / DSA signatures, X.509 and JWS",
        "https://github.com/kjur/jsrsasign",
    ),
    npm_entry(
        "tweetnacl",
        PqcCapability::None,
        "NaCl: Curve25519 box, Ed25519 signatures",
        "https://github.com/dchest/tweetnacl-js",
    ),
    npm_entry(
        "elliptic",
        PqcCapability::None,
        "elliptic-curve ECDSA / EdDSA / ECDH only",
        "https://github.com/indutny/elliptic",
    ),
    npm_entry(
        "node-rsa",
        PqcCapability::None,
        "RSA encryption and signatures only",
        "https://github.com/rzcoder/node-rsa",
    ),
    npm_entry(
        "sshpk",
        PqcCapability::None,
        "SSH / PEM key parsing and signatures (RSA, DSA, ECDSA, Ed25519)",
        "https://github.com/TritonDataCenter/node-sshpk",
    ),
    npm_entry(
        "openpgp",
        PqcCapability::Unknown,
        "OpenPGP.js; post-quantum (draft-ietf-openpgp-pqc) support not verified for this version",
        "https://github.com/openpgpjs/openpgpjs",
    ),
    npm_entry(
        "@peculiar/webcrypto",
        PqcCapability::Unknown,
        "WebCrypto polyfill over node:crypto; PQC algorithms not verified",
        "https://github.com/PeculiarVentures/webcrypto",
    ),
    npm_entry(
        "libsodium-wrappers",
        PqcCapability::Unknown,
        "libsodium (X25519, Ed25519, XChaCha20-Poly1305); PQC KEM support not verified for this version",
        "https://github.com/jedisct1/libsodium.js",
    ),
    npm_entry(
        "sodium-native",
        PqcCapability::Unknown,
        "libsodium bindings (X25519, Ed25519); PQC KEM support not verified for this version",
        "https://github.com/sodium-friends/sodium-native",
    ),
    NpmLib {
        name: "crypto-js",
        pqc: PqcCapability::None,
        detail: "symmetric ciphers, hashes, HMAC and PBKDF2 only; upstream states active development is discontinued",
        symmetric_only: true,
        // README: "Active development of CryptoJS has been discontinued";
        // last release 4.2.0 (the CVE-2023-46233 PBKDF2 fix, 2023-10-25).
        abandoned: Some((2023, 10, 25)),
        citation: "https://github.com/brix/crypto-js ; https://github.com/advisories/GHSA-xwcq-pm8m-c4vf",
    },
    npm_symmetric(
        "bcrypt",
        "bcrypt password hashing",
        "https://github.com/kelektiv/node.bcrypt.js",
    ),
    npm_symmetric(
        "bcryptjs",
        "bcrypt password hashing (pure JavaScript)",
        "https://github.com/dcodeIO/bcrypt.js",
    ),
    npm_symmetric(
        "argon2",
        "Argon2 password hashing",
        "https://github.com/ranisalt/node-argon2",
    ),
];

/// Knowledge-base entry for an npm package name.
pub fn npm_lib(name: &str) -> Option<&'static NpmLib> {
    NPM_LIBS.iter().find(|l| l.name == name)
}

/// Is `component` an npm package with no public-key algorithms?
pub fn is_symmetric_only(component: &str) -> bool {
    component
        .strip_prefix(NPM_PREFIX)
        .and_then(npm_lib)
        .is_some_and(|l| l.symmetric_only)
}

/// npm packages carry no "upgrade to version X" rule: where PQC is missing it
/// is a different library, not a later release (see the binary scanner's
/// remediation text).
fn npm(lib: &NpmLib, today: NaiveDate) -> LibAssessment {
    LibAssessment {
        display: lib.name,
        pqc: lib.pqc,
        pqc_detail: lib.detail.into(),
        upgrade_to: None,
        eol: eol_if_past(lib.abandoned.map(|(y, m, d)| date(y, m, d)), today),
        citation: lib.citation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn today() -> NaiveDate {
        date(2026, 12, 2)
    }

    #[test]
    fn versions_parse_and_compare() {
        assert_eq!(parse_version("3.0.13"), vec![3, 0, 13]);
        assert_eq!(parse_version("1.1.1w"), vec![1, 1, 1]);
        assert_eq!(parse_version("go1.22.5"), vec![1, 22, 5]);
        assert_eq!(parse_version("v0.31.0"), vec![0, 31, 0]);
        assert_eq!(parse_version("3.0.11-1~deb12u2"), vec![3, 0, 11]);
        assert!(parse_version("").is_empty());
        assert!(version_ge("3.5.0", "3.5"));
        assert!(version_ge("3.10.0", "3.5.0"));
        assert!(!version_ge("3.4.9", "3.5.0"));
        assert!(version_ge("1.79", "1.79"));
        assert!(!version_ge("1.78.1", "1.79"));
    }

    #[test]
    fn openssl_pqc_and_eol() {
        let a = assess(ids::OPENSSL, Some("3.5.1"), today());
        assert_eq!(a.pqc, PqcCapability::DefaultHybrid);
        assert!(a.eol.is_none());
        let b = assess(ids::OPENSSL, Some("3.0.13"), today());
        assert_eq!(b.pqc, PqcCapability::None);
        assert_eq!(b.eol, Some(date(2026, 9, 7)));
        let c = assess(ids::OPENSSL, Some("1.1.1w"), today());
        assert_eq!(c.eol, Some(date(2023, 9, 11)));
        // 3.0 was still supported before its EOL date.
        let d = assess(ids::OPENSSL, Some("3.0.13"), date(2025, 1, 1));
        assert!(d.eol.is_none());
        assert_eq!(
            assess(ids::OPENSSL, None, today()).pqc,
            PqcCapability::Unknown
        );
        assert!(assess(ids::OPENSSL, Some("0.9.8zh"), today()).eol.is_some());
        assert!(assess(ids::OPENSSL, Some("4.0.1"), today()).eol.is_none());
    }

    #[test]
    fn go_pqc_and_eol() {
        assert_eq!(
            assess(ids::GO, Some("go1.24.3"), today()).pqc,
            PqcCapability::DefaultHybrid
        );
        assert_eq!(
            assess(ids::GO, Some("go1.23.4"), today()).pqc,
            PqcCapability::DraftOnly
        );
        assert_eq!(
            assess(ids::GO, Some("go1.22.0"), today()).pqc,
            PqcCapability::None
        );
        // 1.25 is EOL once 1.27 shipped (2026-08-19); 1.26 is not.
        assert_eq!(
            assess(ids::GO, Some("go1.25.1"), today()).eol,
            Some(date(2026, 8, 19))
        );
        assert!(assess(ids::GO, Some("go1.26.0"), today()).eol.is_none());
        assert!(assess(ids::GO, Some("go1.18"), today()).eol.is_some());
    }

    #[test]
    fn library_thresholds() {
        let bc = |v| assess(ids::BOUNCYCASTLE, Some(v), today()).pqc;
        assert_eq!(bc("1.79"), PqcCapability::Available);
        assert_eq!(bc("1.78.1"), PqcCapability::DraftOnly);
        assert_eq!(bc("1.70"), PqcCapability::None);
        let net = |v| assess(ids::BOUNCYCASTLE_NET, Some(v), today()).pqc;
        assert_eq!(net("2.5.0"), PqcCapability::Available);
        assert_eq!(net("2.4.0"), PqcCapability::DraftOnly);
        let jdk = |v| assess(ids::JDK, Some(v), today()).pqc;
        assert_eq!(jdk("24.0.1"), PqcCapability::Available);
        assert_eq!(jdk("21.0.5"), PqcCapability::None);
        let nss = |v| assess(ids::NSS, Some(v), today()).pqc;
        assert_eq!(nss("3.118"), PqcCapability::DefaultHybrid);
        assert_eq!(nss("3.110"), PqcCapability::Available);
        assert_eq!(nss("3.98"), PqcCapability::None);
        let py = |v| assess(ids::PY_CRYPTOGRAPHY, Some(v), today()).pqc;
        assert_eq!(py("48.0.1"), PqcCapability::Available);
        assert_eq!(py("42.0.5"), PqcCapability::None);
        assert_eq!(
            assess(ids::WOLFSSL, Some("5.7.2"), today()).pqc,
            PqcCapability::DraftOnly
        );
        assert_eq!(
            assess(ids::GNUTLS, Some("3.8.9"), today()).pqc,
            PqcCapability::Available
        );
        assert_eq!(
            assess(ids::CONSCRYPT, Some("2.5.2"), today()).pqc,
            PqcCapability::None
        );
    }

    #[test]
    fn npm_packages() {
        let a = |n: &str| assess(&npm_component(n), Some("1.0.0"), today());
        assert_eq!(a("@noble/post-quantum").pqc, PqcCapability::Available);
        assert_eq!(a("node-forge").pqc, PqcCapability::None);
        assert_eq!(a("jose").pqc, PqcCapability::Unknown);
        assert_eq!(a("crypto-js").eol, Some(date(2023, 10, 25)));
        assert!(a("node-forge").eol.is_none());
        assert!(is_symmetric_only("npm:@noble/hashes"));
        assert!(!is_symmetric_only("npm:node-forge"));
        assert!(!is_symmetric_only(ids::OPENSSL));
        // Not in the table: the generic fallback, not an npm assessment.
        assert_eq!(a("left-pad").display, "crypto library");
        // Names are unique.
        let mut names: Vec<_> = NPM_LIBS.iter().map(|l| l.name).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), NPM_LIBS.len());
    }

    #[test]
    fn runtime_eol() {
        assert!(assess(ids::DOTNET, Some("8.0.11"), today()).eol.is_some());
        assert!(assess(ids::DOTNET, Some("10.0.0"), today()).eol.is_none());
        assert_eq!(
            assess(ids::DOTNET, Some("10.0.0"), today()).pqc,
            PqcCapability::Available
        );
        assert!(assess(ids::NODE, Some("20.11.1"), today()).eol.is_some());
        assert!(assess(ids::NODE, Some("22.3.0"), today()).eol.is_none());
        assert_eq!(
            assess(ids::NODE, Some("24.7.0"), today()).pqc,
            PqcCapability::Available
        );
        assert!(assess(ids::PYCRYPTO, Some("2.6.1"), today()).eol.is_some());
    }
}
