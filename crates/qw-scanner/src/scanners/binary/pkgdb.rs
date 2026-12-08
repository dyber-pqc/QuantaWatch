//! OS package databases inside images / root filesystems: Alpine `apk`
//! (`lib/apk/db/installed`) and Debian/Ubuntu `dpkg` (`var/lib/dpkg/status`
//! and distroless `var/lib/dpkg/status.d/*`); RPM databases are read by
//! [`super::rpmdb`]. They give authoritative package versions for
//! dynamically-linked crypto libraries; [`component_for_package`] maps the
//! Alpine, Debian, RHEL/Fedora and SUSE package names alike.

use crate::scanners::cryptolib::ids;

/// (package name, upstream version) pairs.
pub fn parse_apk(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let (mut name, mut ver) = (None::<String>, None::<String>);
    for line in text.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if let (Some(n), Some(v)) = (name.take(), ver.take()) {
                out.push((n, strip_apk_release(&v)));
            }
            name = None;
            ver = None;
        } else if let Some(n) = line.strip_prefix("P:") {
            name = Some(n.to_string());
        } else if let Some(v) = line.strip_prefix("V:") {
            ver = Some(v.to_string());
        }
    }
    out
}

/// "3.3.2-r0" -> "3.3.2"
fn strip_apk_release(v: &str) -> String {
    match v.rsplit_once("-r") {
        Some((head, rel)) if rel.chars().all(|c| c.is_ascii_digit()) => head.to_string(),
        _ => v.to_string(),
    }
}

/// Installed packages from a dpkg status file (or one status.d stanza file).
pub fn parse_dpkg(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for stanza in text.split("\n\n") {
        let (mut name, mut ver, mut installed) = (None, None, true);
        for line in stanza.lines() {
            if let Some(n) = line.strip_prefix("Package: ") {
                name = Some(n.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Version: ") {
                ver = Some(upstream_deb_version(v.trim()));
            } else if let Some(s) = line.strip_prefix("Status: ") {
                installed = s.trim().ends_with(" installed");
            }
        }
        if let (Some(n), Some(v), true) = (name, ver, installed) {
            out.push((n, v));
        }
    }
    out
}

/// "1:3.0.11-1~deb12u2" -> "3.0.11"
pub fn upstream_deb_version(v: &str) -> String {
    let no_epoch = v.split_once(':').map(|(_, r)| r).unwrap_or(v);
    let upstream = no_epoch
        .rsplit_once('-')
        .map(|(u, _)| u)
        .unwrap_or(no_epoch);
    // "1.0.2u+dfsg", "3.8.4+ds" -> keep the numeric head only for comparison
    // but report what the package says.
    upstream
        .split(['+', '~'])
        .next()
        .unwrap_or(upstream)
        .to_string()
}

/// Map an OS package to a crypto component we classify.
pub fn component_for_package(pkg: &str) -> Option<&'static str> {
    let p = pkg.to_ascii_lowercase();
    let starts = |s: &str| p.starts_with(s);
    Some(match () {
        _ if p == "openssl"
            || p == "openssl-libs"
            || starts("libssl1")
            || starts("libssl3")
            || p == "libssl"
            || starts("libcrypto1")
            || starts("libcrypto3")
            || p == "libcrypto"
            // RPM spellings: SUSE libopenssl3 / libopenssl1_1 / openssl-3,
            // Amazon Linux openssl11 / openssl3, RHEL compat-openssl1x.
            || p == "libopenssl3"
            || p == "libopenssl1_1"
            || p == "libopenssl1_0_0"
            || p == "openssl-3"
            || p == "openssl-1_1"
            || p == "openssl11"
            || p == "openssl11-libs"
            || p == "openssl3"
            || p == "openssl3-libs"
            || p == "compat-openssl10"
            || p == "compat-openssl11" =>
        {
            ids::OPENSSL
        }
        _ if starts("libressl") => ids::LIBRESSL,
        _ if p == "gnutls" || starts("libgnutls30") || p == "gnutls-libs" => ids::GNUTLS,
        _ if p == "nss" || p == "libnss3" || p == "mozilla-nss" => ids::NSS,
        _ if starts("wolfssl") || starts("libwolfssl") => ids::WOLFSSL,
        _ if p == "go"
            || p == "golang"
            || p == "golang-bin"
            || (starts("golang-1.") && p.ends_with("-go"))
            || is_versioned(&p, "go1.") =>
        {
            ids::GO
        }
        _ if starts("openjdk")
            || starts("temurin-")
            || (starts("java-") && p.contains("openjdk")) =>
        {
            ids::JDK
        }
        _ if p == "nodejs" || is_versioned(&p, "nodejs") => ids::NODE,
        _ if p == "py3-cryptography" || (starts("python") && p.ends_with("-cryptography")) => {
            ids::PY_CRYPTOGRAPHY
        }
        _ if p == "py3-pycryptodome"
            || (starts("python")
                && (p.ends_with("-pycryptodome") || p.ends_with("-pycryptodomex"))) =>
        {
            ids::PYCRYPTODOME
        }
        _ if p == "libbcprov-java" || p == "bouncycastle" => ids::BOUNCYCASTLE,
        _ if starts("liboqs") => ids::LIBOQS,
        _ if (starts("dotnet") || starts("aspnetcore")) && p.contains("runtime") => ids::DOTNET,
        _ => return None,
    })
}

/// `prefix` followed only by a version ("go1.22", "nodejs20").
fn is_versioned(p: &str, prefix: &str) -> bool {
    p.strip_prefix(prefix)
        .is_some_and(|r| !r.is_empty() && r.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apk_db() {
        let db = "C:Q1abc\nP:libcrypto3\nV:3.3.2-r0\nA:x86_64\n\nP:busybox\nV:1.36.1-r29\n\nP:libssl3\nV:3.3.2-r0\n";
        let pk = parse_apk(db);
        assert!(pk.contains(&("libcrypto3".into(), "3.3.2".into())));
        assert!(pk.contains(&("libssl3".into(), "3.3.2".into())));
        assert_eq!(pk.len(), 3);
    }

    #[test]
    fn dpkg_status() {
        let st = "Package: libssl3\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1.0\n\nPackage: libgnutls30\nStatus: install ok installed\nVersion: 3.7.9-2+deb12u3\n";
        let pk = parse_dpkg(st);
        assert_eq!(
            pk,
            vec![
                ("libssl3".into(), "3.0.11".into()),
                ("libgnutls30".into(), "3.7.9".into())
            ]
        );
        assert_eq!(upstream_deb_version("1:1.1.1n-0+deb11u5"), "1.1.1n");
    }

    #[test]
    fn package_mapping() {
        assert_eq!(component_for_package("libssl3t64"), Some(ids::OPENSSL));
        assert_eq!(component_for_package("libcrypto3"), Some(ids::OPENSSL));
        assert_eq!(component_for_package("libgnutls30t64"), Some(ids::GNUTLS));
        assert_eq!(component_for_package("golang-1.22-go"), Some(ids::GO));
        assert_eq!(component_for_package("busybox"), None);
    }

    #[test]
    fn rpm_package_names() {
        for (p, c) in [
            ("openssl-libs", ids::OPENSSL),
            ("libopenssl3", ids::OPENSSL),
            ("libopenssl1_1", ids::OPENSSL),
            ("openssl-3", ids::OPENSSL),
            ("compat-openssl11", ids::OPENSSL),
            ("gnutls", ids::GNUTLS),
            ("libgnutls30", ids::GNUTLS),
            ("mozilla-nss", ids::NSS),
            ("golang", ids::GO),
            ("go1.22", ids::GO),
            ("java-21-openjdk-headless", ids::JDK),
            ("nodejs20", ids::NODE),
            ("python3-cryptography", ids::PY_CRYPTOGRAPHY),
            ("python311-cryptography", ids::PY_CRYPTOGRAPHY),
            ("python3-pycryptodomex", ids::PYCRYPTODOME),
            ("dotnet-runtime-8.0", ids::DOTNET),
        ] {
            assert_eq!(component_for_package(p), Some(c), "{p}");
        }
        // The FIPS provider module is not the OpenSSL library release.
        for p in [
            "openssl-fips-provider",
            "openssl-fips-provider-so",
            "libopenssl-3-fips-provider",
            "go-md2man",
            "nodejs-docs",
            "javapackages-filesystem",
        ] {
            assert_eq!(component_for_package(p), None, "{p}");
        }
    }
}
