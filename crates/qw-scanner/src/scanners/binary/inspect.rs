//! Per-file crypto-library detection shared by the binary and image scanners.
//!
//! Input is one file (path inside the artifact + bytes); output is zero or
//! more [`Detection`]s. Sources, strongest first: OS package databases (apk,
//! dpkg, rpm), installed npm packages (`node_modules/**/package.json`),
//! embedded version strings, Go build info, .NET metadata, Java
//! MANIFEST/pom.properties, Python dist-info, then sonames/import names.

use super::{dotnet, goinfo, pkgdb, rpmdb, zipread};
use crate::scanners::cryptolib::{self, ids};
use crate::scanners::fips::{self, FipsSignal};
use regex::bytes::Regex;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detection {
    /// Component id from [`crate::scanners::cryptolib::ids`] (or a Go module path).
    pub component: String,
    pub version: Option<String>,
    /// Path inside the artifact.
    pub path: String,
    /// Where the fact came from: "apk-db", "dpkg-db", "rpm-db", "package.json"
    /// (node_modules), "version-string",
    /// "go-buildinfo", "dotnet-metadata", "deps.json", "pom.properties",
    /// "manifest", "dist-info", "soname", "jdk-release", "image-env", ...
    pub source: &'static str,
    /// "package", "shared-library", "static", "runtime", "module",
    /// "consumer" (links against it dynamically), "shaded", "reference".
    pub linkage: &'static str,
    pub extra: Vec<(String, String)>,
}

impl Detection {
    fn new(
        component: &str,
        version: Option<String>,
        path: &str,
        source: &'static str,
        linkage: &'static str,
    ) -> Self {
        Self {
            component: component.to_string(),
            version: version.map(|v| canonical_version(component, &v)),
            path: path.to_string(),
            source,
            linkage,
            extra: vec![],
        }
    }
    fn with(mut self, k: &str, v: impl Into<String>) -> Self {
        self.extra.push((k.to_string(), v.into()));
        self
    }
    fn with_signal(self, s: &FipsSignal) -> Self {
        self.with(fips::EXTRA_KEY, signal_json(s))
    }
    /// The FIPS signals attached to this detection.
    pub fn fips_signals(&self) -> Vec<FipsSignal> {
        self.extra
            .iter()
            .filter(|(k, _)| k == fips::EXTRA_KEY)
            .filter_map(|(_, v)| serde_json::from_str(v).ok())
            .collect()
    }
}

fn signal_json(s: &FipsSignal) -> String {
    serde_json::to_string(s).unwrap_or_default()
}

/// Normalize version spellings so the same release from different sources
/// aggregates: "go1.22.5" / "1.22.5", "jdk-21.0.5+11" / "21.0.5",
/// "v0.31.0" / "0.31.0". OpenSSL letter releases ("1.1.1w") keep the letter.
pub fn canonical_version(component: &str, raw: &str) -> String {
    if component == ids::OPENSSL_FIPS_PROVIDER {
        // Vendor provider versions carry a build hash that is part of the
        // validated version (RHEL: "3.0.7-cda111b5812c30d4").
        return raw.trim().to_string();
    }
    let mut s = raw.trim();
    for p in ["go", "jdk-", "jdk", "v", "V"] {
        if let Some(r) = s.strip_prefix(p) {
            if r.starts_with(|c: char| c.is_ascii_digit()) {
                s = r;
                break;
            }
        }
    }
    let keep_letters = component == ids::OPENSSL;
    let end = s
        .char_indices()
        .find(|(_, c)| {
            !(c.is_ascii_digit() || *c == '.' || (keep_letters && c.is_ascii_lowercase()))
        })
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    let out = s[..end].trim_end_matches('.');
    if out.is_empty() {
        raw.trim().to_string()
    } else {
        out.to_string()
    }
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Executable / shared-object magic (ELF, PE, thin Mach-O).
pub fn is_executable(head: &[u8]) -> bool {
    head.starts_with(b"\x7fELF")
        || head.starts_with(b"MZ")
        || head.starts_with(&[0xfe, 0xed, 0xfa, 0xce])
        || head.starts_with(&[0xfe, 0xed, 0xfa, 0xcf])
        || head.starts_with(&[0xce, 0xfa, 0xed, 0xfe])
        || head.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
}

fn is_pkg_db(path: &str) -> bool {
    let p = path.trim_start_matches(['.', '/']);
    p == "lib/apk/db/installed"
        || p == "var/lib/dpkg/status"
        || (p.starts_with("var/lib/dpkg/status.d/") && !p.ends_with(".md5sums"))
        || is_rpm_db(p)
}

/// RPM databases (`/var/lib/rpm`, `/usr/lib/sysimage/rpm`): `rpmdb.sqlite`
/// (rpm >= 4.16), Berkeley DB `Packages`, NDB `Packages.db`. Lower-cased,
/// `/`-separated path; a bare file name counts too (a walk rooted at the rpm
/// directory). The content is sniffed before anything is parsed.
fn is_rpm_db(lower: &str) -> bool {
    let name = basename(lower);
    let dir = &lower[..lower.len() - name.len()];
    let parent_is_rpm = dir.is_empty() || dir.ends_with("rpm/");
    name == "rpmdb.sqlite" || ((name == "packages" || name == "packages.db") && parent_is_rpm)
}

/// `package.json` at the root of an installed npm package:
/// `node_modules/<name>/package.json` or `node_modules/@scope/<name>/package.json`
/// at any nesting depth — which covers nested installs, workspaces' own
/// `node_modules`, and pnpm's `node_modules/.pnpm/<id>/node_modules/<name>`
/// store. Lower-cased, `/`-separated path.
pub fn is_npm_package_json(lower: &str) -> bool {
    let segs: Vec<&str> = lower.split('/').collect();
    let n = segs.len();
    if n < 3 || segs[n - 1] != "package.json" {
        return false;
    }
    let pkg = segs[n - 2];
    if pkg.is_empty() || pkg.starts_with('.') || pkg.starts_with('@') {
        return false;
    }
    segs[n - 3] == "node_modules"
        || (n >= 4 && segs[n - 3].starts_with('@') && segs[n - 4] == "node_modules")
}

/// Decide from the name alone whether a file is worth reading. Executables
/// are selected separately by magic (see [`is_executable`]).
pub fn wanted_by_name(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = basename(&lower);
    is_pkg_db(&lower)
        || fips::is_config_path(&lower)
        || is_npm_package_json(&lower)
        || [
            ".jar",
            ".war",
            ".ear",
            ".whl",
            ".nupkg",
            ".deps.json",
            ".runtimeconfig.json",
        ]
        .iter()
        .any(|e| name.ends_with(e))
        || lower.ends_with(".dist-info/metadata")
        || lower.ends_with(".egg-info/pkg-info")
        || (name == "release"
            && (lower.contains("java") || lower.contains("jdk") || lower.contains("jre")))
}

/// Inspect one file. `depth` bounds archive recursion (jar-in-jar).
pub fn inspect(path: &str, data: &[u8], out: &mut Vec<Detection>) {
    inspect_depth(path, data, out, 0)
}

fn inspect_depth(path: &str, data: &[u8], out: &mut Vec<Detection>, depth: u8) {
    let lower = path.to_ascii_lowercase();
    let name = basename(&lower).to_string();
    if is_pkg_db(&lower) {
        return package_db(path, &lower, data, out);
    }
    if is_npm_package_json(&lower) {
        return npm_package(path, data, out);
    }
    if name == "release" {
        return jdk_release(path, data, out);
    }
    if fips::is_config_path(&lower) {
        return fips_config(path, data, out);
    }
    if name.ends_with(".deps.json") || name.ends_with(".runtimeconfig.json") {
        return dotnet_json(path, &name, data, out);
    }
    if lower.ends_with(".dist-info/metadata") || lower.ends_with(".egg-info/pkg-info") {
        return python_metadata(path, data, out);
    }
    if zipread::is_zip(data) {
        if depth < 2 {
            archive(path, &name, data, out, depth);
        }
        return;
    }
    if is_executable(data) {
        executable(path, &name, data, out);
    }
}

fn package_db(path: &str, lower: &str, data: &[u8], out: &mut Vec<Detection>) {
    if is_rpm_db(lower.trim_start_matches(['.', '/'])) {
        return rpm_db(path, data, out);
    }
    let text = String::from_utf8_lossy(data);
    let (pkgs, source) = if lower.ends_with("apk/db/installed") {
        (pkgdb::parse_apk(&text), "apk-db")
    } else {
        (pkgdb::parse_dpkg(&text), "dpkg-db")
    };
    for (pkg, ver) in pkgs {
        if let Some(c) = pkgdb::component_for_package(&pkg) {
            out.push(
                Detection::new(c, Some(ver), &format!("{path}#{pkg}"), source, "package")
                    .with("package", pkg),
            );
        }
    }
}

/// FIPS configuration (openssl.cnf, fipsmodule.cnf, java.security, NSS
/// pkcs11.txt, crypto-policies, fips_enabled): signal-only detections with
/// linkage "config", which attach to the module's findings (or, for an OS
/// policy, to the libraries that follow it) rather than standing alone.
fn fips_config(path: &str, data: &[u8], out: &mut Vec<Detection>) {
    if data.len() > 1 << 20 {
        return;
    }
    let text = String::from_utf8_lossy(data);
    for s in fips::config_signals(path, &text) {
        let comp = s
            .module
            .clone()
            .unwrap_or_else(|| fips::OS_POLICY_COMPONENT.to_string());
        out.push(Detection::new(&comp, None, path, "fips-config", "config").with_signal(&s));
    }
}

fn rpm_db(path: &str, data: &[u8], out: &mut Vec<Detection>) {
    let Some((format, pkgs)) = rpmdb::parse(data) else {
        return;
    };
    for p in pkgs {
        let Some(c) = pkgdb::component_for_package(&p.name) else {
            continue;
        };
        let mut d = Detection::new(
            c,
            Some(p.version.clone()),
            &format!("{path}#{}", p.name),
            "rpm-db",
            "package",
        )
        .with("package", p.name.clone())
        .with("package_evr", p.evr())
        .with("rpmdb_format", format.as_str());
        if let Some(a) = &p.arch {
            d = d.with("package_arch", a.clone());
        }
        out.push(d);
    }
}

/// Largest `package.json` read from `node_modules` (old npm releases embedded
/// the README; anything bigger is not a real manifest).
const MAX_PACKAGE_JSON: usize = 4 * 1024 * 1024;

/// One installed npm package: its own `package.json` name and version. Only
/// packages in the crypto knowledge base ([`cryptolib::npm_lib`]) become
/// detections. The name comes from the manifest, not the directory, so an
/// aliased install (`"x": "npm:node-forge@1"`) is still recognised.
fn npm_package(path: &str, data: &[u8], out: &mut Vec<Detection>) {
    if data.len() > MAX_PACKAGE_JSON {
        return;
    }
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let (Some(name), Some(version)) = (json["name"].as_str(), json["version"].as_str()) else {
        return;
    };
    if cryptolib::npm_lib(name).is_none() {
        return;
    }
    out.push(
        Detection::new(
            &cryptolib::npm_component(name),
            Some(version.to_string()),
            path,
            "package.json",
            "package",
        )
        .with("package", name)
        .with("ecosystem", "npm"),
    );
}

fn jdk_release(path: &str, data: &[u8], out: &mut Vec<Detection>) {
    let text = String::from_utf8_lossy(data);
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("JAVA_VERSION=") {
            let v = v.trim().trim_matches('"');
            out.push(Detection::new(
                ids::JDK,
                Some(v.to_string()),
                path,
                "jdk-release",
                "runtime",
            ));
            return;
        }
    }
}

fn dotnet_json(path: &str, name: &str, data: &[u8], out: &mut Vec<Detection>) {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    if name.ends_with(".runtimeconfig.json") {
        let opts = &json["runtimeOptions"];
        let mut fws: Vec<&serde_json::Value> = vec![&opts["framework"]];
        if let Some(a) = opts["frameworks"].as_array() {
            fws.extend(a.iter());
        }
        for fw in fws {
            if let (Some(n), Some(v)) = (fw["name"].as_str(), fw["version"].as_str()) {
                if n == "Microsoft.NETCore.App" || n == "Microsoft.AspNetCore.App" {
                    out.push(
                        Detection::new(
                            ids::DOTNET,
                            Some(v.to_string()),
                            path,
                            "runtimeconfig",
                            "runtime",
                        )
                        .with("framework", n),
                    );
                    break;
                }
            }
        }
        return;
    }
    // deps.json: "libraries": { "BouncyCastle.Cryptography/2.4.0": {...} }
    if let Some(libs) = json["libraries"].as_object() {
        for key in libs.keys() {
            let Some((n, v)) = key.split_once('/') else {
                continue;
            };
            let comp = match n.to_ascii_lowercase().as_str() {
                "bouncycastle.cryptography" => ids::BOUNCYCASTLE_NET,
                "portable.bouncycastle" | "bouncycastle" | "bouncycastle.netcore" => {
                    ids::BOUNCYCASTLE_NET
                }
                _ => continue,
            };
            out.push(
                Detection::new(comp, Some(v.to_string()), path, "deps.json", "package")
                    .with("package", n),
            );
        }
    }
}

fn python_metadata(path: &str, data: &[u8], out: &mut Vec<Detection>) {
    let text = String::from_utf8_lossy(data);
    let (mut name, mut ver) = (None, None);
    for line in text.lines().take(64) {
        if line.is_empty() {
            break;
        }
        if let Some(n) = line.strip_prefix("Name: ") {
            name = Some(n.trim().to_ascii_lowercase());
        } else if let Some(v) = line.strip_prefix("Version: ") {
            ver = Some(v.trim().to_string());
        }
    }
    if let (Some(n), Some(v)) = (name, ver) {
        if let Some(c) = python_component(&n) {
            out.push(Detection::new(c, Some(v), path, "dist-info", "package").with("package", n));
        }
    }
}

fn python_component(name: &str) -> Option<&'static str> {
    Some(match name.replace('_', "-").as_str() {
        "cryptography" => ids::PY_CRYPTOGRAPHY,
        "pycryptodome" | "pycryptodomex" => ids::PYCRYPTODOME,
        "pycrypto" => ids::PYCRYPTO,
        "liboqs-python" | "oqs" => ids::LIBOQS,
        _ => return None,
    })
}

fn archive(path: &str, name: &str, data: &[u8], out: &mut Vec<Detection>, depth: u8) {
    let Some(zip) = zipread::Zip::parse(data) else {
        return;
    };
    const MAX_ENTRY: u64 = 64 * 1024 * 1024;
    let mut found_meta = false;
    // Maven coordinates (most reliable for jars).
    for e in zip
        .entries
        .iter()
        .filter(|e| e.name.starts_with("META-INF/maven/") && e.name.ends_with("/pom.properties"))
    {
        let Some(bytes) = zip.read(e, 1 << 20) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let get = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()))
        };
        let (g, a, v) = (get("groupId="), get("artifactId="), get("version="));
        if let (Some(g), Some(a)) = (g, a) {
            let sig = fips::bouncycastle_maven(&g, &a, v.as_deref(), true);
            let entry = format!("{path}!/{}", e.name);
            if let Some(c) = java_component(&g, &a) {
                found_meta = true;
                let mut d = Detection::new(c, v, &entry, "pom.properties", "package")
                    .with("maven", format!("{g}:{a}"));
                if let Some(s) = &sig {
                    d = d.with_signal(s);
                }
                out.push(d);
            } else if let Some(s) = sig {
                // bctls-fips: a signal for the bc-fips module next to it.
                out.push(
                    Detection::new(ids::BOUNCYCASTLE, None, &entry, "pom.properties", "config")
                        .with_signal(&s),
                );
            }
        }
    }
    // OSGi / JAR manifest (Bouncy Castle ships Bundle-SymbolicName: bcprov).
    if !found_meta {
        if let Some(bytes) = zip
            .find("META-INF/MANIFEST.MF")
            .and_then(|e| zip.read(e, 1 << 20))
        {
            let text = String::from_utf8_lossy(&bytes);
            let get = |k: &str| {
                text.lines()
                    .find_map(|l| l.strip_prefix(k).map(|v| v.trim().to_string()))
            };
            let sym = get("Bundle-SymbolicName:").map(|s| {
                s.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            });
            let ver = get("Bundle-Version:").or_else(|| get("Implementation-Version:"));
            let comp = match sym.as_deref() {
                Some(s) if s.starts_with("bcprov") || s.starts_with("bc-fips") => {
                    Some(ids::BOUNCYCASTLE)
                }
                Some(s) if s.contains("conscrypt") => Some(ids::CONSCRYPT),
                _ => None,
            };
            // The OSGi symbolic name of the FIPS jars is the artifact id.
            let sig = sym.as_deref().and_then(|s| {
                fips::bouncycastle_maven("org.bouncycastle", s, ver.as_deref(), true)
            });
            let entry = format!("{path}!/META-INF/MANIFEST.MF");
            if let Some(c) = comp {
                found_meta = true;
                let mut d = Detection::new(c, ver, &entry, "manifest", "package");
                if let Some(s) = &sig {
                    d = d.with_signal(s);
                }
                out.push(d);
            } else if let Some(s) = sig {
                out.push(
                    Detection::new(ids::BOUNCYCASTLE, None, &entry, "manifest", "config")
                        .with_signal(&s),
                );
            }
        }
    }
    // Bouncy Castle classes relocated into an uber-jar without its metadata.
    if !found_meta {
        let shaded = zip.entries.iter().any(|e| {
            e.name.contains("/bouncycastle/")
                && e.name.ends_with(".class")
                && !e.name.starts_with("org/bouncycastle/")
        });
        let plain = zip
            .entries
            .iter()
            .any(|e| e.name.starts_with("org/bouncycastle/") && e.name.ends_with(".class"));
        if shaded || plain {
            out.push(Detection::new(
                ids::BOUNCYCASTLE,
                None,
                path,
                "classes",
                if shaded { "shaded" } else { "package" },
            ));
        }
    }
    // Wheels: dist-info metadata inside the archive.
    if name.ends_with(".whl") {
        for e in zip
            .entries
            .iter()
            .filter(|e| e.name.ends_with(".dist-info/METADATA"))
        {
            if let Some(b) = zip.read(e, 1 << 20) {
                python_metadata(&format!("{path}!/{}", e.name), &b, out);
            }
        }
    }
    // NuGet: <id>/<version> in the .nuspec.
    if name.ends_with(".nupkg") {
        if let Some(e) = zip.entries.iter().find(|e| e.name.ends_with(".nuspec")) {
            if let Some(b) = zip.read(e, 1 << 20) {
                let t = String::from_utf8_lossy(&b);
                let tag = |k: &str| {
                    let open = format!("<{k}>");
                    let s = t.find(&open)? + open.len();
                    let e = t[s..].find('<')? + s;
                    Some(t[s..e].trim().to_string())
                };
                if let (Some(id), v) = (tag("id"), tag("version")) {
                    if id.to_ascii_lowercase().contains("bouncycastle") {
                        out.push(
                            Detection::new(
                                ids::BOUNCYCASTLE_NET,
                                v,
                                &format!("{path}!/{}", e.name),
                                "nuspec",
                                "package",
                            )
                            .with("package", id),
                        );
                    }
                }
            }
        }
    }
    // Recurse into nested jars (Spring Boot / WAR) and native code shipped in
    // wheels/jars/nupkgs (e.g. cryptography's _rust.abi3.so with a static
    // OpenSSL).
    for e in &zip.entries {
        let n = e.name.to_ascii_lowercase();
        let nested_archive = n.ends_with(".jar") || n.ends_with(".whl");
        let native = n.ends_with(".so")
            || n.contains(".so.")
            || n.ends_with(".pyd")
            || n.ends_with(".dll")
            || n.ends_with(".dylib");
        if !(nested_archive || native) {
            continue;
        }
        if let Some(bytes) = zip.read(e, MAX_ENTRY) {
            inspect_depth(&format!("{path}!/{}", e.name), &bytes, out, depth + 1);
        }
    }
}

fn java_component(group: &str, artifact: &str) -> Option<&'static str> {
    let a = artifact.to_ascii_lowercase();
    if group == "org.bouncycastle" && (a.starts_with("bcprov") || a.starts_with("bc-fips")) {
        Some(ids::BOUNCYCASTLE)
    } else if group == "org.conscrypt" {
        Some(ids::CONSCRYPT)
    } else {
        None
    }
}

struct Patterns {
    openssl: Regex,
    libressl: Regex,
    nss: Regex,
    node: Regex,
    soname: Regex,
}

fn patterns() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        // OPENSSL_VERSION_TEXT: "OpenSSL 3.0.13 30 Jan 2024", "OpenSSL 1.1.1w  11 Sep 2023"
        openssl: Regex::new(
            r"OpenSSL (\d+\.\d+\.\d+[a-z]{0,2})(?:[-+][A-Za-z0-9.+~]+)? {1,2}\d{1,2} [A-Z][a-z]{2} \d{4}",
        )
        .expect("static regex"),
        libressl: Regex::new(r"LibreSSL (\d+\.\d+\.\d+)").expect("static regex"),
        nss: Regex::new(r"Version: NSS (\d+\.\d+(?:\.\d+)*)").expect("static regex"),
        node: Regex::new(r"nodejs\.org/download/release/v(\d+\.\d+\.\d+)/").expect("static regex"),
        soname: Regex::new(
            r"(lib(?:ssl|crypto)\.so\.[0-9.]*[0-9]|lib(?:ssl|crypto)\.[0-9.]*[0-9]\.dylib|lib(?:ssl|crypto)-[0-9_]+(?:-x64|-arm64)?\.dll|libgnutls\.so\.[0-9]+|libnss3\.so|libwolfssl\.so\.[0-9]+)",
        )
        .expect("static regex"),
    })
}

fn first_capture(re: &Regex, data: &[u8]) -> Option<(String, String)> {
    let c = re.captures(data)?;
    Some((
        String::from_utf8_lossy(c.get(0)?.as_bytes()).to_string(),
        String::from_utf8_lossy(c.get(1)?.as_bytes()).to_string(),
    ))
}

/// Map an OpenSSL soname to the release line it implies. Only the 1.x lines
/// pin a version that matters (all EOL); ".so.3" spans 3.0–3.6, so no version.
fn openssl_line_from_soname(soname: &str) -> Option<&'static str> {
    let s = soname.to_ascii_lowercase();
    if s.contains(".so.1.1") || s.contains("-1_1") || s.contains(".1.1.dylib") {
        Some("1.1.1")
    } else if s.contains(".so.1.0") || s.contains("-1_0") || s.contains(".1.0.0.dylib") {
        Some("1.0.2")
    } else {
        None
    }
}

fn executable(path: &str, name: &str, data: &[u8], out: &mut Vec<Detection>) {
    // The OpenSSL 3.x FIPS provider module is its own component, versioned
    // apart from libcrypto. A file merely named fips.so counts only inside
    // OpenSSL's module directory.
    if fips::is_openssl_provider_name(name) {
        let s = fips::openssl_provider(path, data);
        if s.is_measured() || path.to_ascii_lowercase().contains("ossl-modules") {
            out.push(
                Detection::new(
                    ids::OPENSSL_FIPS_PROVIDER,
                    s.version.clone(),
                    path,
                    "fips-provider",
                    "shared-library",
                )
                .with_signal(&s),
            );
            return;
        }
    }
    let start = out.len();
    executable_libraries(path, name, data, out);
    attach_binary_fips_markers(path, name, data, out, start);
}

/// FIPS build markers inside this file: attached to the detection of the
/// module they belong to, or reported as that module when no other source
/// named it (an AWS-LC build, a stripped BoringSSL FIPS module).
fn attach_binary_fips_markers(
    path: &str,
    name: &str,
    data: &[u8],
    out: &mut Vec<Detection>,
    start: usize,
) {
    let mut signals = fips::binary_markers(data);
    for d in out[start..].iter() {
        if d.component == ids::OPENSSL {
            if let Some((_, t)) = d.extra.iter().find(|(k, _)| k == "version_text") {
                signals.extend(fips::openssl_version_suffix(t));
            }
        }
    }
    if signals.is_empty() {
        return;
    }
    let shared = name.starts_with("lib")
        && (name.contains(".so") || name.ends_with(".dylib") || name.ends_with(".dll"));
    for s in signals {
        let comp = s.module.clone().unwrap_or_default();
        if comp == ids::AWS_LC {
            // AWS-LC ships libcrypto.so: the soname guess "OpenSSL" is wrong.
            let mut i = start;
            while i < out.len() {
                if out[i].component == ids::OPENSSL && out[i].source == "soname" {
                    out.remove(i);
                } else {
                    i += 1;
                }
            }
        }
        let json = signal_json(&s);
        let mut existing = false;
        for d in out[start..]
            .iter_mut()
            .filter(|d| d.component == comp && d.linkage != "consumer")
        {
            existing = true;
            if !d
                .extra
                .iter()
                .any(|(k, v)| k == fips::EXTRA_KEY && *v == json)
            {
                d.extra.push((fips::EXTRA_KEY.to_string(), json.clone()));
            }
        }
        if !existing {
            let version = (comp == ids::AWS_LC).then(|| s.version.clone()).flatten();
            out.push(
                Detection::new(
                    &comp,
                    version,
                    path,
                    "fips-marker",
                    if shared { "shared-library" } else { "static" },
                )
                .with_signal(&s),
            );
        }
    }
}

fn executable_libraries(path: &str, name: &str, data: &[u8], out: &mut Vec<Detection>) {
    let p = patterns();
    let is_crypto_lib_file = name.starts_with("libcrypto")
        || name.starts_with("libssl")
        || name.starts_with("libgnutls")
        || name.starts_with("libnss3")
        || name.starts_with("libwolfssl");

    // Go: toolchain + crypto modules + which crypto packages are linked.
    if let Some(info) = goinfo::parse(data) {
        let pkgs = goinfo::linked_crypto_packages(data);
        let godebug = info
            .settings
            .iter()
            .find(|(k, _)| k == "DefaultGODEBUG")
            .map(|(_, v)| v.clone());
        let mut d = Detection::new(
            ids::GO,
            Some(info.go_version.clone()),
            path,
            "go-buildinfo",
            "static",
        )
        .with("go_crypto_packages", pkgs.join(","));
        if let Some(m) = &info.main_path {
            d = d.with("go_main", m.clone());
        }
        if let Some(g) = godebug {
            d = d.with("go_default_godebug", g);
        }
        out.push(d);
        // FIPS: BoringCrypto linked in (GOEXPERIMENT=boringcrypto), or the
        // Go Cryptographic Module selected with GOFIPS140 — each a module
        // of its own, versioned apart from the toolchain.
        let (boring, fips140) = fips::go_signals(&info.settings, data);
        if let Some(s) = boring {
            out.push(
                Detection::new(ids::BORINGSSL, None, path, "go-buildinfo", "static")
                    .with_signal(&s),
            );
        }
        if let Some(s) = fips140 {
            out.push(
                Detection::new(
                    ids::GO_FIPS140,
                    s.version.clone(),
                    path,
                    "go-buildinfo",
                    "static",
                )
                .with_signal(&s),
            );
        }
        for (module, ver) in &info.deps {
            if let Some(kind) = go_crypto_module(module) {
                out.push(
                    Detection::new(module, Some(ver.clone()), path, "go-buildinfo", "module")
                        .with("go_module_kind", kind)
                        .with("go_main", info.main_path.clone().unwrap_or_default()),
                );
            }
        }
    }

    // .NET: framework target and crypto assembly references.
    if data.starts_with(b"MZ") {
        if let Some(asm) = dotnet::parse(data) {
            for (r, v) in &asm.refs {
                match r.as_str() {
                    "BouncyCastle.Cryptography" | "BouncyCastle.Crypto" => {
                        // Assembly versions are pinned (2.0.0.0 for all 2.x),
                        // so they don't identify the package release.
                        out.push(
                            Detection::new(
                                ids::BOUNCYCASTLE_NET,
                                None,
                                path,
                                "dotnet-metadata",
                                "reference",
                            )
                            .with("assembly_ref", format!("{r} {v}")),
                        );
                    }
                    "System.Security.Cryptography" | "System.Security.Cryptography.Algorithms" => {
                        let major = v.split('.').next().unwrap_or("0").to_string();
                        out.push(
                            Detection::new(
                                ids::DOTNET,
                                (major != "4" && major != "0").then_some(major),
                                path,
                                "dotnet-metadata",
                                "reference",
                            )
                            .with("assembly_ref", format!("{r} {v}")),
                        );
                    }
                    _ => {}
                }
            }
            for m in &asm.module_refs {
                let ml = m.to_ascii_lowercase();
                if ml.contains("libcrypto") || ml.contains("libssl") {
                    out.push(
                        Detection::new(ids::OPENSSL, None, path, "dotnet-metadata", "consumer")
                            .with("pinvoke_module", m.clone()),
                    );
                }
            }
            if let Some((n, v)) = &asm.name {
                if n.starts_with("BouncyCastle.Crypt") {
                    out.push(
                        Detection::new(
                            ids::BOUNCYCASTLE_NET,
                            None,
                            path,
                            "dotnet-metadata",
                            "package",
                        )
                        .with("assembly", format!("{n} {v}")),
                    );
                }
            }
        }
    }

    // The .NET shared runtime: .../shared/Microsoft.NETCore.App/<ver>/System.Private.CoreLib.dll
    if name == "system.private.corelib.dll" {
        let norm = path.replace('\\', "/");
        if let Some(i) = norm.find("Microsoft.NETCore.App/") {
            let rest = &norm[i + "Microsoft.NETCore.App/".len()..];
            if let Some(v) = rest.split('/').next().filter(|v| !v.is_empty()) {
                out.push(Detection::new(
                    ids::DOTNET,
                    Some(v.to_string()),
                    path,
                    "runtime-dir",
                    "runtime",
                ));
            }
        }
    }

    // Embedded version strings: a crypto library's own file, or a copy
    // statically linked into something else. A program that also names
    // libcrypto/libssl as a dynamic dependency merely embeds the header's
    // OPENSSL_VERSION_TEXT (e.g. the `openssl` CLI) — that's a consumer, not
    // a static copy.
    let links_openssl_dynamically = !is_crypto_lib_file
        && p.soname.find_iter(data).any(|m| {
            let s = m.as_bytes();
            s.starts_with(b"libssl") || s.starts_with(b"libcrypto")
        });
    let linkage = if is_crypto_lib_file {
        "shared-library"
    } else if links_openssl_dynamically {
        "consumer"
    } else {
        "static"
    };
    if let Some((text, v)) = first_capture(&p.openssl, data) {
        out.push(
            Detection::new(ids::OPENSSL, Some(v), path, "version-string", linkage)
                .with("version_text", text),
        );
    } else if let Some((text, v)) = first_capture(&p.libressl, data) {
        out.push(
            Detection::new(ids::LIBRESSL, Some(v), path, "version-string", linkage)
                .with("version_text", text),
        );
    } else if memchr::memmem::find(data, b"(compatible; BoringSSL)").is_some() {
        out.push(Detection::new(
            ids::BORINGSSL,
            None,
            path,
            "version-string",
            linkage,
        ));
    }
    if let Some((text, v)) = first_capture(&p.nss, data) {
        out.push(
            Detection::new(ids::NSS, Some(v), path, "version-string", linkage)
                .with("version_text", text),
        );
    }
    if let Some((_, v)) = first_capture(&p.node, data) {
        out.push(Detection::new(
            ids::NODE,
            Some(v),
            path,
            "version-string",
            "runtime",
        ));
    }
    if is_crypto_lib_file {
        // Library present by file name even when no version string is
        // embedded (GnuTLS, wolfSSL); the package DB supplies the version.
        let comp = if name.starts_with("libgnutls") {
            Some(ids::GNUTLS)
        } else if name.starts_with("libwolfssl") {
            Some(ids::WOLFSSL)
        } else if name.starts_with("libnss3") {
            Some(ids::NSS)
        } else {
            Some(ids::OPENSSL)
        };
        if let Some(c) = comp {
            if !out.iter().any(|d| d.path == path && d.component == c) {
                let line = (c == ids::OPENSSL)
                    .then(|| openssl_line_from_soname(name))
                    .flatten();
                out.push(
                    Detection::new(
                        c,
                        line.map(str::to_string),
                        path,
                        "soname",
                        "shared-library",
                    )
                    .with("soname", name.to_string()),
                );
            }
        }
        return;
    }
    // Dynamic consumers of system crypto libraries (DT_NEEDED / imports).
    let mut seen = std::collections::BTreeSet::new();
    for m in p.soname.find_iter(data) {
        let so = String::from_utf8_lossy(m.as_bytes()).to_string();
        if !seen.insert(so.clone()) {
            continue;
        }
        let comp = if so.starts_with("libgnutls") {
            ids::GNUTLS
        } else if so.starts_with("libnss3") {
            ids::NSS
        } else if so.starts_with("libwolfssl") {
            ids::WOLFSSL
        } else {
            ids::OPENSSL
        };
        let line = (comp == ids::OPENSSL)
            .then(|| openssl_line_from_soname(&so))
            .flatten();
        out.push(
            Detection::new(comp, line.map(str::to_string), path, "soname", "consumer")
                .with("needed", so),
        );
    }
}

/// Go modules worth reporting: crypto libraries, PQC first.
fn go_crypto_module(path: &str) -> Option<&'static str> {
    Some(match path {
        "github.com/cloudflare/circl" | "filippo.io/mlkem768" => "pqc",
        "github.com/open-quantum-safe/liboqs-go" => "pqc",
        "golang.org/x/crypto" => "crypto",
        "github.com/ProtonMail/go-crypto" => "crypto",
        "github.com/golang-jwt/jwt"
        | "github.com/golang-jwt/jwt/v4"
        | "github.com/golang-jwt/jwt/v5" => "jwt",
        "github.com/go-jose/go-jose/v3"
        | "github.com/go-jose/go-jose/v4"
        | "gopkg.in/square/go-jose.v2" => "jose",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(path: &str, data: &[u8]) -> Vec<Detection> {
        let mut out = vec![];
        inspect(path, data, &mut out);
        out
    }

    fn elf(body: &[u8]) -> Vec<u8> {
        let mut v = b"\x7fELF\x02\x01\x01\0".to_vec();
        v.extend_from_slice(&[0u8; 56]);
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn canonical_versions() {
        assert_eq!(canonical_version(ids::GO, "go1.22.5"), "1.22.5");
        assert_eq!(canonical_version(ids::JDK, "jdk-21.0.5+11"), "21.0.5");
        assert_eq!(canonical_version(ids::OPENSSL, "1.1.1w"), "1.1.1w");
        assert_eq!(
            canonical_version("golang.org/x/crypto", "v0.31.0"),
            "0.31.0"
        );
        assert_eq!(canonical_version(ids::JDK, "17.0.13_p11"), "17.0.13");
    }

    #[test]
    fn openssl_shared_library_and_static_copy() {
        let lib = elf(b"\0\0OpenSSL 3.0.13 30 Jan 2024\0");
        let d = run("usr/lib/x86_64-linux-gnu/libcrypto.so.3", &lib);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].component, ids::OPENSSL);
        assert_eq!(d[0].version.as_deref(), Some("3.0.13"));
        assert_eq!(d[0].linkage, "shared-library");

        let node = elf(
            b"..OpenSSL 3.0.15+quic 3 Sep 2024..https://nodejs.org/download/release/v20.18.0/node-v20.18.0-headers.tar.gz",
        );
        let d = run("usr/local/bin/node", &node);
        let ossl = d.iter().find(|x| x.component == ids::OPENSSL).unwrap();
        assert_eq!(ossl.linkage, "static");
        assert_eq!(ossl.version.as_deref(), Some("3.0.15"));
        let n = d.iter().find(|x| x.component == ids::NODE).unwrap();
        assert_eq!(n.version.as_deref(), Some("20.18.0"));

        let old = elf(b"OpenSSL 1.1.1w  11 Sep 2023");
        assert_eq!(
            run("app/bin/server", &old)[0].version.as_deref(),
            Some("1.1.1w")
        );
    }

    #[test]
    fn dynamic_consumers_and_sonames() {
        let bin = elf(b"\0libssl.so.1.1\0libcrypto.so.1.1\0libc.so.6\0");
        let d = run("usr/bin/curl", &bin);
        assert_eq!(d.len(), 2);
        assert!(d.iter().all(|x| x.linkage == "consumer"));
        assert!(d.iter().all(|x| x.version.as_deref() == Some("1.1.1")));
        // The `openssl` CLI embeds the header's version text but links
        // libcrypto dynamically: consumer, not a static copy.
        let cli = elf(b"OpenSSL 3.5.4 30 Sep 2025\0libcrypto.so.3\0libssl.so.3\0");
        let d = run("usr/bin/openssl", &cli);
        assert!(d.iter().all(|x| x.linkage == "consumer"), "{d:#?}");
        assert!(d.iter().any(|x| x.version.as_deref() == Some("3.5.4")));
        let bin3 = elf(b"\0libssl.so.3\0");
        assert_eq!(run("usr/bin/wget", &bin3)[0].version, None);
        // A GnuTLS shared object without a version string is still recorded.
        let g = run("usr/lib/libgnutls.so.30.37.1", &elf(b"gnutls stuff"));
        assert_eq!(g[0].component, ids::GNUTLS);
        assert_eq!(g[0].linkage, "shared-library");
        // BoringSSL marker.
        let b = run("app/envoy", &elf(b"OpenSSL 1.1.1 (compatible; BoringSSL)"));
        assert_eq!(b[0].component, ids::BORINGSSL);
    }

    #[test]
    fn go_binary_buildinfo() {
        let mut blob = elf(b"");
        blob.extend(super::goinfo::testutil::build_buildinfo(
            "go1.23.4",
            "path\texample.com/svc\ndep\tgolang.org/x/crypto\tv0.28.0\th1:x=\ndep\tgithub.com/cloudflare/circl\tv1.5.0\th1:y=\ndep\tgithub.com/spf13/cobra\tv1.8.0\th1:z=",
        ));
        blob.extend_from_slice(b"crypto/tls.(*Conn).Handshake");
        let d = run("usr/local/bin/svc", &blob);
        let go = d.iter().find(|x| x.component == ids::GO).unwrap();
        assert_eq!(go.version.as_deref(), Some("1.23.4"));
        assert!(go
            .extra
            .iter()
            .any(|(k, v)| k == "go_crypto_packages" && v.contains("crypto/tls")));
        assert!(d.iter().any(
            |x| x.component == "golang.org/x/crypto" && x.version.as_deref() == Some("0.28.0")
        ));
        assert!(d
            .iter()
            .any(|x| x.component == "github.com/cloudflare/circl"));
        assert!(!d.iter().any(|x| x.component.contains("cobra")));
    }

    #[test]
    fn fips_builds_in_binaries_and_jars() {
        let sig = |d: &Detection, kind: &str| d.fips_signals().into_iter().find(|s| s.kind == kind);
        // Go 1.24+ built with GOFIPS140=v1.0.0 (synthetic buildinfo bytes in
        // the real format).
        let mut blob = elf(b"");
        blob.extend(super::goinfo::testutil::build_buildinfo(
            "go1.24.4",
            "path\texample.com/svc\nbuild\tGOFIPS140=v1.0.0-c2097c7c\nbuild\tDefaultGODEBUG=fips140=on\nbuild\tGOOS=linux",
        ));
        blob.extend_from_slice(b"crypto/tls.(*Conn).Handshake");
        let d = run("usr/local/bin/svc", &blob);
        let m = d.iter().find(|x| x.component == ids::GO_FIPS140).unwrap();
        assert_eq!(m.version.as_deref(), Some("1.0.0"));
        let s = sig(m, "go-fips140").unwrap();
        assert!(s.is_measured());
        assert_eq!(s.name.as_deref(), Some("Go Cryptographic Module"));
        // GOEXPERIMENT=boringcrypto: BoringCrypto statically linked.
        let mut blob = elf(b"\0_goboringcrypto_BORINGSSL_bcm_power_on_self_test\0");
        blob.extend(super::goinfo::testutil::build_buildinfo(
            "go1.22.5",
            "path\texample.com/svc\nbuild\tGOEXPERIMENT=boringcrypto",
        ));
        blob.extend_from_slice(b"crypto/tls.(*Conn).Handshake");
        let d = run("usr/local/bin/svc", &blob);
        let b: Vec<_> = d.iter().filter(|x| x.component == ids::BORINGSSL).collect();
        assert_eq!(b.len(), 1, "{d:#?}");
        assert!(sig(b[0], "go-boringcrypto").is_some());
        // AWS-LC FIPS shipped as libcrypto.so: AWS-LC, not OpenSSL.
        let d = run(
            "opt/app/lib/libcrypto.so",
            &elf(b"\0AWS-LC FIPS 3.0.0\0BORINGSSL_bcm_power_on_self_test\0"),
        );
        assert!(d.iter().all(|x| x.component == ids::AWS_LC), "{d:#?}");
        assert_eq!(d[0].version.as_deref(), Some("3.0.0"));
        // OpenSSL 1.0.2 with the FIPS Object Module.
        let d = run(
            "usr/lib/libcrypto.so.1.0.0",
            &elf(b"\0OpenSSL 1.0.2u-fips  20 Dec 2019\0OpenSSL FIPS Object Module 2.0.16 6 Jun 2017\0FIPS_mode_set\0"),
        );
        let o = d.iter().find(|x| x.component == ids::OPENSSL).unwrap();
        assert_eq!(o.version.as_deref(), Some("1.0.2u"));
        assert!(sig(o, "openssl-fips-object-module").is_some());
        // A random fips.so outside ossl-modules is not the OpenSSL provider.
        assert!(run("opt/plugins/fips.so", &elf(b"\0nothing\0"))
            .iter()
            .all(|x| x.component != ids::OPENSSL_FIPS_PROVIDER));
        // bc-fips jar: measured from its own Maven metadata.
        use super::zipread::testutil::build_zip;
        let jar = build_zip(&[(
            "META-INF/maven/org.bouncycastle/bc-fips/pom.properties",
            b"groupId=org.bouncycastle\nartifactId=bc-fips\nversion=2.1.1\n",
        )]);
        let d = run("app/lib/bc-fips-2.1.1.jar", &jar);
        let s = sig(&d[0], "bc-fips").unwrap();
        assert!(s.is_measured());
        assert_eq!(s.version.as_deref(), Some("2.1.1"));
        // java.security / NSS pkcs11.txt become config detections.
        let d = run(
            "usr/lib/jvm/java-17/conf/security/java.security",
            include_bytes!("../../../tests/fixtures/fips/java.security"),
        );
        assert_eq!(d[0].linkage, "config");
        assert_eq!(d[0].component, ids::NSS);
        let d = run(
            "etc/pki/nssdb/pkcs11.txt",
            include_bytes!("../../../tests/fixtures/fips/pkcs11.txt"),
        );
        assert!(sig(&d[0], "nss-fips-mode").is_some());
    }

    #[test]
    fn jars_including_nested_and_shaded() {
        use super::zipread::testutil::build_zip;
        let bc = build_zip(&[
            (
                "META-INF/MANIFEST.MF",
                b"Manifest-Version: 1.0\r\nBundle-SymbolicName: bcprov\r\nBundle-Version: 1.78.1\r\n",
            ),
            ("org/bouncycastle/crypto/Digest.class", b"\xca\xfe\xba\xbe"),
        ]);
        let d = run("app/lib/bcprov-jdk18on-1.78.1.jar", &bc);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].component, ids::BOUNCYCASTLE);
        assert_eq!(d[0].version.as_deref(), Some("1.78.1"));

        let conscrypt = build_zip(&[(
            "META-INF/maven/org.conscrypt/conscrypt-openjdk-uber/pom.properties",
            b"groupId=org.conscrypt\nartifactId=conscrypt-openjdk-uber\nversion=2.5.2\n",
        )]);
        let boot = build_zip(&[
            ("BOOT-INF/lib/bcprov-jdk18on-1.80.jar", &bc),
            ("BOOT-INF/lib/conscrypt.jar", &conscrypt),
        ]);
        let d = run("app.jar", &boot);
        assert!(d.iter().any(|x| x.component == ids::CONSCRYPT
            && x.version.as_deref() == Some("2.5.2")
            && x.path.contains("BOOT-INF/lib/conscrypt.jar!/")));
        assert!(d.iter().any(|x| x.component == ids::BOUNCYCASTLE));

        let shaded = build_zip(&[(
            "com/acme/shaded/org/bouncycastle/crypto/Digest.class",
            b"\xca\xfe\xba\xbe",
        )]);
        let d = run("fat.jar", &shaded);
        assert_eq!(d[0].linkage, "shaded");
        assert_eq!(d[0].version, None);
    }

    #[test]
    fn python_wheels_and_site_packages() {
        let meta = b"Metadata-Version: 2.1\nName: cryptography\nVersion: 42.0.5\n\nbody";
        let d = run(
            "usr/lib/python3.12/site-packages/cryptography-42.0.5.dist-info/METADATA",
            meta,
        );
        assert_eq!(d[0].component, ids::PY_CRYPTOGRAPHY);
        assert_eq!(d[0].version.as_deref(), Some("42.0.5"));

        use super::zipread::testutil::build_zip;
        let so = elf(b"OpenSSL 3.2.1 30 Jan 2024");
        let whl = build_zip(&[
            (
                "cryptography-42.0.5.dist-info/METADATA",
                b"Name: cryptography\nVersion: 42.0.5\n",
            ),
            ("cryptography/hazmat/bindings/_rust.abi3.so", &so),
        ]);
        let d = run("wheels/cryptography-42.0.5-cp39-abi3-manylinux.whl", &whl);
        assert!(d.iter().any(|x| x.component == ids::PY_CRYPTOGRAPHY));
        let o = d.iter().find(|x| x.component == ids::OPENSSL).unwrap();
        assert_eq!(o.linkage, "static");
        assert!(o.path.ends_with("_rust.abi3.so"));
    }

    #[test]
    fn package_dbs_and_runtime_markers() {
        let d = run(
            "lib/apk/db/installed",
            b"P:libcrypto3\nV:3.3.2-r0\n\nP:musl\nV:1.2.5-r0\n",
        );
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].source, "apk-db");
        assert_eq!(d[0].version.as_deref(), Some("3.3.2"));

        let d = run(
            "opt/java/openjdk/release",
            b"IMPLEMENTOR=\"Eclipse Adoptium\"\nJAVA_VERSION=\"21.0.5\"\n",
        );
        assert_eq!(d[0].component, ids::JDK);
        assert_eq!(d[0].version.as_deref(), Some("21.0.5"));

        let d = run(
            "app/MyApp.deps.json",
            br#"{"libraries":{"BouncyCastle.Cryptography/2.4.0":{"type":"package"},"Newtonsoft.Json/13.0.3":{}}}"#,
        );
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].component, ids::BOUNCYCASTLE_NET);
        assert_eq!(d[0].version.as_deref(), Some("2.4.0"));

        let d = run(
            "app/MyApp.runtimeconfig.json",
            br#"{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}"#,
        );
        assert_eq!(d[0].component, ids::DOTNET);
        assert_eq!(d[0].version.as_deref(), Some("8.0.0"));
    }

    #[test]
    fn name_filter() {
        assert!(wanted_by_name("lib/apk/db/installed"));
        assert!(wanted_by_name("./var/lib/dpkg/status"));
        assert!(wanted_by_name("var/lib/dpkg/status.d/libssl3"));
        assert!(!wanted_by_name("var/lib/dpkg/status.d/libssl3.md5sums"));
        assert!(wanted_by_name("app/x.jar"));
        assert!(wanted_by_name("opt/java/openjdk/release"));
        assert!(!wanted_by_name("etc/os-release"));
        assert!(!wanted_by_name("usr/share/doc/readme.txt"));
    }
}
