//! Binary / archive scanner: walks a file or directory, inspects executables,
//! shared objects, jars, wheels, nupkgs, package databases (apk, dpkg, RPM),
//! installed npm packages (`node_modules`) and runtime
//! markers for crypto libraries, and classifies each (library, version) for
//! PQC capability and end-of-life status (see [`super::cryptolib`]).
//!
//! The image scanner reuses [`inspect`] and [`build_findings`] on the files
//! of each container layer.

pub mod dotnet;
pub mod goinfo;
pub mod inspect;
pub mod pkgdb;
pub mod rpmdb;
pub mod zipread;

use crate::registry::{Scanner, ScannerError};
use crate::scanners::cryptolib::{self, ids, PqcCapability};
use crate::scanners::fips;
use crate::types::*;
use async_trait::async_trait;
use chrono::{NaiveDate, Utc};
use inspect::Detection;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::Path;

const MAX_WALK_FILES: usize = 200_000;
const MAX_DEPTH: usize = 32;
const SKIP_DIRS: &[&str] = &[".git", ".svn", ".hg", "__pycache__", "proc", "sys"];
/// Paths listed per finding (the rest are counted).
const MAX_LISTED_PATHS: usize = 10;

pub struct BinaryScanner {
    config: BinaryScannerConfig,
}

impl BinaryScanner {
    pub fn new(config: BinaryScannerConfig) -> Self {
        Self { config }
    }
}

/// Read a file if it is worth inspecting (by name, or executable magic).
pub(crate) fn read_if_wanted(path: &Path, rel: &str, max: u64) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max || meta.len() < 4 {
        return None;
    }
    let mut f = std::fs::File::open(path).ok()?;
    let mut head = [0u8; 4];
    f.read_exact(&mut head).ok()?;
    if !(inspect::wanted_by_name(rel) || inspect::is_executable(&head)) {
        return None;
    }
    let mut data = head.to_vec();
    f.take(max).read_to_end(&mut data).ok()?;
    Some(data)
}

/// Walk `root` (file or directory) and inspect every candidate file.
pub(crate) fn scan_path(root: &Path, max_file_bytes: u64) -> Vec<Detection> {
    let mut out = Vec::new();
    if root.is_file() {
        let name = root
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if let Some(data) = read_if_wanted(root, &name, max_file_bytes) {
            inspect::inspect(&name, &data, &mut out);
        }
        return out;
    }
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            visited += 1;
            if visited > MAX_WALK_FILES {
                return out;
            }
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_dir() {
                let n = e.file_name().to_string_lossy().to_string();
                if depth < MAX_DEPTH && !SKIP_DIRS.contains(&n.as_str()) {
                    stack.push((p, depth + 1));
                }
            } else if ft.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .replace('\\', "/");
                if let Some(data) = read_if_wanted(&p, &rel, max_file_bytes) {
                    inspect::inspect(&rel, &data, &mut out);
                }
            }
        }
    }
    out
}

/// One (component, version) with everywhere it was seen.
#[derive(Default)]
struct Group {
    component: String,
    version: Option<String>,
    paths: BTreeSet<String>,
    sources: BTreeSet<&'static str>,
    linkage: BTreeSet<&'static str>,
    consumers: BTreeSet<String>,
    extra: BTreeMap<String, BTreeSet<String>>,
    /// Most authoritative location (the library file itself beats a
    /// package record, which beats a static copy...).
    primary: Option<(u8, String)>,
}

fn linkage_rank(l: &str) -> u8 {
    match l {
        "shared-library" => 0,
        "package" => 1,
        "runtime" => 2,
        "module" => 3,
        "static" => 4,
        "shaded" => 5,
        "reference" => 6,
        _ => 7,
    }
}

fn aggregate(dets: &[Detection]) -> Vec<Group> {
    let mut groups: BTreeMap<(String, Option<String>), Group> = BTreeMap::new();
    let add = |g: &mut Group, d: &Detection| {
        g.paths.insert(d.path.clone());
        let cand = (linkage_rank(d.linkage), d.path.clone());
        if g.primary.as_ref().is_none_or(|p| cand < *p) {
            g.primary = Some(cand);
        }
        g.sources.insert(d.source);
        g.linkage.insert(d.linkage);
        for (k, v) in &d.extra {
            if !v.is_empty() {
                g.extra.entry(k.clone()).or_default().insert(v.clone());
            }
        }
    };
    // Versioned, non-consumer detections first.
    for d in dets
        .iter()
        .filter(|d| !matches!(d.linkage, "consumer" | "config") && d.version.is_some())
    {
        let g = groups
            .entry((d.component.clone(), d.version.clone()))
            .or_insert_with(|| Group {
                component: d.component.clone(),
                version: d.version.clone(),
                ..Default::default()
            });
        add(g, d);
    }
    // Unversioned sightings fold into the single versioned group of the same
    // component when there is exactly one (e.g. a soname-only libcrypto next
    // to the apk record), otherwise stand alone.
    for d in dets
        .iter()
        .filter(|d| !matches!(d.linkage, "consumer" | "config") && d.version.is_none())
    {
        let same: Vec<_> = groups
            .keys()
            .filter(|(c, v)| c == &d.component && v.is_some())
            .cloned()
            .collect();
        let key = if same.len() == 1 {
            same[0].clone()
        } else {
            (d.component.clone(), None)
        };
        let g = groups.entry(key).or_insert_with(|| Group {
            component: d.component.clone(),
            ..Default::default()
        });
        add(g, d);
    }
    // Dynamic consumers attach to the library they load; if the library is
    // not part of this artifact, they describe it themselves.
    for d in dets.iter().filter(|d| d.linkage == "consumer") {
        let targets: Vec<_> = groups
            .keys()
            .filter(|(c, v)| {
                c == &d.component
                    && match (&d.version, v) {
                        (None, _) => true,
                        (Some(dv), Some(gv)) => {
                            let line: Vec<u32> = cryptolib::parse_version(dv);
                            let gl = cryptolib::parse_version(gv);
                            gl.len() >= 2 && line.len() >= 2 && gl[..2] == line[..2]
                        }
                        (Some(_), None) => false,
                    }
            })
            .cloned()
            .collect();
        if targets.is_empty() {
            let g = groups
                .entry((d.component.clone(), d.version.clone()))
                .or_insert_with(|| Group {
                    component: d.component.clone(),
                    version: d.version.clone(),
                    ..Default::default()
                });
            add(g, d);
        } else {
            for k in targets {
                if let Some(g) = groups.get_mut(&k) {
                    g.consumers.insert(d.path.clone());
                }
            }
        }
    }
    // FIPS configuration: a module's config (openssl.cnf, java.security, an
    // NSS database) attaches to that module's findings; an OS policy to the
    // libraries whose FIPS behaviour follows it. Config alone is no finding.
    for d in dets.iter().filter(|d| d.linkage == "config") {
        let os = d.component == fips::OS_POLICY_COMPONENT;
        for g in groups.values_mut().filter(|g| {
            if os {
                FOLLOWS_OS_FIPS_POLICY.contains(&g.component.as_str())
            } else {
                g.component == d.component
                    || (d.component == ids::OPENSSL && g.component == ids::OPENSSL_FIPS_PROVIDER)
            }
        }) {
            for (k, v) in d.extra.iter().filter(|(k, _)| k == fips::EXTRA_KEY) {
                g.extra.entry(k.clone()).or_default().insert(v.clone());
            }
        }
    }
    groups.into_values().collect()
}

/// Libraries that switch to their FIPS module / mode with the OS policy
/// (RHEL-family `fips=1`): the policy is recorded on them as context.
const FOLLOWS_OS_FIPS_POLICY: &[&str] = &[
    ids::OPENSSL,
    ids::OPENSSL_FIPS_PROVIDER,
    ids::GNUTLS,
    ids::NSS,
    ids::JDK,
];

/// The FIPS signals collected on a group, sorted and de-duplicated.
fn group_fips_signals(g: &Group) -> Vec<fips::FipsSignal> {
    let mut v: Vec<fips::FipsSignal> = g
        .extra
        .get(fips::EXTRA_KEY)
        .into_iter()
        .flatten()
        .filter_map(|j| serde_json::from_str(j).ok())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn join_limited<'a>(it: impl Iterator<Item = &'a String>, n: usize) -> String {
    it.take(n).cloned().collect::<Vec<_>>().join(";")
}

/// Turn raw detections into classified findings.
///
/// `artifact` labels the scanned thing (image ref, path); `source_type`
/// is "container_image" or "binary"; `ctx` is extra metadata stamped on
/// every finding (image digest, platform, ...).
pub(crate) fn build_findings(
    dets: &[Detection],
    artifact: &str,
    source_type: &str,
    scanner_id: &str,
    ctx: &[(String, String)],
    today: NaiveDate,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for g in aggregate(dets) {
        let go_module = !is_known_component(&g.component);
        let mut a = if go_module {
            go_module_assessment(&g)
        } else {
            cryptolib::assess(&g.component, g.version.as_deref(), today)
        };
        let ver = g.version.clone().unwrap_or_default();
        let only_consumers = g.linkage.iter().all(|l| *l == "consumer");

        // Go: PQC by default only matters if crypto/tls is linked, and the
        // DefaultGODEBUG build setting can turn it off.
        let go_pkgs: BTreeSet<String> = g
            .extra
            .get("go_crypto_packages")
            .map(|s| {
                s.iter()
                    .flat_map(|v| v.split(','))
                    .filter(|x| !x.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let mut go_mlkem_off = false;
        if g.component == ids::GO {
            let tls = go_pkgs.contains("crypto/tls");
            let mlkem_off = g
                .extra
                .get("go_default_godebug")
                .is_some_and(|s| s.iter().any(|v| v.contains("tlsmlkem=0")));
            go_mlkem_off = mlkem_off && tls;
            if go_pkgs.is_empty() && a.eol.is_none() {
                // No crypto linked: not a crypto asset.
                continue;
            }
            if a.pqc == PqcCapability::DefaultHybrid && (!tls || mlkem_off) {
                a.pqc = if go_pkgs.contains("crypto/mlkem") && !tls {
                    PqcCapability::DefaultHybrid
                } else {
                    PqcCapability::Available
                };
                a.pqc_detail = if mlkem_off {
                    "crypto/mlkem available, but DefaultGODEBUG tlsmlkem=0 (from a go.mod `go` line below 1.24, or an explicit //go:debug) disables the X25519MLKEM768 default".into()
                } else {
                    "crypto/mlkem available; crypto/tls not linked".into()
                };
            }
        }

        let display_name = if go_module {
            g.component.clone()
        } else {
            a.display.to_string()
        };
        let name = if ver.is_empty() {
            display_name.clone()
        } else {
            format!("{display_name} {ver}")
        };
        let npm = g.component.starts_with(cryptolib::NPM_PREFIX);
        let symmetric_only = cryptolib::is_symmetric_only(&g.component);
        let (category, severity, status, headline) = if let Some(eol) = a.eol {
            (
                FindingCategory::VulnerableLibrary,
                FindingSeverity::High,
                PqcStatus::ClassicalWeak,
                format!("End-of-life crypto library: {name} (support ended {eol})"),
            )
        } else if symmetric_only {
            (
                FindingCategory::ClassicalCrypto,
                FindingSeverity::Info,
                PqcStatus::ClassicalSecure,
                format!(
                    "Symmetric-only crypto library (no public-key algorithms to migrate): {name}"
                ),
            )
        } else {
            match a.pqc {
                PqcCapability::DefaultHybrid => (
                    FindingCategory::PqcReady,
                    FindingSeverity::Info,
                    PqcStatus::Hybrid,
                    format!("PQC hybrid key exchange by default: {name}"),
                ),
                PqcCapability::Available => (
                    FindingCategory::ClassicalCrypto,
                    FindingSeverity::Low,
                    PqcStatus::ClassicalSecure,
                    format!("PQC-capable crypto library (not enabled by default): {name}"),
                ),
                PqcCapability::DraftOnly => (
                    FindingCategory::MissingPqc,
                    FindingSeverity::Medium,
                    PqcStatus::ClassicalSecure,
                    format!("Crypto library with pre-standard PQC drafts only: {name}"),
                ),
                PqcCapability::None => (
                    FindingCategory::MissingPqc,
                    if go_module {
                        FindingSeverity::Low
                    } else {
                        FindingSeverity::Medium
                    },
                    PqcStatus::ClassicalSecure,
                    format!("Crypto library without PQC support: {name}"),
                ),
                PqcCapability::Unknown => (
                    FindingCategory::ClassicalCrypto,
                    FindingSeverity::Low,
                    PqcStatus::Unknown,
                    if ver.is_empty() {
                        format!("Crypto library (version unknown): {name}")
                    } else {
                        format!("Crypto library (PQC support not verified): {name}")
                    },
                ),
            }
        };
        let linkage = g.linkage.iter().copied().collect::<Vec<_>>().join(",");
        let first_path = g
            .primary
            .as_ref()
            .map(|(_, p)| p.clone())
            .unwrap_or_default();
        let mut desc = format!(
            "{name} found in {artifact} at {first_path} ({linkage}; via {}). PQC: {}.",
            g.sources.iter().copied().collect::<Vec<_>>().join(", "),
            a.pqc_detail
        );
        if g.paths.len() > 1 {
            desc.push_str(&format!(" Seen at {} locations.", g.paths.len()));
        }
        if g.linkage.contains("static") {
            desc.push_str(
                " A statically-linked copy is not updated by OS package upgrades — rebuild the binary.",
            );
        }
        if !g.consumers.is_empty() {
            desc.push_str(&format!(
                " Loaded dynamically by {} binaries.",
                g.consumers.len()
            ));
        }
        if !go_pkgs.is_empty() {
            desc.push_str(&format!(
                " Linked Go crypto packages: {}.",
                go_pkgs.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        let fips_signals = group_fips_signals(&g);
        if !fips_signals.is_empty() {
            desc.push_str(&format!(
                " FIPS signals: {}.",
                fips_signals
                    .iter()
                    .map(fips::FipsSignal::summary)
                    .collect::<Vec<_>>()
                    .join("; ")
            ));
        }
        let remediation = match (a.eol, a.upgrade_to) {
            (Some(_), None) if npm => Some(format!(
                "{display_name} is discontinued upstream and receives no fixes; replace it (node:crypto / WebCrypto, or a maintained library such as @noble/ciphers and @noble/hashes)."
            )),
            (None, None) if npm && a.pqc == PqcCapability::None && !symmetric_only => Some(format!(
                "{display_name} has no post-quantum algorithms. Inventory what it signs or encrypts and plan migration of that public-key use to ML-KEM / ML-DSA (node:crypto on Node.js 24.7+, or @noble/post-quantum)."
            )),
            (Some(_), Some(up)) => Some(format!(
                "{display_name} {ver} is past end-of-life and receives no security fixes. Upgrade to a supported release; {up} or later also adds post-quantum (ML-KEM / ML-DSA) support."
            )),
            (Some(_), None) => Some(format!(
                "{display_name} {ver} is past end-of-life; upgrade to a supported release."
            )),
            (None, Some(up)) if a.pqc != PqcCapability::Unknown => Some(format!(
                "Upgrade {display_name} to {up} or later for post-quantum (ML-KEM / ML-DSA) support{}.",
                if g.linkage.contains("static") {
                    " and rebuild statically-linked binaries"
                } else {
                    ""
                }
            )),
            (None, Some(up)) => Some(format!(
                "Determine the {display_name} version; {up} or later is required for post-quantum support."
            )),
            (None, None) if a.pqc == PqcCapability::Available => Some(format!(
                "Enable hybrid ML-KEM key exchange (e.g. X25519MLKEM768) and plan ML-DSA signatures using {display_name}'s PQC APIs."
            )),
            _ => None,
        };
        let remediation = if go_mlkem_off {
            Some(format!(
                "{}Raise the main module's go.mod `go` directive to 1.24+ (or set `//go:debug tlsmlkem=1`) and rebuild so crypto/tls negotiates X25519MLKEM768.",
                remediation.map(|r| r + " ").unwrap_or_default()
            ))
        } else {
            remediation
        };

        let mut metadata: HashMap<String, String> = ctx.iter().cloned().collect();
        metadata.insert("component".into(), g.component.clone());
        metadata.insert("version".into(), ver.clone());
        metadata.insert("pqc_capability".into(), a.pqc.as_str().into());
        metadata.insert("pqc_detail".into(), a.pqc_detail.clone());
        if !a.citation.is_empty() {
            metadata.insert("citation".into(), a.citation.into());
        }
        if let Some(e) = a.eol {
            metadata.insert("eol_date".into(), e.to_string());
        }
        if let Some(u) = a.upgrade_to {
            metadata.insert("pqc_min_version".into(), u.into());
        }
        metadata.insert("linkage".into(), linkage.clone());
        metadata.insert(
            "source".into(),
            g.sources.iter().copied().collect::<Vec<_>>().join(","),
        );
        metadata.insert("artifact".into(), artifact.to_string());
        metadata.insert(
            "paths".into(),
            join_limited(g.paths.iter(), MAX_LISTED_PATHS),
        );
        metadata.insert("path_count".into(), g.paths.len().to_string());
        if !g.consumers.is_empty() {
            metadata.insert(
                "consumers".into(),
                join_limited(g.consumers.iter(), MAX_LISTED_PATHS),
            );
            metadata.insert("consumer_count".into(), g.consumers.len().to_string());
        }
        if only_consumers {
            metadata.insert("library_in_artifact".into(), "false".into());
        }
        for (k, vs) in g.extra.iter().filter(|(k, _)| *k != fips::EXTRA_KEY) {
            metadata.insert(k.clone(), join_limited(vs.iter(), MAX_LISTED_PATHS));
        }
        if !fips_signals.is_empty() {
            metadata.insert(fips::META_KEY.into(), fips::to_json(&fips_signals));
        }

        findings.push(Finding {
            id: uuid::Uuid::new_v4().to_string(),
            category,
            severity,
            title: headline,
            description: desc,
            asset: CryptoAsset {
                id: uuid::Uuid::new_v4().to_string(),
                asset_type: CryptoAssetType::CryptoLibrary,
                name,
                algorithm: (a.pqc == PqcCapability::DefaultHybrid && a.eol.is_none())
                    .then(|| "X25519MLKEM768".to_string()),
                key_length: None,
                protocol_version: g.version.clone(),
                location: AssetLocation {
                    source_type: source_type.to_string(),
                    path: format!("{artifact}!/{first_path}"),
                    line: None,
                },
                discovered_by: scanner_id.to_string(),
                discovered_at: Utc::now(),
            },
            remediation,
            pqc_status: status,
            metadata,
        });
    }
    findings
}

fn is_known_component(c: &str) -> bool {
    [
        ids::OPENSSL,
        ids::LIBRESSL,
        ids::BORINGSSL,
        ids::WOLFSSL,
        ids::GNUTLS,
        ids::NSS,
        ids::GO,
        ids::BOUNCYCASTLE,
        ids::BOUNCYCASTLE_NET,
        ids::CONSCRYPT,
        ids::JDK,
        ids::DOTNET,
        ids::PY_CRYPTOGRAPHY,
        ids::PYCRYPTODOME,
        ids::PYCRYPTO,
        ids::NODE,
        ids::LIBOQS,
        ids::OPENSSL_FIPS_PROVIDER,
        ids::GO_FIPS140,
        ids::AWS_LC,
    ]
    .contains(&c)
        || c.strip_prefix(cryptolib::NPM_PREFIX)
            .is_some_and(|n| cryptolib::npm_lib(n).is_some())
}

fn go_module_assessment(g: &Group) -> cryptolib::LibAssessment {
    let pqc = g
        .extra
        .get("go_module_kind")
        .is_some_and(|k| k.contains("pqc"));
    cryptolib::LibAssessment {
        display: "Go module",
        pqc: if pqc {
            PqcCapability::Available
        } else {
            PqcCapability::None
        },
        pqc_detail: if pqc {
            "Go module providing ML-KEM / Kyber-family implementations".into()
        } else {
            "classical crypto module".into()
        },
        upgrade_to: None,
        eol: None,
        citation: "",
    }
}

#[async_trait]
impl Scanner for BinaryScanner {
    fn id(&self) -> &str {
        "binary"
    }
    fn display_name(&self) -> &str {
        "Binary & Archive Scanner"
    }
    fn categories(&self) -> Vec<FindingCategory> {
        vec![
            FindingCategory::VulnerableLibrary,
            FindingCategory::MissingPqc,
            FindingCategory::PqcReady,
            FindingCategory::ClassicalCrypto,
        ]
    }
    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::BinaryPath)
    }
    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let started_at = Utc::now();
        let root = std::path::PathBuf::from(&target.address);
        if !root.exists() {
            return Err(ScannerError::Other(format!(
                "path not found: {}",
                target.address
            )));
        }
        let max = self.config.max_file_bytes;
        let dets = tokio::task::spawn_blocking(move || scan_path(&root, max))
            .await
            .map_err(|e| ScannerError::Other(format!("binary scan task failed: {e}")))?;
        let findings = build_findings(
            &dets,
            &target.address,
            "binary",
            "binary",
            &[],
            Utc::now().date_naive(),
        );
        Ok(ScanResult {
            scanner_id: "binary".to_string(),
            target_id: target.id.clone(),
            started_at,
            completed_at: Utc::now(),
            findings,
            status: ScanStatus::Completed,
            error: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn today() -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 12, 2).unwrap()
    }

    fn det(c: &str, v: Option<&str>, path: &str, linkage: &'static str) -> Detection {
        Detection {
            component: c.into(),
            version: v.map(str::to_string),
            path: path.into(),
            source: "test",
            linkage,
            extra: vec![],
        }
    }

    #[test]
    fn aggregates_package_and_file_and_consumers() {
        let dets = vec![
            det(
                ids::OPENSSL,
                Some("3.3.2"),
                "lib/apk/db/installed#libcrypto3",
                "package",
            ),
            det(
                ids::OPENSSL,
                Some("3.3.2"),
                "usr/lib/libcrypto.so.3",
                "shared-library",
            ),
            det(ids::OPENSSL, None, "usr/lib/libssl.so.3", "shared-library"),
            det(ids::OPENSSL, None, "usr/bin/curl", "consumer"),
        ];
        let f = build_findings(
            &dets,
            "alpine:3.20",
            "container_image",
            "image",
            &[],
            today(),
        );
        assert_eq!(f.len(), 1);
        let f = &f[0];
        assert_eq!(f.asset.name, "OpenSSL 3.3.2");
        assert_eq!(f.asset.protocol_version.as_deref(), Some("3.3.2"));
        assert_eq!(f.metadata["path_count"], "3");
        assert_eq!(f.metadata["consumer_count"], "1");
        // 3.3 reached EOL 2026-04-09.
        assert!(matches!(f.category, FindingCategory::VulnerableLibrary));
        assert_eq!(f.metadata["eol_date"], "2026-04-09");
        assert!(f.asset.location.path.starts_with("alpine:3.20!/"));
    }

    #[test]
    fn classifies_pqc_default_and_static_copy() {
        let dets = vec![
            det(
                ids::OPENSSL,
                Some("3.5.1"),
                "usr/lib/libcrypto.so.3",
                "shared-library",
            ),
            det(ids::OPENSSL, Some("3.0.15"), "usr/local/bin/node", "static"),
        ];
        let f = build_findings(&dets, "img", "container_image", "image", &[], today());
        assert_eq!(f.len(), 2);
        let new = f.iter().find(|x| x.asset.name == "OpenSSL 3.5.1").unwrap();
        assert!(matches!(new.category, FindingCategory::PqcReady));
        assert_eq!(new.pqc_status, PqcStatus::Hybrid);
        assert_eq!(new.asset.algorithm.as_deref(), Some("X25519MLKEM768"));
        let old = f.iter().find(|x| x.asset.name == "OpenSSL 3.0.15").unwrap();
        assert!(old.description.contains("statically-linked"));
        assert!(matches!(old.category, FindingCategory::VulnerableLibrary));
    }

    #[test]
    fn go_rules() {
        let mut tls = det(ids::GO, Some("1.26.1"), "bin/a", "static");
        tls.extra
            .push(("go_crypto_packages".into(), "crypto/tls,crypto/x509".into()));
        let mut off = det(ids::GO, Some("1.27.0"), "bin/b", "static");
        off.extra
            .push(("go_crypto_packages".into(), "crypto/tls".into()));
        off.extra
            .push(("go_default_godebug".into(), "tlsmlkem=0".into()));
        let nocrypto = det(ids::GO, Some("1.26.0"), "bin/c", "static");
        let mut module = det("golang.org/x/crypto", Some("0.31.0"), "bin/a", "module");
        module
            .extra
            .push(("go_module_kind".into(), "crypto".into()));
        let f = build_findings(
            &[tls, off, nocrypto, module],
            "dir",
            "binary",
            "binary",
            &[],
            today(),
        );
        // bin/c (no crypto, supported toolchain) is not a crypto asset.
        assert_eq!(f.len(), 3);
        let a = f.iter().find(|x| x.asset.name.ends_with("1.26.1")).unwrap();
        assert_eq!(a.pqc_status, PqcStatus::Hybrid);
        let b = f.iter().find(|x| x.asset.name.ends_with("1.27.0")).unwrap();
        assert_eq!(b.metadata["pqc_capability"], "available");
        assert!(b.metadata["pqc_detail"].contains("tlsmlkem=0"));
        assert!(b.remediation.as_deref().unwrap().contains("go.mod"));
        let m = f
            .iter()
            .find(|x| x.asset.name.starts_with("golang.org/x/crypto"))
            .unwrap();
        assert!(matches!(m.severity, FindingSeverity::Low));
    }

    #[test]
    fn consumer_only_library_reported_from_soname() {
        let mut d = det(ids::OPENSSL, Some("1.1.1"), "app/server", "consumer");
        d.extra.push(("needed".into(), "libssl.so.1.1".into()));
        let f = build_findings(&[d], "app", "binary", "binary", &[], today());
        assert_eq!(f.len(), 1);
        assert!(matches!(f[0].category, FindingCategory::VulnerableLibrary));
        assert_eq!(f[0].metadata["library_in_artifact"], "false");
        assert_eq!(f[0].metadata["needed"], "libssl.so.1.1");
    }

    #[tokio::test]
    async fn fips_provider_config_and_os_policy() {
        // Synthetic root filesystem: an ELF blob with the FIPS provider's
        // real name / version strings, a libcrypto with its version text,
        // and the FIPS config fixtures.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let put = |rel: &str, data: &[u8]| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, data).unwrap();
        };
        let elf = |body: &[u8]| {
            let mut v = b"\x7fELF\x02\x01\x01\0".to_vec();
            v.extend_from_slice(&[0u8; 56]);
            v.extend_from_slice(body);
            v
        };
        put(
            "usr/lib64/ossl-modules/fips.so",
            &elf(b"\0OpenSSL FIPS Provider\0\x003.1.2\0\x003.1.2\0"),
        );
        put(
            "usr/lib64/libcrypto.so.3",
            &elf(b"\0OpenSSL 3.5.4 30 Sep 2025\0"),
        );
        put(
            "etc/ssl/openssl.cnf",
            include_bytes!("../../../tests/fixtures/fips/openssl.cnf"),
        );
        put(
            "etc/crypto-policies/config",
            include_bytes!("../../../tests/fixtures/fips/crypto-policies-config"),
        );
        let s = BinaryScanner::new(BinaryScannerConfig::default());
        let r = s
            .scan(&ScanTarget::binary(&root.to_string_lossy()))
            .await
            .unwrap();
        // Config files are no findings of their own.
        assert_eq!(r.findings.len(), 2, "{:#?}", r.findings);
        let prov = r
            .findings
            .iter()
            .find(|f| f.metadata["component"] == ids::OPENSSL_FIPS_PROVIDER)
            .unwrap();
        assert_eq!(prov.metadata["version"], "3.1.2");
        // Not an end-of-life verdict: provider support follows its
        // certificate, not the 3.1 libcrypto line.
        assert!(!matches!(prov.category, FindingCategory::VulnerableLibrary));
        let sig = fips::from_json(&prov.metadata[fips::META_KEY]);
        let p = sig
            .iter()
            .find(|s| s.kind == fips::kind::OPENSSL_PROVIDER)
            .unwrap();
        assert!(p.is_measured());
        assert_eq!(p.name.as_deref(), Some("OpenSSL FIPS Provider"));
        assert!(sig.iter().any(|s| s.kind == fips::kind::OPENSSL_CONFIG));
        assert!(sig
            .iter()
            .any(|s| s.scope == fips::Scope::OsPolicy && s.enabled == Some(true)));
        let lib = r
            .findings
            .iter()
            .find(|f| f.metadata["component"] == ids::OPENSSL)
            .unwrap();
        assert_eq!(lib.metadata["version"], "3.5.4");
        let sig = fips::from_json(&lib.metadata[fips::META_KEY]);
        assert!(sig.iter().any(|s| s.kind == fips::kind::OPENSSL_CONFIG));
        assert!(!sig.iter().any(|s| s.kind == fips::kind::OPENSSL_PROVIDER));
        assert!(lib.description.contains("FIPS signals"));
        // The evidence trail keeps them for stored findings.
        let ev = crate::evidence_of(lib, "binary");
        assert_eq!(crate::fips_signals_from_evidence(&ev), sig);
    }

    #[tokio::test]
    async fn scans_a_directory_tree() {
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("usr/lib");
        std::fs::create_dir_all(&lib).unwrap();
        let mut elf = b"\x7fELF\x02\x01\x01\0".to_vec();
        elf.extend_from_slice(&[0u8; 56]);
        elf.extend_from_slice(b"OpenSSL 1.1.1w  11 Sep 2023\0");
        std::fs::write(lib.join("libcrypto.so.1.1"), &elf).unwrap();
        std::fs::write(lib.join("notes.txt"), b"OpenSSL 9.9.9 1 Jan 2099").unwrap();
        let site = dir
            .path()
            .join("site-packages/cryptography-44.0.0.dist-info");
        std::fs::create_dir_all(&site).unwrap();
        std::fs::write(
            site.join("METADATA"),
            b"Name: cryptography\nVersion: 44.0.0\n",
        )
        .unwrap();

        let s = BinaryScanner::new(BinaryScannerConfig::default());
        let t = ScanTarget::binary(&dir.path().to_string_lossy());
        let r = s.scan(&t).await.unwrap();
        assert_eq!(r.findings.len(), 2, "{:#?}", r.findings);
        let o = r
            .findings
            .iter()
            .find(|f| f.metadata["component"] == ids::OPENSSL)
            .unwrap();
        assert_eq!(o.metadata["version"], "1.1.1w");
        assert!(matches!(o.category, FindingCategory::VulnerableLibrary));
        // The text file is never read as a library.
        assert!(!r.findings.iter().any(|f| f.metadata["version"] == "9.9.9"));
        let p = r
            .findings
            .iter()
            .find(|f| f.metadata["component"] == ids::PY_CRYPTOGRAPHY)
            .unwrap();
        assert!(matches!(p.category, FindingCategory::MissingPqc));
        assert_eq!(p.metadata["pqc_min_version"], "48.0.0");

        let missing = ScanTarget::binary("/definitely/not/here");
        assert!(s.scan(&missing).await.is_err());
    }

    fn write(root: &Path, rel: &str, data: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }

    fn pj(name: &str, version: &str) -> Vec<u8> {
        format!(r#"{{"name":"{name}","version":"{version}","main":"index.js"}}"#).into_bytes()
    }

    /// node_modules layouts: flat, scoped, nested, a workspace package's own
    /// node_modules, pnpm's .pnpm store, and an aliased install.
    #[tokio::test]
    async fn node_modules_layouts() {
        let dir = tempfile::tempdir().unwrap();
        let r = dir.path();
        write(
            r,
            "app/node_modules/node-forge/package.json",
            &pj("node-forge", "1.3.1"),
        );
        // A package-internal manifest is not a package root.
        write(
            r,
            "app/node_modules/node-forge/lib/package.json",
            &pj("node-forge", "0.0.1"),
        );
        write(
            r,
            "app/node_modules/left-pad/package.json",
            &pj("left-pad", "1.3.0"),
        );
        write(
            r,
            "app/node_modules/@noble/post-quantum/package.json",
            &pj("@noble/post-quantum", "0.5.2"),
        );
        write(
            r,
            "app/node_modules/jsonwebtoken/node_modules/jws/package.json",
            &pj("jws", "3.2.2"),
        );
        write(
            r,
            "app/node_modules/sshpk/node_modules/tweetnacl/package.json",
            &pj("tweetnacl", "0.14.5"),
        );
        write(
            r,
            "app/packages/web/node_modules/crypto-js/package.json",
            &pj("crypto-js", "4.2.0"),
        );
        write(
            r,
            "pn/node_modules/.pnpm/@noble+hashes@1.8.0/node_modules/@noble/hashes/package.json",
            &pj("@noble/hashes", "1.8.0"),
        );
        // `"forge": "npm:node-forge@1.3.1"` installs under the alias.
        write(
            r,
            "app/node_modules/forge/package.json",
            &pj("node-forge", "1.3.1"),
        );
        write(r, "app/node_modules/broken/package.json", b"{not json");

        let dets = scan_path(r, 1 << 20);
        let npm: BTreeSet<(String, String)> = dets
            .iter()
            .filter(|d| d.source == "package.json")
            .map(|d| (d.component.clone(), d.version.clone().unwrap()))
            .collect();
        let want: BTreeSet<(String, String)> = [
            ("npm:node-forge", "1.3.1"),
            ("npm:@noble/post-quantum", "0.5.2"),
            ("npm:tweetnacl", "0.14.5"),
            ("npm:crypto-js", "4.2.0"),
            ("npm:@noble/hashes", "1.8.0"),
        ]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
        assert_eq!(npm, want);
        assert_eq!(
            dets.iter()
                .filter(|d| d.component == "npm:node-forge")
                .count(),
            2,
            "real install and alias"
        );

        let f = build_findings(&dets, "app", "binary", "binary", &[], today());
        let by = |c: &str| {
            f.iter()
                .find(|x| x.metadata["component"] == c)
                .unwrap_or_else(|| panic!("{c}: {f:#?}"))
        };
        let forge = by("npm:node-forge");
        assert!(matches!(forge.category, FindingCategory::MissingPqc));
        assert_eq!(forge.metadata["path_count"], "2");
        assert!(forge.remediation.as_deref().unwrap().contains("ML-KEM"));
        let pq = by("npm:@noble/post-quantum");
        assert_eq!(pq.metadata["pqc_capability"], "available");
        let cj = by("npm:crypto-js");
        assert!(matches!(cj.category, FindingCategory::VulnerableLibrary));
        assert!(cj.remediation.as_deref().unwrap().contains("discontinued"));
        let h = by("npm:@noble/hashes");
        assert!(h.title.starts_with("Symmetric-only"));
        assert_eq!(h.severity, FindingSeverity::Info);
        assert_eq!(h.metadata["ecosystem"], "npm");
    }

    #[test]
    fn npm_package_root_paths() {
        use inspect::is_npm_package_json as is;
        assert!(is("node_modules/jose/package.json"));
        assert!(is("a/node_modules/@peculiar/webcrypto/package.json"));
        assert!(is(
            "node_modules/.pnpm/jose@6.0.0/node_modules/jose/package.json"
        ));
        assert!(!is("node_modules/jose/dist/package.json"));
        assert!(!is("node_modules/@scope/package.json"));
        assert!(!is("node_modules/.pnpm/package.json"));
        assert!(!is("package.json"));
        assert!(!is("src/package.json"));
    }

    /// A real RHEL/UBI 9 rpmdb.sqlite (tests/fixtures/rpmdb) in a root
    /// filesystem walk: OpenSSL and GnuTLS come from the RPM records; the
    /// FIPS provider package (3.0.7) is not mistaken for the library.
    #[tokio::test]
    async fn rpm_database_in_a_root_filesystem() {
        let fx = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rpmdb/ubi9-minimal.rpmdb.sqlite.zst");
        let raw = std::fs::read(fx).unwrap();
        let mut db = Vec::new();
        ruzstd::decoding::StreamingDecoder::new(raw.as_slice())
            .unwrap()
            .read_to_end(&mut db)
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "var/lib/rpm/rpmdb.sqlite", &db);
        // A same-named file outside an rpm directory is not read as one.
        write(dir.path(), "srv/repo/Packages", b"Package: x\n");

        let s = BinaryScanner::new(BinaryScannerConfig::default());
        let r = s
            .scan(&ScanTarget::binary(&dir.path().to_string_lossy()))
            .await
            .unwrap();
        let o = r
            .findings
            .iter()
            .find(|f| f.metadata["component"] == ids::OPENSSL)
            .unwrap_or_else(|| panic!("{:#?}", r.findings));
        assert_eq!(o.metadata["version"], "3.5.9");
        assert_eq!(o.metadata["source"], "rpm-db");
        assert_eq!(o.metadata["package"], "openssl-libs");
        assert_eq!(o.metadata["package_evr"], "1:3.5.9-1.el9_9");
        assert_eq!(o.metadata["rpmdb_format"], "sqlite");
        assert_eq!(o.pqc_status, PqcStatus::Hybrid);
        assert!(r
            .findings
            .iter()
            .any(|f| f.metadata["component"] == ids::GNUTLS && f.metadata["version"] == "3.8.10"));
        assert!(!r
            .findings
            .iter()
            .any(|f| f.metadata["component"] == ids::OPENSSL && f.metadata["version"] == "3.0.7"));
    }
}
