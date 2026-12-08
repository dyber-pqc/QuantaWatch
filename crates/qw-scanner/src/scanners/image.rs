//! Container-image scanner.
//!
//! Accepts a `docker save` tarball (legacy or OCI-format), an OCI image-layout
//! directory or tarball, or — when `allow_registry_pull` is set — a registry
//! reference pulled over the OCI distribution API into a temporary layout.
//! Each layer (gzip, zstd or plain tar) is streamed once; candidate files are
//! handed to the shared binary inspector, whiteouts and later-layer overwrites
//! are applied so only files present in the final filesystem are reported,
//! and the image config's `*_VERSION` env vars are used as weak hints.
//! Candidate files include the OS package database (apk, dpkg, or RPM in any
//! of its SQLite / Berkeley DB / NDB formats) and every installed npm
//! package's `package.json` under `node_modules`.

use crate::registry::{Scanner, ScannerError};
use crate::scanners::binary::{self, inspect, inspect::Detection};
use crate::scanners::cryptolib::ids;
use crate::scanners::oci_registry;
use crate::types::*;
use async_trait::async_trait;
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

/// Outer-tarball entries up to this size are kept in memory on the first
/// pass (manifests, configs, small layers); bigger ones are streamed.
const SMALL_ENTRY: u64 = 8 * 1024 * 1024;

pub struct ImageScanner {
    config: ImageScannerConfig,
}

impl ImageScanner {
    pub fn new(config: ImageScannerConfig) -> Self {
        Self { config }
    }
}

/// What we learned about the image as a whole.
#[derive(Debug, Default, Clone)]
pub struct ImageMeta {
    pub reference: String,
    pub config_digest: Option<String>,
    pub platform: Option<String>,
    pub layers: usize,
    pub env_hints: Vec<Detection>,
}

/// Per-layer filesystem changes, for whiteout resolution.
#[derive(Default)]
struct LayerFs {
    files: HashSet<String>,
    whiteouts: HashSet<String>,
    opaque_dirs: HashSet<String>,
}

fn norm(p: &str) -> String {
    p.trim_start_matches("./")
        .trim_start_matches('/')
        .to_string()
}

/// Base filesystem path of a detection ("a/b.jar!/x" -> "a/b.jar",
/// "lib/apk/db/installed#libssl3" -> "lib/apk/db/installed").
fn base_path(p: &str) -> &str {
    let p = p.split("!/").next().unwrap_or(p);
    p.split('#').next().unwrap_or(p)
}

fn removed_by(path: &str, later: &LayerFs) -> bool {
    if later.files.contains(path) || later.whiteouts.contains(path) {
        return true;
    }
    let mut cur = path;
    while let Some(i) = cur.rfind('/') {
        cur = &cur[..i];
        if later.whiteouts.contains(cur) || later.opaque_dirs.contains(cur) {
            return true;
        }
    }
    false
}

/// Wrap a layer blob in the right decompressor by sniffing its magic.
fn decompress<'a, R: Read + 'a>(r: R) -> std::io::Result<Box<dyn Read + 'a>> {
    let mut br = BufReader::with_capacity(64 * 1024, r);
    let head = br.fill_buf()?;
    if head.starts_with(&[0x1f, 0x8b]) {
        Ok(Box::new(flate2::read::MultiGzDecoder::new(br)))
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        let d = ruzstd::decoding::StreamingDecoder::new(br)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(Box::new(d))
    } else {
        Ok(Box::new(br))
    }
}

/// Stream one layer, inspecting candidate files.
fn process_layer<R: Read>(
    blob: R,
    idx: usize,
    max_file: u64,
    fs: &mut LayerFs,
    dets: &mut Vec<(usize, Detection)>,
) -> std::io::Result<()> {
    let mut ar = tar::Archive::new(decompress(blob)?);
    for entry in ar.entries()? {
        let mut e = entry?;
        let path = match e.path() {
            Ok(p) => norm(&p.to_string_lossy().replace('\\', "/")),
            Err(_) => continue,
        };
        let (dir, name) = match path.rfind('/') {
            Some(i) => (&path[..i], &path[i + 1..]),
            None => ("", path.as_str()),
        };
        if let Some(hidden) = name.strip_prefix(".wh.") {
            if hidden == ".wh..opq" {
                fs.opaque_dirs.insert(dir.to_string());
            } else if dir.is_empty() {
                fs.whiteouts.insert(hidden.to_string());
            } else {
                fs.whiteouts.insert(format!("{dir}/{hidden}"));
            }
            continue;
        }
        if !e.header().entry_type().is_file() {
            continue;
        }
        fs.files.insert(path.clone());
        let size = e.size();
        if !(4..=max_file).contains(&size) {
            continue;
        }
        let mut head = [0u8; 4];
        if e.read_exact(&mut head).is_err() {
            continue;
        }
        if !(inspect::wanted_by_name(&path) || inspect::is_executable(&head)) {
            continue;
        }
        let mut data = Vec::with_capacity(size as usize);
        data.extend_from_slice(&head);
        if e.read_to_end(&mut data).is_err() {
            continue;
        }
        let mut found = Vec::new();
        inspect::inspect(&path, &data, &mut found);
        dets.extend(found.into_iter().map(|d| (idx, d)));
    }
    Ok(())
}

/// Resolved image structure: config JSON and ordered layer blob names.
struct Layout {
    config: Option<serde_json::Value>,
    config_name: Option<String>,
    layers: Vec<String>,
    reference: Option<String>,
    platform: Option<String>,
}

fn blob_name(digest: &str) -> Option<String> {
    let (alg, hex) = digest.split_once(':')?;
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) || alg.contains('/') {
        return None;
    }
    Some(format!("blobs/{alg}/{hex}"))
}

/// Resolve manifest.json (docker save) or index.json (OCI layout) using `get`
/// to fetch small files by their path in the layout.
fn resolve_layout(get: &mut dyn FnMut(&str) -> Option<Vec<u8>>) -> Result<Layout, ScannerError> {
    let parse = |b: Vec<u8>| serde_json::from_slice::<serde_json::Value>(&b).ok();
    if let Some(m) = get("manifest.json").and_then(parse) {
        let first = m
            .as_array()
            .and_then(|a| a.first())
            .ok_or_else(|| ScannerError::ParseError("manifest.json is empty".into()))?;
        let config_name = first["Config"].as_str().map(norm);
        let layers = first["Layers"]
            .as_array()
            .map(|a| a.iter().filter_map(|l| l.as_str().map(norm)).collect())
            .unwrap_or_default();
        let config = config_name.as_deref().and_then(&mut *get).and_then(parse);
        return Ok(Layout {
            config,
            config_name,
            layers,
            reference: first["RepoTags"][0].as_str().map(str::to_string),
            platform: None,
        });
    }
    let index = get("index.json").and_then(parse).ok_or_else(|| {
        ScannerError::ParseError(
            "not a container image: no manifest.json (docker save) or index.json (OCI layout)"
                .into(),
        )
    })?;
    let mut reference = index["manifests"][0]["annotations"]["org.opencontainers.image.ref.name"]
        .as_str()
        .or_else(|| index["manifests"][0]["annotations"]["io.containerd.image.name"].as_str())
        .map(str::to_string);
    let mut node = index;
    let mut platform = None;
    // Walk nested indexes down to an image manifest.
    for _ in 0..4 {
        if node["layers"].is_array() {
            break;
        }
        let (digest, plat) = oci_registry::choose_platform(&node, "linux", "amd64")
            .or_else(|| {
                node["manifests"][0]["digest"]
                    .as_str()
                    .map(|d| (d.to_string(), String::new()))
            })
            .ok_or_else(|| ScannerError::ParseError("index.json lists no manifests".into()))?;
        if !plat.is_empty() && plat != "/" {
            platform = Some(plat);
        }
        let name = blob_name(&digest)
            .ok_or_else(|| ScannerError::ParseError(format!("bad digest {digest}")))?;
        node = get(&name)
            .and_then(parse)
            .ok_or_else(|| ScannerError::ParseError(format!("missing blob {name}")))?;
        if reference.is_none() {
            reference = node["annotations"]["org.opencontainers.image.ref.name"]
                .as_str()
                .map(str::to_string);
        }
    }
    let config_name = node["config"]["digest"].as_str().and_then(blob_name);
    let layers = node["layers"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|l| l["digest"].as_str().and_then(blob_name))
                .collect()
        })
        .unwrap_or_default();
    let config = config_name.as_deref().and_then(&mut *get).and_then(parse);
    Ok(Layout {
        config,
        config_name,
        layers,
        reference,
        platform,
    })
}

/// `*_VERSION` env vars set by official images, as weak version hints.
fn env_hints(config: &serde_json::Value) -> Vec<Detection> {
    let mut out = Vec::new();
    for e in config["config"]["Env"].as_array().into_iter().flatten() {
        let Some((k, v)) = e.as_str().and_then(|s| s.split_once('=')) else {
            continue;
        };
        let comp = match k {
            "GOLANG_VERSION" => ids::GO,
            "NODE_VERSION" => ids::NODE,
            "JAVA_VERSION" => ids::JDK,
            "DOTNET_VERSION" | "ASPNET_VERSION" => ids::DOTNET,
            "OPENSSL_VERSION" => ids::OPENSSL,
            _ => continue,
        };
        out.push(Detection {
            component: comp.to_string(),
            version: Some(inspect::canonical_version(comp, v)),
            path: format!("config:Env/{k}"),
            source: "image-env",
            linkage: "runtime",
            extra: vec![],
        });
    }
    out
}

/// Inspect a local image (tarball or layout dir). Blocking.
pub fn scan_local(path: &Path, max_file: u64) -> Result<(ImageMeta, Vec<Detection>), ScannerError> {
    let mut fs_layers: Vec<LayerFs> = Vec::new();
    let mut dets: Vec<(usize, Detection)> = Vec::new();
    let layout;
    if path.is_dir() {
        let mut get = |n: &str| -> Option<Vec<u8>> {
            let p = path.join(n);
            (std::fs::metadata(&p).ok()?.len() <= SMALL_ENTRY)
                .then(|| std::fs::read(p).ok())
                .flatten()
        };
        layout = resolve_layout(&mut get)?;
        for (i, l) in layout.layers.iter().enumerate() {
            let mut fs = LayerFs::default();
            let f = std::fs::File::open(path.join(l))
                .map_err(|e| ScannerError::ParseError(format!("layer {l}: {e}")))?;
            process_layer(f, i, max_file, &mut fs, &mut dets)
                .map_err(|e| ScannerError::ParseError(format!("layer {l}: {e}")))?;
            fs_layers.push(fs);
        }
    } else {
        // Pass 1: small entries into memory.
        let mut small: HashMap<String, Vec<u8>> = HashMap::new();
        let mut big: HashSet<String> = HashSet::new();
        {
            let f = std::fs::File::open(path)?;
            let mut ar = tar::Archive::new(decompress(f)?);
            for entry in ar.entries()? {
                let mut e = entry?;
                if !e.header().entry_type().is_file() {
                    continue;
                }
                let name = norm(&e.path()?.to_string_lossy().replace('\\', "/"));
                if e.size() <= SMALL_ENTRY {
                    let mut b = Vec::with_capacity(e.size() as usize);
                    e.read_to_end(&mut b)?;
                    small.insert(name, b);
                } else {
                    big.insert(name);
                }
            }
        }
        let mut get = |n: &str| small.get(n).cloned();
        layout = resolve_layout(&mut get)?;
        fs_layers.resize_with(layout.layers.len(), LayerFs::default);
        let order: HashMap<&str, usize> = layout
            .layers
            .iter()
            .enumerate()
            .map(|(i, l)| (l.as_str(), i))
            .collect();
        for (i, l) in layout.layers.iter().enumerate() {
            if let Some(b) = small.get(l) {
                process_layer(b.as_slice(), i, max_file, &mut fs_layers[i], &mut dets)
                    .map_err(|e| ScannerError::ParseError(format!("layer {l}: {e}")))?;
            }
        }
        // Pass 2: stream the large layers.
        if layout.layers.iter().any(|l| big.contains(l)) {
            let f = std::fs::File::open(path)?;
            let mut ar = tar::Archive::new(decompress(f)?);
            for entry in ar.entries()? {
                let e = entry?;
                let name = norm(&e.path()?.to_string_lossy().replace('\\', "/"));
                if let Some(&i) = order.get(name.as_str()) {
                    if big.contains(&name) {
                        process_layer(e, i, max_file, &mut fs_layers[i], &mut dets).map_err(
                            |err| ScannerError::ParseError(format!("layer {name}: {err}")),
                        )?;
                    }
                }
            }
        }
    }

    // Keep only what survives in the final filesystem.
    let visible: Vec<Detection> = dets
        .into_iter()
        .filter(|(i, d)| {
            let p = base_path(&d.path);
            !fs_layers[i + 1..].iter().any(|later| removed_by(p, later))
        })
        .map(|(_, d)| d)
        .collect();

    let meta = ImageMeta {
        reference: layout
            .reference
            .clone()
            .unwrap_or_else(|| path.to_string_lossy().to_string()),
        config_digest: layout
            .config_name
            .as_deref()
            .map(|c| c.replace("blobs/sha256/", "sha256:").replace(".json", "")),
        platform: layout.platform.clone().or_else(|| {
            layout.config.as_ref().and_then(|c| {
                Some(format!(
                    "{}/{}",
                    c["os"].as_str()?,
                    c["architecture"].as_str()?
                ))
            })
        }),
        layers: layout.layers.len(),
        env_hints: layout.config.as_ref().map(env_hints).unwrap_or_default(),
    };
    Ok((meta, visible))
}

fn strip_transport(s: &str) -> (&str, Option<&str>) {
    for p in ["docker-archive:", "oci-archive:", "oci:", "docker://"] {
        if let Some(r) = s.strip_prefix(p) {
            return (r, Some(p));
        }
    }
    (s, None)
}

#[async_trait]
impl Scanner for ImageScanner {
    fn id(&self) -> &str {
        "image"
    }
    fn display_name(&self) -> &str {
        "Container Image Scanner"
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
        matches!(target_type, TargetType::ContainerImage)
    }

    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let started_at = Utc::now();
        let (addr, transport) = strip_transport(target.address.trim());
        let local = PathBuf::from(addr);
        let max_file = self.config.max_file_bytes;
        let mut ctx: Vec<(String, String)> = Vec::new();
        let mut tmp: Option<PathBuf> = None;

        let scan_root = if transport != Some("docker://") && local.exists() {
            ctx.push(("image_source".into(), "local".into()));
            local
        } else {
            let image = oci_registry::parse_ref(addr).ok_or_else(|| {
                ScannerError::Other(format!(
                    "'{addr}' is neither an existing image tarball/OCI layout nor a registry reference"
                ))
            })?;
            if !self.config.allow_registry_pull {
                return Err(ScannerError::Other(format!(
                    "'{image}' is a registry reference but scanner.image.allow_registry_pull is false"
                )));
            }
            let creds = self
                .config
                .registry_auth_env
                .as_deref()
                .and_then(|k| std::env::var(k).ok())
                .and_then(|s| oci_registry::Credentials::from_secret(&s));
            let dir = std::env::temp_dir().join(format!("qw-image-{}", uuid::Uuid::new_v4()));
            tmp = Some(dir.clone());
            let pulled =
                oci_registry::pull_to_layout(&image, &dir, creds, self.config.max_blob_bytes).await;
            let pulled = match pulled {
                Ok(p) => p,
                Err(e) => {
                    let _ = std::fs::remove_dir_all(&dir);
                    return Err(e);
                }
            };
            ctx.push(("image_source".into(), "registry".into()));
            ctx.push(("image_manifest_digest".into(), pulled.manifest_digest));
            if let Some(p) = pulled.platform {
                ctx.push(("image_platform".into(), p));
            }
            dir
        };

        let root = scan_root.clone();
        let res = tokio::task::spawn_blocking(move || scan_local(&root, max_file))
            .await
            .map_err(|e| ScannerError::Other(format!("image scan task failed: {e}")));
        if let Some(t) = tmp {
            let _ = std::fs::remove_dir_all(t);
        }
        let (meta, mut dets) = res??;

        // Env hints only fill gaps: a version seen in the filesystem wins.
        for h in meta.env_hints {
            if !dets.iter().any(|d| d.component == h.component) {
                dets.push(h);
            }
        }
        let label = if ctx.iter().any(|(_, v)| v == "registry") {
            target.address.trim().to_string()
        } else {
            meta.reference.clone()
        };
        ctx.push(("image".into(), label.clone()));
        ctx.push(("image_layers".into(), meta.layers.to_string()));
        if let Some(c) = meta.config_digest {
            ctx.push(("image_config_digest".into(), c));
        }
        if let Some(p) = meta.platform {
            if !ctx.iter().any(|(k, _)| k == "image_platform") {
                ctx.push(("image_platform".into(), p));
            }
        }
        let findings = binary::build_findings(
            &dets,
            &label,
            "container_image",
            "image",
            &ctx,
            Utc::now().date_naive(),
        );
        Ok(ScanResult {
            scanner_id: "image".to_string(),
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
    use std::io::Write;

    fn elf(body: &[u8]) -> Vec<u8> {
        let mut v = b"\x7fELF\x02\x01\x01\0".to_vec();
        v.extend_from_slice(&[0u8; 56]);
        v.extend_from_slice(body);
        v
    }

    fn tar_of(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in files {
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            b.append_data(&mut h, name, *data).unwrap();
        }
        b.into_inner().unwrap()
    }

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn sha(b: &[u8]) -> String {
        use sha2::Digest;
        sha2::Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    }

    /// Two layers: base ships OpenSSL 1.1.1w + an apk DB, the top layer
    /// deletes the old library (whiteout), adds 3.5.1 and a Go binary.
    fn layers() -> (Vec<u8>, Vec<u8>) {
        let l1 = tar_of(&[
            ("lib/apk/db/installed", b"P:libcrypto1.1\nV:1.1.1w-r1\n\n"),
            (
                "usr/lib/libcrypto.so.1.1",
                &elf(b"OpenSSL 1.1.1w  11 Sep 2023"),
            ),
            ("etc/motd", b"hello"),
        ]);
        let mut go = elf(b"");
        go.extend(crate::scanners::binary::goinfo::testutil::build_buildinfo(
            "go1.22.5",
            "path\texample.com/api\ndep\tgolang.org/x/crypto\tv0.24.0\th1:x=",
        ));
        go.extend_from_slice(b"crypto/tls.(*Conn).Handshake");
        let l2 = tar_of(&[
            ("lib/apk/db/installed", b"P:libcrypto3\nV:3.5.1-r0\n\n"),
            ("usr/lib/.wh.libcrypto.so.1.1", b""),
            ("usr/lib/libcrypto.so.3", &elf(b"OpenSSL 3.5.1 1 Jul 2025")),
            ("app/api", &go),
        ]);
        (l1, l2)
    }

    fn config() -> Vec<u8> {
        br#"{"os":"linux","architecture":"amd64","config":{"Env":["PATH=/usr/bin","NODE_VERSION=18.20.4","GOLANG_VERSION=1.22.5"]}}"#.to_vec()
    }

    fn check(dets: &[Detection], meta: &ImageMeta) {
        assert!(
            !dets.iter().any(|d| d.version.as_deref() == Some("1.1.1w")),
            "whiteout/overwrite must hide the base layer's OpenSSL 1.1.1: {dets:#?}"
        );
        assert!(dets
            .iter()
            .any(|d| d.component == ids::OPENSSL && d.version.as_deref() == Some("3.5.1")));
        assert!(dets
            .iter()
            .any(|d| d.component == ids::GO && d.version.as_deref() == Some("1.22.5")));
        assert_eq!(meta.layers, 2);
        assert_eq!(meta.platform.as_deref(), Some("linux/amd64"));
        assert!(meta
            .env_hints
            .iter()
            .any(|h| h.component == ids::NODE && h.version.as_deref() == Some("18.20.4")));
    }

    #[test]
    fn fips_provider_and_config_in_image_layers() {
        // SYNTHETIC UBI-style layer: the FIPS provider with its real name /
        // version strings, libcrypto, openssl.cnf and the crypto policy.
        let layer = tar_of(&[
            (
                "usr/lib64/ossl-modules/fips.so",
                &elf(b"\0OpenSSL FIPS Provider\0\x003.0.9\0"),
            ),
            (
                "usr/lib64/libcrypto.so.3",
                &elf(b"\0OpenSSL 3.2.2 4 Jun 2024\0"),
            ),
            (
                "etc/ssl/openssl.cnf",
                include_bytes!("../../tests/fixtures/fips/openssl.cnf"),
            ),
            (
                "etc/crypto-policies/config",
                include_bytes!("../../tests/fixtures/fips/crypto-policies-config"),
            ),
        ]);
        let manifest =
            br#"[{"Config":"cfg.json","RepoTags":["demo/fips:1"],"Layers":["l/layer.tar"]}]"#;
        let cfg = br#"{"os":"linux","architecture":"amd64","config":{}}"#;
        let outer = tar_of(&[
            ("manifest.json", manifest),
            ("cfg.json", cfg),
            ("l/layer.tar", &layer),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("img.tar");
        std::fs::write(&p, outer).unwrap();
        let (_, dets) = scan_local(&p, 1 << 20).unwrap();
        let findings = binary::build_findings(
            &dets,
            "demo/fips:1",
            "container_image",
            "image",
            &[],
            chrono::NaiveDate::from_ymd_opt(2026, 1, 1).unwrap(),
        );
        let prov = findings
            .iter()
            .find(|f| f.metadata["component"] == ids::OPENSSL_FIPS_PROVIDER)
            .expect("provider finding");
        assert_eq!(prov.metadata["version"], "3.0.9");
        let sig = crate::scanners::fips::from_json(&prov.metadata[crate::FIPS_SIGNALS_KEY]);
        assert!(sig
            .iter()
            .any(|s| s.kind == crate::scanners::fips::kind::OPENSSL_PROVIDER
                && s.is_measured()
                && s.version.as_deref() == Some("3.0.9")));
        assert!(sig
            .iter()
            .any(|s| s.kind == crate::scanners::fips::kind::OPENSSL_CONFIG));
        assert!(sig
            .iter()
            .any(|s| s.kind == crate::scanners::fips::kind::OS_POLICY && s.enabled == Some(true)));
        // Config files are no findings of their own.
        assert!(findings
            .iter()
            .all(|f| f.metadata["component"] != crate::scanners::fips::OS_POLICY_COMPONENT));
    }

    #[test]
    fn docker_save_tarball_legacy_layout() {
        let (l1, l2) = layers();
        let manifest = br#"[{"Config":"cfg.json","RepoTags":["demo/app:1.0"],"Layers":["aaa/layer.tar","bbb/layer.tar"]}]"#;
        let cfg = config();
        let outer = tar_of(&[
            ("manifest.json", manifest),
            ("cfg.json", &cfg),
            ("aaa/layer.tar", &l1),
            ("bbb/layer.tar", &gz(&l2)),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("img.tar");
        std::fs::write(&p, outer).unwrap();
        let (meta, dets) = scan_local(&p, 1 << 20).unwrap();
        assert_eq!(meta.reference, "demo/app:1.0");
        check(&dets, &meta);
    }

    #[test]
    fn oci_layout_directory_with_index() {
        let (l1, l2) = layers();
        let (l1, l2) = (gz(&l1), gz(&l2));
        let cfg = config();
        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "config": {"digest": format!("sha256:{}", sha(&cfg))},
            "layers": [
                {"digest": format!("sha256:{}", sha(&l1))},
                {"digest": format!("sha256:{}", sha(&l2))},
            ]
        })
        .to_string();
        let index = serde_json::json!({"schemaVersion": 2, "manifests": [{
            "digest": format!("sha256:{}", sha(manifest.as_bytes())),
            "platform": {"os": "linux", "architecture": "amd64"},
            "annotations": {"org.opencontainers.image.ref.name": "demo/app:oci"}
        }]})
        .to_string();
        let dir = tempfile::tempdir().unwrap();
        let blobs = dir.path().join("blobs/sha256");
        std::fs::create_dir_all(&blobs).unwrap();
        for b in [&cfg, &l1, &l2, &manifest.as_bytes().to_vec()] {
            std::fs::write(blobs.join(sha(b)), b).unwrap();
        }
        std::fs::write(dir.path().join("index.json"), index).unwrap();
        let (meta, dets) = scan_local(dir.path(), 1 << 20).unwrap();
        assert_eq!(meta.reference, "demo/app:oci");
        check(&dets, &meta);
    }

    #[tokio::test]
    async fn scanner_end_to_end_and_findings() {
        let (l1, l2) = layers();
        let manifest =
            br#"[{"Config":"c.json","RepoTags":["demo/app:2"],"Layers":["1.tar","2.tar"]}]"#;
        let outer = tar_of(&[
            ("manifest.json", manifest),
            ("c.json", &config()),
            ("1.tar", &l1),
            ("2.tar", &l2),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("img.tar");
        std::fs::write(&p, outer).unwrap();
        let s = ImageScanner::new(ImageScannerConfig::default());
        let r = s
            .scan(&ScanTarget::container_image(&p.to_string_lossy()))
            .await
            .unwrap();
        let by = |c: &str| {
            r.findings
                .iter()
                .find(|f| f.metadata["component"] == c)
                .unwrap_or_else(|| panic!("no {c}: {:#?}", r.findings))
        };
        let o = by(ids::OPENSSL);
        assert_eq!(o.pqc_status, PqcStatus::Hybrid);
        assert_eq!(o.metadata["image"], "demo/app:2");
        assert!(o.asset.location.path.starts_with("demo/app:2!/"));
        // Go 1.22 is past EOL; the hint-only Node 18 too.
        assert!(matches!(
            by(ids::GO).category,
            FindingCategory::VulnerableLibrary
        ));
        assert!(matches!(
            by(ids::NODE).category,
            FindingCategory::VulnerableLibrary
        ));
        assert_eq!(by(ids::NODE).metadata["source"], "image-env");
        assert!(r
            .findings
            .iter()
            .any(|f| f.metadata["component"] == "golang.org/x/crypto"));
    }

    /// SUSE-style image: an NDB rpmdb, then a later layer that upgrades
    /// OpenSSL (rewriting the database) and installs an npm app whose
    /// node-forge copy is later deleted by a whiteout.
    #[test]
    fn rpm_database_and_node_modules_across_layers() {
        use crate::scanners::binary::rpmdb::testutil::{header, ndb};
        let db1 = ndb(&[header(
            "libopenssl1_1",
            None,
            "1.1.1w",
            "150600.1",
            "x86_64",
        )]);
        let db2 = ndb(&[
            header("libopenssl3", None, "3.5.0", "150700.1.1", "x86_64"),
            header("mozilla-nss", None, "3.112", "150700.1", "x86_64"),
        ]);
        let forge = br#"{"name":"node-forge","version":"1.3.1"}"#;
        let jose = br#"{"name":"jsonwebtoken","version":"9.0.2"}"#;
        let l1 = tar_of(&[
            ("usr/lib/sysimage/rpm/Packages.db", &db1),
            ("srv/app/node_modules/node-forge/package.json", forge),
            ("srv/app/node_modules/jsonwebtoken/package.json", jose),
        ]);
        let l2 = tar_of(&[
            ("usr/lib/sysimage/rpm/Packages.db", &db2),
            ("srv/app/node_modules/.wh.node-forge", b""),
        ]);
        let manifest =
            br#"[{"Config":"c.json","RepoTags":["suse/app:1"],"Layers":["1.tar","2.tar"]}]"#;
        let outer = tar_of(&[
            ("manifest.json", manifest),
            ("c.json", &config()),
            ("1.tar", &l1),
            ("2.tar", &gz(&l2)),
        ]);
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("img.tar");
        std::fs::write(&p, outer).unwrap();
        let (_, dets) = scan_local(&p, 1 << 20).unwrap();
        let has = |c: &str, v: &str| {
            dets.iter()
                .any(|d| d.component == c && d.version.as_deref() == Some(v))
        };
        assert!(has(ids::OPENSSL, "3.5.0"), "{dets:#?}");
        assert!(has(ids::NSS, "3.112"));
        assert!(!has(ids::OPENSSL, "1.1.1w"), "overwritten rpmdb");
        assert!(has("npm:jsonwebtoken", "9.0.2"));
        assert!(
            !dets.iter().any(|d| d.component == "npm:node-forge"),
            "whiteout removes the package"
        );
        let o = dets.iter().find(|d| d.component == ids::OPENSSL).unwrap();
        assert_eq!(o.source, "rpm-db");
        assert!(o
            .extra
            .contains(&("rpmdb_format".to_string(), "ndb".to_string())));
    }

    #[tokio::test]
    async fn registry_refs_need_opt_in() {
        let s = ImageScanner::new(ImageScannerConfig::default());
        let e = s
            .scan(&ScanTarget::container_image("alpine:3.20"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("allow_registry_pull"));
        let e = s
            .scan(&ScanTarget::container_image("not a ref"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("neither"));
    }

    #[test]
    fn whiteout_rules() {
        let mut fs = LayerFs::default();
        fs.whiteouts.insert("usr/lib/libssl.so.1.1".into());
        fs.opaque_dirs.insert("opt/app".into());
        assert!(removed_by("usr/lib/libssl.so.1.1", &fs));
        assert!(removed_by("opt/app/lib/x.jar", &fs));
        assert!(!removed_by("usr/lib/libssl.so.3", &fs));
        assert_eq!(base_path("app/a.jar!/BOOT-INF/lib/b.jar"), "app/a.jar");
        assert_eq!(
            base_path("lib/apk/db/installed#libssl3"),
            "lib/apk/db/installed"
        );
    }

    /// Manual check against a real image: `QW_TEST_IMAGE=<docker save tar |
    /// OCI dir> cargo test -p qw-scanner real_image -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn real_image() {
        let Ok(img) = std::env::var("QW_TEST_IMAGE") else {
            return;
        };
        let s = ImageScanner::new(ImageScannerConfig::default());
        let r = s.scan(&ScanTarget::container_image(&img)).await.unwrap();
        println!("{}", serde_json::to_string_pretty(&r.findings).unwrap());
    }
}
