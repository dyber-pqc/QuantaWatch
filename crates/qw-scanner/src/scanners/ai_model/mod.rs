//! AI/ML model artifacts at rest (AI-BOM).
//!
//! Walks a file or directory for model files and inventories each one as an
//! [`CryptoAssetType::MlModel`] asset: format, name, architecture, parameter
//! count, quantization, licence, SHA-256, whether loading it runs code, and
//! what (if anything) signed it.
//!
//! # What is read
//!
//! Only headers and metadata, through `File` + `Seek`; weights are never
//! loaded into memory, so multi-GB files cost a few small reads.
//!
//! * **safetensors** — the `u64` header length and the JSON header (capped at
//!   100 MB): tensor count, dtypes, parameter count, `__metadata__.format`.
//! * **GGUF** — header, the KV metadata table (large arrays such as tokenizer
//!   vocabularies are seeked past) and the tensor-info table.
//! * **ONNX** — the top-level `ModelProto` fields (IR version, producer,
//!   opsets, `metadata_props`); the graph is seeked past.
//! * **Pickle** (`.pkl`, `.pickle`, `.joblib`, raw-pickle `.pt` / `.pth` /
//!   `.bin` / `.ckpt`) and **PyTorch ZIP checkpoints** — a static walk of the
//!   pickle opcode stream (protocols 0-5) that records every imported global.
//!   For ZIPs only the central directory and the `data.pkl` (plus other small
//!   `*.pkl`) entries are read.
//! * **Keras** — `config.json` / `metadata.json` of a `.keras` archive (Lambda
//!   layers are flagged); legacy `.h5` files are sniffed for Keras markers.
//! * **Inventory only** — TensorFlow `saved_model.pb` (the directory is the
//!   model) and TFLite (`TFL3`).
//! * **Hugging Face context** — `config.json` (`architectures`, `model_type`,
//!   `_name_or_path`) and `README.md` front matter (`license`, `base_model`)
//!   beside the model.
//! * **Signatures** — Sigstore / OpenSSF model-signing bundles (`model.sig`,
//!   `*.sig`, `*.sigstore`, `*.sigstore.json`) in the model's directory and its
//!   parent: the signing certificate's key algorithm and identity, and the
//!   file digests listed in the DSSE in-toto statement. Each bundle is then
//!   verified cryptographically ([`verify`]): signature, signer trust
//!   (supplied key, supplied CA, or Sigstore Fulcio + Rekor against the
//!   bundled public-good trusted root), and every file of the model against
//!   the signed manifest (`ai_model.verify`).
//! * **Hash** — a streaming SHA-256 of each model file up to
//!   `ai_model.hash_max_bytes` (0 disables hashing).
//!
//! # What is never done
//!
//! * No model is loaded, and no pickle is unpickled or executed: the pickle
//!   walker only reads opcodes.
//! * A key- or certificate-signed model is not reported as verified unless
//!   its public key or CA root is configured; it is `unverifiable`, with the
//!   reason. Sigstore bundles need a verified signing time (RFC 3161
//!   timestamp or Rekor v1 signed entry timestamp) and a verified CT SCT;
//!   Rekor v1 and v2 entries are checked. Fulcio certificates have no CRL;
//!   certificates from your own CA are checked against the CRLs you supply
//!   (`ai_model.verify.crls`). See [`verify`].
//!
//! # Findings contract
//!
//! Every model artifact yields one or more findings that share identical
//! identity metadata (so they merge into one CBOM component):
//!
//! * `asset.asset_type = MlModel`, `asset.name` = HF `_name_or_path`, else the
//!   format's own model name (GGUF `general.name`, Keras config name), else the
//!   file stem; `asset.algorithm` / `asset.key_length` = the signing key's
//!   algorithm and size when signed; `asset.location.source_type =
//!   "model_file"`, `path` = the model file (the directory for a SavedModel);
//!   `asset.discovered_by = "ai_model"`.
//! * Metadata (omitted when unknown): `model_format`
//!   (`safetensors|gguf|onnx|pytorch-zip|pickle|joblib|keras|keras-h5|tf-savedmodel|tflite`),
//!   `model_name`, `model_architecture`, `model_parameters`,
//!   `model_quantization`, `model_dtypes`, `model_producer`, `model_license`,
//!   `model_base`, `model_sha256`, `size_bytes`, `executes_code_on_load`,
//!   `pickle_imports`, `pickle_dangerous`, `pickle_unknown`, `signature`
//!   (`none|sigstore|unknown`), `signature_algorithm`, `signature_identity`,
//!   `signature_file`, `signature_digest_match` (`true|false|unknown`),
//!   `signature_verified` (`verified|failed|unverifiable|not_checked`),
//!   `signature_verification` (the reason), `signature_method`
//!   (`key|certificate|sigstore`), `signature_issuer`, plus
//!   the descriptive extras `model_tensors`, `model_framework` and
//!   `model_opset`.
//! * Code on load → `UnsafeDeserialization`: Critical with dangerous pickle
//!   imports, High with unrecognised imports or Keras Lambda layers, Medium
//!   when only allowlisted globals are imported.
//! * Signature → `UnsignedArtifact` (Low) when unsigned; `ClassicalCrypto`
//!   (Medium) when signed with RSA / ECDSA / EdDSA; `PqcReady` (Info) when
//!   signed with ML-DSA / SLH-DSA / LMS / XMSS; `ClassicalCrypto` (Low) when a
//!   signature is present but its algorithm is not visible. A bundle that
//!   lists a *different* SHA-256 for the file, or that fails verification,
//!   adds an `UnsignedArtifact` (High) finding.

mod gguf;
mod hf;
mod onnx;
mod pickle;
mod safetensors;
mod sigstore;
pub mod verify;
mod zip;

use crate::registry::{Scanner, ScannerError};
use crate::types::*;
use async_trait::async_trait;
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::rc::Rc;

const MAX_DEPTH: usize = 16;
const MAX_FILES_VISITED: usize = 200_000;
const MAX_FINDINGS: usize = 5_000;
const SKIP_DIRS: &[&str] = &["target", "node_modules", ".git", "__pycache__", ".venv"];

/// Extensions worth opening during a directory walk.
const MODEL_EXTS: &[&str] = &[
    "safetensors",
    "gguf",
    "onnx",
    "pkl",
    "pickle",
    "joblib",
    "bin",
    "pt",
    "pth",
    "ckpt",
    "keras",
    "h5",
    "hdf5",
    "tflite",
];

const MAX_DATA_PKL: usize = 8;
const MAX_EXTRA_PKL: usize = 32;
const MAX_EXTRA_PKL_BYTES: u64 = 16 * 1024 * 1024;
const MAX_KERAS_JSON: u64 = 32 * 1024 * 1024;
const H5_SNIFF_BYTES: u64 = 64 * 1024 * 1024;
/// Entries kept in each comma-separated metadata list.
const LIST_CAP: usize = 50;
const HDF5_MAGIC: &[u8] = b"\x89HDF\r\n\x1a\n";

pub struct AiModelScanner {
    config: AiModelScannerConfig,
}

impl AiModelScanner {
    pub fn new(config: AiModelScannerConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Scanner for AiModelScanner {
    fn id(&self) -> &str {
        "ai_model"
    }
    fn display_name(&self) -> &str {
        "AI Model Artifacts"
    }
    fn categories(&self) -> Vec<FindingCategory> {
        vec![
            FindingCategory::UnsafeDeserialization,
            FindingCategory::UnsignedArtifact,
            FindingCategory::ClassicalCrypto,
            FindingCategory::PqcReady,
        ]
    }
    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::ModelPath)
    }

    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let started_at = Utc::now();
        let root = PathBuf::from(&target.address);
        if !root.exists() {
            return Err(ScannerError::Other(format!(
                "model path not found: {}",
                target.address
            )));
        }
        let hash_max = self.config.hash_max_bytes;
        let policy = if self.config.verify.enabled {
            match verify::Policy::from_config(&self.config.verify) {
                Ok(p) => Some(p),
                Err(e) => {
                    tracing::warn!("ai_model: model-signature trust settings unusable ({e}); signatures will not be verified");
                    None
                }
            }
        } else {
            None
        };
        let findings = tokio::task::spawn_blocking(move || scan_root(&root, hash_max, policy))
            .await
            .map_err(|e| ScannerError::Other(format!("ai_model scan task failed: {e}")))?;
        Ok(ScanResult {
            scanner_id: "ai_model".to_string(),
            target_id: target.id.clone(),
            started_at,
            completed_at: Utc::now(),
            findings,
            status: ScanStatus::Completed,
            error: None,
        })
    }
}

/// Scan a file or directory tree.
fn scan_root(root: &Path, hash_max: u64, policy: Option<verify::Policy>) -> Vec<Finding> {
    let mut ctx = Ctx::new(hash_max);
    ctx.policy = policy;
    if root.is_file() {
        ctx.scan_file(root, true);
    } else {
        let mut visited = 0usize;
        ctx.walk(root, 0, &mut visited);
    }
    ctx.findings
}

fn path_str(p: &Path) -> String {
    p.to_string_lossy().to_string()
}

fn ext_of(p: &Path) -> String {
    p.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn name_of(p: &Path) -> String {
    p.file_name()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default()
}

/// The directory holding `p` (`.` for a bare relative file name).
fn dir_of(p: &Path) -> PathBuf {
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256_file(p: &Path) -> Option<String> {
    let mut f = File::open(p).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Some(hex(&h.finalize()))
}

// --- Format detection --------------------------------------------------------

/// Everything learned about one model artifact from the file itself.
#[derive(Debug, Default, Clone)]
struct ModelInfo {
    format: &'static str,
    name: Option<String>,
    architecture: Option<String>,
    parameters: Option<u64>,
    tensors: Option<u64>,
    quantization: Option<String>,
    dtypes: Vec<String>,
    producer: Option<String>,
    framework: Option<String>,
    opset: Option<String>,
    license: Option<String>,
    base: Option<String>,
    executes_code: Option<bool>,
    pickle: Option<pickle::PickleScan>,
    keras_lambda: usize,
    parse_note: Option<String>,
}

impl ModelInfo {
    fn new(format: &'static str, executes_code: Option<bool>) -> Self {
        Self {
            format,
            executes_code,
            ..Default::default()
        }
    }
}

struct Found {
    info: ModelInfo,
    /// Reported location: the file, or the directory of a SavedModel.
    report: PathBuf,
}

/// Identify and inspect one file. `explicit` = the user named this file, so
/// the extension is not required.
fn inspect(p: &Path, explicit: bool) -> Option<Found> {
    let name = name_of(p);
    let ext = ext_of(p);
    if name == "saved_model.pb" {
        return Some(Found {
            info: ModelInfo::new("tf-savedmodel", Some(false)),
            report: dir_of(p),
        });
    }
    if !explicit && !MODEL_EXTS.contains(&ext.as_str()) {
        return None;
    }
    let mut f = File::open(p).ok()?;
    let len = f.metadata().ok()?.len();
    let mut head_buf = [0u8; 16];
    let n = read_head(&mut f, &mut head_buf);
    let head = &head_buf[..n];

    let info = if head.starts_with(b"GGUF") {
        let mut i = ModelInfo::new("gguf", Some(false));
        match gguf::inspect(f, len) {
            Ok(g) => {
                i.name = g.name;
                i.architecture = g.architecture;
                i.license = g.license;
                i.base = g.base_model;
                i.quantization = g.file_type;
                i.dtypes = g.dtypes;
                i.parameters = g.parameters;
                i.tensors = Some(g.tensors);
                i.producer = Some(format!("GGUF v{}", g.version));
            }
            Err(e) => i.parse_note = Some(e),
        }
        i
    } else if head.len() >= 8 && &head[4..8] == b"TFL3" && (ext == "tflite" || explicit) {
        ModelInfo::new("tflite", Some(false))
    } else if head.starts_with(HDF5_MAGIC) {
        if !(matches!(ext.as_str(), "h5" | "hdf5" | "keras") || explicit) {
            return None;
        }
        inspect_h5(&mut f)?
    } else if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        inspect_zip(&mut f, len, &ext)?
    } else if ext == "safetensors" || (explicit && safetensors::sniff(head)) {
        let mut i = ModelInfo::new("safetensors", Some(false));
        match safetensors::inspect(&mut f, len) {
            Ok(s) => {
                i.tensors = Some(s.tensors);
                i.dtypes = s.dtypes;
                i.parameters = s.parameters;
                i.framework = s.framework;
            }
            Err(e) => i.parse_note = Some(e),
        }
        i
    } else if ext == "onnx" {
        let mut i = ModelInfo::new("onnx", Some(false));
        match onnx::inspect(f, len) {
            Ok(o) => {
                i.producer = match (o.producer_name, o.producer_version) {
                    (Some(n), Some(v)) if !v.is_empty() => Some(format!("{n} {v}")),
                    (Some(n), _) => Some(n),
                    _ => None,
                }
                .filter(|s| !s.trim().is_empty());
                if !o.opsets.is_empty() {
                    i.opset = Some(o.opsets.join(","));
                }
                for (k, v) in o.metadata {
                    match k.to_ascii_lowercase().as_str() {
                        "license" if !v.is_empty() => i.license = Some(v),
                        "name" | "model_name" if !v.is_empty() => i.name = Some(v),
                        "architecture" if !v.is_empty() => i.architecture = Some(v),
                        _ => {}
                    }
                }
            }
            Err(e) => i.parse_note = Some(e),
        }
        i
    } else if pickle::looks_like_pickle(head) || matches!(ext.as_str(), "pkl" | "pickle" | "joblib")
    {
        inspect_pickle_file(f, len, head, &ext)
    } else if ext == "tflite" {
        let mut i = ModelInfo::new("tflite", Some(false));
        i.parse_note = Some("missing TFL3 identifier".into());
        i
    } else {
        return None;
    };
    Some(Found {
        info,
        report: p.to_path_buf(),
    })
}

fn read_head(f: &mut File, buf: &mut [u8]) -> usize {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    n
}

/// Raw pickle / joblib file. joblib's zlib or gzip compression is streamed
/// through a decoder.
fn inspect_pickle_file(mut f: File, len: u64, head: &[u8], ext: &str) -> ModelInfo {
    use std::io::{Seek, SeekFrom};
    let format = if ext == "joblib" { "joblib" } else { "pickle" };
    let mut info = ModelInfo::new(format, Some(true));
    if f.seek(SeekFrom::Start(0)).is_err() {
        info.parse_note = Some("unreadable".into());
        return info;
    }
    let scan = if head.first() == Some(&0x78) && !pickle::looks_like_pickle(head) {
        let mut src = pickle::StreamSource(BufReader::new(flate2::read::ZlibDecoder::new(
            BufReader::new(f),
        )));
        pickle::walk(&mut src)
    } else if head.starts_with(&[0x1f, 0x8b]) {
        let mut src = pickle::StreamSource(BufReader::new(flate2::read::GzDecoder::new(
            BufReader::new(f),
        )));
        pickle::walk(&mut src)
    } else {
        match pickle::FileSource::new(f, 0, len) {
            Some(mut src) => pickle::walk(&mut src),
            None => pickle::PickleScan {
                error: Some("unreadable".into()),
                ..Default::default()
            },
        }
    };
    if let Some(p) = scan.protocol {
        info.producer = Some(format!("pickle protocol {p}"));
    }
    info.pickle = Some(scan);
    info
}

/// A ZIP: a PyTorch checkpoint (`*/data.pkl`) or a Keras v3 archive.
fn inspect_zip(f: &mut File, len: u64, ext: &str) -> Option<ModelInfo> {
    let entries = zip::list(f, len)?;
    let is_data_pkl = |n: &str| n == "data.pkl" || n.ends_with("/data.pkl");
    let data: Vec<&zip::Entry> = entries
        .iter()
        .filter(|e| is_data_pkl(&e.name))
        .take(MAX_DATA_PKL)
        .collect();
    let config = entries.iter().find(|e| e.name == "config.json");
    let keras_like = config.is_some()
        && entries
            .iter()
            .any(|e| e.name == "metadata.json" || e.name.ends_with(".weights.h5"));
    if ext == "keras" || (data.is_empty() && keras_like) {
        let mut info = ModelInfo::new("keras", Some(false));
        let cfg = config
            .and_then(|e| zip::read_entry(f, len, e, MAX_KERAS_JSON))
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok());
        match cfg {
            Some(v) => {
                let kc = hf::keras_config(&v);
                info.architecture = kc.class_name;
                info.name = kc.name;
                info.keras_lambda = kc.lambda_layers;
                if kc.lambda_layers > 0 {
                    info.executes_code = Some(true);
                }
            }
            None => info.parse_note = Some("config.json missing or unreadable".into()),
        }
        let version = entries
            .iter()
            .find(|e| e.name == "metadata.json")
            .and_then(|e| zip::read_entry(f, len, e, 1024 * 1024))
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| {
                v.get("keras_version")
                    .and_then(|k| k.as_str())
                    .map(str::to_string)
            });
        info.producer = version.map(|v| format!("Keras {v}"));
        return Some(info);
    }
    if data.is_empty() {
        return None;
    }
    let mut info = ModelInfo::new("pytorch-zip", Some(true));
    let mut scan = pickle::PickleScan::default();
    let extras: Vec<&zip::Entry> = entries
        .iter()
        .filter(|e| {
            e.name.ends_with(".pkl") && !is_data_pkl(&e.name) && e.size <= MAX_EXTRA_PKL_BYTES
        })
        .take(MAX_EXTRA_PKL)
        .collect();
    for e in data.iter().chain(extras.iter()) {
        match zip::open_entry(f, len, e) {
            Some(r) => {
                let mut src = pickle::StreamSource(r);
                scan.merge(pickle::walk(&mut src));
            }
            None => {
                scan.error
                    .get_or_insert_with(|| format!("could not read {}", e.name));
            }
        }
    }
    if let Some(p) = scan.protocol {
        info.producer = Some(format!("PyTorch (pickle protocol {p})"));
    }
    info.pickle = Some(scan);
    Some(info)
}

/// Legacy HDF5 Keras model: inventory, plus a sniff for Lambda layers in the
/// embedded `model_config`. Plain HDF5 data files are ignored.
fn inspect_h5(f: &mut File) -> Option<ModelInfo> {
    let needles: [&[u8]; 4] = [
        b"keras_version",
        b"model_config",
        b"\"class_name\": \"Lambda\"",
        b"\"class_name\":\"Lambda\"",
    ];
    let hits = sniff(f, H5_SNIFF_BYTES, &needles);
    if !hits[0] && !hits[1] {
        return None;
    }
    let lambda = hits[2] || hits[3];
    let mut info = ModelInfo::new("keras-h5", lambda.then_some(true));
    info.keras_lambda = usize::from(lambda);
    Some(info)
}

/// Which of `needles` occur in the first `max` bytes (read in chunks).
fn sniff(f: &mut File, max: u64, needles: &[&[u8]]) -> Vec<bool> {
    use std::io::{Seek, SeekFrom};
    let mut hits = vec![false; needles.len()];
    if f.seek(SeekFrom::Start(0)).is_err() {
        return hits;
    }
    let overlap = needles.iter().map(|n| n.len()).max().unwrap_or(1) - 1;
    let mut buf = vec![0u8; (1 << 20) + overlap];
    let mut carry = 0usize;
    let mut read_total = 0u64;
    let mut r = f.take(max);
    loop {
        let n = match r.read(&mut buf[carry..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        read_total += n as u64;
        let window = &buf[..carry + n];
        for (i, nd) in needles.iter().enumerate() {
            if !hits[i] && memchr::memmem::find(window, nd).is_some() {
                hits[i] = true;
            }
        }
        if hits.iter().all(|h| *h) || read_total >= max {
            break;
        }
        let keep = overlap.min(window.len());
        let start = window.len() - keep;
        buf.copy_within(start..carry + n, 0);
        carry = keep;
    }
    hits
}

fn d_dir(p: &Path) -> PathBuf {
    p.parent().map(Path::to_path_buf).unwrap_or_default()
}

// --- Scan context -------------------------------------------------------------

enum Sig {
    None,
    /// A signature-named file that is not a Sigstore bundle.
    Unknown(PathBuf),
    Sigstore {
        bundle: sigstore::Bundle,
        /// The SHA-256 the bundle lists for this file, if any.
        listed: Option<String>,
        /// Cryptographic verification of the bundle (None when disabled).
        verified: Option<Rc<verify::Verification>>,
    },
}

struct Ctx {
    hash_max: u64,
    findings: Vec<Finding>,
    hf: HashMap<PathBuf, Option<hf::HfContext>>,
    sigs: HashMap<PathBuf, Rc<sigstore::DirSigs>>,
    policy: Option<verify::Policy>,
    verified: HashMap<(PathBuf, PathBuf), Rc<verify::Verification>>,
}

/// `name:start:end` (OpenSSF model-signing shard serialization) -> `name`.
fn shard_base(n: &str) -> (&str, bool) {
    let mut parts = n.rsplitn(3, ':');
    let end = parts.next();
    let start = parts.next();
    let base = parts.next();
    match (base, start, end) {
        (Some(b), Some(s), Some(e))
            if !s.is_empty()
                && !e.is_empty()
                && s.bytes().all(|c| c.is_ascii_digit())
                && e.bytes().all(|c| c.is_ascii_digit()) =>
        {
            (b, true)
        }
        _ => (n, false),
    }
}

impl Ctx {
    fn new(hash_max: u64) -> Self {
        Self {
            hash_max,
            findings: Vec::new(),
            hf: HashMap::new(),
            sigs: HashMap::new(),
            policy: None,
            verified: HashMap::new(),
        }
    }

    fn full(&self) -> bool {
        self.findings.len() >= MAX_FINDINGS
    }

    fn walk(&mut self, dir: &Path, depth: usize, visited: &mut usize) {
        if depth > MAX_DEPTH || self.full() {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        // Sorted for deterministic output across filesystems.
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if *visited >= MAX_FILES_VISITED || self.full() {
                return;
            }
            let Ok(ft) = e.file_type() else { continue };
            let path = e.path();
            if ft.is_dir() {
                let name = e.file_name().to_string_lossy().to_string();
                if !SKIP_DIRS.contains(&name.as_str()) {
                    self.walk(&path, depth + 1, visited);
                }
            } else if ft.is_file()
                // Hugging Face cache snapshots are symlinks to blobs; follow
                // file links (never directory links, which could loop).
                || (ft.is_symlink() && std::fs::metadata(&path).is_ok_and(|m| m.is_file()))
            {
                *visited += 1;
                self.scan_file(&path, false);
            }
        }
    }

    fn scan_file(&mut self, p: &Path, explicit: bool) {
        if self.full() {
            return;
        }
        let Some(found) = inspect(p, explicit) else {
            return;
        };
        if let Some(note) = &found.info.parse_note {
            tracing::debug!(path = %p.display(), note, "ai_model: header only partly parsed");
        }
        let size = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
        let sha = if self.hash_max > 0 && size <= self.hash_max {
            sha256_file(p)
        } else {
            None
        };
        let hf = self.hf_ctx(&dir_of(p));
        let sig = self.signature_for(p);
        self.emit(&found, size, sha.as_deref(), hf.as_ref(), &sig);
    }

    fn hf_ctx(&mut self, dir: &Path) -> Option<hf::HfContext> {
        self.hf
            .entry(dir.to_path_buf())
            .or_insert_with(|| hf::load(dir))
            .clone()
    }

    fn dir_sigs(&mut self, dir: &Path) -> Rc<sigstore::DirSigs> {
        self.sigs
            .entry(dir.to_path_buf())
            .or_insert_with(|| Rc::new(sigstore::load_dir(dir)))
            .clone()
    }

    /// Find the signature that covers `file`, looking in its directory and
    /// the parent (Hugging Face layout: `repo.sig` beside `repo/`).
    fn signature_for(&mut self, file: &Path) -> Sig {
        let base = file_name(file);
        let dir = dir_of(file);
        let dir_name = file_name(&dir);
        let mut dirs = vec![(dir.clone(), true)];
        if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
            dirs.push((parent.to_path_buf(), false));
        }
        // (strength, bundle, listed digest, model root the bundle covers)
        let mut best: Option<(u8, sigstore::Bundle, Option<String>, PathBuf)> = None;
        let mut unknown: Option<PathBuf> = None;
        for (d, same_dir) in dirs {
            let sigs = self.dir_sigs(&d);
            let rel = file
                .strip_prefix(&d)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| base.clone());
            let named_for = |sig_file: &Path| {
                let n = file_name(sig_file);
                let stem = sigstore::signed_stem(&n).to_string();
                stem == base
                    || (same_dir && stem.eq_ignore_ascii_case("model"))
                    || (!same_dir && !dir_name.is_empty() && stem == dir_name)
            };
            for b in &sigs.bundles {
                let bundle_stem = sigstore::signed_stem(&file_name(&b.file)).to_string();
                // Names relative to the model directory are accepted when the
                // bundle sits in it (`<dir>/<file>` prefixed or not), or sits in
                // the parent and is named after the model directory.
                let in_model_dir = |n: &str| {
                    if same_dir {
                        !dir_name.is_empty() && n == format!("{dir_name}/{base}")
                    } else {
                        bundle_stem == dir_name && n == base
                    }
                };
                // (strength, listed digest)
                let mut cand: Option<(u8, Option<String>)> = None;
                for (n, d) in &b.digests {
                    let (n, sharded) = shard_base(n);
                    let n = n.trim_start_matches("./");
                    let digest = (!sharded).then(|| d.clone());
                    let strength = if n == rel {
                        4
                    } else if in_model_dir(n) {
                        3
                    } else {
                        continue;
                    };
                    if cand.as_ref().is_none_or(|(s, _)| strength > *s) {
                        cand = Some((strength, digest));
                    }
                }
                if cand.is_none() && b.digests.is_empty() && named_for(&b.file) {
                    let exact = sigstore::signed_stem(&file_name(&b.file)) == base;
                    let digest = if exact {
                        b.message_digest.clone()
                    } else {
                        None
                    };
                    cand = Some((if exact { 3 } else { 1 }, digest));
                }
                if let Some((s, d)) = cand {
                    if best.as_ref().is_none_or(|(bs, _, _, _)| s > *bs) {
                        // A blob signature covers the one file; a statement
                        // covers the model directory (the bundle's own
                        // directory, or the one it is named after).
                        let root = if b.digests.is_empty() && b.message_digest.is_some() {
                            file.to_path_buf()
                        } else if same_dir {
                            d_dir(&b.file)
                        } else {
                            dir.clone()
                        };
                        best = Some((s, b.clone(), d, root));
                    }
                }
            }
            if unknown.is_none() {
                unknown = sigs.others.iter().find(|o| named_for(o)).cloned();
            }
        }
        match (best, unknown) {
            (Some((_, bundle, listed, root)), _) => {
                let verified = self.policy.as_ref().map(|policy| {
                    self.verified
                        .entry((bundle.file.clone(), root.clone()))
                        .or_insert_with(|| {
                            Rc::new(verify::verify_bundle(&bundle.file, &root, policy))
                        })
                        .clone()
                });
                Sig::Sigstore {
                    bundle,
                    listed,
                    verified,
                }
            }
            (None, Some(u)) => Sig::Unknown(u),
            (None, None) => Sig::None,
        }
    }

    // --- Finding construction -------------------------------------------------

    fn emit(
        &mut self,
        found: &Found,
        size: u64,
        sha: Option<&str>,
        hf: Option<&hf::HfContext>,
        sig: &Sig,
    ) {
        let info = &found.info;
        let path = path_str(&found.report);
        let stem = if info.format == "tf-savedmodel" {
            file_name(&found.report)
        } else {
            found
                .report
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default()
        };
        let name = hf
            .and_then(|h| h.name_or_path.clone())
            .or_else(|| info.name.clone())
            .filter(|n| !n.trim().is_empty())
            .unwrap_or(stem);
        let architecture = info
            .architecture
            .clone()
            .or_else(|| hf.and_then(|h| h.architecture.clone()))
            .or_else(|| hf.and_then(|h| h.model_type.clone()));
        let license = info
            .license
            .clone()
            .or_else(|| hf.and_then(|h| h.license.clone()));
        let base = info
            .base
            .clone()
            .or_else(|| hf.and_then(|h| h.base_model.clone()));

        let mut m: HashMap<String, String> = HashMap::new();
        let mut set = |k: &str, v: Option<String>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                m.insert(k.to_string(), v);
            }
        };
        set("model_format", Some(info.format.to_string()));
        set("model_name", Some(name.clone()));
        set("model_architecture", architecture);
        set("model_parameters", info.parameters.map(|p| p.to_string()));
        set("model_quantization", info.quantization.clone());
        set("model_dtypes", Some(info.dtypes.join(",")));
        set("model_producer", info.producer.clone());
        set("model_license", license);
        set("model_base", base);
        set("model_sha256", sha.map(str::to_string));
        set("size_bytes", Some(size.to_string()));
        set("model_tensors", info.tensors.map(|t| t.to_string()));
        set("model_framework", info.framework.clone());
        set("model_opset", info.opset.clone());
        set(
            "executes_code_on_load",
            info.executes_code.map(|b| b.to_string()),
        );

        let mut dangerous = Vec::new();
        let mut unknown = Vec::new();
        let mut all = Vec::new();
        if let Some(p) = &info.pickle {
            for (module, n) in &p.imports {
                let s = format!("{module}.{n}");
                match pickle::classify(module, n) {
                    pickle::ImportClass::Dangerous => dangerous.push(s.clone()),
                    pickle::ImportClass::Unknown => unknown.push(s.clone()),
                    pickle::ImportClass::Allowed => {}
                }
                all.push(s);
            }
        }
        let capped = |v: &[String]| {
            v.iter()
                .take(LIST_CAP)
                .cloned()
                .collect::<Vec<_>>()
                .join(",")
        };
        set("pickle_imports", Some(capped(&all)));
        set("pickle_dangerous", Some(capped(&dangerous)));
        set("pickle_unknown", Some(capped(&unknown)));

        // Signature identity.
        let (sig_alg, sig_bits, digest_match) = match sig {
            Sig::None => {
                set("signature", Some("none".into()));
                (None, None, None)
            }
            Sig::Unknown(file) => {
                set("signature", Some("unknown".into()));
                set("signature_file", Some(path_str(file)));
                set("signature_digest_match", Some("unknown".into()));
                (None, None, None)
            }
            Sig::Sigstore {
                bundle,
                listed,
                verified,
            } => {
                set("signature", Some("sigstore".into()));
                set("signature_algorithm", bundle.algorithm.clone());
                set(
                    "signature_identity",
                    verified
                        .as_ref()
                        .and_then(|v| v.signer.clone())
                        .or_else(|| bundle.identity.clone())
                        .or_else(|| bundle.key_hint.as_ref().map(|h| format!("key hint {h}"))),
                );
                set("signature_file", Some(path_str(&bundle.file)));
                set(
                    "signature_verified",
                    Some(
                        verified
                            .as_ref()
                            .map_or("not_checked", |v| v.outcome.as_str())
                            .to_string(),
                    ),
                );
                if let Some(v) = verified {
                    set("signature_verification", Some(v.reason.clone()));
                    set("signature_method", v.method.map(str::to_string));
                    set("signature_issuer", v.issuer.clone());
                }
                // A file the verifier found modified counts as a mismatch even
                // when this scan did not hash it.
                let rel = verified.as_ref().map(|v| {
                    Path::new(&path)
                        .strip_prefix(&v.model_root)
                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_default()
                });
                let verifier_says = verified.as_ref().zip(rel.as_ref()).and_then(|(v, r)| {
                    if v.mismatched.iter().any(|m| m == r) {
                        Some(false)
                    } else if v.files_checked > 0 && v.digests.contains_key(r) {
                        Some(true)
                    } else {
                        None
                    }
                });
                let dm = match (listed, sha) {
                    (Some(l), Some(s)) => Some(l.eq_ignore_ascii_case(s)),
                    _ => verifier_says,
                };
                set(
                    "signature_digest_match",
                    Some(dm.map_or_else(|| "unknown".to_string(), |b| b.to_string())),
                );
                (bundle.algorithm.clone(), bundle.key_bits, dm)
            }
        };

        let pqc = sig_alg.as_deref().is_some_and(sigstore::is_pqc);
        let classical_status = sig_alg.as_deref().map(|a| {
            let rsa_bits = a
                .to_ascii_lowercase()
                .starts_with("rsa")
                .then_some(sig_bits)
                .flatten();
            crate::certinfo::classify_signature(&a.to_ascii_lowercase(), rsa_bits)
        });
        let status = if pqc {
            PqcStatus::PqcReady
        } else {
            classical_status.unwrap_or(PqcStatus::Unknown)
        };
        let note = info
            .parse_note
            .as_ref()
            .map(|n| format!(" Header only partly parsed: {n}."))
            .unwrap_or_default();
        let label = format!("{name} ({path}, {})", info.format);
        let verification = match sig {
            Sig::Sigstore {
                verified: Some(v), ..
            } => Some(v.clone()),
            _ => None,
        };
        let not_verified = match verification.as_deref() {
            Some(v) => match v.outcome {
                verify::Outcome::Verified => format!("The signature was verified: {}.", v.reason),
                verify::Outcome::Failed => {
                    format!("Signature verification FAILED: {}.", v.reason)
                }
                verify::Outcome::Unverifiable => {
                    format!("The signature could not be verified: {}.", v.reason)
                }
            },
            None => "Signature verification is turned off (ai_model.verify.enabled).".to_string(),
        };

        // 1. Code on load.
        if info.executes_code == Some(true) {
            let is_pickle = info.pickle.is_some();
            let severity = if !dangerous.is_empty() {
                FindingSeverity::Critical
            } else if !unknown.is_empty() || info.keras_lambda > 0 {
                FindingSeverity::High
            } else {
                FindingSeverity::Medium
            };
            let (title, description, remediation) = if is_pickle {
                let title = match dangerous.first() {
                    Some(d) => format!("Model file runs code when loaded (pickle imports {d})"),
                    None => "Model file runs code when loaded (pickle)".to_string(),
                };
                let p = info.pickle.as_ref();
                let mut d = format!(
                    "{label} is pickle-based: loading it executes the pickle opcode stream, which \
                     can call any importable Python function (CWE-502)."
                );
                if !dangerous.is_empty() {
                    d.push_str(&format!(
                        " Dangerous imports: {}.",
                        dangerous
                            .iter()
                            .take(LIST_CAP)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                if !unknown.is_empty() {
                    d.push_str(&format!(
                        " Unrecognised imports: {}.",
                        unknown
                            .iter()
                            .take(LIST_CAP)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                if dangerous.is_empty() && unknown.is_empty() {
                    d.push_str(
                        " Only allowlisted framework globals are imported, but any pickle can \
                         still run code if tampered with.",
                    );
                }
                if let Some(e) = p.and_then(|p| p.error.as_ref()) {
                    d.push_str(&format!(
                        " The opcode walk stopped early ({e}); the import list may be incomplete."
                    ));
                }
                d.push_str(
                    " QuantaWatch read the opcodes statically; the file was not loaded or \
                     unpickled.",
                );
                (
                    title,
                    d,
                    "Convert the weights to safetensors (or GGUF / ONNX) and distribute those \
                     instead; if this file must be loaded, use torch.load(..., weights_only=True) \
                     or an allowlisting unpickler, and only load models from verified, signed \
                     sources."
                        .to_string(),
                )
            } else {
                (
                    "Model file runs code when loaded (Keras Lambda layer)".to_string(),
                    format!(
                        "{label} contains {} Keras Lambda layer(s); their serialized Python code \
                         runs when the model is deserialized with safe_mode disabled (CWE-502).",
                        info.keras_lambda.max(1)
                    ),
                    "Replace Lambda layers with registered custom layers, keep safe_mode=True \
                     when calling keras.saving.load_model, and only load models from verified, \
                     signed sources."
                        .to_string(),
                )
            };
            self.push(
                &path,
                FindingCategory::UnsafeDeserialization,
                severity,
                status,
                title,
                format!("{description}{note}"),
                Some(remediation),
                &name,
                sig_alg.clone(),
                sig_bits,
                m.clone(),
            );
        }

        // 2. Signature.
        let pq_plan = "Plan a quantum-resistant signature: CNSA 2.0 calls for LMS/XMSS or ML-DSA \
                       for software and firmware signing, used exclusively by 2030.";
        match sig {
            Sig::None => self.push(
                &path,
                FindingCategory::UnsignedArtifact,
                FindingSeverity::Low,
                PqcStatus::Unknown,
                "Unsigned model artifact".to_string(),
                format!(
                    "{label} has no Sigstore / OpenSSF model-signing bundle beside it, so its \
                     origin and integrity cannot be checked before it is loaded.{note}"
                ),
                Some(format!(
                    "Sign the model with OpenSSF model-signing (Sigstore-backed `model_signing \
                     sign`) and verify the signature before loading. {pq_plan}"
                )),
                &name,
                None,
                None,
                m.clone(),
            ),
            Sig::Unknown(file) => self.push(
                &path,
                FindingCategory::ClassicalCrypto,
                FindingSeverity::Low,
                PqcStatus::Unknown,
                "Model signature not recognised".to_string(),
                format!(
                    "{label} has a signature file ({}) that is not a Sigstore bundle; its \
                     algorithm could not be determined and it could not be verified.{note}",
                    path_str(file)
                ),
                Some(format!(
                    "Prefer OpenSSF model-signing (Sigstore bundle) so the signer and algorithm \
                     can be inventoried. {pq_plan}"
                )),
                &name,
                None,
                None,
                m.clone(),
            ),
            Sig::Sigstore { bundle, .. } => {
                let identity = bundle
                    .identity
                    .as_ref()
                    .map(|i| format!(" (identity {i})"))
                    .unwrap_or_default();
                let digest_text = match digest_match {
                    Some(true) => " The bundle lists this file with a matching SHA-256 digest.",
                    Some(false) => {
                        " The bundle lists this file with a DIFFERENT SHA-256 digest than the file \
                         on disk."
                    }
                    None => {
                        " Whether the bundle covers this exact file content could not be \
                             determined."
                    }
                };
                let bundle_path = path_str(&bundle.file);
                match &sig_alg {
                    Some(alg) if pqc => self.push(
                        &path,
                        FindingCategory::PqcReady,
                        FindingSeverity::Info,
                        PqcStatus::PqcReady,
                        format!("Model signed with a post-quantum algorithm ({alg})"),
                        format!(
                            "{label} is covered by Sigstore bundle {bundle_path}, signed with a \
                             {alg} key{identity}.{digest_text} {not_verified}{note}"
                        ),
                        None,
                        &name,
                        sig_alg.clone(),
                        sig_bits,
                        m.clone(),
                    ),
                    Some(alg) if classical_status.is_some_and(|s| s != PqcStatus::Unknown) => {
                        let weak = status == PqcStatus::ClassicalWeak;
                        self.push(
                            &path,
                            FindingCategory::ClassicalCrypto,
                            if weak {
                                FindingSeverity::High
                            } else {
                                FindingSeverity::Medium
                            },
                            status,
                            format!("Model signature is quantum-vulnerable ({alg})"),
                            format!(
                                "{label} is covered by Sigstore bundle {bundle_path}, signed with \
                                 a {alg} key{identity}.{digest_text} {alg} signatures can be \
                                 forged by a cryptographically relevant quantum computer, which \
                                 would let a tampered model pass as signed. {not_verified}{note}"
                            ),
                            Some(format!(
                                "Keep signing with OpenSSF model-signing, and plan to move the \
                                 signing key off {alg}. {pq_plan}"
                            )),
                            &name,
                            sig_alg.clone(),
                            sig_bits,
                            m.clone(),
                        );
                    }
                    _ => self.push(
                        &path,
                        FindingCategory::ClassicalCrypto,
                        FindingSeverity::Low,
                        PqcStatus::Unknown,
                        "Signed model: signing key algorithm not visible".to_string(),
                        format!(
                            "{label} is covered by Sigstore bundle {bundle_path}, but the bundle \
                             carries {} so the signing algorithm could not be \
                             determined.{digest_text} {not_verified}{note}",
                            match (&bundle.key_hint, &sig_alg) {
                                (_, Some(a)) => format!("an unrecognised key algorithm ({a})"),
                                (Some(h), None) => format!("only a public-key hint ({h})"),
                                (None, None) => "no parseable signing certificate".to_string(),
                            }
                        ),
                        Some(format!(
                            "Record the signing key's algorithm in your AI-BOM. {pq_plan}"
                        )),
                        &name,
                        sig_alg.clone(),
                        sig_bits,
                        m.clone(),
                    ),
                }
                let failed = verification
                    .as_deref()
                    .filter(|v| v.outcome == verify::Outcome::Failed);
                if let Some(v) = failed {
                    self.push(
                        &path,
                        FindingCategory::UnsignedArtifact,
                        FindingSeverity::High,
                        status,
                        "Model signature verification failed".to_string(),
                        format!(
                            "{label}: Sigstore bundle {bundle_path} does not verify: {}. Treat \
                             the model as untrusted until the cause is understood.{note}",
                            v.reason
                        ),
                        Some(
                            "Re-download the model from its verified source and run `qw \
                             verify-model` (or `model_signing verify`) before loading it; re-sign \
                             it if the change is intended."
                                .to_string(),
                        ),
                        &name,
                        sig_alg.clone(),
                        sig_bits,
                        m.clone(),
                    );
                } else if digest_match == Some(false) {
                    self.push(
                        &path,
                        FindingCategory::UnsignedArtifact,
                        FindingSeverity::High,
                        status,
                        "Model file does not match its signature manifest".to_string(),
                        format!(
                            "{label}: Sigstore bundle {bundle_path} lists a SHA-256 for this file \
                             that differs from the file on disk ({}). The model may have been \
                             modified after it was signed.{note}",
                            sha.unwrap_or("?")
                        ),
                        Some(
                            "Re-download the model from its verified source and verify it with \
                             `model_signing verify` before use; re-sign it if the change is \
                             intended."
                                .to_string(),
                        ),
                        &name,
                        sig_alg.clone(),
                        sig_bits,
                        m.clone(),
                    );
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        path: &str,
        category: FindingCategory,
        severity: FindingSeverity,
        pqc_status: PqcStatus,
        title: String,
        description: String,
        remediation: Option<String>,
        name: &str,
        algorithm: Option<String>,
        key_length: Option<u32>,
        metadata: HashMap<String, String>,
    ) {
        if self.full() {
            return;
        }
        self.findings.push(Finding {
            id: uuid::Uuid::new_v4().to_string(),
            category,
            severity,
            title,
            description,
            asset: CryptoAsset {
                id: uuid::Uuid::new_v4().to_string(),
                asset_type: CryptoAssetType::MlModel,
                name: name.to_string(),
                algorithm,
                key_length,
                protocol_version: None,
                location: AssetLocation {
                    source_type: "model_file".to_string(),
                    path: path.to_string(),
                    line: None,
                },
                discovered_by: "ai_model".to_string(),
                discovered_at: Utc::now(),
            },
            remediation,
            pqc_status,
            metadata,
        });
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod verify_tests;
