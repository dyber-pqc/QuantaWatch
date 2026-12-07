//! AI model scanner tests. Every fixture is built at test time; signing
//! certificates are generated with rcgen and never written to disk with
//! their keys.

use super::*;
use base64::Engine;
use serde_json::json;
use std::io::Write;
use tempfile::TempDir;

// --- Fixture builders ----------------------------------------------------------

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let p = dir.join(name);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, bytes).unwrap();
    p
}

fn scan(p: &Path) -> Vec<Finding> {
    scan_root(p, u64::MAX, None)
}

fn for_file<'a>(findings: &'a [Finding], file: &str) -> Vec<&'a Finding> {
    findings
        .iter()
        .filter(|f| {
            Path::new(&f.asset.location.path)
                .file_name()
                .and_then(|n| n.to_str())
                == Some(file)
        })
        .collect()
}

fn meta<'a>(f: &'a Finding, k: &str) -> Option<&'a str> {
    f.metadata.get(k).map(String::as_str)
}

fn has(findings: &[&Finding], cat: &str) -> bool {
    findings.iter().any(|f| f.category.to_string() == cat)
}

fn get<'a>(findings: &[&'a Finding], cat: &str) -> &'a Finding {
    findings
        .iter()
        .find(|f| f.category.to_string() == cat)
        .unwrap_or_else(|| panic!("no {cat} finding"))
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn sha_hex(b: &[u8]) -> String {
    hex(&Sha256::digest(b))
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// A ZIP archive: `(name, data, deflate?)`.
fn build_zip(entries: &[(&str, &[u8], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut cd = Vec::new();
    for (name, data, deflate) in entries {
        let (method, body) = if *deflate {
            let mut e =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(data).unwrap();
            (8u16, e.finish().unwrap())
        } else {
            (0u16, data.to_vec())
        };
        let crc = crc32(data);
        let off = out.len() as u32;
        let n = name.as_bytes();
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // time + date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(n.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(n);
        out.extend_from_slice(&body);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
        cd.extend_from_slice(&(n.len() as u16).to_le_bytes());
        cd.extend_from_slice(&[0u8; 12]); // extra, comment, disk, int attr, ext attr
        cd.extend_from_slice(&off.to_le_bytes());
        cd.extend_from_slice(n);
    }
    let cd_off = out.len() as u32;
    out.extend_from_slice(&cd);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
    out.extend_from_slice(&cd_off.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn safetensors_bytes() -> Vec<u8> {
    let hdr = br#"{"__metadata__":{"format":"pt"},"w":{"dtype":"F32","shape":[2,3],"data_offsets":[0,24]},"b":{"dtype":"F16","shape":[3],"data_offsets":[24,30]}}"#;
    let mut v = (hdr.len() as u64).to_le_bytes().to_vec();
    v.extend_from_slice(hdr);
    v.extend_from_slice(&[0u8; 30]);
    v
}

fn gstr(v: &mut Vec<u8>, s: &str) {
    v.extend_from_slice(&(s.len() as u64).to_le_bytes());
    v.extend_from_slice(s.as_bytes());
}

fn gguf_bytes() -> Vec<u8> {
    let mut v = b"GGUF".to_vec();
    v.extend_from_slice(&3u32.to_le_bytes());
    v.extend_from_slice(&2u64.to_le_bytes()); // tensors
    v.extend_from_slice(&6u64.to_le_bytes()); // kvs
    gstr(&mut v, "general.architecture");
    v.extend_from_slice(&8u32.to_le_bytes());
    gstr(&mut v, "llama");
    gstr(&mut v, "general.name");
    v.extend_from_slice(&8u32.to_le_bytes());
    gstr(&mut v, "tiny-llama");
    gstr(&mut v, "tokenizer.ggml.tokens");
    v.extend_from_slice(&9u32.to_le_bytes());
    v.extend_from_slice(&8u32.to_le_bytes());
    v.extend_from_slice(&3u64.to_le_bytes());
    for t in ["a", "bb", "ccc"] {
        gstr(&mut v, t);
    }
    gstr(&mut v, "llama.rope.dimension_sections");
    v.extend_from_slice(&9u32.to_le_bytes());
    v.extend_from_slice(&4u32.to_le_bytes());
    v.extend_from_slice(&4u64.to_le_bytes());
    for x in [1u32, 2, 3, 4] {
        v.extend_from_slice(&x.to_le_bytes());
    }
    gstr(&mut v, "general.file_type");
    v.extend_from_slice(&4u32.to_le_bytes());
    v.extend_from_slice(&15u32.to_le_bytes());
    gstr(&mut v, "general.license");
    v.extend_from_slice(&8u32.to_le_bytes());
    gstr(&mut v, "mit");
    // Tensor infos.
    gstr(&mut v, "token_embd.weight");
    v.extend_from_slice(&2u32.to_le_bytes());
    v.extend_from_slice(&4u64.to_le_bytes());
    v.extend_from_slice(&8u64.to_le_bytes());
    v.extend_from_slice(&12u32.to_le_bytes()); // Q4_K
    v.extend_from_slice(&0u64.to_le_bytes());
    gstr(&mut v, "output_norm.weight");
    v.extend_from_slice(&1u32.to_le_bytes());
    v.extend_from_slice(&8u64.to_le_bytes());
    v.extend_from_slice(&0u32.to_le_bytes()); // F32
    v.extend_from_slice(&64u64.to_le_bytes());
    v.extend_from_slice(&[0u8; 64]);
    v
}

fn varint(v: &mut Vec<u8>, mut x: u64) {
    loop {
        let b = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            v.push(b);
            return;
        }
        v.push(b | 0x80);
    }
}

fn pb_bytes(v: &mut Vec<u8>, field: u64, data: &[u8]) {
    varint(v, (field << 3) | 2);
    varint(v, data.len() as u64);
    v.extend_from_slice(data);
}

fn onnx_bytes() -> Vec<u8> {
    let mut v = Vec::new();
    varint(&mut v, 1 << 3);
    varint(&mut v, 8); // ir_version
    pb_bytes(&mut v, 2, b"pytorch");
    pb_bytes(&mut v, 3, b"2.1.0");
    // A graph that must be skipped, not parsed.
    pb_bytes(&mut v, 7, &[0xFFu8; 300]);
    let mut opset = Vec::new();
    pb_bytes(&mut opset, 1, b"");
    varint(&mut opset, 2 << 3);
    varint(&mut opset, 17);
    pb_bytes(&mut v, 8, &opset);
    let mut prop = Vec::new();
    pb_bytes(&mut prop, 1, b"license");
    pb_bytes(&mut prop, 2, b"apache-2.0");
    pb_bytes(&mut v, 14, &prop);
    v
}

/// Protocol 2: `GLOBAL os system` + REDUCE.
fn pickle_global_os_system() -> Vec<u8> {
    b"\x80\x02cos\nsystem\nq\x00X\x02\x00\x00\x00idq\x01\x85q\x02Rq\x03.".to_vec()
}

/// Protocol 4: module / name memoized, fetched back with BINGET, then
/// STACK_GLOBAL.
fn pickle_stack_global_posix_system() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(b"\x8c\x05posix\x94"); // memo 0
    body.extend_from_slice(b"0");
    body.extend_from_slice(b"\x8c\x06system\x94"); // memo 1
    body.extend_from_slice(b"0");
    body.extend_from_slice(b"h\x00h\x01\x93\x94"); // STACK_GLOBAL, memo 2
    body.extend_from_slice(b"\x8c\x02id\x94\x85R.");
    let mut p = b"\x80\x04\x95".to_vec();
    p.extend_from_slice(&(body.len() as u64).to_le_bytes());
    p.extend_from_slice(&body);
    p
}

/// A benign PyTorch-style `data.pkl`.
fn torch_data_pkl() -> Vec<u8> {
    let mut p = b"\x80\x02ccollections\nOrderedDict\nq\x00)Rq\x01".to_vec();
    p.extend_from_slice(b"X\x06\x00\x00\x00weightq\x02");
    p.extend_from_slice(b"ctorch._utils\n_rebuild_tensor_v2\nq\x03");
    p.extend_from_slice(b"(X\x01\x00\x00\x000K\x00tRs.");
    p
}

fn ec_cert_der() -> Vec<u8> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = vec![rcgen::SanType::Rfc822Name(
        "signer@example.com".try_into().unwrap(),
    )];
    params.self_signed(&key).unwrap().der().to_vec()
}

fn dsse_bundle(cert_field: serde_json::Value, resources: &[(&str, &str)]) -> Vec<u8> {
    let stmt = json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "tiny-model", "digest": {"sha256": "00".repeat(32)}}],
        "predicateType": "https://model_signing/signature/v1.0",
        "predicate": {
            "resources": resources
                .iter()
                .map(|(n, d)| json!({"name": n, "algorithm": "sha256", "digest": d}))
                .collect::<Vec<_>>()
        }
    });
    json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": cert_field,
        "dsseEnvelope": {
            "payload": b64(stmt.to_string().as_bytes()),
            "payloadType": "application/vnd.in-toto+json",
            "signatures": [{"sig": "AA=="}]
        }
    })
    .to_string()
    .into_bytes()
}

// --- Format tests ------------------------------------------------------------------

#[test]
fn ai_model_safetensors_header_is_inventoried() {
    let d = TempDir::new().unwrap();
    write(d.path(), "model.safetensors", &safetensors_bytes());
    let f = scan(d.path());
    let fs = for_file(&f, "model.safetensors");
    assert_eq!(fs.len(), 1, "{fs:#?}");
    let x = fs[0];
    assert!(matches!(x.asset.asset_type, CryptoAssetType::MlModel));
    assert_eq!(x.asset.discovered_by, "ai_model");
    assert_eq!(x.asset.location.source_type, "model_file");
    assert_eq!(x.asset.name, "model");
    assert_eq!(meta(x, "model_format"), Some("safetensors"));
    assert_eq!(meta(x, "model_parameters"), Some("9"));
    assert_eq!(meta(x, "model_tensors"), Some("2"));
    assert_eq!(meta(x, "model_dtypes"), Some("F16,F32"));
    assert_eq!(meta(x, "model_framework"), Some("pt"));
    assert_eq!(meta(x, "executes_code_on_load"), Some("false"));
    assert_eq!(
        meta(x, "model_sha256").map(str::to_string),
        Some(sha_hex(&safetensors_bytes()))
    );
    assert_eq!(
        meta(x, "size_bytes").map(str::to_string),
        Some(safetensors_bytes().len().to_string())
    );
    // Unsigned.
    assert_eq!(x.category.to_string(), "unsigned_artifact");
    assert!(matches!(x.severity, FindingSeverity::Low));
    assert!(matches!(x.pqc_status, PqcStatus::Unknown));
    assert_eq!(meta(x, "signature"), Some("none"));
    assert!(x.asset.algorithm.is_none());
    assert!(x.remediation.as_deref().unwrap().contains("CNSA 2.0"));
}

#[test]
fn ai_model_gguf_metadata_and_arrays() {
    let d = TempDir::new().unwrap();
    write(d.path(), "tiny.Q4_K_M.gguf", &gguf_bytes());
    let f = scan(d.path());
    let x = for_file(&f, "tiny.Q4_K_M.gguf")[0];
    assert_eq!(meta(x, "model_format"), Some("gguf"));
    assert_eq!(x.asset.name, "tiny-llama");
    assert_eq!(meta(x, "model_name"), Some("tiny-llama"));
    assert_eq!(meta(x, "model_architecture"), Some("llama"));
    assert_eq!(meta(x, "model_license"), Some("mit"));
    assert_eq!(meta(x, "model_quantization"), Some("Q4_K_M"));
    assert_eq!(meta(x, "model_parameters"), Some("40"));
    assert_eq!(meta(x, "model_dtypes"), Some("F32,Q4_K"));
    assert_eq!(meta(x, "model_producer"), Some("GGUF v3"));
}

#[test]
fn ai_model_onnx_top_level_fields() {
    let d = TempDir::new().unwrap();
    write(d.path(), "resnet.onnx", &onnx_bytes());
    let f = scan(d.path());
    let x = for_file(&f, "resnet.onnx")[0];
    assert_eq!(meta(x, "model_format"), Some("onnx"));
    assert_eq!(meta(x, "model_producer"), Some("pytorch 2.1.0"));
    assert_eq!(meta(x, "model_opset"), Some("ai.onnx:17"));
    assert_eq!(meta(x, "model_license"), Some("apache-2.0"));
    assert_eq!(meta(x, "executes_code_on_load"), Some("false"));
}

#[test]
fn ai_model_raw_pickle_global_is_critical() {
    let d = TempDir::new().unwrap();
    write(d.path(), "evil.pkl", &pickle_global_os_system());
    let f = scan(d.path());
    let fs = for_file(&f, "evil.pkl");
    let u = get(&fs, "unsafe_deserialization");
    assert!(matches!(u.severity, FindingSeverity::Critical));
    assert!(u.title.contains("os.system"));
    assert!(u.description.contains("not loaded or unpickled"));
    assert!(u
        .remediation
        .as_deref()
        .unwrap()
        .contains("weights_only=True"));
    assert_eq!(meta(u, "model_format"), Some("pickle"));
    assert_eq!(meta(u, "executes_code_on_load"), Some("true"));
    assert_eq!(meta(u, "pickle_dangerous"), Some("os.system"));
    assert_eq!(meta(u, "pickle_imports"), Some("os.system"));
    // Every finding for one model carries the same identity metadata.
    let s = get(&fs, "unsigned_artifact");
    assert_eq!(s.metadata, u.metadata);
    assert_eq!(s.asset.name, u.asset.name);
}

#[test]
fn ai_model_stack_global_with_memoize_is_resolved() {
    let d = TempDir::new().unwrap();
    // A raw pickle with a `.bin` extension (legacy pytorch_model.bin style).
    write(
        d.path(),
        "pytorch_model.bin",
        &pickle_stack_global_posix_system(),
    );
    let f = scan(d.path());
    let fs = for_file(&f, "pytorch_model.bin");
    let u = get(&fs, "unsafe_deserialization");
    assert!(matches!(u.severity, FindingSeverity::Critical));
    assert_eq!(meta(u, "pickle_dangerous"), Some("posix.system"));
    assert_eq!(meta(u, "model_producer"), Some("pickle protocol 4"));
}

#[test]
fn ai_model_pickle_walker_covers_opcodes() {
    let mut p = b"\x80\x05".to_vec();
    p.push(0x8e); // BINBYTES8
    p.extend_from_slice(&3u64.to_le_bytes());
    p.extend_from_slice(b"abc");
    p.push(0x96); // BYTEARRAY8
    p.extend_from_slice(&2u64.to_le_bytes());
    p.extend_from_slice(b"xy");
    p.push(0x8d); // BINUNICODE8
    p.extend_from_slice(&2u64.to_le_bytes());
    p.extend_from_slice(b"hi");
    p.extend_from_slice(b"\x8a\x01\x05"); // LONG1
    p.push(b'G');
    p.extend_from_slice(&1.5f64.to_be_bytes());
    p.push(0x88); // NEWTRUE
    p.push(0x87); // TUPLE3
    p.extend_from_slice(b"0000"); // POP x4
                                  // Text-protocol PUT / GET feeding STACK_GLOBAL.
    p.extend_from_slice(b"S'subprocess'\np5\n0S'Popen'\np6\n0g5\ng6\n\x93");
    // LONG_BINPUT / LONG_BINGET.
    p.extend_from_slice(b"\x8c\x02ntr\x07\x00\x00\x000\x8c\x06systemr\x08\x00\x00\x000");
    p.extend_from_slice(b"j\x07\x00\x00\x00j\x08\x00\x00\x00\x93");
    // INST, protocol-0 ints / text, EXT1, sets, frozenset.
    p.extend_from_slice(b"(I42\nL7L\nF1.0\nV txt\nibuiltins\nset\n");
    p.extend_from_slice(b"\x82\x09\x8f(K\x01M\x02\x00J\x03\x00\x00\x00\x90(N\x89\x91");
    p.extend_from_slice(b"ccollections\nOrderedDict\n)R}(K\x01K\x02ubC\x02zz\x97\x98.");
    let mut src = pickle::StreamSource(&p[..]);
    let s = pickle::walk(&mut src);
    assert!(s.error.is_none(), "{:?}", s.error);
    assert_eq!(s.pickles, 1);
    assert_eq!(s.protocol, Some(5));
    let names: Vec<String> = s.imports.iter().map(|(m, n)| format!("{m}.{n}")).collect();
    assert_eq!(
        names,
        vec![
            "subprocess.Popen",
            "nt.system",
            "builtins.set",
            "copyreg.extension_9",
            "collections.OrderedDict"
        ]
    );
    assert_eq!(
        pickle::classify("subprocess", "Popen"),
        pickle::ImportClass::Dangerous
    );
    assert_eq!(
        pickle::classify("builtins", "set"),
        pickle::ImportClass::Allowed
    );
    assert_eq!(
        pickle::classify("builtins", "eval"),
        pickle::ImportClass::Dangerous
    );
    assert_eq!(
        pickle::classify("urllib.request", "urlopen"),
        pickle::ImportClass::Dangerous
    );
    assert_eq!(
        pickle::classify("operator", "attrgetter"),
        pickle::ImportClass::Dangerous
    );
    assert_eq!(
        pickle::classify("torch", "FloatStorage"),
        pickle::ImportClass::Allowed
    );
    assert_eq!(
        pickle::classify("torch.nn.modules.linear", "Linear"),
        pickle::ImportClass::Allowed
    );
    assert_eq!(
        pickle::classify("sklearn.tree._classes", "DecisionTreeClassifier"),
        pickle::ImportClass::Allowed
    );
    assert_eq!(
        pickle::classify("mypkg.models", "Net"),
        pickle::ImportClass::Unknown
    );
}

#[test]
fn ai_model_legacy_torch_concatenated_pickles() {
    let d = TempDir::new().unwrap();
    let mut b = b"\x80\x02\x8a\x0a\x6c\xfc\x9c\x46\xf9\x20\x6a\xa8\x50\x19.".to_vec();
    b.extend_from_slice(b"\x80\x02ctorch._utils\n_rebuild_tensor_v2\nq\x00.");
    b.extend_from_slice(b"\x00\x01\x02raw storage bytes follow");
    write(d.path(), "legacy.pt", &b);
    let f = scan(d.path());
    let u = get(&for_file(&f, "legacy.pt"), "unsafe_deserialization");
    assert!(matches!(u.severity, FindingSeverity::Medium));
    assert_eq!(
        meta(u, "pickle_imports"),
        Some("torch._utils._rebuild_tensor_v2")
    );
    assert!(meta(u, "pickle_dangerous").is_none());
}

#[test]
fn ai_model_benign_pytorch_zip_is_medium() {
    let d = TempDir::new().unwrap();
    let z = build_zip(&[
        ("archive/data.pkl", &torch_data_pkl(), false),
        ("archive/byteorder", b"little", false),
        ("archive/data/0", &[0u8; 64], false),
        ("archive/version", b"3\n", false),
    ]);
    write(d.path(), "checkpoint.pt", &z);
    let f = scan(d.path());
    let fs = for_file(&f, "checkpoint.pt");
    let u = get(&fs, "unsafe_deserialization");
    assert!(matches!(u.severity, FindingSeverity::Medium), "{u:#?}");
    assert_eq!(meta(u, "model_format"), Some("pytorch-zip"));
    assert_eq!(
        meta(u, "pickle_imports"),
        Some("collections.OrderedDict,torch._utils._rebuild_tensor_v2")
    );
    assert!(meta(u, "pickle_dangerous").is_none());
    assert!(meta(u, "pickle_unknown").is_none());
}

#[test]
fn ai_model_pytorch_zip_scans_other_pkl_entries() {
    let d = TempDir::new().unwrap();
    let extra = b"\x80\x02c__builtin__\neval\nq\x00X\x01\x00\x00\x001\x85R.";
    let z = build_zip(&[
        ("model/data.pkl", &torch_data_pkl(), false),
        ("model/extra.pkl", extra, true),
    ]);
    write(d.path(), "model.pth", &z);
    let f = scan(d.path());
    let u = get(&for_file(&f, "model.pth"), "unsafe_deserialization");
    assert!(matches!(u.severity, FindingSeverity::Critical));
    assert_eq!(meta(u, "pickle_dangerous"), Some("__builtin__.eval"));
}

#[test]
fn ai_model_keras_lambda_is_high() {
    let d = TempDir::new().unwrap();
    let config = json!({
        "class_name": "Sequential",
        "config": {"name": "seq", "layers": [
            {"class_name": "InputLayer", "config": {"name": "in"}},
            {"class_name": "Lambda", "config": {"name": "l", "function": {"class_name": "__lambda__"}}}
        ]}
    })
    .to_string();
    let z = build_zip(&[
        ("config.json", config.as_bytes(), true),
        ("metadata.json", br#"{"keras_version": "3.3.3"}"#, false),
        ("model.weights.h5", b"\x89HDF\r\n\x1a\n", false),
    ]);
    write(d.path(), "net.keras", &z);
    let f = scan(d.path());
    let fs = for_file(&f, "net.keras");
    let u = get(&fs, "unsafe_deserialization");
    assert!(matches!(u.severity, FindingSeverity::High));
    assert!(u.title.contains("Lambda"));
    assert_eq!(meta(u, "model_format"), Some("keras"));
    assert_eq!(meta(u, "model_architecture"), Some("Sequential"));
    assert_eq!(meta(u, "model_producer"), Some("Keras 3.3.3"));
    assert_eq!(meta(u, "executes_code_on_load"), Some("true"));
}

#[test]
fn ai_model_keras_h5_and_inventory_only_formats() {
    let d = TempDir::new().unwrap();
    let mut h5 = b"\x89HDF\r\n\x1a\n".to_vec();
    h5.extend_from_slice(b"....keras_version...model_config...{\"class_name\": \"Lambda\"}");
    write(d.path(), "old.h5", &h5);
    // A plain HDF5 data file is not a model.
    write(d.path(), "dataset.h5", b"\x89HDF\r\n\x1a\n just numbers");
    let mut tfl = vec![0u8; 4];
    tfl.extend_from_slice(b"TFL3");
    tfl.extend_from_slice(&[0u8; 32]);
    write(d.path(), "mobile.tflite", &tfl);
    write(d.path(), "sm/saved_model.pb", b"\x08\x01");
    write(d.path(), "sm/variables/variables.index", b"x");
    let f = scan(d.path());
    let h = get(&for_file(&f, "old.h5"), "unsafe_deserialization");
    assert_eq!(meta(h, "model_format"), Some("keras-h5"));
    assert!(matches!(h.severity, FindingSeverity::High));
    assert!(for_file(&f, "dataset.h5").is_empty());
    let t = for_file(&f, "mobile.tflite")[0];
    assert_eq!(meta(t, "model_format"), Some("tflite"));
    let sm = for_file(&f, "sm");
    assert_eq!(sm.len(), 1);
    assert_eq!(meta(sm[0], "model_format"), Some("tf-savedmodel"));
    assert_eq!(sm[0].asset.name, "sm");
}

#[test]
fn ai_model_joblib_zlib_is_decompressed() {
    let d = TempDir::new().unwrap();
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(&pickle_global_os_system()).unwrap();
    write(d.path(), "clf.joblib", &e.finish().unwrap());
    let f = scan(d.path());
    let u = get(&for_file(&f, "clf.joblib"), "unsafe_deserialization");
    assert_eq!(meta(u, "model_format"), Some("joblib"));
    assert_eq!(meta(u, "pickle_dangerous"), Some("os.system"));
}

#[test]
fn ai_model_hugging_face_context() {
    let d = TempDir::new().unwrap();
    let repo = d.path().join("llama");
    write(&repo, "model.safetensors", &safetensors_bytes());
    write(
        &repo,
        "config.json",
        br#"{"architectures":["LlamaForCausalLM"],"model_type":"llama","_name_or_path":"meta-llama/Llama-3.2-1B"}"#,
    );
    write(
        &repo,
        "README.md",
        b"---\nlicense: llama3.2\nbase_model:\n  - meta-llama/Llama-3.2-1B\ntags:\n- text\n---\n# Model card\nlicense: not-this\n",
    );
    let f = scan(d.path());
    let x = for_file(&f, "model.safetensors")[0];
    assert_eq!(x.asset.name, "meta-llama/Llama-3.2-1B");
    assert_eq!(meta(x, "model_name"), Some("meta-llama/Llama-3.2-1B"));
    assert_eq!(meta(x, "model_architecture"), Some("LlamaForCausalLM"));
    assert_eq!(meta(x, "model_license"), Some("llama3.2"));
    assert_eq!(meta(x, "model_base"), Some("meta-llama/Llama-3.2-1B"));
}

#[test]
fn ai_model_front_matter_parser() {
    let (l, b) =
        hf::front_matter("---\nlicense: \"apache-2.0\"\nbase_model: [org/a, org/b]\n---\n");
    assert_eq!(l.as_deref(), Some("apache-2.0"));
    assert_eq!(b.as_deref(), Some("org/a"));
    assert_eq!(
        hf::front_matter("# no front matter\nlicense: mit\n"),
        (None, None)
    );
}

// --- Signatures -------------------------------------------------------------------

#[test]
fn ai_model_sigstore_bundle_classical_signature_matches_digest() {
    let d = TempDir::new().unwrap();
    let model = safetensors_bytes();
    write(d.path(), "model.safetensors", &model);
    let cert = ec_cert_der();
    let bundle = dsse_bundle(
        json!({"certificate": {"rawBytes": b64(&cert)}, "tlogEntries": []}),
        &[("model.safetensors", &sha_hex(&model))],
    );
    write(d.path(), "model.sig", &bundle);
    let f = scan(d.path());
    let fs = for_file(&f, "model.safetensors");
    assert_eq!(fs.len(), 1, "{fs:#?}");
    let x = get(&fs, "classical_crypto");
    assert!(matches!(x.severity, FindingSeverity::Medium));
    assert!(matches!(x.pqc_status, PqcStatus::ClassicalSecure));
    assert_eq!(x.asset.algorithm.as_deref(), Some("ECDSA-P256"));
    assert_eq!(x.asset.key_length, Some(256));
    assert_eq!(meta(x, "signature"), Some("sigstore"));
    assert_eq!(meta(x, "signature_algorithm"), Some("ECDSA-P256"));
    assert_eq!(meta(x, "signature_identity"), Some("signer@example.com"));
    assert_eq!(meta(x, "signature_digest_match"), Some("true"));
    assert!(meta(x, "signature_file").unwrap().ends_with("model.sig"));
    assert!(x.description.contains("verification is turned off"));
    assert!(x.description.contains("quantum"));
    assert!(!has(&fs, "unsigned_artifact"));
}

#[test]
fn ai_model_sigstore_digest_mismatch_and_parent_bundle() {
    let d = TempDir::new().unwrap();
    let repo = d.path().join("tiny");
    write(&repo, "model.safetensors", &safetensors_bytes());
    let cert = ec_cert_der();
    // Bundle in the parent directory, listing a path relative to it.
    let bundle = dsse_bundle(
        json!({"x509CertificateChain": {"certificates": [{"rawBytes": b64(&cert)}]}}),
        &[("tiny/model.safetensors", &"ab".repeat(32))],
    );
    write(d.path(), "tiny.sigstore.json", &bundle);
    let f = scan(&repo);
    let fs = for_file(&f, "model.safetensors");
    assert_eq!(meta(fs[0], "signature_digest_match"), Some("false"));
    assert!(has(&fs, "classical_crypto"));
    let m = get(&fs, "unsigned_artifact");
    assert!(matches!(m.severity, FindingSeverity::High));
    assert!(m.title.contains("does not match"));
}

#[test]
fn ai_model_sigstore_hint_only_and_unknown_signature() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a.onnx", &onnx_bytes());
    let hint_bundle = json!({
        "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
        "verificationMaterial": {"publicKey": {"hint": "kms-key-1"}},
        "messageSignature": {
            "messageDigest": {"algorithm": "SHA2_256", "digest": b64(&Sha256::digest(onnx_bytes()))},
            "signature": "AA=="
        }
    });
    write(d.path(), "a.onnx.sig", hint_bundle.to_string().as_bytes());
    write(d.path(), "b.gguf", &gguf_bytes());
    write(
        d.path(),
        "b.gguf.sig",
        b"-----BEGIN PGP SIGNATURE-----\nnot a bundle\n",
    );
    let f = scan(d.path());
    let a = for_file(&f, "a.onnx");
    let x = get(&a, "classical_crypto");
    assert!(matches!(x.severity, FindingSeverity::Low));
    assert!(matches!(x.pqc_status, PqcStatus::Unknown));
    assert_eq!(meta(x, "signature"), Some("sigstore"));
    assert_eq!(meta(x, "signature_identity"), Some("key hint kms-key-1"));
    assert_eq!(meta(x, "signature_digest_match"), Some("true"));
    assert!(meta(x, "signature_algorithm").is_none());
    let b = for_file(&f, "b.gguf");
    assert_eq!(meta(b[0], "signature"), Some("unknown"));
    assert!(!has(&b, "unsigned_artifact"));
}

#[test]
fn ai_model_cert_algorithms() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["signer.example.com".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let (alg, bits, _) = sigstore::cert_info(cert.der()).unwrap();
    assert_eq!(alg, "Ed25519");
    assert_eq!(bits, Some(256));
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "release-bot");
    let cert = params.self_signed(&key).unwrap();
    let (alg, bits, id) = sigstore::cert_info(cert.der()).unwrap();
    assert_eq!(alg, "ECDSA-P384");
    assert_eq!(bits, Some(384));
    assert_eq!(id.as_deref(), Some("release-bot"));
    assert!(sigstore::is_pqc("ML-DSA-65"));
    assert!(sigstore::is_pqc("SLH-DSA-SHA2-128s"));
    assert!(!sigstore::is_pqc("ECDSA-P256"));
    assert!(sigstore::parse_bundle(br#"{"mediaType":"application/json"}"#).is_none());
}

// --- Robustness ---------------------------------------------------------------------

#[test]
fn ai_model_hostile_headers_do_not_panic_or_allocate() {
    let d = TempDir::new().unwrap();
    // Claims a 5 GB header in a tiny file.
    let mut huge = 5_000_000_000u64.to_le_bytes().to_vec();
    huge.extend_from_slice(b"{}");
    write(d.path(), "huge.safetensors", &huge);
    // Claims 50 MB, under the cap but beyond the file.
    let mut over = (50u64 << 20).to_le_bytes().to_vec();
    over.extend_from_slice(b"{\"a\":1}");
    write(d.path(), "over.safetensors", &over);
    write(d.path(), "short.safetensors", b"\x01\x02");
    // GGUF: truncated, absurd KV count, absurd array length.
    write(d.path(), "trunc.gguf", b"GGUF\x03\x00\x00\x00");
    let mut kv = b"GGUF\x03\x00\x00\x00".to_vec();
    kv.extend_from_slice(&0u64.to_le_bytes());
    kv.extend_from_slice(&(1u64 << 40).to_le_bytes());
    write(d.path(), "kv.gguf", &kv);
    let mut arr = b"GGUF\x03\x00\x00\x00".to_vec();
    arr.extend_from_slice(&0u64.to_le_bytes());
    arr.extend_from_slice(&1u64.to_le_bytes());
    gstr(&mut arr, "x");
    arr.extend_from_slice(&9u32.to_le_bytes());
    arr.extend_from_slice(&10u32.to_le_bytes());
    arr.extend_from_slice(&(1u64 << 50).to_le_bytes());
    write(d.path(), "arr.gguf", &arr);
    // Truncated ZIP / pickle / ONNX.
    write(d.path(), "broken.pt", b"PK\x03\x04garbage");
    write(d.path(), "trunc.pkl", b"\x80\x02cos\nsys");
    let mut big_str = b"\x80\x04\x8d".to_vec();
    big_str.extend_from_slice(&u64::MAX.to_le_bytes());
    write(d.path(), "bigstr.pkl", &big_str);
    write(
        d.path(),
        "junk.onnx",
        b"\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
    );

    let f = scan(d.path());
    for name in ["huge.safetensors", "over.safetensors", "short.safetensors"] {
        let x = for_file(&f, name);
        assert_eq!(x.len(), 1, "{name}");
        assert_eq!(meta(x[0], "model_format"), Some("safetensors"));
        assert!(x[0].description.contains("partly parsed"), "{name}");
    }
    for name in ["trunc.gguf", "kv.gguf", "arr.gguf"] {
        assert_eq!(
            meta(for_file(&f, name)[0], "model_format"),
            Some("gguf"),
            "{name}"
        );
    }
    assert!(for_file(&f, "broken.pt").is_empty());
    let t = get(&for_file(&f, "trunc.pkl"), "unsafe_deserialization");
    assert!(t.description.contains("stopped early"));
    assert!(!for_file(&f, "bigstr.pkl").is_empty());
    assert_eq!(
        meta(for_file(&f, "junk.onnx")[0], "model_format"),
        Some("onnx")
    );
}

#[test]
fn ai_model_walk_skips_and_hash_cap() {
    let d = TempDir::new().unwrap();
    write(d.path(), "a/model.safetensors", &safetensors_bytes());
    write(
        d.path(),
        "node_modules/evil.pkl",
        &pickle_global_os_system(),
    );
    write(d.path(), "notes.txt", b"hello");
    write(d.path(), "random.bin", b"\x00\x01\x02\x03 not a model");
    let f = scan_root(d.path(), 0, None);
    assert_eq!(f.len(), 1, "{f:#?}");
    assert!(meta(&f[0], "model_sha256").is_none());
    // Explicit file root: sniffed without relying on the extension.
    let p = write(d.path(), "weights.data", &safetensors_bytes());
    let f = scan_root(&p, 10, None);
    assert_eq!(meta(&f[0], "model_format"), Some("safetensors"));
    assert!(
        meta(&f[0], "model_sha256").is_none(),
        "file is above the hash cap"
    );
}

#[tokio::test]
async fn ai_model_scanner_trait() {
    let d = TempDir::new().unwrap();
    write(d.path(), "model.gguf", &gguf_bytes());
    let s = AiModelScanner::new(AiModelScannerConfig::default());
    assert_eq!(s.id(), "ai_model");
    assert!(s.supports(&TargetType::ModelPath));
    let r = s
        .scan(&ScanTarget::model_path(&d.path().to_string_lossy()))
        .await
        .unwrap();
    assert_eq!(r.scanner_id, "ai_model");
    assert_eq!(r.findings.len(), 1);
    assert!(s
        .scan(&ScanTarget::model_path(
            &d.path().join("missing").to_string_lossy()
        ))
        .await
        .is_err());
}
