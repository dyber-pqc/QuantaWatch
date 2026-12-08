use super::code_ast::{self, CryptoCall, Family};
use super::code_project::Project;
use crate::registry::{Scanner, ScannerError};
use crate::types::*;
use async_trait::async_trait;
use chrono::Utc;
use regex::Regex;
use std::collections::HashMap;
use std::path::Path;

const MAX_FILES: usize = 2000;
const MAX_FILE_SIZE: u64 = 1_048_576; // 1 MB
const MAX_FINDINGS: usize = 500;

const SOURCE_EXTENSIONS: &[&str] = &[
    "rs", "py", "js", "ts", "jsx", "tsx", "go", "java", "rb", "c", "cpp", "h", "cs", "mjs", "cjs",
    "mts", "cts", "cc", "cxx", "hpp", "hh", "hxx",
];

const DEFAULT_SKIP_DIRS: &[&str] = &["target", "node_modules", ".git", "dist", "build"];

pub struct CodeScanner {
    config: CodeScannerConfig,
}

/// A compiled pattern with its associated classification metadata.
struct CodePattern {
    re: Regex,
    category: FindingCategory,
    severity: FindingSeverity,
    pqc_status: PqcStatus,
    asset_type: CryptoAssetType,
    title: &'static str,
    redact: bool,
}

/// The recommended PQC library for a source file's language (by extension), so
/// the fix suggestion is actionable in the developer's own stack.
fn lang_pqc_lib(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "rs" => "the RustCrypto ml-dsa / ml-kem crates",
        "py" => "liboqs-python (oqs) or pqcrypto (ML-DSA / ML-KEM)",
        "go" => "Cloudflare CIRCL (circl/sign/mldsa, circl/kem/mlkem)",
        "java" => "BouncyCastle's PQC provider (ML-DSA / ML-KEM)",
        "cs" => "BouncyCastle.NET PQC (ML-DSA / ML-KEM)",
        "js" | "ts" | "jsx" | "tsx" | "mjs" | "cjs" | "mts" | "cts" => {
            "@noble/post-quantum (ml-dsa / ml-kem)"
        }
        "c" | "cpp" | "h" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => {
            "liboqs (OQS_SIG_ml_dsa_65, OQS_KEM_ml_kem_768)"
        }
        "rb" => "liboqs-backed bindings (ML-DSA / ML-KEM)",
        _ => return None,
    })
}

/// The PQC target for a quantum-vulnerable primitive.
fn pqc_target(algo: &str) -> &'static str {
    let a = algo.to_uppercase();
    if a.contains("RSA") {
        "ML-DSA-65 (FIPS 204) for signatures, or ML-KEM-768 (FIPS 203) for key encapsulation"
    } else if a.contains("ECDSA") || a.contains("ED25519") || a.contains("DSA") {
        "ML-DSA-65 (FIPS 204)"
    } else {
        // ECDH / X25519 / DH / secp / prime — key exchange.
        "ML-KEM-768 (FIPS 203), ideally as an X25519MLKEM768 hybrid"
    }
}

/// Build the remediation string for a code finding.
fn remediation_for(category: &FindingCategory, matched: &str, ext: &str) -> Option<String> {
    match category {
        FindingCategory::HardcodedKey => Some(
            "Remove the hardcoded secret; load it from a secret manager or environment variable, and rotate the exposed credential."
                .to_string(),
        ),
        FindingCategory::WeakAlgorithm => Some(format!(
            "{matched} is broken — replace it (SHA-256/SHA-3 for hashing, AES-256-GCM for encryption)."
        )),
        FindingCategory::MissingPqc => {
            let lib = lang_pqc_lib(ext).unwrap_or("a liboqs-backed PQC library (ML-DSA / ML-KEM)");
            Some(format!(
                "{matched} is quantum-vulnerable (harvest-now-decrypt-later). Migrate to {}. In this file's language, use {lib}.",
                pqc_target(matched)
            ))
        }
        _ => None,
    }
}

/// Turn a syntax-aware call-site result into a finding.
fn call_site_finding(c: &CryptoCall, rel_path: &str, ext: &str) -> Finding {
    use CryptoAssetType as A;
    use FindingCategory as C;
    use FindingSeverity as S;

    let alg = c.algorithm.clone();
    let alg_s = alg
        .clone()
        .unwrap_or_else(|| "runtime-selected".to_string());
    let key_exchange = {
        let u = alg_s.to_uppercase();
        u.starts_with("ECDH") || u.starts_with("X25519") || u.starts_with("X448")
    };
    let short = match c.family {
        Family::Rsa | Family::Dsa | Family::Dh => c.key_size.is_some_and(|k| k < 2048),
        Family::Ec => c.key_size.is_some_and(|k| k < 224),
        _ => false,
    };
    let asym_asset = match c.family {
        Family::Dh | Family::PqcKem => A::EncryptionKey,
        _ if key_exchange => A::EncryptionKey,
        _ => A::SigningKey,
    };
    let (category, severity, pqc_status, asset_type) = match c.family {
        Family::WeakHash => (
            C::WeakAlgorithm,
            S::Medium,
            PqcStatus::ClassicalWeak,
            A::HashFunction,
        ),
        Family::WeakCipher => (
            C::WeakAlgorithm,
            S::Medium,
            PqcStatus::ClassicalWeak,
            A::EncryptionKey,
        ),
        _ if short => (
            C::ShortKeyLength,
            S::High,
            PqcStatus::ClassicalWeak,
            asym_asset,
        ),
        Family::Rsa | Family::Dsa | Family::Ec | Family::Dh | Family::Modern => (
            C::MissingPqc,
            S::Medium,
            PqcStatus::ClassicalSecure,
            asym_asset,
        ),
        Family::PqcKem | Family::PqcSig => (C::PqcReady, S::Info, PqcStatus::PqcReady, asym_asset),
        Family::Unknown => (
            C::ClassicalCrypto,
            S::Low,
            PqcStatus::Unknown,
            A::CryptoLibrary,
        ),
    };
    let title = match category {
        C::WeakAlgorithm => format!("Weak algorithm: {alg_s}"),
        C::ShortKeyLength => format!("Short key: {alg_s}"),
        C::MissingPqc => format!("Quantum-vulnerable crypto: {alg_s}"),
        C::PqcReady => format!("Post-quantum crypto in use: {alg_s}"),
        _ => format!("Runtime-selected crypto algorithm ({})", c.api),
    };
    let agility = if c.hardcoded() {
        format!(
            "algorithm hard-coded at the call site ({}) - changing it needs a code change",
            c.resolution.as_str()
        )
    } else {
        "algorithm supplied at runtime (crypto-agile call site)".to_string()
    };
    // Values resolved through other files name their definition.
    let evidence: String = c
        .extra
        .iter()
        .filter_map(|(k, v)| match *k {
            "resolved_from" => Some(format!("; value from {v}")),
            "unresolved_reference" => Some(format!("; unresolved: {v}")),
            "resolution_candidates" => Some(format!(" [candidates: {v}]")),
            _ => None,
        })
        .collect();
    let description = format!(
        "{title} ({rel_path}:{}:{}) via {} [{}]; {agility}: {}{evidence}",
        c.line, c.column, c.api, c.language, c.snippet
    );
    let agility_fix = if c.hardcoded() {
        " Move the algorithm choice into configuration so it can be rotated without a code change."
    } else {
        ""
    };
    let remediation = match category {
        C::WeakAlgorithm | C::MissingPqc => remediation_for(&category, &alg_s, ext)
            .map(|r| format!("{r}{agility_fix}")),
        C::ShortKeyLength => {
            let lib = lang_pqc_lib(ext).unwrap_or("a liboqs-backed PQC library (ML-DSA / ML-KEM)");
            Some(format!(
                "{alg_s} is below the 2048-bit / 224-bit-curve minimum (NIST SP 800-131A): raise it now, then migrate to {}. In this file's language, use {lib}.{agility_fix}",
                pqc_target(&alg_s)
            ))
        }
        C::ClassicalCrypto => Some(
            "The algorithm is chosen at runtime: inventory the configured values and make sure the allowed set includes ML-KEM / ML-DSA."
                .to_string(),
        ),
        _ => None,
    };
    let mut metadata = HashMap::from([
        ("analysis".to_string(), "syntax".to_string()),
        ("language".to_string(), c.language.to_string()),
        ("api".to_string(), c.api.clone()),
        ("hardcoded".to_string(), c.hardcoded().to_string()),
        ("resolution".to_string(), c.resolution.as_str().to_string()),
        ("column".to_string(), c.column.to_string()),
        ("call".to_string(), c.snippet.clone()),
    ]);
    if let Some(k) = c.key_size {
        metadata.insert("key_size".to_string(), k.to_string());
    }
    if let Some(r) = c.key_size_resolution {
        metadata.insert("key_size_resolution".to_string(), r.as_str().to_string());
    }
    for (k, v) in &c.extra {
        metadata.insert((*k).to_string(), v.clone());
    }
    Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category,
        severity,
        title: title.clone(),
        description,
        asset: CryptoAsset {
            id: uuid::Uuid::new_v4().to_string(),
            asset_type,
            name: title,
            algorithm: alg,
            key_length: c.key_size,
            protocol_version: None,
            location: AssetLocation {
                source_type: "code".to_string(),
                path: rel_path.to_string(),
                line: Some(c.line),
            },
            discovered_by: "code".to_string(),
            discovered_at: Utc::now(),
        },
        remediation,
        pqc_status,
        metadata,
    }
}

impl CodeScanner {
    pub fn new(config: CodeScannerConfig) -> Self {
        Self { config }
    }

    fn build_patterns() -> Vec<CodePattern> {
        vec![
            // Hardcoded secrets (redacted).
            CodePattern {
                re: Regex::new(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----").unwrap(),
                category: FindingCategory::HardcodedKey,
                severity: FindingSeverity::High,
                pqc_status: PqcStatus::ClassicalWeak,
                asset_type: CryptoAssetType::SigningKey,
                title: "Hardcoded private key block",
                redact: true,
            },
            CodePattern {
                re: Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(),
                category: FindingCategory::HardcodedKey,
                severity: FindingSeverity::High,
                pqc_status: PqcStatus::ClassicalWeak,
                asset_type: CryptoAssetType::SigningKey,
                title: "Hardcoded AWS access key",
                redact: true,
            },
            CodePattern {
                re: Regex::new(r#"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']"#).unwrap(),
                category: FindingCategory::HardcodedKey,
                severity: FindingSeverity::High,
                pqc_status: PqcStatus::ClassicalWeak,
                asset_type: CryptoAssetType::SigningKey,
                title: "Hardcoded API key or token",
                redact: true,
            },
            CodePattern {
                re: Regex::new(r#"(?i)password\s*[:=]\s*["'][^"']{8,}["']"#).unwrap(),
                category: FindingCategory::HardcodedKey,
                severity: FindingSeverity::High,
                pqc_status: PqcStatus::ClassicalWeak,
                asset_type: CryptoAssetType::SigningKey,
                title: "Hardcoded password",
                redact: true,
            },
            // Weak / broken algorithms.
            CodePattern {
                re: Regex::new(r"(?i)\bMD5\b").unwrap(),
                category: FindingCategory::WeakAlgorithm,
                severity: FindingSeverity::Medium,
                pqc_status: PqcStatus::ClassicalWeak,
                asset_type: CryptoAssetType::HashFunction,
                title: "Weak algorithm: MD5",
                redact: false,
            },
            CodePattern {
                re: Regex::new(r"(?i)\bSHA1\b").unwrap(),
                category: FindingCategory::WeakAlgorithm,
                severity: FindingSeverity::Medium,
                pqc_status: PqcStatus::ClassicalWeak,
                asset_type: CryptoAssetType::HashFunction,
                title: "Weak algorithm: SHA1",
                redact: false,
            },
            CodePattern {
                re: Regex::new(r"(?i)\bDES\b").unwrap(),
                category: FindingCategory::WeakAlgorithm,
                severity: FindingSeverity::Medium,
                pqc_status: PqcStatus::ClassicalWeak,
                asset_type: CryptoAssetType::CryptoLibrary,
                title: "Weak algorithm: DES",
                redact: false,
            },
            CodePattern {
                re: Regex::new(r"(?i)\bRC4\b").unwrap(),
                category: FindingCategory::WeakAlgorithm,
                severity: FindingSeverity::Medium,
                pqc_status: PqcStatus::ClassicalWeak,
                asset_type: CryptoAssetType::CryptoLibrary,
                title: "Weak algorithm: RC4",
                redact: false,
            },
            CodePattern {
                re: Regex::new(r"(?i)\bECB\b").unwrap(),
                category: FindingCategory::WeakAlgorithm,
                severity: FindingSeverity::Medium,
                pqc_status: PqcStatus::ClassicalWeak,
                asset_type: CryptoAssetType::CryptoLibrary,
                title: "Weak algorithm: ECB mode",
                redact: false,
            },
            // Quantum-vulnerable public-key crypto — the harvest-now-decrypt-later
            // surface. Each match captures the specific algorithm so the finding
            // carries a concrete PQC migration target.
            CodePattern {
                re: Regex::new(r"(?i)(\bRSA\b|\bDSA\b|\bECDSA\b|\bECDH\b|\bX25519\b|\bEd25519\b|\bsecp256r1\b|\bprime256v1\b|diffie[-_ ]?hellman)").unwrap(),
                category: FindingCategory::MissingPqc,
                severity: FindingSeverity::Medium,
                pqc_status: PqcStatus::ClassicalSecure,
                asset_type: CryptoAssetType::CryptoLibrary,
                title: "Quantum-vulnerable public-key crypto",
                redact: false,
            },
        ]
    }

    fn has_source_extension(path: &Path) -> bool {
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| SOURCE_EXTENSIONS.contains(&e.to_lowercase().as_str()))
            .unwrap_or(false)
    }

    fn should_skip_dir(name: &str, exclude: &[String]) -> bool {
        DEFAULT_SKIP_DIRS.contains(&name) || exclude.iter().any(|e| e == name)
    }

    /// Recursively collect source files under `dir`, honoring caps and
    /// exclusions. Files over the size budget go to `oversized`, so a
    /// cross-file lookup can say why a definition was not read.
    fn collect_files(
        dir: &Path,
        exclude: &[String],
        files: &mut Vec<std::path::PathBuf>,
        oversized: &mut Vec<std::path::PathBuf>,
    ) {
        if files.len() >= MAX_FILES {
            return;
        }
        let entries = match std::fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for entry in entries.flatten() {
            if files.len() >= MAX_FILES {
                return;
            }
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(_) => continue,
            };
            if file_type.is_dir() {
                let name = entry.file_name().to_string_lossy().to_string();
                if Self::should_skip_dir(&name, exclude) {
                    continue;
                }
                Self::collect_files(&path, exclude, files, oversized);
            } else if file_type.is_file() && Self::has_source_extension(&path) {
                if let Ok(meta) = entry.metadata() {
                    if meta.len() > MAX_FILE_SIZE {
                        if oversized.len() < MAX_FILES {
                            oversized.push(path);
                        }
                        continue;
                    }
                }
                files.push(path);
            }
        }
    }

    /// Truncate a matched line to ~120 chars and optionally redact the matched secret.
    fn build_description(line: &str, matched: &str, redact: bool) -> String {
        let displayed = if redact {
            line.replace(matched, "***REDACTED***")
        } else {
            line.to_string()
        };
        let trimmed = displayed.trim();
        if trimmed.chars().count() > 120 {
            let truncated: String = trimmed.chars().take(120).collect();
            format!("{truncated}...")
        } else {
            trimmed.to_string()
        }
    }
}

#[async_trait]
impl Scanner for CodeScanner {
    fn id(&self) -> &str {
        "code"
    }
    fn display_name(&self) -> &str {
        "Code Scanner"
    }

    fn categories(&self) -> Vec<FindingCategory> {
        vec![
            FindingCategory::HardcodedKey,
            FindingCategory::WeakAlgorithm,
            FindingCategory::ClassicalCrypto,
            FindingCategory::MissingPqc,
        ]
    }

    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::CodeDirectory)
    }

    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let started_at = Utc::now();
        let mut findings = Vec::new();

        let patterns = Self::build_patterns();
        let root = Path::new(&target.address);

        let mut files = Vec::new();
        let mut oversized = Vec::new();
        Self::collect_files(root, &self.config.exclude, &mut files, &mut oversized);
        // Project-level symbol tables: a constant defined in another file is
        // resolved through imports, packages, classes and includes.
        let project = (!self.config.regex_only).then(|| Project::new(root, &files, &oversized));

        'files: for (id, path) in files.iter().enumerate() {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            let content = match std::fs::read_to_string(path) {
                Ok(c) => c,
                Err(_) => continue,
            };
            let rel_path = path.strip_prefix(root).unwrap_or(path);
            let rel_str = rel_path.to_string_lossy().to_string();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_lowercase();

            // Syntax-aware call-site analysis for supported languages; `None`
            // (unsupported, or too broken to parse) keeps the regex path.
            let calls = project.as_ref().and_then(|p| {
                let view = p.view(id);
                code_ast::analyze_in(&ext, &content, Some(&view)).map(|a| {
                    p.store(id, a.symbols);
                    a.calls
                })
            });
            // The C / C++ rules cover a known API set: the line regexes still
            // run there, except on lines that already have a call-site finding.
            let supplement = calls.is_some() && code_ast::regex_supplement(&ext);
            let secrets_only = calls.is_some() && !supplement;
            let syntax_lines: std::collections::HashSet<u32> =
                calls.iter().flatten().map(|c| c.line).collect();
            for c in calls.iter().flatten() {
                findings.push(call_site_finding(c, &rel_str, &ext));
                if findings.len() >= MAX_FINDINGS {
                    break 'files;
                }
            }

            for (line_no, line) in content.lines().enumerate() {
                for pat in &patterns {
                    // The syntax tree already classified the algorithms in this
                    // file; only the secret patterns still need the line scan.
                    let secret = matches!(pat.category, FindingCategory::HardcodedKey);
                    if secrets_only && !secret {
                        continue;
                    }
                    if supplement && !secret && syntax_lines.contains(&((line_no + 1) as u32)) {
                        continue;
                    }
                    if let Some(m) = pat.re.find(line) {
                        let matched = m.as_str();
                        let description = Self::build_description(line, matched, pat.redact);
                        // Capture the specific algorithm for weak / quantum-vulnerable
                        // findings so the migration planner can target a fix.
                        let algorithm = match pat.category {
                            FindingCategory::WeakAlgorithm | FindingCategory::MissingPqc => {
                                Some(matched.to_uppercase())
                            }
                            _ => None,
                        };
                        findings.push(Finding {
                            id: uuid::Uuid::new_v4().to_string(),
                            category: pat.category.clone(),
                            severity: pat.severity,
                            title: pat.title.to_string(),
                            description: format!(
                                "{} ({}:{}): {}",
                                pat.title,
                                rel_str,
                                line_no + 1,
                                description
                            ),
                            asset: CryptoAsset {
                                id: uuid::Uuid::new_v4().to_string(),
                                asset_type: pat.asset_type.clone(),
                                name: pat.title.to_string(),
                                algorithm,
                                key_length: None,
                                protocol_version: None,
                                location: AssetLocation {
                                    source_type: "code".to_string(),
                                    path: rel_str.clone(),
                                    line: Some((line_no + 1) as u32),
                                },
                                discovered_by: "code".to_string(),
                                discovered_at: Utc::now(),
                            },
                            remediation: remediation_for(&pat.category, matched, &ext),
                            pqc_status: pat.pqc_status,
                            metadata: HashMap::from([(
                                "analysis".to_string(),
                                "regex".to_string(),
                            )]),
                        });
                        if findings.len() >= MAX_FINDINGS {
                            break 'files;
                        }
                    }
                }
            }
        }

        Ok(ScanResult {
            scanner_id: "code".to_string(),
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

    fn find_pattern(title: &str) -> CodePattern {
        CodeScanner::build_patterns()
            .into_iter()
            .find(|p| p.title == title)
            .unwrap()
    }

    #[test]
    fn test_private_key_pattern_matches() {
        let pat = find_pattern("Hardcoded private key block");
        assert!(pat.re.is_match("-----BEGIN RSA PRIVATE KEY-----"));
        assert!(pat.re.is_match("-----BEGIN PRIVATE KEY-----"));
        assert!(pat.re.is_match("-----BEGIN OPENSSH PRIVATE KEY-----"));
        assert!(!pat.re.is_match("-----BEGIN CERTIFICATE-----"));
    }

    #[test]
    fn test_aws_key_pattern_matches() {
        let pat = find_pattern("Hardcoded AWS access key");
        assert!(pat.re.is_match("AKIAIOSFODNN7EXAMPLE"));
        assert!(!pat.re.is_match("not an aws key"));
    }

    #[test]
    fn test_api_key_pattern_matches() {
        let pat = find_pattern("Hardcoded API key or token");
        assert!(pat.re.is_match("api_key = \"abcd1234efgh5678ijkl\""));
        assert!(pat.re.is_match("secret-key: 'ABCDEFGHIJKLMNOP1234'"));
        assert!(!pat.re.is_match("api_key = \"short\""));
    }

    #[test]
    fn test_password_pattern_matches() {
        let pat = find_pattern("Hardcoded password");
        assert!(pat.re.is_match("password = \"supersecret\""));
        assert!(!pat.re.is_match("password = \"short\""));
    }

    #[test]
    fn test_md5_matches_but_not_aes() {
        let md5 = find_pattern("Weak algorithm: MD5");
        assert!(md5.re.is_match("let h = md5(data);"));
        assert!(md5.re.is_match("MD5"));

        let des = find_pattern("Weak algorithm: DES");
        assert!(des.re.is_match("cipher = DES.new(key)"));
        // AES must NOT match the DES word-boundary pattern.
        assert!(!des.re.is_match("cipher = AES.new(key)"));
    }

    #[test]
    fn test_sha1_matches_not_sha256() {
        let sha1 = find_pattern("Weak algorithm: SHA1");
        assert!(sha1.re.is_match("hash = SHA1(x)"));
        assert!(!sha1.re.is_match("hash = SHA256(x)"));
    }

    #[test]
    fn test_quantum_vulnerable_matches_and_captures() {
        let pat = find_pattern("Quantum-vulnerable public-key crypto");
        assert!(pat.re.is_match("use RSA for signing"));
        assert!(pat.re.is_match("let k = Ed25519::generate();"));
        assert!(pat.re.is_match("ECDSA signature"));
        assert!(pat.re.is_match("key = ECDH.compute()"));
        assert!(pat.re.is_match("Diffie-Hellman group 14"));
        // The match captures the specific token (drives the migration target).
        assert_eq!(
            pat.re.find("use RSA here").unwrap().as_str().to_uppercase(),
            "RSA"
        );
        // secp256r1 (an ECDSA/ECDH curve) is flagged; AES256 is not.
        assert!(pat.re.is_match("curve = secp256r1"));
        assert!(!pat.re.is_match("cipher = AES256"));
    }

    #[test]
    fn test_pqc_suggestions_are_algorithm_and_language_aware() {
        // RSA -> signatures/KEM target; Python -> pqcrypto/liboqs.
        let r = remediation_for(&FindingCategory::MissingPqc, "RSA", "py").unwrap();
        assert!(r.contains("ML-DSA-65"));
        assert!(r.contains("ML-KEM-768"));
        assert!(r.contains("pqcrypto") || r.contains("liboqs-python"));
        // ECDH -> KEM target; Go -> CIRCL.
        let g = remediation_for(&FindingCategory::MissingPqc, "ECDH", "go").unwrap();
        assert!(g.contains("ML-KEM-768"));
        assert!(g.contains("CIRCL"));
        // ECDSA -> signature target; Rust.
        let rs = remediation_for(&FindingCategory::MissingPqc, "ECDSA", "rs").unwrap();
        assert!(rs.contains("ML-DSA-65"));
        assert!(rs.contains("ml-dsa"));
    }

    #[test]
    fn test_redaction() {
        let line = "api_key = \"abcd1234efgh5678ijkl\"";
        let matched = "api_key = \"abcd1234efgh5678ijkl\"";
        let desc = CodeScanner::build_description(line, matched, true);
        assert!(desc.contains("***REDACTED***"));
        assert!(!desc.contains("abcd1234efgh5678ijkl"));
    }

    #[test]
    fn test_no_redaction_for_non_secret() {
        let line = "let h = md5(data);";
        let desc = CodeScanner::build_description(line, "md5", false);
        assert_eq!(desc, "let h = md5(data);");
    }

    #[test]
    fn test_description_truncation() {
        let long_line = "x".repeat(200);
        let desc = CodeScanner::build_description(&long_line, "x", false);
        assert!(desc.ends_with("..."));
        assert!(desc.chars().count() <= 123);
    }

    #[test]
    fn test_has_source_extension() {
        assert!(CodeScanner::has_source_extension(Path::new("foo.rs")));
        assert!(CodeScanner::has_source_extension(Path::new("foo.py")));
        assert!(!CodeScanner::has_source_extension(Path::new("foo.txt")));
        assert!(!CodeScanner::has_source_extension(Path::new("foo")));
    }

    fn write(dir: &Path, name: &str, body: &str) {
        std::fs::write(dir.join(name), body).unwrap();
    }

    async fn scan_dir(dir: &Path, regex_only: bool) -> Vec<Finding> {
        let scanner = CodeScanner::new(CodeScannerConfig {
            enabled: true,
            regex_only,
            ..Default::default()
        });
        let target = ScanTarget::code_directory(&dir.to_string_lossy());
        scanner.scan(&target).await.unwrap().findings
    }

    fn fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "Keys.java",
            "class Keys {
    // RSA is used below
    void f() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");
        g.initialize(1024);
        String api_key = \"abcd1234efgh5678ijkl\";
    }
}
",
        );
        write(
            dir.path(),
            "legacy.rb",
            "require 'digest'
h = Digest::MD5.hexdigest(x)
",
        );
        dir
    }

    #[tokio::test]
    async fn syntax_scan_resolves_call_sites_and_keeps_secret_patterns() {
        let dir = fixture();
        let findings = scan_dir(dir.path(), false).await;

        let java: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.asset.location.path.ends_with("Keys.java"))
            .collect();
        let rsa = java
            .iter()
            .find(|f| f.asset.algorithm.as_deref() == Some("RSA-1024"))
            .expect("RSA-1024 call site");
        assert!(matches!(rsa.category, FindingCategory::ShortKeyLength));
        assert_eq!(rsa.severity, FindingSeverity::High);
        assert_eq!(rsa.asset.key_length, Some(1024));
        assert_eq!(rsa.asset.location.line, Some(4));
        assert_eq!(rsa.metadata["analysis"], "syntax");
        assert_eq!(rsa.metadata["language"], "java");
        assert_eq!(rsa.metadata["hardcoded"], "true");
        assert_eq!(rsa.metadata["resolution"], "literal");
        assert_eq!(rsa.metadata["key_size_resolution"], "literal");
        assert_eq!(rsa.metadata["initialize_line"], "5");
        assert_eq!(
            rsa.metadata["api"],
            "java.security.KeyPairGenerator.getInstance"
        );
        assert!(rsa.remediation.as_deref().unwrap().contains("ML-DSA-65"));
        // The comment mentioning RSA (line 2) is not a finding any more.
        assert!(!java.iter().any(|f| f.asset.location.line == Some(2)));
        // Secrets are still found by the line patterns.
        assert!(java
            .iter()
            .any(|f| matches!(f.category, FindingCategory::HardcodedKey)));

        // Ruby has no grammar: the regex path still reports MD5.
        let rb = findings
            .iter()
            .find(|f| f.asset.location.path.ends_with("legacy.rb"))
            .expect("regex fallback");
        assert_eq!(rb.asset.algorithm.as_deref(), Some("MD5"));
        assert_eq!(rb.metadata["analysis"], "regex");
    }

    #[tokio::test]
    async fn regex_only_keeps_the_line_pattern_behaviour() {
        let dir = fixture();
        let findings = scan_dir(dir.path(), true).await;
        assert!(findings.iter().all(|f| f.metadata["analysis"] == "regex"));
        // The comment line matches the RSA regex again.
        assert!(findings.iter().any(|f| {
            f.asset.location.path.ends_with("Keys.java") && f.asset.location.line == Some(2)
        }));
    }

    #[test]
    fn call_site_findings_carry_agility_signal() {
        let calls = code_ast::analyze(
            "py",
            "import hashlib
h = hashlib.new(name)
k = KeyPairGenerator
",
        )
        .unwrap();
        assert!(calls.is_empty(), "unresolved hashes are not reported");

        let calls = code_ast::analyze(
            "js",
            "const k = crypto.generateKeyPairSync(cfg.kind, cfg.opts);
",
        )
        .unwrap();
        let f = call_site_finding(&calls[0], "a.js", "js");
        assert!(matches!(f.category, FindingCategory::ClassicalCrypto));
        assert_eq!(f.pqc_status, PqcStatus::Unknown);
        assert_eq!(f.metadata["hardcoded"], "false");
        assert_eq!(f.metadata["resolution"], "unresolved");
        assert!(f.asset.algorithm.is_none());

        let calls = code_ast::analyze(
            "go",
            "package m
func f() { k, _ := mlkem.GenerateKey1024() }
",
        )
        .unwrap();
        let f = call_site_finding(&calls[0], "a.go", "go");
        assert!(matches!(f.category, FindingCategory::PqcReady));
        assert_eq!(f.asset.algorithm.as_deref(), Some("ML-KEM-1024"));
        assert!(f.remediation.is_none());
    }

    #[test]
    fn test_should_skip_dir() {
        assert!(CodeScanner::should_skip_dir("target", &[]));
        assert!(CodeScanner::should_skip_dir("node_modules", &[]));
        assert!(!CodeScanner::should_skip_dir("src", &[]));
        assert!(CodeScanner::should_skip_dir(
            "vendor",
            &["vendor".to_string()]
        ));
    }
}
