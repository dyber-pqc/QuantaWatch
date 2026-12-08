use crate::registry::{Scanner, ScannerError};
use crate::scanners::fips;
use crate::types::*;
use async_trait::async_trait;
use chrono::Utc;
use regex::Regex;
use std::collections::HashMap;

/// Known crypto libraries and their PQC readiness status
struct CryptoLib {
    name: &'static str,
    pqc_status: PqcStatus,
    description: &'static str,
}

const CRYPTO_LIBS: &[CryptoLib] = &[
    // PQC-ready libraries
    CryptoLib {
        name: "ml-dsa",
        pqc_status: PqcStatus::PqcReady,
        description: "NIST ML-DSA post-quantum signature scheme",
    },
    CryptoLib {
        name: "ml-kem",
        pqc_status: PqcStatus::PqcReady,
        description: "NIST ML-KEM post-quantum key encapsulation",
    },
    CryptoLib {
        name: "pqcrypto",
        pqc_status: PqcStatus::PqcReady,
        description: "Post-quantum cryptography library",
    },
    CryptoLib {
        name: "oqs",
        pqc_status: PqcStatus::PqcReady,
        description: "Open Quantum Safe library",
    },
    CryptoLib {
        name: "liboqs",
        pqc_status: PqcStatus::PqcReady,
        description: "Open Quantum Safe C library",
    },
    CryptoLib {
        name: "pqc",
        pqc_status: PqcStatus::PqcReady,
        description: "Post-quantum cryptography",
    },
    CryptoLib {
        name: "crystals-kyber",
        pqc_status: PqcStatus::PqcReady,
        description: "CRYSTALS-Kyber KEM",
    },
    CryptoLib {
        name: "crystals-dilithium",
        pqc_status: PqcStatus::PqcReady,
        description: "CRYSTALS-Dilithium signature",
    },
    // Classical secure libraries
    CryptoLib {
        name: "openssl",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "OpenSSL cryptographic library",
    },
    CryptoLib {
        name: "ring",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Safe, fast crypto using Rust",
    },
    CryptoLib {
        name: "rustls",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Modern TLS library in Rust",
    },
    CryptoLib {
        name: "boring",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "BoringSSL bindings",
    },
    CryptoLib {
        name: "boringssl",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "BoringSSL",
    },
    CryptoLib {
        name: "mbedtls",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Mbed TLS library",
    },
    CryptoLib {
        name: "libsodium",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Modern crypto library",
    },
    CryptoLib {
        name: "nacl",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Networking and Cryptography library",
    },
    CryptoLib {
        name: "tweetnacl",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Compact NaCl implementation",
    },
    CryptoLib {
        name: "bcrypt",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Bcrypt password hashing",
    },
    CryptoLib {
        name: "argon2",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Argon2 password hashing",
    },
    CryptoLib {
        name: "scrypt",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Scrypt key derivation",
    },
    CryptoLib {
        name: "aes-gcm",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "AES-GCM authenticated encryption",
    },
    CryptoLib {
        name: "chacha20poly1305",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "ChaCha20-Poly1305 AEAD",
    },
    CryptoLib {
        name: "ed25519-dalek",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Ed25519 signatures",
    },
    CryptoLib {
        name: "x25519-dalek",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "X25519 key exchange",
    },
    CryptoLib {
        name: "p256",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "NIST P-256 elliptic curve",
    },
    CryptoLib {
        name: "p384",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "NIST P-384 elliptic curve",
    },
    CryptoLib {
        name: "cryptography",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Python cryptography package",
    },
    CryptoLib {
        name: "crypto-js",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript crypto library",
    },
    CryptoLib {
        name: "node-forge",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript TLS/crypto library",
    },
    CryptoLib {
        name: "jose",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript JOSE library",
    },
    // npm crypto packages (also recognised in node_modules by the binary and
    // image scanners; see cryptolib::NPM_LIBS for the cited capabilities).
    CryptoLib {
        name: "@noble/post-quantum",
        pqc_status: PqcStatus::PqcReady,
        description: "ML-KEM / ML-DSA / SLH-DSA (FIPS 203/204/205) in JavaScript",
    },
    CryptoLib {
        name: "@noble/curves",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript elliptic curves (secp256k1, P-256/384/521, Ed25519, X25519)",
    },
    CryptoLib {
        name: "@noble/ed25519",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript Ed25519 signatures",
    },
    CryptoLib {
        name: "@noble/secp256k1",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript secp256k1 ECDSA / Schnorr",
    },
    CryptoLib {
        name: "@noble/hashes",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript hashes, MACs and KDFs (symmetric only)",
    },
    CryptoLib {
        name: "@noble/ciphers",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript AES / ChaCha20-Poly1305 (symmetric only)",
    },
    CryptoLib {
        name: "elliptic",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript ECDSA / EdDSA / ECDH",
    },
    CryptoLib {
        name: "node-rsa",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript RSA encryption and signatures",
    },
    CryptoLib {
        name: "sshpk",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript SSH / PEM key parsing and signatures",
    },
    CryptoLib {
        name: "openpgp",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "OpenPGP.js",
    },
    CryptoLib {
        name: "@peculiar/webcrypto",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "WebCrypto polyfill for Node.js",
    },
    CryptoLib {
        name: "jsrsasign",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript RSA / ECDSA, X.509 and JWS",
    },
    CryptoLib {
        name: "node-jose",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JavaScript JOSE library",
    },
    CryptoLib {
        name: "bcryptjs",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "Bcrypt password hashing (pure JavaScript)",
    },
    CryptoLib {
        name: "libsodium-wrappers",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "libsodium for JavaScript",
    },
    CryptoLib {
        name: "sodium-native",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "libsodium bindings for Node.js",
    },
    // Hashing / MAC / KDF — quantum-resistant symmetric primitives (secure, but
    // not post-quantum *asymmetric* algorithms, so classified ClassicalSecure).
    CryptoLib {
        name: "sha3",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "SHA-3 / Keccak hashing (FIPS 202); quantum-resistant",
    },
    CryptoLib {
        name: "sha2",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "SHA-2 hashing; quantum-resistant at >= 256-bit",
    },
    CryptoLib {
        name: "hmac",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "HMAC message authentication; quantum-resistant",
    },
    CryptoLib {
        name: "hkdf",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "HKDF key derivation; quantum-resistant",
    },
    CryptoLib {
        name: "jsonwebtoken",
        pqc_status: PqcStatus::ClassicalSecure,
        description: "JWT signing/verification (typically RSA/ECDSA — classical asymmetric)",
    },
    // Classical weak / deprecated
    CryptoLib {
        name: "pycrypto",
        pqc_status: PqcStatus::ClassicalWeak,
        description: "Unmaintained Python crypto (use pycryptodome)",
    },
    CryptoLib {
        name: "pydes",
        pqc_status: PqcStatus::ClassicalWeak,
        description: "DES encryption (weak)",
    },
    CryptoLib {
        name: "des",
        pqc_status: PqcStatus::ClassicalWeak,
        description: "DES encryption (weak, 56-bit)",
    },
    CryptoLib {
        name: "rc4",
        pqc_status: PqcStatus::ClassicalWeak,
        description: "RC4 stream cipher (broken)",
    },
];

/// Classify a package by name against the known crypto libraries — the same
/// table the manifest parsers use — returning its PQC status and description,
/// or `None` for a package that is not a crypto library. Accepts ecosystem
/// spellings with a namespace (`github.com/cloudflare/circl`, `@scope/pkg`) by
/// matching the last path segment. Used to derive crypto-library components
/// from imported SBOMs.
pub fn classify_crypto_package(name: &str) -> Option<(PqcStatus, &'static str)> {
    let last = name.rsplit('/').next().unwrap_or(name);
    DependencyScanner::match_lib(name)
        .or_else(|| DependencyScanner::match_lib(last))
        .map(|l| (l.pqc_status, l.description))
}

pub struct DependencyScanner;

impl Default for DependencyScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl DependencyScanner {
    pub fn new() -> Self {
        Self
    }

    fn detect_file_type(path: &str) -> Option<&'static str> {
        if path.ends_with("Cargo.toml") {
            Some("cargo")
        } else if path.ends_with("package.json") {
            Some("npm")
        } else if path.ends_with("requirements.txt") {
            Some("pip")
        } else if path.ends_with("Cargo.lock") {
            Some("cargo_lock")
        } else if path.ends_with("go.mod") {
            Some("go")
        } else if path.ends_with("pom.xml") {
            Some("maven")
        } else if path.ends_with("Gemfile") {
            Some("rubygems")
        } else if path.ends_with("composer.json") {
            Some("composer")
        } else {
            None
        }
    }

    fn parse_cargo_toml(content: &str, path: &str) -> Vec<Finding> {
        let mut findings = Vec::new();

        let parsed: toml::Value = match content.parse() {
            Ok(v) => v,
            Err(_) => return findings,
        };

        let sections = ["dependencies", "dev-dependencies", "build-dependencies"];
        for section in &sections {
            if let Some(deps) = parsed.get(section).and_then(|d| d.as_table()) {
                for (dep_name, _dep_value) in deps {
                    let normalized = dep_name.to_lowercase().replace('_', "-");
                    if let Some(crypto_lib) = CRYPTO_LIBS.iter().find(|cl| cl.name == normalized) {
                        let (severity, category) = match &crypto_lib.pqc_status {
                            PqcStatus::PqcReady => {
                                (FindingSeverity::Info, FindingCategory::PqcReady)
                            }
                            PqcStatus::ClassicalSecure => {
                                (FindingSeverity::Medium, FindingCategory::ClassicalCrypto)
                            }
                            PqcStatus::ClassicalWeak => {
                                (FindingSeverity::High, FindingCategory::WeakAlgorithm)
                            }
                            _ => (FindingSeverity::Low, FindingCategory::ClassicalCrypto),
                        };

                        findings.push(Finding {
                            id: uuid::Uuid::new_v4().to_string(),
                            category,
                            severity,
                            title: format!("Crypto dependency: {dep_name}"),
                            description: format!(
                                "{} found in [{section}] - {}",
                                dep_name, crypto_lib.description
                            ),
                            asset: CryptoAsset {
                                id: uuid::Uuid::new_v4().to_string(),
                                asset_type: CryptoAssetType::CryptoLibrary,
                                name: dep_name.clone(),
                                algorithm: None,
                                key_length: None,
                                protocol_version: None,
                                location: AssetLocation {
                                    source_type: "dependency_file".to_string(),
                                    path: path.to_string(),
                                    line: None,
                                },
                                discovered_by: "dependency".to_string(),
                                discovered_at: Utc::now(),
                            },
                            remediation: match &crypto_lib.pqc_status {
                                PqcStatus::PqcReady => None,
                                PqcStatus::ClassicalSecure => Some(
                                    "Consider adding PQC alternatives alongside this classical crypto library".to_string()
                                ),
                                PqcStatus::ClassicalWeak => Some(format!(
                                    "Replace {} with a modern, maintained alternative", dep_name
                                )),
                                _ => None,
                            },
                            pqc_status: crypto_lib.pqc_status,
                            metadata: HashMap::from([
                                ("section".to_string(), section.to_string()),
                                ("ecosystem".to_string(), "cargo".to_string()),
                            ]),
                        });
                    }
                }
            }
        }

        // Also check workspace dependencies
        if let Some(workspace) = parsed.get("workspace") {
            if let Some(deps) = workspace.get("dependencies").and_then(|d| d.as_table()) {
                for (dep_name, _dep_value) in deps {
                    let normalized = dep_name.to_lowercase().replace('_', "-");
                    if let Some(crypto_lib) = CRYPTO_LIBS.iter().find(|cl| cl.name == normalized) {
                        let (severity, category) = match &crypto_lib.pqc_status {
                            PqcStatus::PqcReady => {
                                (FindingSeverity::Info, FindingCategory::PqcReady)
                            }
                            PqcStatus::ClassicalSecure => {
                                (FindingSeverity::Medium, FindingCategory::ClassicalCrypto)
                            }
                            PqcStatus::ClassicalWeak => {
                                (FindingSeverity::High, FindingCategory::WeakAlgorithm)
                            }
                            _ => (FindingSeverity::Low, FindingCategory::ClassicalCrypto),
                        };

                        findings.push(Finding {
                            id: uuid::Uuid::new_v4().to_string(),
                            category,
                            severity,
                            title: format!("Crypto dependency: {dep_name}"),
                            description: format!(
                                "{} found in [workspace.dependencies] - {}",
                                dep_name, crypto_lib.description
                            ),
                            asset: CryptoAsset {
                                id: uuid::Uuid::new_v4().to_string(),
                                asset_type: CryptoAssetType::CryptoLibrary,
                                name: dep_name.clone(),
                                algorithm: None,
                                key_length: None,
                                protocol_version: None,
                                location: AssetLocation {
                                    source_type: "dependency_file".to_string(),
                                    path: path.to_string(),
                                    line: None,
                                },
                                discovered_by: "dependency".to_string(),
                                discovered_at: Utc::now(),
                            },
                            remediation: match &crypto_lib.pqc_status {
                                PqcStatus::PqcReady => None,
                                PqcStatus::ClassicalSecure => Some(
                                    "Consider adding PQC alternatives alongside this classical crypto library".to_string()
                                ),
                                PqcStatus::ClassicalWeak => Some(format!(
                                    "Replace {} with a modern, maintained alternative", dep_name
                                )),
                                _ => None,
                            },
                            pqc_status: crypto_lib.pqc_status,
                            metadata: HashMap::from([
                                ("section".to_string(), "workspace.dependencies".to_string()),
                                ("ecosystem".to_string(), "cargo".to_string()),
                            ]),
                        });
                    }
                }
            }
        }

        findings
    }

    fn parse_package_json(content: &str, path: &str) -> Vec<Finding> {
        let mut findings = Vec::new();

        let parsed: serde_json::Value = match serde_json::from_str(content) {
            Ok(v) => v,
            Err(_) => return findings,
        };

        let sections = ["dependencies", "devDependencies"];
        for section in &sections {
            if let Some(deps) = parsed.get(section).and_then(|d| d.as_object()) {
                for (dep_name, _) in deps {
                    let normalized = dep_name.to_lowercase();
                    if let Some(crypto_lib) = CRYPTO_LIBS.iter().find(|cl| cl.name == normalized) {
                        let (severity, category) = match &crypto_lib.pqc_status {
                            PqcStatus::PqcReady => {
                                (FindingSeverity::Info, FindingCategory::PqcReady)
                            }
                            PqcStatus::ClassicalSecure => {
                                (FindingSeverity::Medium, FindingCategory::ClassicalCrypto)
                            }
                            PqcStatus::ClassicalWeak => {
                                (FindingSeverity::High, FindingCategory::WeakAlgorithm)
                            }
                            _ => (FindingSeverity::Low, FindingCategory::ClassicalCrypto),
                        };

                        findings.push(Finding {
                            id: uuid::Uuid::new_v4().to_string(),
                            category,
                            severity,
                            title: format!("Crypto dependency: {dep_name}"),
                            description: format!(
                                "{} found in {section} - {}",
                                dep_name, crypto_lib.description
                            ),
                            asset: CryptoAsset {
                                id: uuid::Uuid::new_v4().to_string(),
                                asset_type: CryptoAssetType::CryptoLibrary,
                                name: dep_name.clone(),
                                algorithm: None,
                                key_length: None,
                                protocol_version: None,
                                location: AssetLocation {
                                    source_type: "dependency_file".to_string(),
                                    path: path.to_string(),
                                    line: None,
                                },
                                discovered_by: "dependency".to_string(),
                                discovered_at: Utc::now(),
                            },
                            remediation: match &crypto_lib.pqc_status {
                                PqcStatus::PqcReady => None,
                                PqcStatus::ClassicalSecure => Some(
                                    "Consider adding PQC alternatives alongside this classical crypto library".to_string()
                                ),
                                PqcStatus::ClassicalWeak => Some(format!(
                                    "Replace {} with a modern, maintained alternative", dep_name
                                )),
                                _ => None,
                            },
                            pqc_status: crypto_lib.pqc_status,
                            metadata: HashMap::from([
                                ("section".to_string(), section.to_string()),
                                ("ecosystem".to_string(), "npm".to_string()),
                            ]),
                        });
                    }
                }
            }
        }

        findings
    }

    fn parse_requirements_txt(content: &str, path: &str) -> Vec<Finding> {
        let mut findings = Vec::new();

        // Match package names: handles "package", "package==1.0", "package>=1.0", "package[extra]"
        let re = Regex::new(r"^([A-Za-z0-9][\w.-]*)").unwrap();

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
                continue;
            }

            if let Some(caps) = re.captures(line) {
                let pkg_name = &caps[1];
                let normalized = pkg_name.to_lowercase().replace('_', "-");

                if let Some(crypto_lib) = CRYPTO_LIBS.iter().find(|cl| cl.name == normalized) {
                    let (severity, category) = match &crypto_lib.pqc_status {
                        PqcStatus::PqcReady => (FindingSeverity::Info, FindingCategory::PqcReady),
                        PqcStatus::ClassicalSecure => {
                            (FindingSeverity::Medium, FindingCategory::ClassicalCrypto)
                        }
                        PqcStatus::ClassicalWeak => {
                            (FindingSeverity::High, FindingCategory::WeakAlgorithm)
                        }
                        _ => (FindingSeverity::Low, FindingCategory::ClassicalCrypto),
                    };

                    findings.push(Finding {
                        id: uuid::Uuid::new_v4().to_string(),
                        category,
                        severity,
                        title: format!("Crypto dependency: {pkg_name}"),
                        description: format!(
                            "{} found in requirements - {}",
                            pkg_name, crypto_lib.description
                        ),
                        asset: CryptoAsset {
                            id: uuid::Uuid::new_v4().to_string(),
                            asset_type: CryptoAssetType::CryptoLibrary,
                            name: pkg_name.to_string(),
                            algorithm: None,
                            key_length: None,
                            protocol_version: None,
                            location: AssetLocation {
                                source_type: "dependency_file".to_string(),
                                path: path.to_string(),
                                line: None,
                            },
                            discovered_by: "dependency".to_string(),
                            discovered_at: Utc::now(),
                        },
                        remediation: match &crypto_lib.pqc_status {
                            PqcStatus::PqcReady => None,
                            PqcStatus::ClassicalSecure => Some(
                                "Consider adding PQC alternatives alongside this classical crypto library".to_string()
                            ),
                            PqcStatus::ClassicalWeak => Some(format!(
                                "Replace {} with a modern, maintained alternative", pkg_name
                            )),
                            _ => None,
                        },
                        pqc_status: crypto_lib.pqc_status,
                        metadata: HashMap::from([
                            ("ecosystem".to_string(), "pip".to_string()),
                        ]),
                    });
                }
            }
        }

        findings
    }

    /// Build a crypto-dependency finding. Shared by the ecosystem parsers so a
    /// new ecosystem only needs to yield package names.
    fn crypto_finding(
        pkg_name: &str,
        crypto_lib: &CryptoLib,
        path: &str,
        ecosystem: &str,
    ) -> Finding {
        let (severity, category) = match &crypto_lib.pqc_status {
            PqcStatus::PqcReady => (FindingSeverity::Info, FindingCategory::PqcReady),
            PqcStatus::ClassicalSecure => {
                (FindingSeverity::Medium, FindingCategory::ClassicalCrypto)
            }
            PqcStatus::ClassicalWeak => (FindingSeverity::High, FindingCategory::WeakAlgorithm),
            _ => (FindingSeverity::Low, FindingCategory::ClassicalCrypto),
        };
        Finding {
            id: uuid::Uuid::new_v4().to_string(),
            category,
            severity,
            title: format!("Crypto dependency: {pkg_name}"),
            description: format!(
                "{} found in {} manifest - {}",
                pkg_name, ecosystem, crypto_lib.description
            ),
            asset: CryptoAsset {
                id: uuid::Uuid::new_v4().to_string(),
                asset_type: CryptoAssetType::CryptoLibrary,
                name: pkg_name.to_string(),
                algorithm: None,
                key_length: None,
                protocol_version: None,
                location: AssetLocation {
                    source_type: "dependency_file".to_string(),
                    path: path.to_string(),
                    line: None,
                },
                discovered_by: "dependency".to_string(),
                discovered_at: Utc::now(),
            },
            remediation: match &crypto_lib.pqc_status {
                PqcStatus::PqcReady => None,
                PqcStatus::ClassicalSecure => Some(
                    "Consider adding PQC alternatives alongside this classical crypto library"
                        .to_string(),
                ),
                PqcStatus::ClassicalWeak => Some(format!(
                    "Replace {pkg_name} with a modern, maintained alternative"
                )),
                _ => None,
            },
            pqc_status: crypto_lib.pqc_status,
            metadata: HashMap::from([("ecosystem".to_string(), ecosystem.to_string())]),
        }
    }

    /// Match a package name (normalized) against the known crypto libraries.
    fn match_lib(name: &str) -> Option<&'static CryptoLib> {
        let normalized = name.to_lowercase().replace('_', "-");
        CRYPTO_LIBS.iter().find(|cl| cl.name == normalized)
    }

    /// Go modules: `require github.com/cloudflare/circl v1.3.7`, including
    /// grouped `require ( ... )` blocks. The last path segment is the lib name.
    fn parse_go_mod(content: &str, path: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for line in content.lines() {
            let mut line = line.trim();
            if line.is_empty()
                || line.starts_with("//")
                || line.starts_with("module ")
                || line.starts_with("go ")
                || line == ")"
                || line == "require ("
            {
                continue;
            }
            // Strip a leading `require ` on single-line form.
            if let Some(rest) = line.strip_prefix("require ") {
                line = rest.trim();
            }
            // First token is the module path.
            let Some(module) = line.split_whitespace().next() else {
                continue;
            };
            let leaf = module.rsplit('/').next().unwrap_or(module);
            if let Some(lib) = Self::match_lib(leaf) {
                findings.push(Self::crypto_finding(module, lib, path, "go"));
            }
        }
        findings
    }

    /// Maven POM: scan `<artifactId>name</artifactId>` occurrences.
    fn parse_pom_xml(content: &str, path: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for chunk in content.split("<artifactId>").skip(1) {
            let Some(end) = chunk.find("</artifactId>") else {
                continue;
            };
            let artifact = chunk[..end].trim();
            if artifact.is_empty() {
                continue;
            }
            if let Some(lib) = Self::match_lib(artifact) {
                findings.push(Self::crypto_finding(artifact, lib, path, "maven"));
            }
            // Bouncy Castle FIPS (declared, so inferred: the build may not
            // ship it).
            let body = &chunk[end..];
            let body = &body[..body.find("</dependency>").unwrap_or(body.len())];
            let version = body
                .split_once("<version>")
                .and_then(|(_, r)| r.split_once("</version>"))
                .map(|(v, _)| v.trim())
                .filter(|v| !v.is_empty() && !v.starts_with('$'));
            if let Some(sig) =
                fips::bouncycastle_maven("org.bouncycastle", artifact, version, false)
            {
                findings.push(Self::fips_finding(artifact, version, path, "maven", &sig));
            }
        }
        findings
    }

    /// `Cargo.lock`: FIPS builds of crypto crates (`aws-lc-fips-sys`).
    fn parse_cargo_lock(content: &str, path: &str) -> Vec<Finding> {
        fips::cargo_lock(path, content)
            .iter()
            .map(|(pkg, v, sig)| Self::fips_finding(pkg, v.as_deref(), path, "cargo", sig))
            .collect()
    }

    /// A declared FIPS-module dependency, with its (inferred) FIPS signal.
    fn fips_finding(
        pkg: &str,
        version: Option<&str>,
        path: &str,
        ecosystem: &str,
        sig: &fips::FipsSignal,
    ) -> Finding {
        let mut metadata = HashMap::from([
            ("ecosystem".to_string(), ecosystem.to_string()),
            (
                fips::META_KEY.to_string(),
                fips::to_json(std::slice::from_ref(sig)),
            ),
        ]);
        if let Some(v) = version {
            metadata.insert("version".into(), v.to_string());
        }
        Finding {
            id: uuid::Uuid::new_v4().to_string(),
            category: FindingCategory::ClassicalCrypto,
            severity: FindingSeverity::Info,
            title: format!("Crypto dependency: {pkg}"),
            description: format!(
                "{pkg}{} found in {ecosystem} manifest - FIPS build of a crypto module ({})",
                version.map(|v| format!(" {v}")).unwrap_or_default(),
                sig.evidence
            ),
            asset: CryptoAsset {
                id: uuid::Uuid::new_v4().to_string(),
                asset_type: CryptoAssetType::CryptoLibrary,
                name: pkg.to_string(),
                algorithm: None,
                key_length: None,
                protocol_version: version.map(str::to_string),
                location: AssetLocation {
                    source_type: "dependency_file".to_string(),
                    path: path.to_string(),
                    line: None,
                },
                discovered_by: "dependency".to_string(),
                discovered_at: Utc::now(),
            },
            remediation: None,
            pqc_status: PqcStatus::Unknown,
            metadata,
        }
    }

    /// Ruby Gemfile: `gem "openssl", "~> 3.0"`.
    fn parse_gemfile(content: &str, path: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(rest) = line.strip_prefix("gem ") else {
                continue;
            };
            // The gem name is the first single- or double-quoted token.
            let rest = rest.trim();
            let quote = match rest.chars().next() {
                Some(q @ ('"' | '\'')) => q,
                _ => continue,
            };
            let after = &rest[1..];
            let Some(end) = after.find(quote) else {
                continue;
            };
            let name = &after[..end];
            if let Some(lib) = Self::match_lib(name) {
                findings.push(Self::crypto_finding(name, lib, path, "rubygems"));
            }
        }
        findings
    }

    /// PHP composer.json: `require` / `require-dev` maps of `vendor/package`.
    fn parse_composer_json(content: &str, path: &str) -> Vec<Finding> {
        let mut findings = Vec::new();
        let Ok(json) = serde_json::from_str::<serde_json::Value>(content) else {
            return findings;
        };
        for section in ["require", "require-dev"] {
            let Some(map) = json.get(section).and_then(|v| v.as_object()) else {
                continue;
            };
            for pkg in map.keys() {
                let leaf = pkg.rsplit('/').next().unwrap_or(pkg);
                if let Some(lib) = Self::match_lib(leaf) {
                    findings.push(Self::crypto_finding(pkg, lib, path, "composer"));
                }
            }
        }
        findings
    }
}

#[async_trait]
impl Scanner for DependencyScanner {
    fn id(&self) -> &str {
        "dependency"
    }
    fn display_name(&self) -> &str {
        "Dependency Scanner"
    }

    fn categories(&self) -> Vec<FindingCategory> {
        vec![
            FindingCategory::ClassicalCrypto,
            FindingCategory::WeakAlgorithm,
            FindingCategory::PqcReady,
            FindingCategory::VulnerableLibrary,
        ]
    }

    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::DependencyFile)
    }

    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let started_at = Utc::now();

        let file_type = Self::detect_file_type(&target.address).ok_or_else(|| {
            ScannerError::Other(format!("Unsupported dependency file: {}", target.address))
        })?;

        let content = if let Some(c) = target.metadata.get("content") {
            c.clone()
        } else {
            tokio::fs::read_to_string(&target.address)
                .await
                .map_err(ScannerError::IoError)?
        };

        let findings = match file_type {
            "cargo" => Self::parse_cargo_toml(&content, &target.address),
            "cargo_lock" => {
                let mut f = Self::parse_cargo_toml(&content, &target.address);
                f.extend(Self::parse_cargo_lock(&content, &target.address));
                f
            }
            "npm" => Self::parse_package_json(&content, &target.address),
            "pip" => Self::parse_requirements_txt(&content, &target.address),
            "go" => Self::parse_go_mod(&content, &target.address),
            "maven" => Self::parse_pom_xml(&content, &target.address),
            "rubygems" => Self::parse_gemfile(&content, &target.address),
            "composer" => Self::parse_composer_json(&content, &target.address),
            _ => Vec::new(),
        };

        Ok(ScanResult {
            scanner_id: "dependency".to_string(),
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

    #[test]
    fn test_detect_file_type() {
        assert_eq!(
            DependencyScanner::detect_file_type("Cargo.toml"),
            Some("cargo")
        );
        assert_eq!(
            DependencyScanner::detect_file_type("/path/to/Cargo.toml"),
            Some("cargo")
        );
        assert_eq!(
            DependencyScanner::detect_file_type("package.json"),
            Some("npm")
        );
        assert_eq!(
            DependencyScanner::detect_file_type("requirements.txt"),
            Some("pip")
        );
        assert_eq!(DependencyScanner::detect_file_type("go.mod"), Some("go"));
        assert_eq!(
            DependencyScanner::detect_file_type("pom.xml"),
            Some("maven")
        );
        assert_eq!(
            DependencyScanner::detect_file_type("Gemfile"),
            Some("rubygems")
        );
        assert_eq!(
            DependencyScanner::detect_file_type("composer.json"),
            Some("composer")
        );
        assert_eq!(DependencyScanner::detect_file_type("random.txt"), None);
    }

    #[test]
    fn fips_module_dependencies_carry_inferred_signals() {
        // Synthetic fixtures with the real crate / artifact names.
        let lock = include_str!("../../tests/fixtures/fips/Cargo.lock.fixture");
        let f = DependencyScanner::parse_cargo_lock(lock, "Cargo.lock");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].asset.name, "aws-lc-fips-sys");
        assert_eq!(f[0].metadata["version"], "0.13.7");
        let sig = fips::from_json(&f[0].metadata[fips::META_KEY]);
        assert_eq!(sig[0].basis, fips::Basis::Inferred);
        assert_eq!(sig[0].module.as_deref(), Some("aws-lc"));

        let pom = "<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bc-fips</artifactId><version>2.1.1</version></dependency><dependency><groupId>org.bouncycastle</groupId><artifactId>bctls-fips</artifactId><version>${bctls.version}</version></dependency></dependencies></project>";
        let f = DependencyScanner::parse_pom_xml(pom, "pom.xml");
        assert_eq!(f.len(), 2, "{f:#?}");
        let bc = f.iter().find(|x| x.asset.name == "bc-fips").unwrap();
        assert_eq!(bc.metadata["version"], "2.1.1");
        let tls = f.iter().find(|x| x.asset.name == "bctls-fips").unwrap();
        assert!(!tls.metadata.contains_key("version"));
    }

    #[test]
    fn test_parse_go_mod_single_and_block_forms() {
        let content = "module example.com/app\n\ngo 1.22\n\nrequire github.com/foo/openssl v1.2.3\n\nrequire (\n\tgithub.com/open-quantum-safe/liboqs v0.10.0\n\tgithub.com/unrelated/logger v1.0.0\n)\n";
        let findings = DependencyScanner::parse_go_mod(content, "go.mod");
        assert_eq!(
            findings.len(),
            2,
            "should find openssl + liboqs, not logger"
        );
        assert!(findings.iter().any(|f| f.title.contains("openssl")));
        let oqs = findings
            .iter()
            .find(|f| f.title.contains("liboqs"))
            .expect("liboqs");
        assert_eq!(oqs.pqc_status, PqcStatus::PqcReady);
        assert_eq!(oqs.metadata.get("ecosystem").unwrap(), "go");
    }

    #[test]
    fn test_parse_pom_xml_finds_artifact() {
        let content = "<project><dependencies><dependency><groupId>org.x</groupId><artifactId>openssl</artifactId></dependency><dependency><artifactId>junit</artifactId></dependency></dependencies></project>";
        let findings = DependencyScanner::parse_pom_xml(content, "pom.xml");
        assert_eq!(findings.len(), 1);
        assert!(findings[0].title.contains("openssl"));
        assert_eq!(findings[0].metadata.get("ecosystem").unwrap(), "maven");
    }

    #[test]
    fn test_parse_gemfile_handles_both_quote_styles() {
        let content = "source 'https://rubygems.org'\n# comment\ngem 'openssl', '~> 3.0'\ngem \"bcrypt\"\ngem 'rails'\n";
        let findings = DependencyScanner::parse_gemfile(content, "Gemfile");
        assert_eq!(findings.len(), 2, "openssl + bcrypt, not rails");
        assert!(findings.iter().any(|f| f.title.contains("bcrypt")));
    }

    #[test]
    fn test_parse_composer_json_require_sections() {
        let content = r#"{"require":{"vendor/openssl":"^3.0","other/thing":"^1.0"},"require-dev":{"dev/bcrypt":"^1.0"}}"#;
        let findings = DependencyScanner::parse_composer_json(content, "composer.json");
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().any(|f| f.title.contains("vendor/openssl")));
        assert!(findings.iter().any(|f| f.title.contains("dev/bcrypt")));
    }

    #[test]
    fn test_parse_cargo_toml_finds_crypto_deps() {
        let toml_content = "[package]\nname = \"my-app\"\nversion = \"0.1.0\"\n\n[dependencies]\nserde = \"1\"\nring = \"0.17\"\nml-dsa = \"0.1\"\ntokio = \"1\"\n\n[dev-dependencies]\npycrypto = \"0.1\"\n";

        let findings = DependencyScanner::parse_cargo_toml(toml_content, "Cargo.toml");

        // Should find ring (classical secure), ml-dsa (pqc ready), pycrypto (classical weak)
        assert_eq!(findings.len(), 3);

        let ring_finding = findings.iter().find(|f| f.title.contains("ring")).unwrap();
        assert_eq!(ring_finding.pqc_status, PqcStatus::ClassicalSecure);
        assert_eq!(ring_finding.severity, FindingSeverity::Medium);

        let ml_dsa_finding = findings
            .iter()
            .find(|f| f.title.contains("ml-dsa"))
            .unwrap();
        assert_eq!(ml_dsa_finding.pqc_status, PqcStatus::PqcReady);
        assert_eq!(ml_dsa_finding.severity, FindingSeverity::Info);

        let pycrypto_finding = findings
            .iter()
            .find(|f| f.title.contains("pycrypto"))
            .unwrap();
        assert_eq!(pycrypto_finding.pqc_status, PqcStatus::ClassicalWeak);
        assert_eq!(pycrypto_finding.severity, FindingSeverity::High);
    }

    #[test]
    fn test_parse_cargo_toml_workspace_deps() {
        let toml_content =
            "[workspace.dependencies]\nml-kem = \"0.3\"\nsha3 = \"0.10\"\nring = \"0.17\"\n";

        let findings = DependencyScanner::parse_cargo_toml(toml_content, "Cargo.toml");

        // ml-kem (pqc ready), sha3 (classical-secure hash), ring (classical secure).
        assert_eq!(findings.len(), 3);

        let ml_kem = findings
            .iter()
            .find(|f| f.title.contains("ml-kem"))
            .unwrap();
        assert_eq!(ml_kem.pqc_status, PqcStatus::PqcReady);

        // sha3 must now be inventoried (it was previously missed).
        let sha3 = findings.iter().find(|f| f.title.contains("sha3")).unwrap();
        assert_eq!(sha3.pqc_status, PqcStatus::ClassicalSecure);
    }

    #[test]
    fn test_parse_package_json_finds_crypto_deps() {
        let json_content = "{\"name\":\"my-app\",\"dependencies\":{\"express\":\"^4.0.0\",\"crypto-js\":\"^4.2.0\",\"node-forge\":\"^1.3.0\"},\"devDependencies\":{\"jest\":\"^29.0.0\",\"bcrypt\":\"^5.0.0\"}}";

        let findings = DependencyScanner::parse_package_json(json_content, "package.json");

        // Should find crypto-js, node-forge, bcrypt
        assert_eq!(findings.len(), 3);

        let crypto_js = findings
            .iter()
            .find(|f| f.title.contains("crypto-js"))
            .unwrap();
        assert_eq!(crypto_js.pqc_status, PqcStatus::ClassicalSecure);

        let bcrypt = findings
            .iter()
            .find(|f| f.title.contains("bcrypt"))
            .unwrap();
        assert_eq!(bcrypt.pqc_status, PqcStatus::ClassicalSecure);
    }

    #[test]
    fn test_parse_requirements_txt() {
        let content = "# Production deps\nflask==2.3.0\ncryptography>=41.0\npycrypto==2.6.1\n\n# Dev deps\n-e .\npytest>=7.0\n";

        let findings = DependencyScanner::parse_requirements_txt(content, "requirements.txt");

        // Should find cryptography (classical secure) and pycrypto (classical weak)
        assert_eq!(findings.len(), 2);

        let crypto = findings
            .iter()
            .find(|f| f.title.contains("cryptography"))
            .unwrap();
        assert_eq!(crypto.pqc_status, PqcStatus::ClassicalSecure);

        let pycrypto = findings
            .iter()
            .find(|f| f.title.contains("pycrypto"))
            .unwrap();
        assert_eq!(pycrypto.pqc_status, PqcStatus::ClassicalWeak);
        assert!(pycrypto.remediation.is_some());
    }

    #[test]
    fn test_parse_requirements_txt_skips_comments_and_flags() {
        let content = "# This is a comment\n--index-url https://example.com/simple\n-r other-requirements.txt\nbcrypt>=4.0\n";

        let findings = DependencyScanner::parse_requirements_txt(content, "requirements.txt");
        assert_eq!(findings.len(), 1);
        assert!(findings[0].title.contains("bcrypt"));
    }

    #[tokio::test]
    async fn test_scan_uses_inline_content_metadata() {
        let scanner = DependencyScanner::new();
        let mut target = ScanTarget::dependency_file("acme/Cargo.toml");
        target.metadata.insert(
            "content".to_string(),
            "[dependencies]\nml-dsa = \"0.1\"\n".to_string(),
        );

        let result = scanner.scan(&target).await.unwrap();
        assert!(matches!(result.status, ScanStatus::Completed));
        assert_eq!(result.findings.len(), 1);
        let f = &result.findings[0];
        assert!(f.title.contains("ml-dsa"));
        assert_eq!(f.pqc_status, PqcStatus::PqcReady);
    }

    #[test]
    fn npm_crypto_packages_in_package_json() {
        let pj = r#"{"dependencies":{"@noble/post-quantum":"^0.5.0","@noble/curves":"^1.9.0","sshpk":"1.18.0","left-pad":"1"}}"#;
        let f = DependencyScanner::parse_package_json(pj, "package.json");
        assert_eq!(f.len(), 3);
        let pq = f
            .iter()
            .find(|x| x.asset.name == "@noble/post-quantum")
            .unwrap();
        assert_eq!(pq.pqc_status, PqcStatus::PqcReady);
        assert!(f.iter().any(|x| x.asset.name == "sshpk"));
    }

    /// Every npm package the artifact scanners recognise in node_modules is
    /// also known to the manifest parser.
    #[test]
    fn npm_knowledge_is_shared() {
        for lib in crate::scanners::cryptolib::NPM_LIBS {
            assert!(
                DependencyScanner::match_lib(lib.name).is_some(),
                "{} missing from CRYPTO_LIBS",
                lib.name
            );
        }
    }

    #[test]
    fn test_empty_cargo_toml() {
        let toml_content = "[package]\nname = \"my-app\"\nversion = \"0.1.0\"\n";

        let findings = DependencyScanner::parse_cargo_toml(toml_content, "Cargo.toml");
        assert!(findings.is_empty());
    }
}
