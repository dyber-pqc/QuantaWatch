//! Syntax-aware crypto call-site analysis (tree-sitter).
//!
//! The line-regex code scanner sees the word `RSA` in a comment and the word
//! `RSA` in `KeyPairGenerator.getInstance("RSA")` the same way, and it cannot
//! tell what key size was asked for. This module parses Python, Java, Go,
//! JavaScript/TypeScript, C#, C and C++ into a syntax tree, finds the *call
//! sites* of well-known crypto APIs, and resolves their algorithm / key-size /
//! curve arguments:
//!
//! * literal arguments (`initialize(1024)`, `createHash('md5')`),
//! * same-file constant propagation (`KEY_SIZE = 1024` declared exactly once
//!   in the file, then used as the argument),
//! * project-level constants defined in another scanned file and reached
//!   through an import, a package, a class or an `#include` (see
//!   [`super::code_project`]); the finding names the defining file and line,
//! * anything else (a parameter, a config lookup, a computed value, several
//!   candidates that disagree) is reported as *unresolved*.
//!
//! Whether the algorithm is fixed in code (by a literal, a constant, or by the
//! API itself, e.g. `rsa.GenerateKey`) is the crypto-agility signal: a
//! hard-coded choice needs a code change to migrate to ML-KEM / ML-DSA, a
//! runtime-selected one may only need a configuration change.
//!
//! Languages without a grammar here keep using the regex scanner.

use super::code_project::{Lookup, Resolver};
use super::code_symbols::{self, pattern_names, FileSymbols};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tree_sitter::{Node, Parser, Tree};

/// Source languages with a syntax-aware analyzer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Python,
    Java,
    Go,
    JavaScript,
    TypeScript,
    Tsx,
    CSharp,
    C,
    Cpp,
}

impl Lang {
    /// Map a file extension (without the dot) to a supported language.
    pub fn from_ext(ext: &str) -> Option<Lang> {
        Some(match ext.to_ascii_lowercase().as_str() {
            "py" | "pyw" => Lang::Python,
            "java" => Lang::Java,
            "go" => Lang::Go,
            "js" | "jsx" | "mjs" | "cjs" => Lang::JavaScript,
            "ts" | "mts" | "cts" => Lang::TypeScript,
            "tsx" => Lang::Tsx,
            "cs" => Lang::CSharp,
            "c" | "h" => Lang::C,
            "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => Lang::Cpp,
            _ => return None,
        })
    }

    /// Stable language name used in finding metadata.
    pub fn name(self) -> &'static str {
        match self {
            Lang::Python => "python",
            Lang::Java => "java",
            Lang::Go => "go",
            Lang::JavaScript => "javascript",
            Lang::TypeScript | Lang::Tsx => "typescript",
            Lang::CSharp => "csharp",
            Lang::C => "c",
            Lang::Cpp => "cpp",
        }
    }

    fn grammar(self) -> tree_sitter::Language {
        match self {
            Lang::Python => tree_sitter_python::LANGUAGE.into(),
            Lang::Java => tree_sitter_java::LANGUAGE.into(),
            Lang::Go => tree_sitter_go::LANGUAGE.into(),
            Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Lang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Lang::C => tree_sitter_c::LANGUAGE.into(),
            Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
        }
    }

    fn is_js(self) -> bool {
        matches!(self, Lang::JavaScript | Lang::TypeScript | Lang::Tsx)
    }

    fn is_c(self) -> bool {
        matches!(self, Lang::C | Lang::Cpp)
    }
}

/// True if the extension has a syntax-aware analyzer.
pub fn supports_ext(ext: &str) -> bool {
    Lang::from_ext(ext).is_some()
}

/// True if the extension's syntax analysis covers only a known API set (the
/// C / C++ OpenSSL-family rules), so the line regexes still run on the lines
/// without a call-site finding.
pub fn regex_supplement(ext: &str) -> bool {
    Lang::from_ext(ext).is_some_and(Lang::is_c)
}

/// How an algorithm or key-size argument was determined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// The API itself fixes the algorithm (`rsa.GenerateKey`, `hashlib.md5`).
    Api,
    /// A literal at the call site.
    Literal,
    /// A constant declared once in the same file.
    Constant,
    /// A constant defined in another scanned file (import, package, class,
    /// `#include`); the call's evidence names the defining file and line.
    CrossFile,
    /// A parameter, variable, or expression we cannot resolve statically.
    Unresolved,
}

impl Resolution {
    pub fn as_str(self) -> &'static str {
        match self {
            Resolution::Api => "api",
            Resolution::Literal => "literal",
            Resolution::Constant => "constant",
            Resolution::CrossFile => "cross_file",
            Resolution::Unresolved => "unresolved",
        }
    }
}

/// Coarse algorithm family; drives the finding classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// MD5, MD4, SHA-1 (also SHA-1 based signatures).
    WeakHash,
    /// DES, 3DES, RC4, RC2, Blowfish, any ECB mode.
    WeakCipher,
    Rsa,
    Dsa,
    /// Elliptic-curve (ECDSA / ECDH) over a named curve.
    Ec,
    /// Finite-field Diffie-Hellman.
    Dh,
    /// Ed25519 / Ed448 / X25519 / X448.
    Modern,
    /// ML-KEM (FIPS 203) / Kyber.
    PqcKem,
    /// ML-DSA (FIPS 204) / SLH-DSA (FIPS 205) / Dilithium.
    PqcSig,
    /// A crypto API whose algorithm is chosen at runtime.
    Unknown,
}

/// One resolved crypto call site.
#[derive(Debug, Clone)]
pub struct CryptoCall {
    pub language: &'static str,
    /// Canonical API, e.g. `java.security.KeyPairGenerator.getInstance`.
    pub api: String,
    pub family: Family,
    /// Normalized algorithm, e.g. "RSA-1024", "ECDSA-P256", "MD5", "AES-ECB".
    /// `None` when the algorithm is selected at runtime.
    pub algorithm: Option<String>,
    pub key_size: Option<u32>,
    /// 1-based line / column of the call.
    pub line: u32,
    pub column: u32,
    /// The call expression, whitespace-collapsed and truncated.
    pub snippet: String,
    /// How the algorithm was determined.
    pub resolution: Resolution,
    /// How the key size was determined, when a key-size argument exists.
    pub key_size_resolution: Option<Resolution>,
    /// Extra evidence (e.g. the line of a separate `initialize(...)` call;
    /// `resolved_from` / `unresolved_reference` / `resolution_candidates` for
    /// constants looked up in other files).
    pub extra: Vec<(&'static str, String)>,
}

impl CryptoCall {
    /// The agility signal: is the algorithm fixed in code?
    pub fn hardcoded(&self) -> bool {
        self.resolution != Resolution::Unresolved
    }
}

/// Parse `source` as the language for `ext` and return its crypto call sites.
///
/// Returns `None` when the extension is unsupported or the file does not parse
/// well enough to trust (most of it is syntax errors) — the caller then falls
/// back to the regex scanner.
pub fn analyze(ext: &str, source: &str) -> Option<Vec<CryptoCall>> {
    analyze_in(ext, source, None).map(|a| a.calls)
}

/// One file's analysis: its call sites and its symbol table (kept by the
/// project so other files can resolve constants against it).
pub struct Analysis {
    pub calls: Vec<CryptoCall>,
    pub symbols: Arc<FileSymbols>,
}

/// [`analyze`], resolving references to other files through `resolver`.
pub fn analyze_in(ext: &str, source: &str, resolver: Option<&dyn Resolver>) -> Option<Analysis> {
    let (lang, tree) = parse(ext, source)?;
    let root = tree.root_node();
    let src = source.as_bytes();
    let symbols = Arc::new(code_symbols::extract(lang, root, src));
    let mut cx = Analyzer {
        lang,
        src,
        consts: HashMap::new(),
        imports: HashMap::new(),
        counts: HashMap::new(),
        params: HashSet::new(),
        symbols,
        resolver,
        evidence: RefCell::new(Vec::new()),
    };
    cx.collect_declarations(root);
    let calls = cx.run(root);
    Some(Analysis {
        calls,
        symbols: cx.symbols,
    })
}

/// The symbol table of a file, without call-site analysis.
pub fn symbols(ext: &str, source: &str) -> Option<FileSymbols> {
    let (lang, tree) = parse(ext, source)?;
    Some(code_symbols::extract(
        lang,
        tree.root_node(),
        source.as_bytes(),
    ))
}

/// Parse `source` for `ext`; `None` when unsupported or mostly syntax errors.
/// A `.h` header is tried as C, then as C++ when C does not parse cleanly.
fn parse(ext: &str, source: &str) -> Option<(Lang, Tree)> {
    let lang = Lang::from_ext(ext)?;
    let run = |l: Lang| -> Option<Tree> {
        let mut parser = Parser::new();
        parser.set_language(&l.grammar()).ok()?;
        parser.parse(source, None)
    };
    let mut best = (lang, run(lang)?);
    if lang == Lang::C && ext.eq_ignore_ascii_case("h") && best.1.root_node().has_error() {
        if let Some(t) = run(Lang::Cpp) {
            if error_ratio(t.root_node()) < error_ratio(best.1.root_node()) {
                best = (Lang::Cpp, t);
            }
        }
    }
    let root = best.1.root_node();
    if root.has_error() && error_ratio(root) > 0.5 {
        return None;
    }
    Some(best)
}

/// Fraction of the file's bytes covered by ERROR / MISSING nodes.
fn error_ratio(root: Node) -> f64 {
    let total = (root.end_byte() - root.start_byte()).max(1) as f64;
    let mut bad = 0usize;
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.is_error() || n.is_missing() {
            bad += n.end_byte() - n.start_byte();
            continue;
        }
        if !n.has_error() {
            continue;
        }
        let mut cur = n.walk();
        stack.extend(n.children(&mut cur));
    }
    bad as f64 / total
}

// ---------------------------------------------------------------------------
// Algorithm-string classification
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Alg {
    family: Family,
    name: String,
    bits: Option<u32>,
}

fn alg(family: Family, name: impl Into<String>, bits: Option<u32>) -> Alg {
    Alg {
        family,
        name: name.into(),
        bits,
    }
}

/// Which API an algorithm string is passed to (changes its meaning: Java's
/// `Cipher.getInstance("AES")` means AES/ECB; `MessageDigest` "SHA" is SHA-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Generic,
    Cipher,
    NodeCipher,
    Digest,
    Signature,
    KeyPair,
    KeyAgreement,
    SecretKey,
}

/// Upper-case, alphanumerics only.
fn compact(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn weak_hash(s: &str) -> Option<Alg> {
    let name = match compact(s).as_str() {
        "MD5" => "MD5",
        "MD4" => "MD4",
        "MD2" => "MD2",
        "SHA1" | "SHA" => "SHA1",
        _ => return None,
    };
    Some(alg(Family::WeakHash, name, None))
}

/// ML-KEM / ML-DSA / SLH-DSA (and pre-standard Kyber / Dilithium) by name.
fn pqc_from_text(s: &str) -> Option<Alg> {
    let c = compact(s);
    let pick = |sets: &[&str]| sets.iter().find(|d| c.contains(**d)).map(|d| d.to_string());
    if c.contains("MLKEM") || c.contains("KYBER") {
        let base = if c.contains("MLKEM") {
            "ML-KEM"
        } else {
            "Kyber"
        };
        let name = match pick(&["1024", "768", "512"]) {
            Some(d) => format!("{base}-{d}"),
            None => base.to_string(),
        };
        return Some(alg(Family::PqcKem, name, None));
    }
    if c.contains("MLDSA") || c.contains("DILITHIUM") {
        let base = if c.contains("MLDSA") {
            "ML-DSA"
        } else {
            "Dilithium"
        };
        let name = match pick(&["44", "65", "87"]) {
            Some(d) => format!("{base}-{d}"),
            None => base.to_string(),
        };
        return Some(alg(Family::PqcSig, name, None));
    }
    if c.contains("SLHDSA") || c.contains("SPHINCS") {
        return Some(alg(Family::PqcSig, "SLH-DSA", None));
    }
    None
}

/// A named elliptic curve in any common spelling -> (canonical name, bits).
fn curve(s: &str) -> Option<(String, u32)> {
    let c = compact(s);
    // Most specific spellings first: "SECP256K1" and "BRAINPOOLP256R1" both
    // contain "P256".
    const TABLE: &[(&str, &str, u32)] = &[
        ("SECP256K1", "secp256k1", 256),
        ("BRAINPOOLP256", "brainpoolP256r1", 256),
        ("BRAINPOOLP384", "brainpoolP384r1", 384),
        ("BRAINPOOLP512", "brainpoolP512r1", 512),
        ("SECP160", "secp160r1", 160),
        ("SECP192R1", "P192", 192),
        ("PRIME192V1", "P192", 192),
        ("SECP224R1", "P224", 224),
        ("SECP256R1", "P256", 256),
        ("PRIME256V1", "P256", 256),
        ("SECP384R1", "P384", 384),
        ("SECP521R1", "P521", 521),
        ("SECT163", "sect163", 163),
        ("SECT233", "sect233", 233),
        ("SECT283", "sect283", 283),
        ("P192", "P192", 192),
        ("P224", "P224", 224),
        ("P256", "P256", 256),
        ("P384", "P384", 384),
        ("P521", "P521", 521),
    ];
    TABLE
        .iter()
        .find(|(k, _, _)| c.contains(k))
        .map(|(_, n, b)| (n.to_string(), *b))
}

/// Ed25519 / X25519 / Ed448 / X448 by name.
fn modern(s: &str) -> Option<Alg> {
    let c = compact(s);
    let name = if c.contains("ED25519") || c == "EDDSA" {
        "Ed25519"
    } else if c.contains("ED448") {
        "Ed448"
    } else if c.contains("X25519") || c.contains("CURVE25519") || c == "XDH" {
        "X25519"
    } else if c.contains("X448") {
        "X448"
    } else {
        return None;
    };
    Some(alg(Family::Modern, name, None))
}

/// Asymmetric key types as passed to key-pair generators.
fn key_type(s: &str) -> Option<Alg> {
    let c = compact(s);
    if c.starts_with("RSA") {
        return Some(alg(Family::Rsa, "RSA", None));
    }
    match c.as_str() {
        "DSA" => Some(alg(Family::Dsa, "DSA", None)),
        "EC" => Some(alg(Family::Ec, "EC", None)),
        "ECDSA" => Some(alg(Family::Ec, "ECDSA", None)),
        "ECDH" => Some(alg(Family::Ec, "ECDH", None)),
        "DH" | "DIFFIEHELLMAN" => Some(alg(Family::Dh, "DH", None)),
        _ => modern(&c),
    }
}

/// Key family named in a JCA signature algorithm ("...withRSA").
fn sig_key_family(k: &str) -> Option<(Family, &'static str)> {
    let c = compact(k);
    if c.contains("ECDSA") {
        Some((Family::Ec, "ECDSA"))
    } else if c.contains("RSA") {
        Some((Family::Rsa, "RSA"))
    } else if c.contains("DSA") {
        Some((Family::Dsa, "DSA"))
    } else if c.contains("ED25519") || c.contains("EDDSA") {
        Some((Family::Modern, "Ed25519"))
    } else {
        None
    }
}

/// A block / stream cipher plus mode. `default_ecb`: Java's `Cipher` defaults
/// a bare "AES" to AES/ECB/PKCS5Padding.
fn cipher_alg(a: &str, mode: Option<&str>, default_ecb: bool) -> Option<Alg> {
    let a = compact(a);
    let mode = mode.map(compact).filter(|m| !m.is_empty());
    let with_mode = |base: &str| match &mode {
        Some(m) => format!("{base}-{m}"),
        None => base.to_string(),
    };
    let weak = |n: String| Some(alg(Family::WeakCipher, n, None));
    match a.as_str() {
        "DES" => return weak(with_mode("DES")),
        "DESEDE" | "TRIPLEDES" | "3DES" | "DES3" | "TDEA" => return weak(with_mode("3DES")),
        "RC4" | "ARCFOUR" | "ARC4" => return weak("RC4".into()),
        "RC2" | "ARC2" => return weak(with_mode("RC2")),
        "BLOWFISH" => return weak(with_mode("Blowfish")),
        _ => {}
    }
    if a.starts_with("RSA") {
        return Some(alg(Family::Rsa, "RSA", None));
    }
    if a == "ECIES" {
        return Some(alg(Family::Ec, "ECIES", None));
    }
    let ecb = match &mode {
        Some(m) => m == "ECB",
        None => default_ecb,
    };
    if ecb && !a.is_empty() {
        let base = if a.starts_with("AES") { "AES" } else { &a };
        return weak(format!("{base}-ECB"));
    }
    None
}

/// OpenSSL / Node cipher names: "des-ede3-cbc", "aes-128-ecb", "rc4", "bf-cbc".
fn node_cipher(up: &str) -> Option<Alg> {
    let up = up.to_ascii_uppercase();
    let toks: Vec<&str> = up.split('-').collect();
    let first = toks.first().copied().unwrap_or("");
    let weak = Some(alg(Family::WeakCipher, up.clone(), None));
    match first {
        "DES" | "DES3" | "DESX" | "RC4" | "RC2" | "BF" | "BLOWFISH" | "CAST" | "CAST5" | "IDEA" => {
            weak
        }
        _ if toks.last() == Some(&"ECB") && toks.len() > 1 => weak,
        _ => None,
    }
}

fn parse_algorithm(s: &str, ctx: Ctx) -> Option<Alg> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(a) = pqc_from_text(s) {
        return Some(a);
    }
    let up = s.to_ascii_uppercase();
    if up.starts_with("PBEWITH") {
        let weak = ["MD5", "SHA1AND", "DES", "RC2", "RC4"]
            .iter()
            .any(|w| up.contains(w));
        return weak.then(|| alg(Family::WeakCipher, s, None));
    }
    if let Some(idx) = up.find("WITH").filter(|_| !up.contains('/')) {
        // JCA signature names: SHA1withRSA, SHA256withECDSA. (A '/' means a
        // cipher transformation such as RSA/ECB/OAEPWithSHA-256AndMGF1Padding.)
        let (h, k) = (&up[..idx], &up[idx + 4..]);
        let key = sig_key_family(k);
        if let Some(wh) = weak_hash(h) {
            let name = match key {
                Some((_, kn)) => format!("{kn}-{}", wh.name),
                None => wh.name,
            };
            return Some(alg(Family::WeakHash, name, None));
        }
        return key.map(|(f, kn)| alg(f, format!("{kn}-{}", compact(h)), None));
    }
    match ctx {
        Ctx::Digest => weak_hash(&up),
        Ctx::Cipher | Ctx::SecretKey => {
            let mut parts = up.split('/');
            let a = parts.next().unwrap_or("");
            cipher_alg(a, parts.next(), ctx == Ctx::Cipher)
        }
        Ctx::NodeCipher => node_cipher(&up),
        Ctx::Signature => {
            if let Some(rest) = up.strip_prefix("RSA-") {
                return weak_hash(rest)
                    .map(|wh| alg(Family::WeakHash, format!("RSA-{}", wh.name), None));
            }
            weak_hash(&up).or_else(|| key_type(&up))
        }
        Ctx::KeyAgreement => match compact(&up).as_str() {
            "ECDH" | "ECDHC" | "ECCDH" => Some(alg(Family::Ec, "ECDH", None)),
            "DH" | "DIFFIEHELLMAN" => Some(alg(Family::Dh, "DH", None)),
            _ => modern(&up),
        },
        Ctx::KeyPair => key_type(&up),
        Ctx::Generic => weak_hash(&up)
            .or_else(|| key_type(&up))
            .or_else(|| node_cipher(&up))
            .or_else(|| {
                up.contains('/')
                    .then(|| {
                        let mut parts = up.split('/');
                        let a = parts.next().unwrap_or("");
                        cipher_alg(a, parts.next(), false)
                    })
                    .flatten()
            }),
    }
}

/// RFC 2409 / 3526 MODP groups as named by Node's `getDiffieHellman`.
fn modp_bits(s: &str) -> Option<u32> {
    Some(match compact(s).as_str() {
        "MODP1" => 768,
        "MODP2" => 1024,
        "MODP5" => 1536,
        "MODP14" => 2048,
        "MODP15" => 3072,
        "MODP16" => 4096,
        "MODP17" => 6144,
        "MODP18" => 8192,
        _ => return None,
    })
}

pub(super) fn parse_int(t: &str) -> Option<i64> {
    let t: String = t.trim().chars().filter(|c| *c != '_').collect();
    let t = t.trim_end_matches(['L', 'l', 'U', 'u']);
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return i64::from_str_radix(h, 16).ok();
    }
    t.parse().ok()
}

pub(super) fn strip_quotes(t: &str) -> String {
    let t = t.trim();
    // Prefixes: Python r/b/u, C# @ / $ (interpolated strings are rejected earlier).
    let unprefixed = t.trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == '@');
    let t = if unprefixed.starts_with(['"', '\'', '`']) {
        unprefixed
    } else {
        t
    };
    for q in ["\"\"\"", "'''", "\"", "'", "`"] {
        if t.len() >= 2 * q.len() && t.starts_with(q) && t.ends_with(q) {
            return t[q.len()..t.len() - q.len()].to_string();
        }
    }
    t.to_string()
}

fn collapse(t: &str, max: usize) -> String {
    let s = t.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > max {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}...")
    } else {
        s
    }
}

// ---------------------------------------------------------------------------
// Tree walking
// ---------------------------------------------------------------------------

/// A literal constant value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lit {
    Str(String),
    Int(i64),
}

/// A literal string / integer node.
pub(super) fn literal_of(n: Node, src: &[u8]) -> Option<Lit> {
    let text = || n.utf8_text(src).unwrap_or("");
    match n.kind() {
        "integer"
        | "decimal_integer_literal"
        | "hex_integer_literal"
        | "int_literal"
        | "number"
        | "number_literal"
        | "integer_literal" => parse_int(text()).map(Lit::Int),
        "string"
        | "string_literal"
        | "interpreted_string_literal"
        | "raw_string_literal"
        | "verbatim_string_literal"
        | "template_string" => {
            let interpolated = named_children(n).iter().any(|c| {
                matches!(
                    c.kind(),
                    "interpolation" | "template_substitution" | "string_interpolation"
                )
            });
            if interpolated {
                None
            } else {
                Some(Lit::Str(strip_quotes(text())))
            }
        }
        "parenthesized_expression" => named_children(n).first().and_then(|c| literal_of(*c, src)),
        _ => None,
    }
}

/// An evaluated argument.
#[derive(Debug, Clone)]
enum Val {
    Str(String, Resolution),
    Int(i64, Resolution),
    /// An identifier we could not resolve to a literal.
    Unresolved,
    /// Some other expression (a call, member access, object literal ...),
    /// carried as whitespace-free text.
    Expr(String),
}

struct Call<'t> {
    node: Node<'t>,
    /// Whitespace-free callee text (`crypto.generateKeyPairSync`, type name for
    /// `new`).
    callee: String,
    /// Last callee segment (method or type name).
    method: String,
    /// Everything before the last `.` (empty for a bare call).
    receiver: String,
    /// Last segment of `receiver`.
    recv_last: String,
    /// First segment of the callee (Go package alias).
    root: String,
    args: Vec<(Option<String>, Node<'t>)>,
    assigned_to: Option<String>,
    is_new: bool,
}

/// What a rule found at one call site.
struct Hit {
    api: String,
    alg: Option<Alg>,
    alg_res: Resolution,
    /// Key size: value (if resolved) and how it was resolved.
    size: Option<(Option<u32>, Resolution)>,
    extra: Vec<(&'static str, String)>,
}

impl Hit {
    fn api(api: impl Into<String>, a: Alg) -> Hit {
        Hit {
            api: api.into(),
            alg: Some(a),
            alg_res: Resolution::Api,
            size: None,
            extra: vec![],
        }
    }

    fn sized(mut self, size: Option<(Option<u32>, Resolution)>) -> Hit {
        self.size = size;
        self
    }
}

/// Result of evaluating an algorithm-name argument.
enum AlgArg {
    Found(Alg, Resolution),
    /// Resolved, but not a crypto algorithm we report (e.g. "SHA-256").
    NotReported,
    Unresolved,
    Missing,
}

struct Analyzer<'a> {
    lang: Lang,
    src: &'a [u8],
    /// Same-file constants declared exactly once with a literal value.
    consts: HashMap<String, Lit>,
    /// Go import alias -> import path.
    imports: HashMap<String, String>,
    /// How often each name is declared / assigned anywhere in the file.
    counts: HashMap<String, usize>,
    /// Parameter and loop / pattern bindings (they shadow other files' names).
    params: HashSet<String>,
    /// This file's symbol table (imports, module-level constants).
    symbols: Arc<FileSymbols>,
    /// Project-level resolution of names defined in other files.
    resolver: Option<&'a dyn Resolver>,
    /// Evidence recorded while evaluating the current call's arguments.
    evidence: RefCell<Vec<(&'static str, String)>>,
}

pub(super) fn named_children(n: Node) -> Vec<Node> {
    let mut cur = n.walk();
    n.named_children(&mut cur).collect()
}

fn preorder<'t>(root: Node<'t>, mut f: impl FnMut(Node<'t>)) {
    walk(root, |n| {
        f(n);
        true
    });
}

/// Pre-order walk over the named nodes under `root` (a cursor, no per-node
/// allocation); `f` returning `false` skips that node's subtree.
pub(super) fn walk<'t>(root: Node<'t>, mut f: impl FnMut(Node<'t>) -> bool) {
    let mut cur = root.walk();
    loop {
        let n = cur.node();
        let descend = if n.is_named() {
            f(n)
        } else {
            n.child_count() > 0
        };
        if descend && cur.goto_first_child() {
            continue;
        }
        loop {
            if cur.node().id() == root.id() {
                return;
            }
            if cur.goto_next_sibling() {
                break;
            }
            if !cur.goto_parent() {
                return;
            }
        }
    }
}

impl<'a> Analyzer<'a> {
    fn text(&self, n: Node) -> &'a str {
        n.utf8_text(self.src).unwrap_or("")
    }

    fn tight(&self, n: Node) -> String {
        self.text(n)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    // ----- declarations -------------------------------------------------

    fn collect_declarations(&mut self, root: Node) {
        let mut seen: HashMap<String, (usize, Option<Lit>)> = HashMap::new();
        let mut record = |name: String, lit: Option<Lit>| {
            if name.is_empty() {
                return;
            }
            match seen.get_mut(&name) {
                // Declared twice (or reassigned): ambiguous, never propagate.
                Some(v) => *v = (v.0 + 1, None),
                None => {
                    seen.insert(name, (1, lit));
                }
            }
        };
        let mut imports = HashMap::new();
        let mut params: HashSet<String> = HashSet::new();
        let src = self.src;
        preorder(root, |n| {
            let kind = n.kind();
            // Parameters, loop variables and catch / pattern bindings.
            let bound: Option<Node> = match kind {
                "parameters" | "lambda_parameters" | "formal_parameters" => Some(n),
                "formal_parameter"
                | "catch_formal_parameter"
                | "enhanced_for_statement"
                | "parameter"
                | "catch_declaration"
                | "default_parameter"
                | "typed_default_parameter" => n.child_by_field_name("name"),
                "parameter_declaration" | "variadic_parameter_declaration" => {
                    if self.lang.is_c() {
                        n.child_by_field_name("declarator")
                    } else {
                        let mut cur = n.walk();
                        for c in n.children_by_field_name("name", &mut cur) {
                            params.insert(self.text(c).to_string());
                        }
                        None
                    }
                }
                "spread_parameter" => named_children(n)
                    .into_iter()
                    .find(|c| c.kind() == "variable_declarator")
                    .and_then(|d| d.child_by_field_name("name")),
                "for_statement" | "for_in_clause" | "for_in_statement" | "range_clause"
                | "foreach_statement" => n.child_by_field_name("left"),
                "catch_clause" => n.child_by_field_name("parameter"),
                "as_pattern_target" | "named_expression" => Some(n),
                "lambda_expression" => n.child_by_field_name("parameters"),
                "arrow_function" => n.child_by_field_name("parameter"),
                _ => None,
            };
            if let Some(b) = bound {
                if self.lang.is_c() {
                    let mut stack = vec![b];
                    while let Some(x) = stack.pop() {
                        if x.kind() == "identifier" {
                            params.insert(self.text(x).to_string());
                        }
                        stack.extend(named_children(x));
                    }
                } else if b.kind() == "named_expression" {
                    if let Some(nm) = b.child_by_field_name("name") {
                        params.insert(self.text(nm).to_string());
                    }
                } else {
                    params.extend(pattern_names(b, src));
                    if b.kind() == "inferred_parameters" {
                        for c in named_children(b) {
                            params.insert(self.text(c).to_string());
                        }
                    }
                }
            }
            match (self.lang, kind) {
                (Lang::Python, "assignment") => {
                    if let (Some(l), Some(r)) = (
                        n.child_by_field_name("left"),
                        n.child_by_field_name("right"),
                    ) {
                        if l.kind() == "identifier" {
                            record(self.text(l).to_string(), self.literal(r));
                        }
                    }
                }
                (Lang::Python, "augmented_assignment") => {
                    if let Some(l) = n.child_by_field_name("left") {
                        record(self.text(l).to_string(), None);
                    }
                }
                (_, "variable_declarator") => {
                    let Some(name) = n.child_by_field_name("name") else {
                        return;
                    };
                    if name.kind() != "identifier" {
                        return;
                    }
                    let value = n.child_by_field_name("value").or_else(|| {
                        // C#: `int Bits = 1024` — the value is an unnamed-field child.
                        named_children(n).into_iter().rfind(|c| c.id() != name.id())
                    });
                    // `const cfg = require('./cfg')` is an import binding.
                    if self.lang.is_js() && value.is_some_and(|v| self.is_require(v)) {
                        return;
                    }
                    record(
                        self.text(name).to_string(),
                        value.and_then(|v| self.literal(v)),
                    );
                }
                (Lang::Go, "const_spec" | "var_spec") => {
                    let mut cur = n.walk();
                    let names: Vec<Node> = n.children_by_field_name("name", &mut cur).collect();
                    let vals = n
                        .child_by_field_name("value")
                        .map(named_children)
                        .unwrap_or_default();
                    for (i, name) in names.iter().enumerate() {
                        let lit = (names.len() == vals.len())
                            .then(|| self.literal(vals[i]))
                            .flatten();
                        record(self.text(*name).to_string(), lit);
                    }
                }
                (Lang::C | Lang::Cpp, "preproc_def") => {
                    if let Some(name) = n.child_by_field_name("name") {
                        let lit = n.child_by_field_name("value").and_then(|v| {
                            match code_symbols::value_of_macro(self.text(v)) {
                                code_symbols::Value::Lit(l) => Some(l),
                                _ => None,
                            }
                        });
                        record(self.text(name).to_string(), lit);
                    }
                }
                (Lang::C | Lang::Cpp, "init_declarator") => {
                    let mut d = n.child_by_field_name("declarator");
                    while let Some(x) = d.filter(|x| x.kind() != "identifier") {
                        d = x.child_by_field_name("declarator");
                    }
                    if let Some(name) = d {
                        let lit = n.child_by_field_name("value").and_then(|v| self.literal(v));
                        record(self.text(name).to_string(), lit);
                    }
                }
                (Lang::C | Lang::Cpp, "enumerator") => {
                    if let Some(name) = n.child_by_field_name("name") {
                        let lit = n.child_by_field_name("value").and_then(|v| self.literal(v));
                        record(self.text(name).to_string(), lit);
                    }
                }
                (Lang::Go, "short_var_declaration") => {
                    if let (Some(l), Some(r)) = (
                        n.child_by_field_name("left"),
                        n.child_by_field_name("right"),
                    ) {
                        let ls = named_children(l);
                        let rs = named_children(r);
                        for (i, id) in ls.iter().enumerate() {
                            let lit = (ls.len() == rs.len())
                                .then(|| self.literal(rs[i]))
                                .flatten();
                            record(self.text(*id).to_string(), lit);
                        }
                    }
                }
                (Lang::Go, "import_spec") => {
                    if let Some(p) = n.child_by_field_name("path") {
                        let path = strip_quotes(self.text(p));
                        let alias = n
                            .child_by_field_name("name")
                            .map(|a| self.text(a).to_string())
                            .unwrap_or_else(|| {
                                path.rsplit('/').next().unwrap_or(&path).to_string()
                            });
                        imports.insert(alias, path);
                    }
                }
                (_, "assignment_expression") => {
                    if let Some(l) = n.child_by_field_name("left") {
                        if l.kind() == "identifier" {
                            record(self.text(l).to_string(), None);
                        }
                    }
                }
                _ => {}
            }
        });
        // A name that is both imported and assigned here is never propagated.
        let symbols = self.symbols.clone();
        self.consts = seen
            .iter()
            .filter(|(k, _)| !symbols.binds(k) && !params.contains(*k))
            .filter_map(|(k, (_, v))| v.clone().map(|v| (k.clone(), v)))
            .collect();
        self.counts = seen.into_iter().map(|(k, (c, _))| (k, c)).collect();
        self.params = params;
        self.imports = imports;
    }

    /// `require('x')` or `require('x').y`.
    fn is_require(&self, v: Node) -> bool {
        let call = match v.kind() {
            "member_expression" => v.child_by_field_name("object"),
            _ => Some(v),
        };
        call.filter(|c| c.kind() == "call_expression")
            .and_then(|c| c.child_by_field_name("function"))
            .is_some_and(|f| self.text(f) == "require")
    }

    /// A literal string / integer node.
    fn literal(&self, n: Node) -> Option<Lit> {
        literal_of(n, self.src)
    }

    fn eval(&self, n: Node) -> Val {
        match n.kind() {
            "argument" | "parenthesized_expression" => {
                if let Some(last) = named_children(n).into_iter().last() {
                    return self.eval(last);
                }
            }
            "cast_expression" => {
                if let Some(v) = n.child_by_field_name("value") {
                    return self.eval(v);
                }
            }
            "identifier" => {
                let name = self.text(n);
                return match self.consts.get(name) {
                    Some(Lit::Str(s)) => Val::Str(s.clone(), Resolution::Constant),
                    Some(Lit::Int(i)) => Val::Int(*i, Resolution::Constant),
                    None => self
                        .external(&[name.to_string()])
                        .unwrap_or(Val::Unresolved),
                };
            }
            "attribute"
            | "member_expression"
            | "field_access"
            | "selector_expression"
            | "member_access_expression"
            | "qualified_identifier" => {
                if let Some(path) = code_symbols::ref_path(n, self.src) {
                    if let Some(v) = self.external(&path) {
                        return v;
                    }
                }
            }
            _ => {}
        }
        match self.literal(n) {
            Some(Lit::Str(s)) => Val::Str(s, Resolution::Literal),
            Some(Lit::Int(i)) => Val::Int(i, Resolution::Literal),
            None => Val::Expr(self.tight(n)),
        }
    }

    /// Resolve a name this file does not define as a literal constant through
    /// the project (imports, same package, includes). Records evidence.
    fn external(&self, path: &[String]) -> Option<Val> {
        let head = path.first()?;
        let declared = self.counts.get(head).copied().unwrap_or(0);
        if self.params.contains(head) {
            return None;
        }
        let imported = self.symbols.binds(head);
        let lookup_path: Vec<String> = if path.len() == 1 {
            match (declared, imported) {
                (0, _) => path.to_vec(),
                // Declared once here as a reference to another constant
                // (`KEY_SIZE = DEFAULT_BITS`, `static final int B = C.X;`).
                (1, false) => self.own_ref_key(head)?,
                _ => return None,
            }
        } else {
            // `cfg.bits` on a local (or re-assigned) variable is not another
            // file's constant.
            if declared > 0 {
                return None;
            }
            path.to_vec()
        };
        let sep = if self.lang.is_c() { "::" } else { "." };
        let Some(resolver) = self.resolver else {
            // Without a project, still use this file's own qualified
            // constants (`Constants.KEY_SIZE` in the same file, `cfg::BITS`).
            return match self
                .symbols
                .defs
                .get(&lookup_path.join(sep))
                .map(Vec::as_slice)
            {
                Some(
                    [code_symbols::Def {
                        value: code_symbols::Value::Lit(l),
                        ..
                    }],
                ) => Some(match l {
                    Lit::Int(i) => Val::Int(*i, Resolution::Constant),
                    Lit::Str(s) => Val::Str(s.clone(), Resolution::Constant),
                }),
                _ => None,
            };
        };
        let shown = path.join(sep);
        let note = |k: &'static str, v: String| self.evidence.borrow_mut().push((k, v));
        match resolver.resolve(&self.symbols, &lookup_path) {
            Lookup::Found {
                lit,
                origin,
                cross_file,
            } => {
                let res = if cross_file {
                    let shown_value = match &lit {
                        Lit::Int(i) => i.to_string(),
                        Lit::Str(s) => format!("\"{s}\""),
                    };
                    note(
                        "resolved_from",
                        format!(
                            "{shown} = {shown_value} ({}:{}, {})",
                            origin.file, origin.line, origin.name
                        ),
                    );
                    Resolution::CrossFile
                } else {
                    Resolution::Constant
                };
                Some(match lit {
                    Lit::Int(i) => Val::Int(i, res),
                    Lit::Str(s) => Val::Str(s, res),
                })
            }
            Lookup::Ambiguous(c) => {
                note(
                    "unresolved_reference",
                    format!("{shown}: ambiguous, candidates disagree"),
                );
                note("resolution_candidates", c.join("; "));
                None
            }
            Lookup::Opaque(o) => {
                note(
                    "unresolved_reference",
                    format!(
                        "{shown}: defined at {}:{} by a non-constant expression",
                        o.file, o.line
                    ),
                );
                None
            }
            Lookup::Failed(why) => {
                note("unresolved_reference", format!("{shown}: {why}"));
                None
            }
            Lookup::NotFound => None,
        }
    }

    /// The key of this file's single module- / class-level definition of
    /// `name` whose value refers to another constant.
    fn own_ref_key(&self, name: &str) -> Option<Vec<String>> {
        let dot = format!(".{name}");
        let colons = format!("::{name}");
        let mut hits = self.symbols.defs.iter().filter(|(k, defs)| {
            (k.as_str() == name || k.ends_with(&dot) || k.ends_with(&colons))
                && defs.len() == 1
                && matches!(defs[0].value, code_symbols::Value::Ref(_))
        });
        let (k, _) = hits.next()?;
        if hits.next().is_some() {
            return None;
        }
        let sep = if self.lang.is_c() { "::" } else { "." };
        Some(k.split(sep).map(str::to_string).collect())
    }

    fn alg_arg(&self, n: Option<Node>, ctx: Ctx) -> AlgArg {
        let Some(n) = n else {
            return AlgArg::Missing;
        };
        match self.eval(n) {
            Val::Str(s, res) => match parse_algorithm(&s, ctx) {
                Some(a) => AlgArg::Found(a, res),
                None => AlgArg::NotReported,
            },
            Val::Int(..) => AlgArg::NotReported,
            Val::Unresolved => AlgArg::Unresolved,
            Val::Expr(t) => match pqc_from_text(&t) {
                Some(a) => AlgArg::Found(a, Resolution::Literal),
                None => AlgArg::Unresolved,
            },
        }
    }

    /// Evaluate a key-size argument.
    fn size_arg(&self, n: Option<Node>) -> Option<(Option<u32>, Resolution)> {
        let n = n?;
        Some(match self.eval(n) {
            Val::Int(i, res) => (u32::try_from(i).ok(), res),
            Val::Str(s, res) => (s.trim().parse().ok(), res),
            _ => (None, Resolution::Unresolved),
        })
    }

    /// Curve argument -> (curve, bits, resolution).
    fn curve_arg(&self, n: Option<Node>) -> Option<(String, u32, Resolution)> {
        let n = n?;
        match self.eval(n) {
            Val::Str(s, res) => curve(&s).map(|(c, b)| (c, b, res)),
            Val::Expr(t) => curve(&t).map(|(c, b)| (c, b, Resolution::Literal)),
            _ => None,
        }
    }

    // ----- calls ----------------------------------------------------------

    fn call_of<'t>(&self, n: Node<'t>) -> Option<Call<'t>> {
        let kind = n.kind();
        let (callee, args_node, is_new) = match (self.lang, kind) {
            (Lang::Python, "call") => (
                self.tight(n.child_by_field_name("function")?),
                n.child_by_field_name("arguments"),
                false,
            ),
            (Lang::Java, "method_invocation") => {
                let name = self.tight(n.child_by_field_name("name")?);
                let callee = match n.child_by_field_name("object") {
                    Some(o) => format!("{}.{}", self.tight(o), name),
                    None => name,
                };
                (callee, n.child_by_field_name("arguments"), false)
            }
            (Lang::Java | Lang::CSharp, "object_creation_expression") => (
                self.tight(n.child_by_field_name("type")?),
                n.child_by_field_name("arguments"),
                true,
            ),
            (Lang::Go, "call_expression") | (Lang::CSharp, "invocation_expression") => (
                self.tight(n.child_by_field_name("function")?),
                n.child_by_field_name("arguments"),
                false,
            ),
            (l, "call_expression") if l.is_js() => (
                self.tight(n.child_by_field_name("function")?),
                n.child_by_field_name("arguments"),
                false,
            ),
            (l, "new_expression") if l.is_js() => (
                self.tight(n.child_by_field_name("constructor")?),
                n.child_by_field_name("arguments"),
                true,
            ),
            // C / C++: `f(...)`, `obj.m(...)`, `p->m(...)`, `ns::f(...)`.
            (l, "call_expression") if l.is_c() => {
                let f = self
                    .tight(n.child_by_field_name("function")?)
                    .replace("->", ".")
                    .replace("::", ".");
                (
                    f.trim_start_matches('.').to_string(),
                    n.child_by_field_name("arguments"),
                    false,
                )
            }
            _ => return None,
        };
        // Drop generic arguments for matching: `Foo<Bar>` -> `Foo`.
        let bare = match callee.find('<') {
            Some(i) if callee.ends_with('>') => callee[..i].to_string(),
            _ => callee.clone(),
        };
        let (receiver, method) = match bare.rsplit_once('.') {
            Some((r, m)) => (r.to_string(), m.to_string()),
            None => (String::new(), bare.clone()),
        };
        let recv_last = receiver
            .rsplit_once('.')
            .map(|(_, l)| l.to_string())
            .unwrap_or_else(|| receiver.clone());
        let root = bare.split('.').next().unwrap_or("").to_string();

        let mut args = Vec::new();
        if let Some(a) = args_node {
            for c in named_children(a) {
                match c.kind() {
                    "comment" => {}
                    "keyword_argument" => {
                        if let (Some(k), Some(v)) = (
                            c.child_by_field_name("name"),
                            c.child_by_field_name("value"),
                        ) {
                            args.push((Some(self.text(k).to_string()), v));
                        }
                    }
                    "argument" => {
                        let name = c
                            .child_by_field_name("name")
                            .map(|k| self.text(k).to_string());
                        args.push((name, c));
                    }
                    _ => args.push((None, c)),
                }
            }
        }
        Some(Call {
            node: n,
            callee,
            method,
            receiver,
            recv_last,
            root,
            args,
            assigned_to: self.assigned_to(n),
            is_new,
        })
    }

    fn assigned_to(&self, n: Node) -> Option<String> {
        let mut p = n.parent()?;
        if matches!(
            p.kind(),
            "expression_list"
                | "await_expression"
                | "parenthesized_expression"
                | "equals_value_clause"
        ) {
            p = p.parent()?;
        }
        let target = match p.kind() {
            "variable_declarator" => p.child_by_field_name("name"),
            "assignment" | "assignment_expression" | "short_var_declaration" => {
                p.child_by_field_name("left")
            }
            "var_spec" => p.child_by_field_name("name"),
            _ => None,
        }?;
        let t = self.tight(target);
        let first = t.split(',').next().unwrap_or("").to_string();
        (!first.is_empty()).then_some(first)
    }

    /// Positional argument `i` (ignoring keyword / named arguments).
    fn pos<'t>(&self, c: &Call<'t>, i: usize) -> Option<Node<'t>> {
        c.args
            .iter()
            .filter(|(k, _)| k.is_none())
            .nth(i)
            .map(|(_, n)| *n)
    }

    fn kw<'t>(&self, c: &Call<'t>, name: &str) -> Option<Node<'t>> {
        c.args
            .iter()
            .find(|(k, _)| k.as_deref() == Some(name))
            .map(|(_, n)| *n)
    }

    /// Value node of `key` in a JS object literal.
    fn obj_field<'t>(&self, obj: Option<Node<'t>>, key: &str) -> Option<Node<'t>> {
        let obj = obj?;
        if obj.kind() != "object" {
            return None;
        }
        named_children(obj).into_iter().find_map(|pair| {
            if pair.kind() != "pair" {
                return None;
            }
            let k = pair.child_by_field_name("key")?;
            (strip_quotes(self.text(k)) == key)
                .then(|| pair.child_by_field_name("value"))
                .flatten()
        })
    }

    fn run(&self, root: Node) -> Vec<CryptoCall> {
        let mut calls: Vec<Call> = Vec::new();
        let mut out = Vec::new();
        preorder(root, |n| {
            if let Some(c) = self.call_of(n) {
                calls.push(c);
            } else if self.lang == Lang::CSharp
                && n.kind() == "member_access_expression"
                && self.tight(n).ends_with("CipherMode.ECB")
            {
                let mut h = Hit::api(
                    "System.Security.Cryptography.CipherMode.ECB",
                    alg(Family::WeakCipher, "ECB", None),
                );
                h.alg_res = Resolution::Literal;
                out.push(self.finish(n, h));
            }
        });
        for c in &calls {
            self.evidence.borrow_mut().clear();
            let hits = self.rules(c, &calls);
            // Evidence of cross-file lookups made while evaluating this call.
            let mut evidence: Vec<(&'static str, String)> = Vec::new();
            for (k, v) in self.evidence.borrow_mut().drain(..) {
                match evidence.iter_mut().find(|(ek, _)| *ek == k) {
                    Some((_, ev)) if !ev.split("; ").any(|x| x == v) => {
                        ev.push_str("; ");
                        ev.push_str(&v);
                    }
                    Some(_) => {}
                    None => evidence.push((k, v)),
                }
            }
            for mut h in hits {
                h.extra.extend(evidence.iter().cloned());
                out.push(self.finish(c.node, h));
            }
        }
        if self.lang == Lang::Go {
            self.go_imports(root, &mut out);
        }
        // One finding per (line, column, algorithm): nested calls in a chain
        // can match the same thing twice.
        let mut seen = std::collections::HashSet::new();
        out.retain(|c| seen.insert((c.line, c.column, c.family as u8, c.algorithm.clone())));
        out.sort_by_key(|c| (c.line, c.column));
        out
    }

    fn finish(&self, node: Node, h: Hit) -> CryptoCall {
        let pos = node.start_position();
        let (family, mut name, bits) = match &h.alg {
            Some(a) => (a.family, Some(a.name.clone()), a.bits),
            None => (Family::Unknown, None, None),
        };
        let key_size = h.size.and_then(|(s, _)| s).or(bits);
        if let (Some(n), Some(k)) = (&name, key_size) {
            if matches!(family, Family::Rsa | Family::Dsa | Family::Dh)
                && !n.chars().any(|c| c.is_ascii_digit())
            {
                name = Some(format!("{n}-{k}"));
            }
        }
        CryptoCall {
            language: self.lang.name(),
            api: h.api,
            family,
            algorithm: name,
            key_size,
            line: pos.row as u32 + 1,
            column: pos.column as u32 + 1,
            snippet: collapse(self.text(node), 120),
            resolution: h.alg_res,
            key_size_resolution: h.size.map(|(_, r)| r),
            extra: h.extra,
        }
    }

    fn rules(&self, c: &Call, all: &[Call]) -> Vec<Hit> {
        let hit = match self.lang {
            Lang::Python => self.rules_python(c),
            Lang::Java => self.rules_java(c, all),
            Lang::Go => self.rules_go(c),
            Lang::CSharp => self.rules_csharp(c),
            Lang::C | Lang::Cpp => self.rules_c(c),
            _ => self.rules_js(c),
        };
        if let Some(h) = hit {
            return vec![h];
        }
        // Any language: a call into an ML-KEM / ML-DSA API is a PQC-positive
        // signal (CIRCL mlkem768, BC MLKEMKeyPairGenerator, pyca mlkem ...).
        if let Some(a) = pqc_from_text(&c.callee) {
            return vec![Hit::api(c.callee.clone(), a)];
        }
        vec![]
    }

    /// Build a hit from an algorithm-name argument; unresolved names become an
    /// `Unknown` (runtime-selected) hit when `report_unresolved`.
    fn hit_for_alg(&self, api: String, a: AlgArg, report_unresolved: bool) -> Option<Hit> {
        match a {
            AlgArg::Found(alg, res) => Some(Hit {
                api,
                alg: Some(alg),
                alg_res: res,
                size: None,
                extra: vec![],
            }),
            AlgArg::Unresolved if report_unresolved => Some(Hit {
                api,
                alg: None,
                alg_res: Resolution::Unresolved,
                size: None,
                extra: vec![],
            }),
            _ => None,
        }
    }

    /// EC key: name `{prefix}-{curve}` with the curve's bits when resolvable,
    /// otherwise a bare `{prefix}` whose size is unresolved.
    fn ec_hit(&self, api: String, prefix: &str, curve_node: Option<Node>) -> Hit {
        match self.curve_arg(curve_node) {
            Some((cv, bits, res)) => {
                Hit::api(api, alg(Family::Ec, format!("{prefix}-{cv}"), Some(bits)))
                    .sized(Some((Some(bits), res)))
            }
            None => Hit::api(api, alg(Family::Ec, prefix, None))
                .sized(curve_node.map(|_| (None, Resolution::Unresolved))),
        }
    }

    // ----- Python -------------------------------------------------------

    fn rules_python(&self, c: &Call) -> Option<Hit> {
        let (r, m) = (c.recv_last.as_str(), c.method.as_str());
        let hazmat = "cryptography.hazmat.primitives";
        let first_or = |i: usize, kw: &str| self.kw(c, kw).or_else(|| self.pos(c, i));
        Some(match (r, m) {
            ("rsa", "generate_private_key") => Hit::api(
                format!("{hazmat}.asymmetric.rsa.generate_private_key"),
                alg(Family::Rsa, "RSA", None),
            )
            .sized(self.size_arg(first_or(1, "key_size"))),
            ("dsa", "generate_private_key" | "generate_parameters") => Hit::api(
                format!("{hazmat}.asymmetric.dsa.{m}"),
                alg(Family::Dsa, "DSA", None),
            )
            .sized(self.size_arg(first_or(0, "key_size"))),
            ("ec", "generate_private_key") => self.ec_hit(
                format!("{hazmat}.asymmetric.ec.generate_private_key"),
                "EC",
                first_or(0, "curve"),
            ),
            ("dh", "generate_parameters") => Hit::api(
                format!("{hazmat}.asymmetric.dh.generate_parameters"),
                alg(Family::Dh, "DH", None),
            )
            .sized(self.size_arg(first_or(1, "key_size"))),
            (
                "X25519PrivateKey" | "Ed25519PrivateKey" | "X448PrivateKey" | "Ed448PrivateKey",
                "generate",
            ) => Hit::api(
                format!(
                    "{hazmat}.asymmetric.{}.{r}.generate",
                    r.trim_end_matches("PrivateKey").to_lowercase()
                ),
                modern(r)?,
            ),
            ("hashlib", "md5" | "sha1" | "md4") => Hit::api(format!("hashlib.{m}"), weak_hash(m)?),
            ("hashlib", "new") => self.hit_for_alg(
                "hashlib.new".into(),
                self.alg_arg(first_or(0, "name"), Ctx::Digest),
                false,
            )?,
            ("hashes", "MD5" | "SHA1") => Hit::api(format!("{hazmat}.hashes.{m}"), weak_hash(m)?),
            ("algorithms", "TripleDES" | "ARC4" | "Blowfish" | "CAST5" | "IDEA" | "SEED") => {
                let name = match m {
                    "TripleDES" => "3DES",
                    "ARC4" => "RC4",
                    other => other,
                };
                Hit::api(
                    format!("{hazmat}.ciphers.algorithms.{m}"),
                    alg(Family::WeakCipher, name, None),
                )
            }
            ("modes", "ECB") => Hit::api(
                format!("{hazmat}.ciphers.modes.ECB"),
                alg(Family::WeakCipher, "ECB", None),
            ),
            // PyCryptodome / PyCrypto.
            ("RSA", "generate") => Hit::api(
                "Crypto.PublicKey.RSA.generate",
                alg(Family::Rsa, "RSA", None),
            )
            .sized(self.size_arg(first_or(0, "bits"))),
            ("DSA", "generate") => Hit::api(
                "Crypto.PublicKey.DSA.generate",
                alg(Family::Dsa, "DSA", None),
            )
            .sized(self.size_arg(first_or(0, "bits"))),
            ("ECC", "generate") => self.ec_hit(
                "Crypto.PublicKey.ECC.generate".into(),
                "EC",
                self.kw(c, "curve"),
            ),
            ("DES" | "DES3" | "ARC4" | "ARC2" | "Blowfish" | "CAST", "new") => {
                let name = match r {
                    "DES3" => "3DES",
                    "ARC4" => "RC4",
                    "ARC2" => "RC2",
                    other => other,
                };
                Hit::api(
                    format!("Crypto.Cipher.{r}.new"),
                    alg(Family::WeakCipher, name, None),
                )
            }
            ("AES", "new") => {
                let ecb = c
                    .args
                    .iter()
                    .any(|(_, n)| self.tight(*n).ends_with("MODE_ECB"));
                if !ecb {
                    return None;
                }
                Hit::api(
                    "Crypto.Cipher.AES.new",
                    alg(Family::WeakCipher, "AES-ECB", None),
                )
            }
            ("MD5" | "MD4" | "SHA1" | "SHA", "new") => {
                Hit::api(format!("Crypto.Hash.{r}.new"), weak_hash(r)?)
            }
            ("oqs", "KeyEncapsulation" | "Signature") => self.hit_for_alg(
                format!("oqs.{m}"),
                self.alg_arg(self.pos(c, 0), Ctx::Generic),
                true,
            )?,
            _ => return None,
        })
    }

    // ----- Java ---------------------------------------------------------

    fn rules_java(&self, c: &Call, all: &[Call]) -> Option<Hit> {
        let m = c.method.as_str();
        if c.is_new {
            let t = m;
            return Some(match t {
                "MD5Digest" | "MD4Digest" | "SHA1Digest" => Hit::api(
                    format!("org.bouncycastle.crypto.digests.{t}"),
                    weak_hash(t.trim_end_matches("Digest"))?,
                ),
                "DESEngine" | "DESedeEngine" | "RC4Engine" | "RC2Engine" | "BlowfishEngine" => {
                    let name = match t {
                        "DESEngine" => "DES",
                        "DESedeEngine" => "3DES",
                        "RC4Engine" => "RC4",
                        "RC2Engine" => "RC2",
                        _ => "Blowfish",
                    };
                    Hit::api(
                        format!("org.bouncycastle.crypto.engines.{t}"),
                        alg(Family::WeakCipher, name, None),
                    )
                }
                "RSAKeyGenerationParameters" => Hit::api(
                    "org.bouncycastle.crypto.params.RSAKeyGenerationParameters",
                    alg(Family::Rsa, "RSA", None),
                )
                .sized(self.size_arg(self.pos(c, 2))),
                _ => return None,
            });
        }
        if m != "getInstance" {
            return None;
        }
        let r = c.recv_last.as_str();
        let (pkg, ctx) = match r {
            "KeyPairGenerator" => ("java.security", Ctx::KeyPair),
            "MessageDigest" => ("java.security", Ctx::Digest),
            "Signature" => ("java.security", Ctx::Signature),
            "Cipher" => ("javax.crypto", Ctx::Cipher),
            "KeyAgreement" => ("javax.crypto", Ctx::KeyAgreement),
            "KeyGenerator" => ("javax.crypto", Ctx::SecretKey),
            "KEM" => ("javax.crypto", Ctx::KeyPair),
            _ => return None,
        };
        let api = format!("{pkg}.{r}.getInstance");
        // Signature names ("SHA1withRSA") are parsed by the WITH rule; the
        // Signature context only matters for bare hash names.
        let arg = self.alg_arg(self.pos(c, 0), ctx);
        let report_unresolved = !matches!(ctx, Ctx::Digest | Ctx::SecretKey);
        let mut hit = self.hit_for_alg(api, arg, report_unresolved)?;
        if r == "KeyPairGenerator" {
            self.java_initialize(c, all, &mut hit);
        }
        Some(hit)
    }

    /// `kpg = KeyPairGenerator.getInstance(..); kpg.initialize(1024)` — link
    /// the size / curve passed to `initialize` back to the generator.
    fn java_initialize(&self, c: &Call, all: &[Call], hit: &mut Hit) {
        let Some(var) = &c.assigned_to else {
            return;
        };
        let Some(init) = all
            .iter()
            .find(|o| !o.is_new && o.method == "initialize" && &o.receiver == var)
        else {
            return;
        };
        hit.extra.push((
            "initialize_line",
            (init.node.start_position().row + 1).to_string(),
        ));
        let Some(arg) = self.pos(init, 0) else {
            return;
        };
        // `initialize(new ECGenParameterSpec("secp256r1"))` /
        // `initialize(new RSAKeyGenParameterSpec(1024, F4))`.
        if arg.kind() == "object_creation_expression" {
            let spec = self.call_of(arg);
            let first = spec.as_ref().and_then(|s| self.pos(s, 0));
            let is_curve = spec.as_ref().is_some_and(|s| {
                s.method.contains("GenParameterSpec") && !s.method.contains("RSA")
            });
            if is_curve {
                if let Some(Val::Str(s, res)) = first.map(|f| self.eval(f)) {
                    if let Some((cv, bits)) = curve(&s) {
                        let prefix = hit.alg.as_ref().map(|a| a.name.clone()).unwrap_or_default();
                        hit.alg = Some(alg(Family::Ec, format!("{prefix}-{cv}"), Some(bits)));
                        hit.size = Some((Some(bits), res));
                    } else if let Some(a) = modern(&s) {
                        hit.alg = Some(a);
                    }
                    return;
                }
                hit.size = Some((None, Resolution::Unresolved));
                return;
            }
            hit.size = self.size_arg(first);
            return;
        }
        let size = self.size_arg(Some(arg));
        if let (Some(a), Some((Some(bits), _))) = (&mut hit.alg, size) {
            if a.family == Family::Ec {
                // `initialize(256)` on an EC generator picks the matching NIST curve.
                a.name = format!("{}-P{bits}", a.name);
                a.bits = Some(bits);
            }
        }
        hit.size = size;
    }

    // ----- Go -----------------------------------------------------------

    fn go_pkg(&self, alias: &str) -> (String, String) {
        match self.imports.get(alias) {
            Some(p) => (p.rsplit('/').next().unwrap_or(p).to_string(), p.clone()),
            None => (alias.to_string(), format!("crypto/{alias}")),
        }
    }

    fn rules_go(&self, c: &Call) -> Option<Hit> {
        let (pkg, path) = self.go_pkg(&c.root);
        let m = c.method.as_str();
        // Only direct `pkg.Func(...)` calls, except ecdh's `ecdh.P256().GenerateKey`.
        let direct = c.receiver == c.root;
        let api = format!("{path}.{m}");
        Some(match (pkg.as_str(), m) {
            ("rsa", "GenerateKey") if direct => {
                Hit::api(api, alg(Family::Rsa, "RSA", None)).sized(self.size_arg(self.pos(c, 1)))
            }
            ("rsa", "GenerateMultiPrimeKey") if direct => {
                Hit::api(api, alg(Family::Rsa, "RSA", None)).sized(self.size_arg(self.pos(c, 2)))
            }
            ("ecdsa", "GenerateKey") if direct => self.ec_hit(api, "ECDSA", self.pos(c, 0)),
            ("ecdh", "GenerateKey") if !direct => {
                let api = format!(
                    "{path}.{}.GenerateKey",
                    c.receiver.get(c.root.len() + 1..).unwrap_or("")
                );
                if let Some(a) = modern(&c.receiver) {
                    Hit::api(api, a)
                } else {
                    match curve(&c.receiver) {
                        Some((cv, bits)) => {
                            Hit::api(api, alg(Family::Ec, format!("ECDH-{cv}"), Some(bits)))
                                .sized(Some((Some(bits), Resolution::Api)))
                        }
                        None => Hit::api(api, alg(Family::Ec, "ECDH", None)),
                    }
                }
            }
            ("ed25519", "GenerateKey" | "NewKeyFromSeed") if direct => {
                Hit::api(api, alg(Family::Modern, "Ed25519", None))
            }
            ("dsa", "GenerateParameters") if direct => {
                // dsa.L1024N160 / L2048N224 / L2048N256 / L3072N256
                let sizes = self.pos(c, 2).map(|n| self.tight(n));
                let bits = sizes.as_deref().and_then(|s| {
                    let l = s
                        .rsplit_once(".L")
                        .map(|(_, r)| r)
                        .or_else(|| s.strip_prefix('L'))?;
                    l.split('N').next()?.parse().ok()
                });
                let res = if bits.is_some() {
                    Resolution::Literal
                } else {
                    Resolution::Unresolved
                };
                Hit::api(api, alg(Family::Dsa, "DSA", None)).sized(Some((bits, res)))
            }
            ("des", "NewCipher") if direct => Hit::api(api, alg(Family::WeakCipher, "DES", None)),
            ("des", "NewTripleDESCipher") if direct => {
                Hit::api(api, alg(Family::WeakCipher, "3DES", None))
            }
            ("rc4", "NewCipher") if direct => Hit::api(api, alg(Family::WeakCipher, "RC4", None)),
            ("blowfish" | "cast5", "NewCipher" | "NewSaltedCipher") if direct => {
                Hit::api(api, alg(Family::WeakCipher, pkg.clone(), None))
            }
            ("md5" | "sha1" | "md4", "New" | "Sum") if direct => Hit::api(api, weak_hash(&pkg)?),
            ("mlkem", _) if direct => Hit::api(
                api,
                pqc_from_text(&format!("mlkem{m}")).unwrap_or(alg(Family::PqcKem, "ML-KEM", None)),
            ),
            ("mldsa", _) if direct => Hit::api(
                api,
                pqc_from_text(&format!("mldsa{m}")).unwrap_or(alg(Family::PqcSig, "ML-DSA", None)),
            ),
            _ => return None,
        })
    }

    /// Go imports of broken / PQC packages that no call-site finding covers
    /// (e.g. the package is only used through a type or passed along).
    fn go_imports(&self, root: Node, out: &mut Vec<CryptoCall>) {
        let mut specs = Vec::new();
        preorder(root, |n| {
            if n.kind() == "import_spec" {
                specs.push(n);
            }
        });
        for n in specs {
            let Some(p) = n.child_by_field_name("path") else {
                continue;
            };
            let path = strip_quotes(self.text(p));
            let a = match path.as_str() {
                "crypto/des" => alg(Family::WeakCipher, "DES", None),
                "crypto/rc4" => alg(Family::WeakCipher, "RC4", None),
                "crypto/md5" => alg(Family::WeakHash, "MD5", None),
                "crypto/sha1" => alg(Family::WeakHash, "SHA1", None),
                "crypto/dsa" => alg(Family::Dsa, "DSA", None),
                "golang.org/x/crypto/md4" => alg(Family::WeakHash, "MD4", None),
                "golang.org/x/crypto/blowfish" => alg(Family::WeakCipher, "Blowfish", None),
                "crypto/mlkem" => alg(Family::PqcKem, "ML-KEM", None),
                "crypto/mldsa" => alg(Family::PqcSig, "ML-DSA", None),
                _ => continue,
            };
            let prefix = format!("{path}.");
            if out.iter().any(|c| c.api.starts_with(&prefix)) {
                continue;
            }
            out.push(self.finish(n, Hit::api(format!("import {path}"), a)));
        }
    }

    // ----- JavaScript / TypeScript ----------------------------------------

    fn rules_js(&self, c: &Call) -> Option<Hit> {
        if c.is_new {
            return None;
        }
        let (r, m) = (c.recv_last.as_str(), c.method.as_str());
        let node = |f: &str| format!("node:crypto.{f}");
        let opts = self.pos(c, 1);
        Some(match m {
            // node-forge: forge.pki.rsa.generateKeyPair({bits: 1024}) / (1024)
            "generateKeyPair" | "generateKeyPairSync" if r == "rsa" => {
                let a0 = self.pos(c, 0);
                let size = match a0.map(|n| n.kind()) {
                    Some("object") => self.size_arg(self.obj_field(a0, "bits")),
                    _ => self.size_arg(a0),
                };
                Hit::api(
                    "node-forge.pki.rsa.generateKeyPair",
                    alg(Family::Rsa, "RSA", None),
                )
                .sized(size)
            }
            "generateKeyPair" | "generateKeyPairSync" => {
                let arg = self.alg_arg(self.pos(c, 0), Ctx::KeyPair);
                let mut h = self.hit_for_alg(node(m), arg, true)?;
                if let Some(a) = h.alg.clone() {
                    match a.family {
                        Family::Rsa | Family::Dsa => {
                            h.size = self.size_arg(self.obj_field(opts, "modulusLength"));
                        }
                        Family::Ec => {
                            let hc = self.ec_hit(
                                h.api.clone(),
                                "EC",
                                self.obj_field(opts, "namedCurve"),
                            );
                            h.alg = hc.alg;
                            h.size = hc.size;
                        }
                        Family::Dh => {
                            if let Some(g) = self.obj_field(opts, "group") {
                                if let Val::Str(s, res) = self.eval(g) {
                                    h.size = Some((modp_bits(&s), res));
                                }
                            } else {
                                h.size = self.size_arg(self.obj_field(opts, "primeLength"));
                            }
                        }
                        _ => {}
                    }
                }
                h
            }
            "createHash" => {
                self.hit_for_alg(node(m), self.alg_arg(self.pos(c, 0), Ctx::Digest), false)?
            }
            "hash" if r == "crypto" => {
                self.hit_for_alg(node(m), self.alg_arg(self.pos(c, 0), Ctx::Digest), false)?
            }
            "createCipheriv" | "createDecipheriv" | "createCipher" | "createDecipher" => self
                .hit_for_alg(
                    node(m),
                    self.alg_arg(self.pos(c, 0), Ctx::NodeCipher),
                    false,
                )?,
            "createSign" | "createVerify" => {
                self.hit_for_alg(node(m), self.alg_arg(self.pos(c, 0), Ctx::Signature), false)?
            }
            "createECDH" => self.ec_hit(node(m), "ECDH", self.pos(c, 0)),
            "createDiffieHellman" => {
                let a0 = self.pos(c, 0);
                let size = match a0.map(|n| self.eval(n)) {
                    Some(Val::Int(i, res)) => Some((u32::try_from(i).ok(), res)),
                    Some(_) => Some((None, Resolution::Unresolved)),
                    None => None,
                };
                Hit::api(node(m), alg(Family::Dh, "DH", None)).sized(size)
            }
            "getDiffieHellman" | "createDiffieHellmanGroup" => {
                let size = match self.pos(c, 0).map(|n| self.eval(n)) {
                    Some(Val::Str(s, res)) => Some((modp_bits(&s), res)),
                    _ => Some((None, Resolution::Unresolved)),
                };
                Hit::api(node(m), alg(Family::Dh, "DH", None)).sized(size)
            }
            // WebCrypto: subtle.generateKey({name: 'RSA-PSS', modulusLength: 2048, ...})
            "generateKey" if r == "subtle" => {
                let a0 = self.pos(c, 0);
                let (name_node, params) = match a0.map(|n| n.kind()) {
                    Some("object") => (self.obj_field(a0, "name"), a0),
                    _ => (a0, None),
                };
                let mut h = self.hit_for_alg(
                    "SubtleCrypto.generateKey".into(),
                    self.alg_arg(name_node, Ctx::KeyPair),
                    true,
                )?;
                match h.alg.as_ref().map(|a| a.family) {
                    Some(Family::Rsa) => {
                        h.size = self.size_arg(self.obj_field(params, "modulusLength"));
                    }
                    Some(Family::Ec) => {
                        let prefix = h.alg.as_ref().map(|a| a.name.clone()).unwrap_or_default();
                        let hc = self.ec_hit(
                            h.api.clone(),
                            &prefix,
                            self.obj_field(params, "namedCurve"),
                        );
                        h.alg = hc.alg;
                        h.size = hc.size;
                    }
                    _ => {}
                }
                h
            }
            _ => return None,
        })
    }

    // ----- C / C++ (OpenSSL, mbedTLS, wolfSSL, liboqs) --------------------

    fn rules_c(&self, c: &Call) -> Option<Hit> {
        // Library functions are free functions (`::f` / `ns::f` included).
        let f = c.method.as_str();
        let rsa = || alg(Family::Rsa, "RSA", None);
        let dsa = || alg(Family::Dsa, "DSA", None);
        let dh = || alg(Family::Dh, "DH", None);
        let weak = |n: &str| alg(Family::WeakCipher, n, None);
        let sized = |a: Alg, i: usize| Hit::api(f, a).sized(self.size_arg(self.pos(c, i)));
        Some(match f {
            "RSA_generate_key" | "EVP_RSA_gen" => sized(rsa(), 0),
            "RSA_generate_key_ex"
            | "RSA_generate_multi_prime_key"
            | "EVP_PKEY_CTX_set_rsa_keygen_bits"
            | "wc_MakeRsaKey" => sized(rsa(), 1),
            "mbedtls_rsa_gen_key" => sized(rsa(), 3),
            "DSA_generate_parameters" => sized(dsa(), 0),
            "DSA_generate_parameters_ex" | "EVP_PKEY_CTX_set_dsa_paramgen_bits" => sized(dsa(), 1),
            "DH_generate_parameters" => sized(dh(), 0),
            "DH_generate_parameters_ex" | "EVP_PKEY_CTX_set_dh_paramgen_prime_len" => {
                sized(dh(), 1)
            }
            "EC_KEY_new_by_curve_name" | "EC_GROUP_new_by_curve_name" => {
                self.c_curve_hit(f, self.pos(c, 0))
            }
            "EVP_PKEY_CTX_set_ec_paramgen_curve_nid" => self.c_curve_hit(f, self.pos(c, 1)),
            "EVP_EC_gen" => self.ec_hit(f.into(), "EC", self.pos(c, 0)),
            // EVP_PKEY_Q_keygen(libctx, propq, "RSA", (size_t)bits) / ("EC", "P-256").
            "EVP_PKEY_Q_keygen" => {
                let mut h =
                    self.hit_for_alg(f.into(), self.alg_arg(self.pos(c, 2), Ctx::KeyPair), true)?;
                match h.alg.as_ref().map(|a| a.family) {
                    Some(Family::Rsa) => h.size = self.size_arg(self.pos(c, 3)),
                    Some(Family::Ec) => {
                        let hc = self.ec_hit(h.api.clone(), "EC", self.pos(c, 3));
                        h.alg = hc.alg;
                        h.size = hc.size;
                    }
                    _ => {}
                }
                h
            }
            "EVP_md5"
            | "EVP_md4"
            | "EVP_sha1"
            | "EVP_md5_sha1"
            | "MD5"
            | "MD5_Init"
            | "MD4"
            | "MD4_Init"
            | "SHA1"
            | "SHA1_Init"
            | "mbedtls_md5"
            | "mbedtls_md5_starts"
            | "mbedtls_sha1"
            | "mbedtls_sha1_starts"
            | "wc_InitMd5"
            | "wc_InitSha" => {
                let name = compact(f);
                let h = if name.contains("MD5") {
                    "MD5"
                } else if name.contains("MD4") {
                    "MD4"
                } else {
                    "SHA1"
                };
                Hit::api(f, weak_hash(h)?)
            }
            "EVP_MD_fetch" => {
                self.hit_for_alg(f.into(), self.alg_arg(self.pos(c, 1), Ctx::Digest), false)?
            }
            "EVP_get_digestbyname" => {
                self.hit_for_alg(f.into(), self.alg_arg(self.pos(c, 0), Ctx::Digest), false)?
            }
            "EVP_CIPHER_fetch" => self.hit_for_alg(
                f.into(),
                self.alg_arg(self.pos(c, 1), Ctx::NodeCipher),
                false,
            )?,
            "EVP_get_cipherbyname" => self.hit_for_alg(
                f.into(),
                self.alg_arg(self.pos(c, 0), Ctx::NodeCipher),
                false,
            )?,
            "EVP_rc4" | "EVP_rc4_40" | "RC4_set_key" | "RC4" => Hit::api(f, weak("RC4")),
            "DES_set_key"
            | "DES_set_key_checked"
            | "DES_set_key_unchecked"
            | "DES_ecb_encrypt"
            | "DES_ncbc_encrypt"
            | "DES_ede3_cbc_encrypt"
            | "mbedtls_des_setkey_enc"
            | "mbedtls_des3_set3key_enc"
            | "wc_Des_SetKey"
            | "wc_Des3_SetKey" => Hit::api(f, weak(if f.contains('3') { "3DES" } else { "DES" })),
            _ if f.starts_with("EVP_des_") => {
                Hit::api(f, weak(if f.contains("ede") { "3DES" } else { "DES" }))
            }
            _ if f.starts_with("EVP_rc2_") || f.starts_with("EVP_bf_") => Hit::api(
                f,
                weak(if f.starts_with("EVP_rc2") {
                    "RC2"
                } else {
                    "Blowfish"
                }),
            ),
            _ if f.starts_with("EVP_aes_") && f.ends_with("_ecb") => {
                Hit::api(f, weak(&f["EVP_".len()..].replace('_', "-").to_uppercase()))
            }
            "OQS_KEM_new" | "OQS_SIG_new" => {
                let arg = self.pos(c, 0)?;
                let a = match self.eval(arg) {
                    Val::Str(s, _) => pqc_from_text(&s),
                    _ => pqc_from_text(self.text(arg)),
                }?;
                Hit::api(f, a)
            }
            _ => return None,
        })
    }

    /// EC by OpenSSL NID (`NID_X9_62_prime256v1`, `NID_secp384r1`) or by a
    /// constant holding a curve name.
    fn c_curve_hit(&self, api: &str, n: Option<Node>) -> Hit {
        if let Some((cv, bits)) = n.and_then(|n| curve(self.text(n))) {
            return Hit::api(api, alg(Family::Ec, format!("EC-{cv}"), Some(bits)))
                .sized(Some((Some(bits), Resolution::Literal)));
        }
        self.ec_hit(api.into(), "EC", n)
    }

    // ----- C# -------------------------------------------------------------

    fn rules_csharp(&self, c: &Call) -> Option<Hit> {
        let ns = "System.Security.Cryptography";
        let m = c.method.as_str();
        if c.is_new {
            let api = format!("{ns}.{m}");
            return Some(match m {
                "RSACryptoServiceProvider" | "RSACng" | "RSAOpenSsl" => {
                    Hit::api(api, alg(Family::Rsa, "RSA", None))
                        .sized(self.size_arg(self.pos(c, 0)))
                }
                "DSACryptoServiceProvider" | "DSACng" | "DSAOpenSsl" => {
                    Hit::api(api, alg(Family::Dsa, "DSA", None))
                        .sized(self.size_arg(self.pos(c, 0)))
                }
                "ECDsaCng" | "ECDiffieHellmanCng" => {
                    let prefix = if m.starts_with("ECDsa") {
                        "ECDSA"
                    } else {
                        "ECDH"
                    };
                    match self.size_arg(self.pos(c, 0)) {
                        Some((Some(bits), res)) => Hit::api(
                            api,
                            alg(Family::Ec, format!("{prefix}-P{bits}"), Some(bits)),
                        )
                        .sized(Some((Some(bits), res))),
                        other => Hit::api(api, alg(Family::Ec, prefix, None)).sized(other),
                    }
                }
                "MD5CryptoServiceProvider" | "MD5Cng" => {
                    Hit::api(api, alg(Family::WeakHash, "MD5", None))
                }
                "SHA1Managed" | "SHA1CryptoServiceProvider" | "SHA1Cng" => {
                    Hit::api(api, alg(Family::WeakHash, "SHA1", None))
                }
                "DESCryptoServiceProvider" => Hit::api(api, alg(Family::WeakCipher, "DES", None)),
                "TripleDESCryptoServiceProvider" | "TripleDESCng" => {
                    Hit::api(api, alg(Family::WeakCipher, "3DES", None))
                }
                "RC2CryptoServiceProvider" => Hit::api(api, alg(Family::WeakCipher, "RC2", None)),
                _ => return None,
            });
        }
        let r = c.recv_last.as_str();
        let api = format!("{ns}.{r}.{m}");
        Some(match (r, m) {
            ("RSA", "Create") => {
                Hit::api(api, alg(Family::Rsa, "RSA", None)).sized(self.size_arg(self.pos(c, 0)))
            }
            ("DSA", "Create") => {
                Hit::api(api, alg(Family::Dsa, "DSA", None)).sized(self.size_arg(self.pos(c, 0)))
            }
            ("ECDsa", "Create") => self.ec_hit(api, "ECDSA", self.pos(c, 0)),
            ("ECDiffieHellman", "Create") => self.ec_hit(api, "ECDH", self.pos(c, 0)),
            ("MD5" | "SHA1", "Create" | "HashData" | "HashDataAsync") => {
                Hit::api(api, weak_hash(r)?)
            }
            ("DES", "Create") => Hit::api(api, alg(Family::WeakCipher, "DES", None)),
            ("TripleDES", "Create") => Hit::api(api, alg(Family::WeakCipher, "3DES", None)),
            ("RC2", "Create") => Hit::api(api, alg(Family::WeakCipher, "RC2", None)),
            ("CryptoConfig", "CreateFromName") => {
                self.hit_for_alg(api, self.alg_arg(self.pos(c, 0), Ctx::Generic), true)?
            }
            ("MLKem" | "MLDsa" | "SlhDsa", _) => {
                let a = self
                    .pos(c, 0)
                    .and_then(|n| pqc_from_text(self.text(n)))
                    .or_else(|| pqc_from_text(r))?;
                Hit::api(api, a)
            }
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(ext: &str, src: &str) -> Vec<CryptoCall> {
        analyze(ext, src).expect("parses")
    }

    fn find<'a>(calls: &'a [CryptoCall], alg: &str) -> &'a CryptoCall {
        calls
            .iter()
            .find(|c| c.algorithm.as_deref() == Some(alg))
            .unwrap_or_else(|| panic!("no {alg} in {calls:#?}"))
    }

    // ----- Python -------------------------------------------------------

    #[test]
    fn python_hazmat_rsa_literal_and_constant() {
        let src = "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n\
                   KEY_BITS = 1024\n\
                   a = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\
                   b = rsa.generate_private_key(65537, KEY_BITS)\n\
                   c = ec.generate_private_key(ec.SECP256R1())\n";
        let calls = run("py", src);
        let a = find(&calls, "RSA-2048");
        assert_eq!(a.line, 3);
        assert_eq!(a.key_size, Some(2048));
        assert_eq!(a.key_size_resolution, Some(Resolution::Literal));
        assert!(a.hardcoded());
        assert_eq!(
            a.api,
            "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key"
        );
        let b = find(&calls, "RSA-1024");
        assert_eq!(b.line, 4);
        assert_eq!(b.key_size_resolution, Some(Resolution::Constant));
        let c = find(&calls, "EC-P256");
        assert_eq!(c.family, Family::Ec);
        assert_eq!(c.key_size, Some(256));
    }

    #[test]
    fn python_hashes_and_ciphers() {
        let src = "import hashlib\n\
                   h1 = hashlib.md5(data)\n\
                   h2 = hashlib.new('sha1')\n\
                   h3 = hashlib.new(algo)\n\
                   h4 = hashlib.sha256(data)\n\
                   from Crypto.Cipher import DES, AES, ARC4\n\
                   c1 = DES.new(key, DES.MODE_ECB)\n\
                   c2 = AES.new(key, AES.MODE_ECB)\n\
                   c3 = AES.new(key, AES.MODE_GCM)\n\
                   c4 = ARC4.new(key)\n\
                   from Crypto.PublicKey import RSA\n\
                   k = RSA.generate(1024)\n";
        let calls = run("py", src);
        assert_eq!(find(&calls, "MD5").line, 2);
        let sha1 = find(&calls, "SHA1");
        assert_eq!(sha1.resolution, Resolution::Literal);
        assert_eq!(find(&calls, "DES").family, Family::WeakCipher);
        assert_eq!(find(&calls, "AES-ECB").line, 8);
        assert_eq!(find(&calls, "RC4").line, 10);
        assert_eq!(find(&calls, "RSA-1024").line, 12);
        // sha256, AES-GCM and an unresolved hashlib.new are not reported.
        assert!(!calls
            .iter()
            .any(|c| c.line == 4 || c.line == 5 || c.line == 9));
    }

    #[test]
    fn python_pqc_is_positive() {
        let calls = run(
            "py",
            "import oqs\nkem = oqs.KeyEncapsulation('ML-KEM-768')\n",
        );
        let k = find(&calls, "ML-KEM-768");
        assert_eq!(k.family, Family::PqcKem);
    }

    // ----- Java ---------------------------------------------------------

    #[test]
    fn java_keypairgenerator_links_initialize() {
        let src = r#"
class K {
    static final int BITS = 1024;
    void a() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(BITS);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        ec.initialize(new ECGenParameterSpec("secp256r1"));
    }
    void b(String alg, int size) throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance(alg);
        g.initialize(size);
    }
}"#;
        let calls = run("java", src);
        let rsa = find(&calls, "RSA-1024");
        assert_eq!(rsa.line, 5);
        assert_eq!(rsa.key_size, Some(1024));
        assert_eq!(rsa.resolution, Resolution::Literal);
        assert_eq!(rsa.key_size_resolution, Some(Resolution::Constant));
        assert!(rsa
            .extra
            .iter()
            .any(|(k, v)| *k == "initialize_line" && v == "6"));
        assert_eq!(rsa.api, "java.security.KeyPairGenerator.getInstance");
        let ec = find(&calls, "EC-P256");
        assert_eq!(ec.key_size, Some(256));
        let unk = calls.iter().find(|c| c.line == 11).expect("runtime alg");
        assert_eq!(unk.family, Family::Unknown);
        assert!(!unk.hardcoded());
        assert_eq!(unk.resolution, Resolution::Unresolved);
    }

    #[test]
    fn java_cipher_digest_signature_agreement() {
        let src = r#"
class C {
    void f() throws Exception {
        Cipher a = Cipher.getInstance("DES/CBC/PKCS5Padding");
        Cipher b = Cipher.getInstance("AES/ECB/PKCS5Padding");
        Cipher c = Cipher.getInstance("AES");
        Cipher d = Cipher.getInstance("AES/GCM/NoPadding");
        Cipher e = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        MessageDigest m = MessageDigest.getInstance("MD5");
        MessageDigest s = MessageDigest.getInstance("SHA-1");
        Signature g = Signature.getInstance("SHA1withRSA");
        Signature h = Signature.getInstance("SHA256withECDSA");
        KeyAgreement k = KeyAgreement.getInstance("ECDH");
        KeyGenerator kg = KeyGenerator.getInstance("DESede");
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-KEM-768");
    }
}"#;
        let calls = run("java", src);
        assert_eq!(find(&calls, "DES-CBC").line, 4);
        assert_eq!(find(&calls, "AES-ECB").line, 5);
        // Bare "AES" defaults to ECB in the JCA.
        assert!(calls
            .iter()
            .any(|c| c.line == 6 && c.algorithm.as_deref() == Some("AES-ECB")));
        assert!(!calls.iter().any(|c| c.line == 7));
        assert_eq!(find(&calls, "RSA").family, Family::Rsa);
        assert_eq!(find(&calls, "MD5").line, 9);
        assert_eq!(find(&calls, "SHA1").line, 10);
        assert_eq!(find(&calls, "RSA-SHA1").family, Family::WeakHash);
        assert_eq!(find(&calls, "ECDSA-SHA256").family, Family::Ec);
        assert_eq!(find(&calls, "ECDH").family, Family::Ec);
        assert_eq!(find(&calls, "3DES").line, 14);
        assert_eq!(find(&calls, "ML-KEM-768").family, Family::PqcKem);
    }

    // ----- Go -----------------------------------------------------------

    #[test]
    fn go_calls_constants_and_imports() {
        let src = r#"package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1"
	d "crypto/des"
)

const bits = 1024

func f(n int) {
	k, _ := rsa.GenerateKey(rand.Reader, bits)
	e, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	c, _ := d.NewCipher(key)
	s := md5.Sum(data)
	dk, _ := mlkem.GenerateKey768()
	v, _ := rsa.GenerateKey(rand.Reader, n)
}
"#;
        let calls = run("go", src);
        let rsa = find(&calls, "RSA-1024");
        assert_eq!(rsa.line, 18);
        assert_eq!(rsa.key_size_resolution, Some(Resolution::Constant));
        assert_eq!(rsa.api, "crypto/rsa.GenerateKey");
        assert_eq!(find(&calls, "ECDSA-P384").key_size, Some(384));
        assert_eq!(find(&calls, "X25519").family, Family::Modern);
        assert_eq!(find(&calls, "DES").api, "crypto/des.NewCipher");
        assert_eq!(find(&calls, "MD5").line, 22);
        assert_eq!(find(&calls, "ML-KEM-768").family, Family::PqcKem);
        // RSA with a size parameter: algorithm fixed by the API, size unresolved.
        let v = calls.iter().find(|c| c.line == 24).expect("parametric rsa");
        assert_eq!(v.algorithm.as_deref(), Some("RSA"));
        assert!(v.hardcoded());
        assert_eq!(v.key_size_resolution, Some(Resolution::Unresolved));
        // crypto/sha1 is imported but never called: reported at the import.
        let imp = find(&calls, "SHA1");
        assert_eq!(imp.api, "import crypto/sha1");
        assert_eq!(imp.line, 11);
        // md5 has a call-site finding, so no separate import finding.
        assert!(!calls.iter().any(|c| c.api == "import crypto/md5"));
    }

    // ----- JavaScript / TypeScript ----------------------------------------

    #[test]
    fn node_crypto_calls() {
        let src = r#"const crypto = require('crypto');
const BITS = 1024;
const a = crypto.generateKeyPairSync('rsa', { modulusLength: BITS });
const b = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
crypto.createHash('md5').update(x);
crypto.createHash('sha256');
const c = crypto.createCipheriv('des-ede3-cbc', k, iv);
const d = crypto.createCipheriv('aes-128-ecb', k, null);
const e = crypto.createECDH('secp384r1');
const f = crypto.createSign('RSA-SHA1');
const g = crypto.generateKeyPairSync(kind, opts);
const h = crypto.getDiffieHellman('modp2');
"#;
        let calls = run("js", src);
        let a = find(&calls, "RSA-1024");
        assert_eq!(a.line, 3);
        assert_eq!(a.key_size_resolution, Some(Resolution::Constant));
        assert_eq!(a.api, "node:crypto.generateKeyPairSync");
        assert_eq!(find(&calls, "EC-P256").line, 4);
        assert_eq!(find(&calls, "MD5").line, 5);
        assert!(!calls.iter().any(|c| c.line == 6));
        assert_eq!(find(&calls, "DES-EDE3-CBC").family, Family::WeakCipher);
        assert_eq!(find(&calls, "AES-128-ECB").line, 8);
        assert_eq!(find(&calls, "ECDH-P384").key_size, Some(384));
        assert_eq!(find(&calls, "RSA-SHA1").family, Family::WeakHash);
        let g = calls.iter().find(|c| c.line == 11).expect("runtime kind");
        assert_eq!(g.family, Family::Unknown);
        assert!(!g.hardcoded());
        assert_eq!(find(&calls, "DH-1024").key_size, Some(1024));
    }

    #[test]
    fn typescript_webcrypto_and_pqc() {
        let src = r#"const bits: number = 1024;
const k = await crypto.subtle.generateKey(
  { name: 'RSASSA-PKCS1-v1_5', modulusLength: bits, publicExponent: e, hash: 'SHA-256' },
  true, ['sign']);
const e2 = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-521' }, true, ['sign']);
const pq = crypto.generateKeyPairSync('ml-dsa-65');
"#;
        let calls = run("ts", src);
        let k = find(&calls, "RSA-1024");
        assert_eq!(k.line, 2);
        assert_eq!(k.api, "SubtleCrypto.generateKey");
        assert_eq!(find(&calls, "ECDSA-P521").key_size, Some(521));
        assert_eq!(find(&calls, "ML-DSA-65").family, Family::PqcSig);
        // .tsx goes through the TSX grammar.
        let tsx = run(
            "tsx",
            "const h = crypto.createHash('sha1'); const el = <div>{h}</div>;\n",
        );
        assert_eq!(find(&tsx, "SHA1").line, 1);
    }

    // ----- C# ---------------------------------------------------------------

    #[test]
    fn csharp_calls() {
        let src = r#"
class A {
    const int Bits = 1024;
    void F(int n) {
        var r = RSA.Create(Bits);
        var p = new RSACryptoServiceProvider(2048);
        var e = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var m = MD5.Create();
        var s = SHA1.Create();
        var d = DES.Create();
        aes.Mode = CipherMode.ECB;
        var q = RSA.Create(n);
    }
}"#;
        let calls = run("cs", src);
        let r = find(&calls, "RSA-1024");
        assert_eq!(r.line, 5);
        assert_eq!(r.key_size_resolution, Some(Resolution::Constant));
        assert_eq!(r.api, "System.Security.Cryptography.RSA.Create");
        assert_eq!(find(&calls, "RSA-2048").line, 6);
        assert_eq!(find(&calls, "ECDSA-P256").key_size, Some(256));
        assert_eq!(find(&calls, "MD5").line, 8);
        assert_eq!(find(&calls, "SHA1").line, 9);
        assert_eq!(find(&calls, "DES").line, 10);
        assert_eq!(find(&calls, "ECB").line, 11);
        let q = calls.iter().find(|c| c.line == 12).expect("param size");
        assert_eq!(q.key_size_resolution, Some(Resolution::Unresolved));
    }

    // ----- C / C++ ------------------------------------------------------------

    #[test]
    fn c_openssl_calls() {
        let src = r#"#include <openssl/evp.h>
#define BITS 1024
static const int DH_LEN = 1536;
void f(RSA *rsa, DH *dh, BIGNUM *e, EVP_PKEY_CTX *ctx, int n) {
    RSA_generate_key_ex(rsa, BITS, e, NULL);
    DH_generate_parameters_ex(dh, DH_LEN, 2, NULL);
    EC_KEY *k = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    const EVP_MD *md = EVP_md5();
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, "DES-EDE3-CBC", NULL);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, n);
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    EVP_aes_128_ecb();
}
"#;
        let calls = run("c", src);
        let r = find(&calls, "RSA-1024");
        assert_eq!(r.line, 5);
        assert_eq!(r.key_size_resolution, Some(Resolution::Constant));
        assert_eq!(r.api, "RSA_generate_key_ex");
        assert_eq!(find(&calls, "DH-1536").line, 6);
        assert_eq!(find(&calls, "EC-P256").key_size, Some(256));
        assert_eq!(find(&calls, "MD5").line, 8);
        assert_eq!(find(&calls, "DES-EDE3-CBC").family, Family::WeakCipher);
        let p = calls.iter().find(|c| c.line == 10).expect("param size");
        assert_eq!(p.key_size_resolution, Some(Resolution::Unresolved));
        assert_eq!(find(&calls, "ML-KEM-768").family, Family::PqcKem);
        assert_eq!(find(&calls, "AES-128-ECB").line, 12);
        // C++ goes through the C++ grammar; `::` qualified calls match too.
        let cpp = run(
            "cpp",
            "namespace k { constexpr int B = 512; }\nvoid g(RSA *r) { ::RSA_generate_key_ex(r, k::B, e, nullptr); }\n",
        );
        assert_eq!(find(&cpp, "RSA-512").line, 2);
    }

    // ----- shared -----------------------------------------------------------

    #[test]
    fn constants_declared_twice_are_not_propagated() {
        let src = "BITS = 1024\nBITS = 4096\nk = rsa.generate_private_key(65537, BITS)\n";
        let calls = run("py", src);
        let k = &calls[0];
        assert_eq!(k.algorithm.as_deref(), Some("RSA"));
        assert_eq!(k.key_size_resolution, Some(Resolution::Unresolved));
    }

    #[test]
    fn unsupported_languages_and_garbage_fall_back() {
        assert!(analyze("rb", "Digest::MD5.hexdigest(x)").is_none());
        assert!(analyze("rs", "let h = md5::compute(x);").is_none());
        assert!(!supports_ext("rb"));
        assert!(supports_ext("c") && supports_ext("hpp"));
        assert!(regex_supplement("cpp") && !regex_supplement("py"));
        // Mostly-garbage input is not trusted.
        assert!(analyze("java", "}}}} ((( @@@ ### ;;;; {{{ ))) ]]] [[[").is_none());
    }

    #[test]
    fn classification_helpers() {
        assert_eq!(curve("prime256v1").unwrap().1, 256);
        assert_eq!(curve("secp256k1").unwrap().0, "secp256k1");
        assert_eq!(curve("brainpoolP384r1").unwrap().1, 384);
        assert_eq!(
            parse_algorithm("PBEWithMD5AndDES", Ctx::Cipher)
                .unwrap()
                .family,
            Family::WeakCipher
        );
        assert!(parse_algorithm("SHA-256", Ctx::Digest).is_none());
        assert_eq!(
            parse_algorithm("X25519MLKEM768", Ctx::Generic)
                .unwrap()
                .family,
            Family::PqcKem
        );
        assert_eq!(parse_int("0x400"), Some(1024));
        assert_eq!(parse_int("2_048L"), Some(2048));
        assert_eq!(strip_quotes("b'md5'"), "md5");
        assert_eq!(strip_quotes("modulusLength"), "modulusLength");
        assert_eq!(modp_bits("modp14"), Some(2048));
    }
}
