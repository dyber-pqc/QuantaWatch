//! Project-level constant resolution for the syntax-aware code scanner.
//!
//! `code_ast` resolves a crypto argument such as `RSA.generate(KEY_SIZE)` when
//! `KEY_SIZE` is a literal constant declared once in the same file. This module
//! follows the reference into the rest of the scanned tree:
//!
//! * Python: `from config import KEY_SIZE`, `import settings` +
//!   `settings.KEY_SIZE`, relative imports, `from m import *`;
//! * JavaScript / TypeScript: `export const`, named / default / namespace
//!   imports, `require()` (plain and destructured), `module.exports`, and
//!   re-exports (`export { X } from`, `export * from`);
//! * Java: `static final` fields (and interface constants) referenced as
//!   `Constants.KEY_SIZE`, fully qualified, or through a static import,
//!   matched by package and class;
//! * Go: package-level `const` in the other files of the same package
//!   directory, and in imported packages of a module in the tree (`go.mod`);
//! * C / C++: `#define`, `const` / `constexpr` / `static const` and
//!   enumerators in headers reached through `#include "..."` (never `<...>`);
//! * C#: `const` and `static readonly` fields by class, namespace and `using`.
//!
//! Each file's symbol table (constants with their value and line, imports,
//! exports) is built once, from the file's own parse when it is analyzed or
//! lazily when another file refers to it first. A resolution follows imports,
//! re-exports and aliases for at most [`MAX_DEPTH`] hops and stops on a cycle.
//!
//! Nothing is guessed. Several candidates with different values (two
//! `config.py` modules, a macro defined differently under `#ifdef`s, a header
//! over the size budget) leave the argument unresolved, and the candidates are
//! reported as evidence.
//!
//! Only files the scanner already collected (the file-count and file-size
//! budgets) are used as definitions; the tables are capped by
//! [`MAX_TABLE_ENTRIES`].

use super::code_ast::{self, Lang, Lit};
use super::code_symbols::{Def, Export, FileSymbols, Import, Value};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Lookup steps (import, re-export, alias, include) one resolution may take.
pub const MAX_DEPTH: usize = 8;
/// Candidate files considered for one module, class or include.
const MAX_CANDIDATES: usize = 16;
/// Headers visited in one `#include` closure.
const MAX_INCLUDE_FILES: usize = 256;
/// Symbol-table entries kept for the whole project (bounds memory).
pub const MAX_TABLE_ENTRIES: usize = 400_000;

/// Where a constant is defined.
#[derive(Debug, Clone)]
pub struct Origin {
    pub file: String,
    pub line: u32,
    pub name: String,
}

impl Origin {
    fn at(&self) -> String {
        format!("{}:{}", self.file, self.line)
    }
}

/// The outcome of resolving a reference.
#[derive(Debug, Clone)]
pub enum Lookup {
    /// One value. `cross_file`: defined in another file than the reference.
    Found {
        lit: Lit,
        origin: Origin,
        cross_file: bool,
    },
    /// Defined, but not by a constant literal.
    Opaque(Origin),
    /// Several candidates that do not agree.
    Ambiguous(Vec<String>),
    /// Stopped: a cycle, the depth limit, or a budget.
    Failed(String),
    NotFound,
}

/// Resolves references that are not constants of the analyzed file.
pub trait Resolver {
    fn resolve(&self, from: &Arc<FileSymbols>, path: &[String]) -> Lookup;
}

fn show(l: &Lit) -> String {
    match l {
        Lit::Int(i) => i.to_string(),
        Lit::Str(s) => format!("\"{s}\""),
    }
}

/// Merge the results of several candidates.
fn combine(results: Vec<Lookup>) -> Lookup {
    let mut rs: Vec<Lookup> = results
        .into_iter()
        .filter(|r| !matches!(r, Lookup::NotFound))
        .collect();
    if rs.len() <= 1 {
        return rs.pop().unwrap_or(Lookup::NotFound);
    }
    if let Lookup::Found { lit: first, .. } = &rs[0] {
        let agree = rs
            .iter()
            .all(|r| matches!(r, Lookup::Found { lit, .. } if lit == first));
        if agree {
            return rs.swap_remove(0);
        }
    }
    let mut cands = Vec::new();
    for r in rs {
        match r {
            Lookup::Found { lit, origin, .. } => {
                cands.push(format!("{} at {}", show(&lit), origin.at()))
            }
            Lookup::Opaque(o) => cands.push(format!("non-constant at {}", o.at())),
            Lookup::Ambiguous(c) => cands.extend(c),
            Lookup::Failed(why) => cands.push(why),
            Lookup::NotFound => {}
        }
    }
    cands.dedup();
    Lookup::Ambiguous(cands)
}

/// Files that may hold a definition: indexed ones and ones over budget.
#[derive(Default)]
struct Candidates {
    files: Vec<usize>,
    skipped: Vec<String>,
}

impl Candidates {
    fn is_empty(&self) -> bool {
        self.files.is_empty() && self.skipped.is_empty()
    }

    fn push(&mut self, id: usize) {
        if !self.files.contains(&id) && self.files.len() < MAX_CANDIDATES {
            self.files.push(id);
        }
    }
}

struct Entry {
    rel: String,
    abs: PathBuf,
    ext: String,
    lang: Option<Lang>,
    dir: String,
    name: String,
}

#[derive(Clone)]
struct Cx {
    file: usize,
    syms: Arc<FileSymbols>,
}

/// One resolution's state: the reference's own file and the active chain.
struct St {
    root: Cx,
    stack: Vec<(usize, String)>,
}

/// The scanned tree's files and their (lazily built) symbol tables.
pub struct Project {
    root: PathBuf,
    files: Vec<Entry>,
    by_rel: HashMap<String, usize>,
    by_dir: HashMap<String, Vec<usize>>,
    by_stem: HashMap<String, Vec<usize>>,
    by_name: HashMap<String, Vec<usize>>,
    /// Files with a syntax-analyzed extension skipped for the size budget.
    skipped: Vec<String>,
    cache: RefCell<HashMap<usize, Option<Arc<FileSymbols>>>>,
    entries: RefCell<usize>,
    cs_types: RefCell<Option<HashMap<String, Vec<usize>>>>,
    go_mods: RefCell<Option<Vec<(String, String)>>>,
}

fn rel_of(root: &Path, p: &Path) -> String {
    let r = p.strip_prefix(root).unwrap_or(p);
    r.to_string_lossy().replace('\\', "/")
}

fn parent(rel: &str) -> &str {
    rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("")
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

/// Resolve `.` / `..` segments; `None` when the path leaves the root.
fn normalize(path: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            s => out.push(s),
        }
    }
    Some(out.join("/"))
}

/// `dir` is `anc` or below it.
fn under(dir: &str, anc: &str) -> bool {
    anc.is_empty() || dir == anc || dir.starts_with(&format!("{anc}/"))
}

fn key_sep(lang: Lang) -> &'static str {
    match lang {
        Lang::C | Lang::Cpp => "::",
        _ => ".",
    }
}

const JS_EXTS: &[&str] = &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];

impl Project {
    /// Index the scanner's file list. `skipped` are files left out for size.
    pub fn new(root: &Path, files: &[PathBuf], skipped: &[PathBuf]) -> Project {
        let mut p = Project {
            root: root.to_path_buf(),
            files: Vec::with_capacity(files.len()),
            by_rel: HashMap::new(),
            by_dir: HashMap::new(),
            by_stem: HashMap::new(),
            by_name: HashMap::new(),
            skipped: Vec::new(),
            cache: RefCell::new(HashMap::new()),
            entries: RefCell::new(0),
            cs_types: RefCell::new(None),
            go_mods: RefCell::new(None),
        };
        for (id, f) in files.iter().enumerate() {
            let rel = rel_of(root, f);
            let ext = f
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let name = rel.rsplit('/').next().unwrap_or(&rel).to_string();
            let stem = f
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            let dir = parent(&rel).to_string();
            let lang = Lang::from_ext(&ext);
            if lang.is_some() {
                p.by_rel.insert(rel.clone(), id);
                p.by_dir.entry(dir.clone()).or_default().push(id);
                p.by_stem.entry(stem).or_default().push(id);
                p.by_name.entry(name.clone()).or_default().push(id);
            }
            p.files.push(Entry {
                rel,
                abs: f.clone(),
                ext,
                lang,
                dir,
                name,
            });
        }
        p.skipped = skipped
            .iter()
            .filter(|f| {
                f.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(code_ast::supports_ext)
            })
            .map(|f| rel_of(root, f))
            .collect();
        p
    }

    /// The resolver for references made from file `id`.
    pub fn view(&self, id: usize) -> View<'_> {
        View { project: self, id }
    }

    /// Keep the symbol table of a file that was just analyzed.
    pub fn store(&self, id: usize, syms: Arc<FileSymbols>) {
        let mut n = self.entries.borrow_mut();
        if *n + syms.size() > MAX_TABLE_ENTRIES {
            return;
        }
        *n += syms.size();
        self.cache.borrow_mut().insert(id, Some(syms));
    }

    fn rel(&self, id: usize) -> &str {
        &self.files[id].rel
    }

    fn lang(&self, id: usize) -> Option<Lang> {
        self.files[id].lang
    }

    /// The symbol table of file `id`, parsing it on first use.
    fn symbols(&self, id: usize) -> Result<Arc<FileSymbols>, String> {
        if let Some(c) = self.cache.borrow().get(&id) {
            return c
                .clone()
                .ok_or_else(|| format!("{} could not be parsed", self.rel(id)));
        }
        if *self.entries.borrow() >= MAX_TABLE_ENTRIES {
            return Err(format!(
                "{} not read: the project symbol table is full ({MAX_TABLE_ENTRIES} entries)",
                self.rel(id)
            ));
        }
        let e = &self.files[id];
        let syms = std::fs::read_to_string(&e.abs)
            .ok()
            .and_then(|src| code_ast::symbols(&e.ext, &src))
            .map(Arc::new);
        if let Some(s) = &syms {
            *self.entries.borrow_mut() += s.size();
        }
        self.cache.borrow_mut().insert(id, syms.clone());
        syms.ok_or_else(|| format!("{} could not be parsed", self.rel(id)))
    }

    fn skipped_reason(rel: &str) -> String {
        format!("{rel} not indexed (over the 1 MB file-size budget)")
    }

    // ----- generic resolution ---------------------------------------------

    fn resolve_from(&self, id: usize, syms: &Arc<FileSymbols>, path: &[String]) -> Lookup {
        let cx = Cx {
            file: id,
            syms: syms.clone(),
        };
        let mut st = St {
            root: cx.clone(),
            stack: Vec::new(),
        };
        match self.resolve_in(&cx, path, &mut st) {
            Lookup::Found { lit, origin, .. } => {
                let cross_file = origin.file != self.rel(id);
                Lookup::Found {
                    lit,
                    origin,
                    cross_file,
                }
            }
            other => other,
        }
    }

    /// Enter `(file, key)` on the chain; an error ends the resolution.
    fn enter(&self, st: &mut St, file: usize, key: &str) -> Result<(), Lookup> {
        if st.stack.iter().any(|(f, k)| *f == file && k == key) {
            let mut chain: Vec<String> = st
                .stack
                .iter()
                .skip_while(|(f, k)| !(*f == file && k == key))
                .map(|(f, k)| format!("{k} ({})", self.rel(*f)))
                .collect();
            chain.push(format!("{key} ({})", self.rel(file)));
            return Err(Lookup::Failed(format!(
                "reference cycle: {}",
                chain.join(" -> ")
            )));
        }
        if st.stack.len() > MAX_DEPTH {
            return Err(Lookup::Failed(format!(
                "stopped after {MAX_DEPTH} lookup steps (resolution depth limit)"
            )));
        }
        st.stack.push((file, key.to_string()));
        Ok(())
    }

    /// Resolve `path` as seen from file `cx`.
    fn resolve_in(&self, cx: &Cx, path: &[String], st: &mut St) -> Lookup {
        let Some(lang) = self.lang(cx.file) else {
            return Lookup::NotFound;
        };
        let key = path.join(key_sep(lang));
        if let Err(l) = self.enter(st, cx.file, &key) {
            return l;
        }
        let r = if let Some(defs) = cx.syms.defs.get(&key) {
            self.eval_defs(cx, &key, defs, st)
        } else if cx.syms.truncated && path.len() == 1 {
            Lookup::Failed(format!(
                "symbol table of {} truncated (file-size budget)",
                self.rel(cx.file)
            ))
        } else {
            match lang {
                Lang::Python => self.py(cx, path, st),
                Lang::JavaScript | Lang::TypeScript | Lang::Tsx => self.js(cx, path, st),
                Lang::Java => self.java(cx, path, st),
                Lang::Go => self.go(cx, path, st),
                Lang::C | Lang::Cpp => self.c(cx, path, st),
                Lang::CSharp => self.cs(cx, path, st),
            }
        };
        st.stack.pop();
        r
    }

    /// Look `key` up in `cx`'s own definitions only.
    fn defs_only(&self, cx: &Cx, key: &str, st: &mut St) -> Lookup {
        match cx.syms.defs.get(key) {
            Some(defs) => {
                if let Err(l) = self.enter(st, cx.file, key) {
                    return l;
                }
                let r = self.eval_defs(cx, key, defs, st);
                st.stack.pop();
                r
            }
            None => Lookup::NotFound,
        }
    }

    fn eval_defs(&self, cx: &Cx, key: &str, defs: &[Def], st: &mut St) -> Lookup {
        let rs = defs.iter().map(|d| self.eval_def(cx, key, d, st)).collect();
        combine(rs)
    }

    fn eval_def(&self, cx: &Cx, key: &str, d: &Def, st: &mut St) -> Lookup {
        let origin = Origin {
            file: self.rel(cx.file).to_string(),
            line: d.line,
            name: key.to_string(),
        };
        match &d.value {
            Value::Lit(l) => Lookup::Found {
                lit: l.clone(),
                origin,
                cross_file: false,
            },
            Value::Opaque => Lookup::Opaque(origin),
            Value::Ref(p) => match self.resolve_ref(cx, key, p, st) {
                Lookup::NotFound => Lookup::Opaque(origin),
                other => other,
            },
        }
    }

    /// A definition whose value names another constant.
    fn resolve_ref(&self, cx: &Cx, key: &str, p: &[String], st: &mut St) -> Lookup {
        let Some(lang) = self.lang(cx.file) else {
            return Lookup::NotFound;
        };
        match lang {
            // Macros expand where they are used: resolve from the translation unit.
            Lang::C | Lang::Cpp if p.len() == 1 && !key.contains("::") => {
                let root = st.root.clone();
                self.resolve_in(&root, p, st)
            }
            // A bare name inside a class / namespace: the enclosing scopes first.
            Lang::Java | Lang::CSharp | Lang::Cpp if p.len() == 1 => {
                let sep = key_sep(lang);
                let mut scope = key.rsplit_once(sep).map(|(s, _)| s);
                while let Some(s) = scope {
                    let k = format!("{s}{sep}{}", p[0]);
                    if cx.syms.defs.contains_key(&k) {
                        return self.defs_only(cx, &k, st);
                    }
                    scope = s.rsplit_once(sep).map(|(s, _)| s);
                }
                self.resolve_in(cx, p, st)
            }
            _ => self.resolve_in(cx, p, st),
        }
    }

    /// Run `f` on every candidate file and merge the results.
    fn in_candidates(
        &self,
        cands: &Candidates,
        st: &mut St,
        mut f: impl FnMut(&Self, &Cx, &mut St) -> Lookup,
    ) -> Lookup {
        let mut rs = Vec::new();
        for &id in &cands.files {
            match self.symbols(id) {
                Ok(syms) => rs.push(f(self, &Cx { file: id, syms }, st)),
                Err(why) => rs.push(Lookup::Failed(why)),
            }
        }
        for s in &cands.skipped {
            rs.push(Lookup::Failed(Self::skipped_reason(s)));
        }
        combine(rs)
    }

    /// Indexed files (of `langs`) whose path is `rel` or ends with `/rel`.
    fn by_suffix(&self, rel: &str, ok: impl Fn(Lang) -> bool) -> Candidates {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        let tail = format!("/{rel}");
        let mut c = Candidates::default();
        for &id in self.by_name.get(name).into_iter().flatten() {
            let e = &self.files[id];
            if e.lang.is_some_and(&ok) && (e.rel == rel || e.rel.ends_with(&tail)) {
                c.push(id);
            }
        }
        for s in &self.skipped {
            if s == rel || s.ends_with(&tail) {
                c.skipped.push(s.clone());
            }
        }
        c
    }

    /// The indexed (or skipped) file at exactly `rel`.
    fn exact(&self, rel: &str, c: &mut Candidates) {
        if let Some(&id) = self.by_rel.get(rel) {
            c.push(id);
        } else if self.skipped.iter().any(|s| s == rel) && !c.skipped.iter().any(|s| s == rel) {
            c.skipped.push(rel.to_string());
        }
    }

    // ----- Python ---------------------------------------------------------

    fn py(&self, cx: &Cx, path: &[String], st: &mut St) -> Lookup {
        if let [n] = path {
            let mut rs = Vec::new();
            for imp in &cx.syms.imports {
                if let Import::PyFrom {
                    module,
                    name,
                    alias,
                } = imp
                {
                    if alias == n {
                        rs.push(self.py_attr(cx, module, name, st));
                    }
                }
            }
            if rs.is_empty() {
                for imp in &cx.syms.imports {
                    if let Import::PyStar { module } = imp {
                        rs.push(self.py_attr(cx, module, n, st));
                    }
                }
            }
            return combine(rs);
        }
        let (head, last) = path.split_at(path.len() - 1);
        match self.py_module_of(cx, head) {
            Some(m) => self.py_attr(cx, &m, &last[0], st),
            None => Lookup::NotFound,
        }
    }

    /// Attribute `name` of module `module` (absolute or relative to `cx`).
    fn py_attr(&self, cx: &Cx, module: &str, name: &str, st: &mut St) -> Lookup {
        let cands = self.py_module_files(cx.file, module);
        let path = [name.to_string()];
        self.in_candidates(&cands, st, |p, f, st| p.resolve_in(f, &path, st))
    }

    /// The module a dotted prefix such as `settings` or `pkg.settings` names.
    fn py_module_of(&self, cx: &Cx, head: &[String]) -> Option<String> {
        let dotted = head.join(".");
        let rest = |n: usize| -> String {
            head[n..]
                .iter()
                .map(|s| format!(".{s}"))
                .collect::<String>()
        };
        for imp in &cx.syms.imports {
            match imp {
                Import::PyModule {
                    module,
                    alias: Some(a),
                } if *a == head[0] => return Some(format!("{module}{}", rest(1))),
                Import::PyModule {
                    module,
                    alias: None,
                } if *module == dotted || module.starts_with(&format!("{dotted}.")) => {
                    return Some(dotted)
                }
                Import::PyFrom {
                    module,
                    name,
                    alias,
                } if *alias == head[0] => {
                    let base = if module.chars().all(|c| c == '.') {
                        format!("{module}{name}")
                    } else {
                        format!("{module}.{name}")
                    };
                    return Some(format!("{base}{}", rest(1)));
                }
                _ => {}
            }
        }
        None
    }

    fn py_module_files(&self, from: usize, module: &str) -> Candidates {
        let dots = module.chars().take_while(|c| *c == '.').count();
        let rest = module[dots..].replace('.', "/");
        let mut c = Candidates::default();
        if dots > 0 {
            let mut base = self.files[from].dir.clone();
            for _ in 1..dots {
                if base.is_empty() {
                    return c;
                }
                base = parent(&base).to_string();
            }
            if rest.is_empty() {
                self.exact(&join(&base, "__init__.py"), &mut c);
            } else {
                self.exact(&join(&base, &format!("{rest}.py")), &mut c);
                self.exact(&join(&base, &format!("{rest}/__init__.py")), &mut c);
            }
            return c;
        }
        let is_py = |l: Lang| l == Lang::Python;
        let mut all = self.by_suffix(&format!("{rest}.py"), is_py);
        let pkg = self.by_suffix(&format!("{rest}/__init__.py"), is_py);
        for id in pkg.files {
            all.push(id);
        }
        all.skipped.extend(pkg.skipped);
        // Prefer modules importable from the referencing file's directory or
        // one of its ancestors (the usual sys.path roots).
        let from_dir = &self.files[from].dir;
        let root_of = |rel: &str| -> String {
            let tail_len = if rel.ends_with("/__init__.py") {
                rest.len() + "/__init__.py".len()
            } else {
                rest.len() + ".py".len()
            };
            rel[..rel.len().saturating_sub(tail_len)]
                .trim_end_matches('/')
                .to_string()
        };
        let near: Vec<usize> = all
            .files
            .iter()
            .copied()
            .filter(|&id| under(from_dir, &root_of(&self.files[id].rel)))
            .collect();
        let near_skipped: Vec<String> = all
            .skipped
            .iter()
            .filter(|s| under(from_dir, &root_of(s)))
            .cloned()
            .collect();
        if !near.is_empty() || !near_skipped.is_empty() {
            return Candidates {
                files: near,
                skipped: near_skipped,
            };
        }
        all
    }

    // ----- JavaScript / TypeScript ----------------------------------------

    fn js(&self, cx: &Cx, path: &[String], st: &mut St) -> Lookup {
        let mut rs = Vec::new();
        match path {
            [n] => {
                for imp in &cx.syms.imports {
                    if let Import::JsNamed { spec, name, alias } = imp {
                        if alias == n {
                            rs.push(self.js_export_from(cx, spec, name, st));
                        }
                    }
                }
            }
            [ns, n] => {
                for imp in &cx.syms.imports {
                    if let Import::JsNamespace { spec, alias } = imp {
                        if alias == ns {
                            rs.push(self.js_export_from(cx, spec, n, st));
                        }
                    }
                }
            }
            _ => {}
        }
        combine(rs)
    }

    fn js_export_from(&self, cx: &Cx, spec: &str, name: &str, st: &mut St) -> Lookup {
        let cands = self.js_spec_files(cx.file, spec);
        self.in_candidates(&cands, st, |p, f, st| p.js_export(f, name, st))
    }

    /// Export `name` of module `f`.
    fn js_export(&self, f: &Cx, name: &str, st: &mut St) -> Lookup {
        let key = format!("export {name}");
        if let Err(l) = self.enter(st, f.file, &key) {
            return l;
        }
        let r = match f.syms.exports.get(name) {
            Some(Export::Local(l)) => self.resolve_in(f, std::slice::from_ref(l), st),
            Some(Export::From { spec, name: n2 }) => self.js_export_from(f, spec, n2, st),
            Some(Export::Value(d)) => self.eval_def(f, name, d, st),
            None if name != "default" => {
                let rs = f
                    .syms
                    .star_exports
                    .iter()
                    .map(|s| self.js_export_from(f, s, name, st))
                    .collect();
                combine(rs)
            }
            None => Lookup::NotFound,
        };
        st.stack.pop();
        r
    }

    /// Files a relative module specifier can name (bare packages: none).
    fn js_spec_files(&self, from: usize, spec: &str) -> Candidates {
        let mut c = Candidates::default();
        let relative =
            spec == "." || spec == ".." || spec.starts_with("./") || spec.starts_with("../");
        if !relative {
            return c;
        }
        let Some(base) = normalize(&join(&self.files[from].dir, spec)) else {
            return c;
        };
        let (stem, ext) = match base.rsplit_once('.') {
            Some((s, e)) if !s.ends_with('/') && JS_EXTS.contains(&e) && !e.contains('/') => {
                (s.to_string(), Some(e))
            }
            _ => (base.clone(), None),
        };
        if let Some(e) = ext {
            self.exact(&base, &mut c);
            // TypeScript source imported by its emitted name (`./config.js`).
            let ts: &[&str] = match e {
                "js" | "jsx" => &["ts", "tsx"],
                "mjs" => &["mts"],
                "cjs" => &["cts"],
                _ => &[],
            };
            for t in ts {
                self.exact(&format!("{stem}.{t}"), &mut c);
            }
        }
        for e in JS_EXTS {
            self.exact(&format!("{base}.{e}"), &mut c);
        }
        for e in JS_EXTS {
            self.exact(&join(&base, &format!("index.{e}")), &mut c);
        }
        c
    }

    // ----- Java -------------------------------------------------------------

    fn java(&self, cx: &Cx, path: &[String], st: &mut St) -> Lookup {
        if let [n] = path {
            let mut rs = Vec::new();
            for imp in &cx.syms.imports {
                if let Import::JavaStatic { class, member } = imp {
                    if member == n {
                        rs.push(self.java_member(class, n, st));
                    }
                }
            }
            if rs.is_empty() {
                for imp in &cx.syms.imports {
                    if let Import::JavaStaticAll { class } = imp {
                        rs.push(self.java_member(class, n, st));
                    }
                }
            }
            return combine(rs);
        }
        let head = &path[0];
        if cx.syms.types.iter().any(|t| t == head) {
            // A class of this file without that constant.
            return Lookup::NotFound;
        }
        for cands in self.java_class_levels(cx, head) {
            if !cands.is_empty() {
                return self
                    .in_candidates(&cands, st, |p, f, st| p.defs_only(f, &path.join("."), st));
            }
        }
        // Fully qualified: com.acme.Constants.KEY_SIZE.
        for k in 1..path.len() - 1 {
            let cands = self.java_files(&path[..k].join("."), &path[k]);
            if !cands.is_empty() {
                let key = path[k..].join(".");
                return self.in_candidates(&cands, st, |p, f, st| p.defs_only(f, &key, st));
            }
        }
        Lookup::NotFound
    }

    /// Static member `member` of class `class` (`a.b.C` or `a.b.Outer.Inner`).
    fn java_member(&self, class: &str, member: &str, st: &mut St) -> Lookup {
        let segs: Vec<&str> = class.split('.').collect();
        for k in (0..segs.len()).rev() {
            let cands = self.java_files(&segs[..k].join("."), segs[k]);
            if !cands.is_empty() {
                let key = format!("{}.{member}", segs[k..].join("."));
                return self.in_candidates(&cands, st, |p, f, st| p.defs_only(f, &key, st));
            }
        }
        Lookup::NotFound
    }

    /// Where a simple class name is visible from `cx`, in Java's precedence:
    /// single-type imports, the same package, on-demand imports.
    fn java_class_levels(&self, cx: &Cx, simple: &str) -> Vec<Candidates> {
        let mut single = Candidates::default();
        let mut demand = Candidates::default();
        for imp in &cx.syms.imports {
            match imp {
                Import::JavaType { fqn } => {
                    if let Some((pkg, cls)) = fqn.rsplit_once('.') {
                        if cls == simple {
                            let c = self.java_files(pkg, cls);
                            single.files.extend(c.files);
                            single.skipped.extend(c.skipped);
                        }
                    }
                }
                Import::JavaPackage { pkg } => {
                    let c = self.java_files(pkg, simple);
                    demand.files.extend(c.files);
                    demand.skipped.extend(c.skipped);
                }
                _ => {}
            }
        }
        let same = self.java_files(cx.syms.package.as_deref().unwrap_or(""), simple);
        vec![single, same, demand]
    }

    /// Java files declaring top-level class `cls` in package `pkg`.
    fn java_files(&self, pkg: &str, cls: &str) -> Candidates {
        let mut c = Candidates::default();
        for &id in self.by_stem.get(cls).into_iter().flatten() {
            if self.lang(id) != Some(Lang::Java) {
                continue;
            }
            let Ok(s) = self.symbols(id) else { continue };
            if s.package.as_deref().unwrap_or("") == pkg && s.types.iter().any(|t| t == cls) {
                c.push(id);
            }
        }
        let tail = if pkg.is_empty() {
            format!("{cls}.java")
        } else {
            format!("{}/{cls}.java", pkg.replace('.', "/"))
        };
        for s in &self.skipped {
            if *s == tail || s.ends_with(&format!("/{tail}")) {
                c.skipped.push(s.clone());
            }
        }
        c
    }

    // ----- Go ---------------------------------------------------------------

    fn go(&self, cx: &Cx, path: &[String], st: &mut St) -> Lookup {
        match path {
            [n] => {
                let me = &self.files[cx.file];
                let test = me.name.ends_with("_test.go");
                let cands = self.go_package_files(&me.dir.clone(), test, Some(cx.file));
                let pkg = cx.syms.package.clone();
                let r = self.in_candidates(&cands, st, |p, f, st| {
                    if f.syms.package != pkg {
                        return Lookup::NotFound;
                    }
                    p.defs_only(f, n, st)
                });
                if !matches!(r, Lookup::NotFound) {
                    return r;
                }
                // Dot imports bring another package's names into scope.
                let mut rs = Vec::new();
                for imp in &cx.syms.imports {
                    if let Import::GoImport {
                        path: p,
                        alias: Some(a),
                    } = imp
                    {
                        if a == "." {
                            rs.push(self.go_pkg_const(p, n, st));
                        }
                    }
                }
                combine(rs)
            }
            [a, n] => {
                let mut rs = Vec::new();
                for imp in &cx.syms.imports {
                    let Import::GoImport { path: p, alias } = imp else {
                        continue;
                    };
                    let binds = match alias {
                        Some(al) => al == a,
                        None => {
                            p.rsplit('/').next() == Some(a.as_str())
                                || self.go_package_name(p).as_deref() == Some(a.as_str())
                        }
                    };
                    if binds {
                        rs.push(self.go_pkg_const(p, n, st));
                    }
                }
                combine(rs)
            }
            _ => Lookup::NotFound,
        }
    }

    /// Exported constant `n` of the in-tree package at import path `p`.
    fn go_pkg_const(&self, p: &str, n: &str, st: &mut St) -> Lookup {
        if !n.starts_with(|c: char| c.is_ascii_uppercase()) {
            return Lookup::NotFound;
        }
        let Some(dir) = self.go_import_dir(p) else {
            return Lookup::NotFound;
        };
        let cands = self.go_package_files(&dir, false, None);
        self.in_candidates(&cands, st, |p, f, st| p.defs_only(f, n, st))
    }

    fn go_package_name(&self, p: &str) -> Option<String> {
        let dir = self.go_import_dir(p)?;
        let cands = self.go_package_files(&dir, false, None);
        let id = *cands.files.first()?;
        self.symbols(id).ok()?.package.clone()
    }

    fn go_package_files(&self, dir: &str, tests: bool, exclude: Option<usize>) -> Candidates {
        let mut c = Candidates::default();
        for &id in self.by_dir.get(dir).into_iter().flatten() {
            let e = &self.files[id];
            if e.lang == Some(Lang::Go)
                && Some(id) != exclude
                && (tests || !e.name.ends_with("_test.go"))
            {
                c.push(id);
            }
        }
        for s in &self.skipped {
            if parent(s) == dir && s.ends_with(".go") && (tests || !s.ends_with("_test.go")) {
                c.skipped.push(s.clone());
            }
        }
        c
    }

    /// The tree directory of an import path, through the `go.mod` modules
    /// found above the scanned Go files (longest module path wins).
    fn go_import_dir(&self, p: &str) -> Option<String> {
        if self.go_mods.borrow().is_none() {
            let mut dirs: HashSet<String> = HashSet::new();
            for e in &self.files {
                if e.lang != Some(Lang::Go) {
                    continue;
                }
                let mut d = e.dir.clone();
                loop {
                    if !dirs.insert(d.clone()) || d.is_empty() {
                        break;
                    }
                    d = parent(&d).to_string();
                }
            }
            let mut mods = Vec::new();
            for d in dirs {
                let f = self.root.join(&d).join("go.mod");
                let Ok(text) = std::fs::read_to_string(&f) else {
                    continue;
                };
                let module = text.lines().find_map(|l| {
                    let l = l.trim();
                    l.strip_prefix("module ")
                        .map(|m| m.trim().trim_matches('"').to_string())
                });
                if let Some(m) = module {
                    mods.push((m, d));
                }
            }
            *self.go_mods.borrow_mut() = Some(mods);
        }
        let mods = self.go_mods.borrow();
        let (m, d) = mods
            .as_ref()?
            .iter()
            .filter(|(m, _)| p == m || p.starts_with(&format!("{m}/")))
            .max_by_key(|(m, _)| m.len())?;
        let rest = p[m.len()..].trim_start_matches('/');
        Some(if rest.is_empty() {
            d.clone()
        } else {
            join(d, rest)
        })
    }

    // ----- C / C++ ----------------------------------------------------------

    fn c(&self, cx: &Cx, path: &[String], st: &mut St) -> Lookup {
        let key = path.join("::");
        let mut queue: VecDeque<(usize, usize)> = VecDeque::new();
        let mut seen: HashSet<usize> = HashSet::from([cx.file]);
        let mut rs = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        let enqueue = |from: usize,
                       syms: &FileSymbols,
                       depth: usize,
                       queue: &mut VecDeque<(usize, usize)>,
                       seen: &mut HashSet<usize>,
                       skipped: &mut Vec<String>| {
            for imp in &syms.imports {
                if let Import::Include { path: inc } = imp {
                    let cands = self.c_include_files(from, inc);
                    for id in cands.files {
                        if seen.len() < MAX_INCLUDE_FILES && seen.insert(id) {
                            queue.push_back((id, depth + 1));
                        }
                    }
                    for s in cands.skipped {
                        if !skipped.contains(&s) {
                            skipped.push(s);
                        }
                    }
                }
            }
        };
        enqueue(cx.file, &cx.syms, 0, &mut queue, &mut seen, &mut skipped);
        while let Some((id, depth)) = queue.pop_front() {
            let syms = match self.symbols(id) {
                Ok(s) => s,
                Err(why) => {
                    rs.push(Lookup::Failed(why));
                    continue;
                }
            };
            let f = Cx {
                file: id,
                syms: syms.clone(),
            };
            match syms.defs.get(&key) {
                Some(_) => rs.push(self.defs_only(&f, &key, st)),
                None if syms.truncated => rs.push(Lookup::Failed(format!(
                    "symbol table of {} truncated",
                    self.rel(id)
                ))),
                None => {}
            }
            if depth < MAX_DEPTH {
                enqueue(id, &syms, depth, &mut queue, &mut seen, &mut skipped);
            }
        }
        for s in skipped {
            rs.push(Lookup::Failed(Self::skipped_reason(&s)));
        }
        combine(rs)
    }

    /// Files a quoted `#include` can name: next to the includer first, then
    /// anywhere in the tree by path suffix (include directories).
    fn c_include_files(&self, from: usize, inc: &str) -> Candidates {
        let mut c = Candidates::default();
        let inc = inc.replace('\\', "/");
        if let Some(rel) = normalize(&join(&self.files[from].dir, &inc)) {
            self.exact(&rel, &mut c);
            if !c.is_empty() {
                return c;
            }
        }
        let Some(clean) = normalize(&inc) else {
            return c;
        };
        self.by_suffix(&clean, |l| matches!(l, Lang::C | Lang::Cpp))
    }

    // ----- C# ---------------------------------------------------------------

    fn cs(&self, cx: &Cx, path: &[String], st: &mut St) -> Lookup {
        if let [n] = path {
            let mut rs = Vec::new();
            for imp in &cx.syms.imports {
                if let Import::CsUsingStatic { ty } = imp {
                    let key = format!("{ty}.{n}");
                    let last = ty.rsplit('.').next().unwrap_or(ty);
                    let cands = self.cs_type_files(&[last.to_string()]);
                    rs.push(self.in_candidates(&cands, st, |p, f, st| p.defs_only(f, &key, st)));
                }
            }
            return combine(rs);
        }
        let mut head: Vec<String> = path[..path.len() - 1].to_vec();
        let n = &path[path.len() - 1];
        for imp in &cx.syms.imports {
            if let Import::CsAlias { alias, target } = imp {
                if *alias == head[0] {
                    let mut h: Vec<String> = target.split('.').map(str::to_string).collect();
                    h.extend(head[1..].iter().cloned());
                    head = h;
                    break;
                }
            }
        }
        let cands = self.cs_type_files(&head);
        if cands.is_empty() {
            return Lookup::NotFound;
        }
        let tail = format!("{}.{n}", head.join("."));
        // Enclosing namespaces (innermost first), the global namespace, then
        // `using` directives.
        let mut levels: Vec<Vec<String>> = Vec::new();
        let mut enclosing: Vec<String> = Vec::new();
        for ns in &cx.syms.namespaces {
            let mut s = ns.as_str();
            loop {
                if !enclosing.iter().any(|e| e == s) {
                    enclosing.push(s.to_string());
                }
                match s.rsplit_once('.') {
                    Some((p, _)) => s = p,
                    None => break,
                }
            }
        }
        enclosing.sort_by_key(|s| std::cmp::Reverse(s.matches('.').count()));
        for e in enclosing {
            levels.push(vec![format!("{e}.{tail}")]);
        }
        levels.push(vec![tail.clone()]);
        levels.push(
            cx.syms
                .imports
                .iter()
                .filter_map(|i| match i {
                    Import::CsUsing { ns } => Some(format!("{ns}.{tail}")),
                    _ => None,
                })
                .collect(),
        );
        for keys in levels {
            let r = self.in_candidates(&cands, st, |p, f, st| {
                combine(keys.iter().map(|k| p.defs_only(f, k, st)).collect())
            });
            if !matches!(r, Lookup::NotFound) {
                return r;
            }
        }
        Lookup::NotFound
    }

    /// C# files declaring a type named like any segment of `head`.
    fn cs_type_files(&self, head: &[String]) -> Candidates {
        if self.cs_types.borrow().is_none() {
            let re = regex::Regex::new(
                r"\b(?:class|struct|interface|record)\s+([A-Za-z_][A-Za-z0-9_]*)",
            )
            .expect("static regex");
            let mut idx: HashMap<String, Vec<usize>> = HashMap::new();
            for (id, e) in self.files.iter().enumerate() {
                if e.lang != Some(Lang::CSharp) {
                    continue;
                }
                let Ok(text) = std::fs::read_to_string(&e.abs) else {
                    continue;
                };
                let mut names: HashSet<String> = HashSet::new();
                for cap in re.captures_iter(&text) {
                    names.insert(cap[1].to_string());
                }
                for n in names {
                    idx.entry(n).or_default().push(id);
                }
            }
            *self.cs_types.borrow_mut() = Some(idx);
        }
        let idx = self.cs_types.borrow();
        let mut c = Candidates::default();
        for seg in head {
            for &id in idx.as_ref().and_then(|m| m.get(seg)).into_iter().flatten() {
                c.push(id);
            }
        }
        for s in &self.skipped {
            if s.ends_with(".cs") && head.iter().any(|h| s.contains(h.as_str())) {
                c.skipped.push(s.clone());
            }
        }
        c
    }
}

/// [`Resolver`] for one file of a [`Project`].
pub struct View<'p> {
    project: &'p Project,
    id: usize,
}

impl Resolver for View<'_> {
    fn resolve(&self, from: &Arc<FileSymbols>, path: &[String]) -> Lookup {
        self.project.resolve_from(self.id, from, path)
    }
}

#[cfg(test)]
mod tests {
    //! Per language: a cross-file resolution that changes a finding, an
    //! ambiguous reference, a reference cycle, and the file-size budget.

    use crate::registry::Scanner;
    use crate::scanners::code::CodeScanner;
    use crate::scanners::code_ast;
    use crate::types::*;
    use std::path::Path;

    fn write(root: &Path, rel: &str, body: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }

    /// `body` padded past the scanner's 1 MB file-size budget.
    fn oversized(body: &str, comment: &str) -> String {
        let pad = format!("{comment} {}\n", "x".repeat(100));
        let mut s = body.to_string();
        while s.len() <= 1_100_000 {
            s.push_str(&pad);
        }
        s
    }

    async fn scan(root: &Path) -> Vec<Finding> {
        let scanner = CodeScanner::new(CodeScannerConfig {
            enabled: true,
            ..Default::default()
        });
        let target = ScanTarget::code_directory(&root.to_string_lossy());
        scanner.scan(&target).await.unwrap().findings
    }

    /// The syntax finding at `file:line`.
    fn at<'a>(fs: &'a [Finding], file: &str, line: u32) -> &'a Finding {
        fs.iter()
            .find(|f| {
                f.metadata.get("analysis").map(String::as_str) == Some("syntax")
                    && f.asset.location.path.replace('\\', "/").ends_with(file)
                    && f.asset.location.line == Some(line)
            })
            .unwrap_or_else(|| {
                let all: Vec<String> = fs
                    .iter()
                    .map(|f| {
                        format!(
                            "{}:{:?} {:?} {}",
                            f.asset.location.path,
                            f.asset.location.line,
                            f.asset.algorithm,
                            f.description
                        )
                    })
                    .collect();
                panic!("no syntax finding at {file}:{line} in {all:#?}")
            })
    }

    fn meta<'a>(f: &'a Finding, k: &str) -> &'a str {
        f.metadata.get(k).map(String::as_str).unwrap_or("")
    }

    /// A weak key size that is only visible through another file.
    fn assert_cross(f: &Finding, alg: &str, defined_at: &str) {
        assert_eq!(f.asset.algorithm.as_deref(), Some(alg), "{}", f.description);
        assert!(
            matches!(f.category, FindingCategory::ShortKeyLength),
            "{}",
            f.description
        );
        assert_eq!(meta(f, "key_size_resolution"), "cross_file");
        assert!(
            meta(f, "resolved_from").contains(defined_at),
            "resolved_from {:?} lacks {defined_at}",
            meta(f, "resolved_from")
        );
        assert!(f.description.contains(defined_at), "{}", f.description);
    }

    /// No value was guessed; the evidence says why.
    fn assert_unresolved(f: &Finding, alg: &str, why: &str) {
        assert_eq!(f.asset.algorithm.as_deref(), Some(alg), "{}", f.description);
        assert_eq!(f.asset.key_length, None);
        assert_eq!(meta(f, "key_size_resolution"), "unresolved");
        assert!(
            meta(f, "unresolved_reference").contains(why),
            "unresolved_reference {:?} lacks {why:?}",
            meta(f, "unresolved_reference")
        );
    }

    fn candidates(f: &Finding) -> &str {
        meta(f, "resolution_candidates")
    }

    // ----- Python -----------------------------------------------------------

    #[tokio::test]
    async fn python_cross_file_constants() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "app/__init__.py", "");
        write(r, "app/config.py", "KEY_SIZE = 1024\n");
        write(r, "app/settings.py", "import os\nRSA_BITS = 1536\n");
        write(r, "app/pkg/__init__.py", "");
        write(r, "app/pkg/defaults.py", "BASE = 512\nDSA_BITS = BASE\n");
        let keys = "from Crypto.PublicKey import RSA, DSA\n\
                    from .config import KEY_SIZE\n\
                    from app import settings\n\
                    from .pkg.defaults import DSA_BITS as D\n\
                    a = RSA.generate(KEY_SIZE)\n\
                    b = RSA.generate(settings.RSA_BITS)\n\
                    c = DSA.generate(D)\n\
                    d = RSA.generate(4096)\n";
        write(r, "app/keys.py", keys);
        // Alone, the file cannot see the size.
        let alone = code_ast::analyze("py", keys).unwrap();
        assert!(alone.iter().all(|c| c.line == 8 || c.key_size.is_none()));

        let fs = scan(r).await;
        assert_cross(at(&fs, "app/keys.py", 5), "RSA-1024", "app/config.py:1");
        assert_cross(at(&fs, "app/keys.py", 6), "RSA-1536", "app/settings.py:2");
        // Through an alias inside the defining module.
        assert_cross(
            at(&fs, "app/keys.py", 7),
            "DSA-512",
            "app/pkg/defaults.py:1",
        );
        let lit = at(&fs, "app/keys.py", 8);
        assert_eq!(meta(lit, "key_size_resolution"), "literal");
        assert!(!lit.metadata.contains_key("resolved_from"));
    }

    #[tokio::test]
    async fn python_ambiguous_fallback_import() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "fast_config.py", "KEY_SIZE = 1024\n");
        write(r, "slow_config.py", "KEY_SIZE = 4096\n");
        write(
            r,
            "main.py",
            "from Crypto.PublicKey import RSA\n\
             try:\n    from fast_config import KEY_SIZE\n\
             except ImportError:\n    from slow_config import KEY_SIZE\n\
             k = RSA.generate(KEY_SIZE)\n",
        );
        let fs = scan(r).await;
        let f = at(&fs, "main.py", 6);
        assert_unresolved(f, "RSA", "ambiguous");
        assert!(candidates(f).contains("1024 at fast_config.py:1"));
        assert!(candidates(f).contains("4096 at slow_config.py:1"));
        assert!(matches!(f.category, FindingCategory::MissingPqc));
    }

    #[tokio::test]
    async fn python_import_cycle() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "a.py", "from b import BITS\n");
        write(r, "b.py", "from a import BITS\n");
        write(
            r,
            "main.py",
            "from Crypto.PublicKey import RSA\nfrom a import BITS\nk = RSA.generate(BITS)\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "main.py", 3), "RSA", "cycle");
    }

    #[tokio::test]
    async fn python_definition_over_budget() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "big_config.py", &oversized("KEY_SIZE = 1024\n", "#"));
        write(
            r,
            "main.py",
            "from Crypto.PublicKey import RSA\nfrom big_config import KEY_SIZE\nk = RSA.generate(KEY_SIZE)\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "main.py", 3), "RSA", "file-size budget");
    }

    // ----- JavaScript / TypeScript -------------------------------------------

    #[tokio::test]
    async fn js_ts_cross_file_constants() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "src/config.ts",
            "export const KEY_BITS = 1024;\nconst DEF = 1536;\nexport default DEF;\n",
        );
        write(
            r,
            "src/index.ts",
            "export { KEY_BITS as BITS } from './config';\n",
        );
        write(
            r,
            "src/consts.js",
            "const DH = 1024;\nmodule.exports = { DH_BITS: DH };\n",
        );
        let keys = "import { BITS } from './index';\n\
                    import DEFAULT_BITS from './config.js';\n\
                    import * as cfg from './config';\n\
                    const { DH_BITS } = require('./consts');\n\
                    const crypto = require('crypto');\n\
                    crypto.generateKeyPairSync('rsa', { modulusLength: BITS });\n\
                    crypto.generateKeyPairSync('rsa', { modulusLength: DEFAULT_BITS });\n\
                    crypto.generateKeyPairSync('rsa', { modulusLength: cfg.KEY_BITS });\n\
                    crypto.createDiffieHellman(DH_BITS);\n";
        write(r, "src/keys.ts", keys);
        let alone = code_ast::analyze("ts", keys).unwrap();
        assert!(alone.iter().all(|c| c.key_size.is_none()));

        let fs = scan(r).await;
        // Re-exported under another name.
        assert_cross(at(&fs, "src/keys.ts", 6), "RSA-1024", "src/config.ts:1");
        // Default export of a local constant, imported by its emitted `.js` name.
        assert_cross(at(&fs, "src/keys.ts", 7), "RSA-1536", "src/config.ts:2");
        // Namespace import.
        assert_cross(at(&fs, "src/keys.ts", 8), "RSA-1024", "src/config.ts:1");
        // CommonJS `module.exports` + destructured `require`.
        assert_cross(at(&fs, "src/keys.ts", 9), "DH-1024", "src/consts.js:1");
    }

    #[tokio::test]
    async fn js_ambiguous_star_reexports() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "a.js", "export const BITS = 1024;\n");
        write(r, "b.js", "export const BITS = 4096;\n");
        write(
            r,
            "index.js",
            "export * from './a';\nexport * from './b';\n",
        );
        write(
            r,
            "main.js",
            "import { BITS } from './index';\ncrypto.generateKeyPairSync('rsa', { modulusLength: BITS });\n",
        );
        let fs = scan(r).await;
        let f = at(&fs, "main.js", 2);
        assert_unresolved(f, "RSA", "ambiguous");
        assert!(candidates(f).contains("a.js:1") && candidates(f).contains("b.js:1"));
    }

    #[tokio::test]
    async fn js_reexport_cycle() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "a.ts", "export { BITS } from './b';\n");
        write(r, "b.ts", "export { BITS } from './a';\n");
        write(
            r,
            "main.ts",
            "import { BITS } from './a';\ncrypto.generateKeyPairSync('rsa', { modulusLength: BITS });\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "main.ts", 2), "RSA", "cycle");
    }

    #[tokio::test]
    async fn js_definition_over_budget() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "big.js", &oversized("export const BITS = 1024;\n", "//"));
        write(
            r,
            "main.js",
            "import { BITS } from './big';\ncrypto.generateKeyPairSync('rsa', { modulusLength: BITS });\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "main.js", 2), "RSA", "file-size budget");
    }

    // ----- Java -------------------------------------------------------------

    #[tokio::test]
    async fn java_cross_file_constants() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "src/com/acme/Constants.java",
            "package com.acme;\n\
             public final class Constants {\n\
             \x20   public static final String ALG = \"RSA\";\n\
             \x20   public static final int KEY_SIZE = 1024;\n\
             \x20   public static int MUTABLE = 4096;\n\
             }\n",
        );
        write(
            r,
            "src/com/acme/crypto/Sizes.java",
            "package com.acme.crypto;\ninterface Sizes { int DSA_BITS = 1024; }\n",
        );
        let keys = "package com.acme.crypto;\n\
                    import com.acme.Constants;\n\
                    import static com.acme.Constants.KEY_SIZE;\n\
                    class Keys {\n\
                    \x20   void f() throws Exception {\n\
                    \x20       KeyPairGenerator a = KeyPairGenerator.getInstance(Constants.ALG);\n\
                    \x20       a.initialize(Constants.KEY_SIZE);\n\
                    \x20       KeyPairGenerator b = KeyPairGenerator.getInstance(\"RSA\");\n\
                    \x20       b.initialize(KEY_SIZE);\n\
                    \x20       KeyPairGenerator c = KeyPairGenerator.getInstance(\"DSA\");\n\
                    \x20       c.initialize(Sizes.DSA_BITS);\n\
                    \x20       KeyPairGenerator e = KeyPairGenerator.getInstance(\"RSA\");\n\
                    \x20       e.initialize(com.acme.Constants.MUTABLE);\n\
                    \x20   }\n\
                    }\n";
        write(r, "src/com/acme/crypto/Keys.java", keys);
        let alone = code_ast::analyze("java", keys).unwrap();
        assert!(alone.iter().all(|c| c.key_size.is_none()));

        let fs = scan(r).await;
        // Algorithm and size both come from the Constants class.
        let a = at(&fs, "crypto/Keys.java", 6);
        assert_cross(a, "RSA-1024", "src/com/acme/Constants.java:4");
        assert_eq!(meta(a, "resolution"), "cross_file");
        // Static import.
        assert_cross(
            at(&fs, "crypto/Keys.java", 8),
            "RSA-1024",
            "src/com/acme/Constants.java:4",
        );
        // Same package, interface constant.
        assert_cross(
            at(&fs, "crypto/Keys.java", 10),
            "DSA-1024",
            "src/com/acme/crypto/Sizes.java:2",
        );
        // A non-final field is not a constant: no value is taken from it.
        assert_unresolved(at(&fs, "crypto/Keys.java", 12), "RSA", "non-constant");
    }

    #[tokio::test]
    async fn java_ambiguous_on_demand_imports() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "com/acme/Constants.java",
            "package com.acme;\npublic class Constants { public static final int KEY_SIZE = 1024; }\n",
        );
        write(
            r,
            "com/other/Constants.java",
            "package com.other;\npublic class Constants { public static final int KEY_SIZE = 4096; }\n",
        );
        write(
            r,
            "app/Keys.java",
            "package app;\nimport com.acme.*;\nimport com.other.*;\n\
             class Keys { void f() throws Exception {\n\
             KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n\
             g.initialize(Constants.KEY_SIZE);\n} }\n",
        );
        let fs = scan(r).await;
        let f = at(&fs, "app/Keys.java", 5);
        assert_unresolved(f, "RSA", "ambiguous");
        assert!(candidates(f).contains("1024 at com/acme/Constants.java:2"));
        assert!(candidates(f).contains("4096 at com/other/Constants.java:2"));
    }

    #[tokio::test]
    async fn java_constant_cycle() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "p/A.java",
            "package p;\nclass A { static final int X = B.Y; }\n",
        );
        write(
            r,
            "p/B.java",
            "package p;\nclass B { static final int Y = A.X; }\n",
        );
        write(
            r,
            "p/Keys.java",
            "package p;\nclass Keys { void f() throws Exception {\n\
             KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n\
             g.initialize(A.X);\n} }\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "p/Keys.java", 3), "RSA", "cycle");
    }

    #[tokio::test]
    async fn java_definition_over_budget() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "com/acme/Constants.java",
            &oversized(
                "package com.acme;\npublic class Constants { public static final int KEY_SIZE = 1024; }\n",
                "//",
            ),
        );
        write(
            r,
            "app/Keys.java",
            "package app;\nimport com.acme.Constants;\n\
             class Keys { void f() throws Exception {\n\
             KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n\
             g.initialize(Constants.KEY_SIZE);\n} }\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "app/Keys.java", 4), "RSA", "file-size budget");
    }

    // ----- Go ---------------------------------------------------------------

    const GO_KEYS: &str = "package keys\n\n\
        import (\n\t\"crypto/rand\"\n\t\"crypto/rsa\"\n\t\"example.com/app/internal/cfg\"\n)\n\n\
        func f() {\n\
        \ta, _ := rsa.GenerateKey(rand.Reader, bits)\n\
        \tb, _ := rsa.GenerateKey(rand.Reader, cfg.KeyBits)\n\
        }\n";

    #[tokio::test]
    async fn go_cross_file_constants() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "go.mod", "module example.com/app\n\ngo 1.22\n");
        write(
            r,
            "internal/cfg/cfg.go",
            "package cfg\n\nconst KeyBits = 1024\n",
        );
        write(
            r,
            "keys/sizes.go",
            "package keys\n\nconst bits = base\nconst base = 1536\n",
        );
        write(r, "keys/keys.go", GO_KEYS);
        let alone = code_ast::analyze("go", GO_KEYS).unwrap();
        assert!(alone.iter().all(|c| c.key_size.is_none()));

        let fs = scan(r).await;
        // Same package, through an alias in the other file.
        assert_cross(at(&fs, "keys/keys.go", 10), "RSA-1536", "keys/sizes.go:4");
        // Imported in-module package.
        assert_cross(
            at(&fs, "keys/keys.go", 11),
            "RSA-1024",
            "internal/cfg/cfg.go:3",
        );
    }

    #[tokio::test]
    async fn go_ambiguous_build_tagged_files() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "go.mod", "module example.com/app\n");
        write(
            r,
            "internal/cfg/cfg.go",
            "package cfg\n\nconst KeyBits = 2048\n",
        );
        write(
            r,
            "keys/bits_linux.go",
            "//go:build linux\n\npackage keys\n\nconst bits = 1024\n",
        );
        write(
            r,
            "keys/bits_windows.go",
            "//go:build windows\n\npackage keys\n\nconst bits = 4096\n",
        );
        write(r, "keys/keys.go", GO_KEYS);
        let fs = scan(r).await;
        let f = at(&fs, "keys/keys.go", 10);
        assert_unresolved(f, "RSA", "ambiguous");
        assert!(candidates(f).contains("1024 at keys/bits_linux.go:5"));
        assert!(candidates(f).contains("4096 at keys/bits_windows.go:5"));
        assert_eq!(
            at(&fs, "keys/keys.go", 11).asset.algorithm.as_deref(),
            Some("RSA-2048")
        );
    }

    #[tokio::test]
    async fn go_constant_cycle() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "go.mod", "module example.com/app\n");
        write(
            r,
            "internal/cfg/cfg.go",
            "package cfg\n\nconst KeyBits = OtherBits\nconst OtherBits = KeyBits\n",
        );
        write(r, "keys/x.go", "package keys\n\nconst bits = other\n");
        write(r, "keys/y.go", "package keys\n\nconst other = bits\n");
        write(r, "keys/keys.go", GO_KEYS);
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "keys/keys.go", 10), "RSA", "cycle");
        assert_unresolved(at(&fs, "keys/keys.go", 11), "RSA", "cycle");
    }

    #[tokio::test]
    async fn go_definition_over_budget() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "go.mod", "module example.com/app\n");
        write(
            r,
            "internal/cfg/cfg.go",
            "package cfg\n\nconst KeyBits = 2048\n",
        );
        write(
            r,
            "keys/big.go",
            &oversized("package keys\n\nconst bits = 1024\n", "//"),
        );
        write(r, "keys/keys.go", GO_KEYS);
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "keys/keys.go", 10), "RSA", "file-size budget");
    }

    // ----- C / C++ ----------------------------------------------------------

    #[tokio::test]
    async fn c_cpp_cross_file_constants() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "include/crypto_cfg.h",
            "#ifndef CRYPTO_CFG_H\n#define CRYPTO_CFG_H\n#include \"sizes.h\"\n\
             #define RSA_BITS DEFAULT_BITS\nstatic const int DH_BITS = 1024;\n#endif\n",
        );
        write(r, "include/sizes.h", "#define DEFAULT_BITS (1024)\n");
        let keys = "#include <openssl/rsa.h>\n\
                    #include \"crypto_cfg.h\"\n\
                    void f(RSA *rsa, DH *dh, BIGNUM *e) {\n\
                    \x20   RSA_generate_key_ex(rsa, RSA_BITS, e, NULL);\n\
                    \x20   DH_generate_parameters_ex(dh, DH_BITS, 2, NULL);\n\
                    \x20   RSA_generate_key_ex(rsa, 4096, e, NULL);\n\
                    }\n";
        write(r, "src/keys.c", keys);
        write(
            r,
            "include/cfg.hpp",
            "namespace cfg {\nconstexpr int BITS = 1024;\n}\n",
        );
        write(
            r,
            "src/keys.cpp",
            "#include \"../include/cfg.hpp\"\n\
             void g(EVP_PKEY_CTX *ctx) {\n\
             \x20   EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, cfg::BITS);\n\
             }\n",
        );
        let alone = code_ast::analyze("c", keys).unwrap();
        assert!(alone.iter().all(|c| c.line == 6 || c.key_size.is_none()));

        let fs = scan(r).await;
        // Macro -> macro in a header included by the header.
        let a = at(&fs, "src/keys.c", 4);
        assert_cross(a, "RSA-1024", "include/sizes.h:1");
        assert_eq!(a.metadata["language"], "c");
        assert_cross(
            at(&fs, "src/keys.c", 5),
            "DH-1024",
            "include/crypto_cfg.h:5",
        );
        assert_eq!(
            at(&fs, "src/keys.c", 6).asset.algorithm.as_deref(),
            Some("RSA-4096")
        );
        assert_cross(at(&fs, "src/keys.cpp", 3), "RSA-1024", "include/cfg.hpp:2");
        // The system include is not read, and the comment-free call lines
        // carry no duplicate regex finding.
        assert!(!fs.iter().any(|f| {
            f.metadata["analysis"] == "regex"
                && f.asset.location.path.ends_with("keys.c")
                && f.asset.location.line == Some(4)
        }));
    }

    #[tokio::test]
    async fn c_ambiguous_ifdef_macro() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "cfg.h",
            "#ifdef FIPS_MODE\n#define RSA_BITS 4096\n#else\n#define RSA_BITS 1024\n#endif\n",
        );
        write(
            r,
            "keys.c",
            "#include \"cfg.h\"\nvoid f(RSA *rsa, BIGNUM *e) {\n    RSA_generate_key_ex(rsa, RSA_BITS, e, NULL);\n}\n",
        );
        let fs = scan(r).await;
        let f = at(&fs, "keys.c", 3);
        assert_unresolved(f, "RSA", "ambiguous");
        assert!(candidates(f).contains("4096 at cfg.h:2"));
        assert!(candidates(f).contains("1024 at cfg.h:4"));
    }

    #[tokio::test]
    async fn c_include_and_macro_cycle() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "a.h", "#include \"b.h\"\n#define A_BITS B_BITS\n");
        write(r, "b.h", "#include \"a.h\"\n#define B_BITS A_BITS\n");
        write(
            r,
            "keys.c",
            "#include \"a.h\"\nvoid f(RSA *rsa, BIGNUM *e) {\n    RSA_generate_key_ex(rsa, A_BITS, e, NULL);\n}\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "keys.c", 3), "RSA", "cycle");
    }

    #[tokio::test]
    async fn c_header_over_budget() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "big.h", &oversized("#define RSA_BITS 1024\n", "//"));
        write(
            r,
            "keys.c",
            "#include \"big.h\"\nvoid f(RSA *rsa, BIGNUM *e) {\n    RSA_generate_key_ex(rsa, RSA_BITS, e, NULL);\n}\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "keys.c", 3), "RSA", "file-size budget");
    }

    // ----- C# ---------------------------------------------------------------

    #[tokio::test]
    async fn csharp_cross_file_constants() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "Config/CryptoConfig.cs",
            "namespace Acme.Config\n{\n    public static class CryptoConfig\n    {\n\
             \x20       public const int RsaBits = 1024;\n\
             \x20       public static readonly int DsaBits = 1024;\n\
             \x20       public static int Mutable = 4096;\n    }\n}\n",
        );
        let keys = "using Acme.Config;\nusing static Acme.Config.CryptoConfig;\n\
                    namespace Acme.Keys;\n\
                    class K {\n\
                    \x20   void F() {\n\
                    \x20       var r = RSA.Create(CryptoConfig.RsaBits);\n\
                    \x20       var d = DSA.Create(DsaBits);\n\
                    \x20       var m = RSA.Create(CryptoConfig.Mutable);\n\
                    \x20   }\n}\n";
        write(r, "Keys.cs", keys);
        let alone = code_ast::analyze("cs", keys).unwrap();
        assert!(alone.iter().all(|c| c.key_size.is_none()));

        let fs = scan(r).await;
        assert_cross(
            at(&fs, "Keys.cs", 6),
            "RSA-1024",
            "Config/CryptoConfig.cs:5",
        );
        // `using static`.
        assert_cross(
            at(&fs, "Keys.cs", 7),
            "DSA-1024",
            "Config/CryptoConfig.cs:6",
        );
        assert_unresolved(at(&fs, "Keys.cs", 8), "RSA", "non-constant");
    }

    #[tokio::test]
    async fn csharp_ambiguous_usings() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "A.cs",
            "namespace Acme.A { static class Sizes { public const int Rsa = 1024; } }\n",
        );
        write(
            r,
            "B.cs",
            "namespace Acme.B { static class Sizes { public const int Rsa = 4096; } }\n",
        );
        write(
            r,
            "Keys.cs",
            "using Acme.A;\nusing Acme.B;\nclass K { void F() {\n    var r = RSA.Create(Sizes.Rsa);\n} }\n",
        );
        let fs = scan(r).await;
        let f = at(&fs, "Keys.cs", 4);
        assert_unresolved(f, "RSA", "ambiguous");
        assert!(
            candidates(f).contains("1024 at A.cs:1") && candidates(f).contains("4096 at B.cs:1")
        );
    }

    #[tokio::test]
    async fn csharp_constant_cycle() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "Cyc.cs",
            "namespace Acme { class Cyc { public const int A = Other.B; } }\n",
        );
        write(
            r,
            "Other.cs",
            "namespace Acme { class Other { public const int B = Cyc.A; } }\n",
        );
        write(
            r,
            "Keys.cs",
            "namespace Acme { class K { void F() {\n    var r = RSA.Create(Cyc.A);\n} } }\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "Keys.cs", 2), "RSA", "cycle");
    }

    #[tokio::test]
    async fn csharp_definition_over_budget() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "Config/CryptoConfig.cs",
            &oversized(
                "namespace Acme.Config { public static class CryptoConfig { public const int RsaBits = 1024; } }\n",
                "//",
            ),
        );
        write(
            r,
            "Keys.cs",
            "using Acme.Config;\nclass K { void F() {\n    var r = RSA.Create(CryptoConfig.RsaBits);\n} }\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "Keys.cs", 3), "RSA", "file-size budget");
    }

    // ----- shared -----------------------------------------------------------

    #[tokio::test]
    async fn parameters_shadow_other_files() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "go.mod", "module example.com/app\n");
        write(r, "keys/sizes.go", "package keys\n\nconst bits = 1024\n");
        write(
            r,
            "keys/keys.go",
            "package keys\n\nimport \"crypto/rsa\"\n\nfunc f(bits int) {\n\trsa.GenerateKey(nil, bits)\n}\n",
        );
        let fs = scan(r).await;
        let f = at(&fs, "keys/keys.go", 6);
        assert_eq!(f.asset.algorithm.as_deref(), Some("RSA"));
        assert_eq!(meta(f, "key_size_resolution"), "unresolved");
        assert!(!f.metadata.contains_key("resolved_from"));
    }

    #[tokio::test]
    async fn depth_limit_stops_long_chains() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        let n = super::MAX_DEPTH + 2;
        for i in 0..n {
            let body = if i + 1 == n {
                format!("B{i} = 1024\n")
            } else {
                format!("from m{} import B{}\nB{i} = B{}\n", i + 1, i + 1, i + 1)
            };
            write(r, &format!("m{i}.py"), &body);
        }
        write(
            r,
            "main.py",
            "from Crypto.PublicKey import RSA\nfrom m0 import B0\nk = RSA.generate(B0)\n",
        );
        let fs = scan(r).await;
        assert_unresolved(at(&fs, "main.py", 3), "RSA", "depth limit");
    }
}
