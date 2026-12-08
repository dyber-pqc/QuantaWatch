//! Per-file symbol tables for project-level constant resolution.
//!
//! From a file's syntax tree this records what other files can refer to: the
//! constants it defines (value and line), what it imports, and (JavaScript /
//! TypeScript) what it exports. Values are kept only as literals or as a
//! reference to another name; anything computed is `Opaque`, so a reference to
//! it is reported as unresolved rather than guessed.

use super::code_ast::{literal_of, named_children, parse_int, strip_quotes, walk, Lang, Lit};
use std::collections::HashMap;
use tree_sitter::Node;

/// Constants kept per file; past this the table is marked truncated.
pub const MAX_DEFS_PER_FILE: usize = 4096;
/// Definitions kept for one name (e.g. a macro under many `#ifdef`s).
const MAX_DEFS_PER_NAME: usize = 16;

/// What a constant is defined as.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Lit(Lit),
    /// Another name: `KEY_SIZE = DEFAULT_BITS`, `#define BITS RSA_BITS`.
    Ref(Vec<String>),
    /// Computed, mutable, or otherwise not a constant literal.
    Opaque,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Def {
    pub value: Value,
    /// 1-based line of the definition.
    pub line: u32,
}

/// An import / include / using directive.
#[derive(Debug, Clone, PartialEq)]
pub enum Import {
    /// Python `from M import N as A` (`M` may be relative: `.config`).
    PyFrom {
        module: String,
        name: String,
        alias: String,
    },
    /// Python `import M` / `import M as A`.
    PyModule {
        module: String,
        alias: Option<String>,
    },
    /// Python `from M import *`.
    PyStar { module: String },
    /// JS/TS named or default (`name == "default"`) import, `require()`
    /// destructuring, or `require(spec).name`.
    JsNamed {
        spec: String,
        name: String,
        alias: String,
    },
    /// JS/TS `import * as A`, `const A = require(spec)`, `import A = require()`.
    JsNamespace { spec: String, alias: String },
    /// Java `import a.b.C;`
    JavaType { fqn: String },
    /// Java `import a.b.*;`
    JavaPackage { pkg: String },
    /// Java `import static a.b.C.M;`
    JavaStatic { class: String, member: String },
    /// Java `import static a.b.C.*;`
    JavaStaticAll { class: String },
    /// Go import spec; `alias` is the explicit name (`.` for a dot import).
    GoImport { path: String, alias: Option<String> },
    /// C/C++ `#include "path"` (system `<...>` includes are not recorded).
    Include { path: String },
    /// C# `using N;`
    CsUsing { ns: String },
    /// C# `using static T;`
    CsUsingStatic { ty: String },
    /// C# `using A = T;`
    CsAlias { alias: String, target: String },
}

/// A JS/TS export.
#[derive(Debug, Clone, PartialEq)]
pub enum Export {
    /// Exports the module-level binding with this name.
    Local(String),
    /// `export { name } from spec`.
    From { spec: String, name: String },
    /// `export default 1024`, `module.exports = { BITS: 1024 }`.
    Value(Def),
}

/// One file's constants, imports and exports.
#[derive(Debug, Clone, Default)]
pub struct FileSymbols {
    /// Go package name, Java package.
    pub package: Option<String>,
    /// C# namespaces declared in the file.
    pub namespaces: Vec<String>,
    /// Java / C# / C++ types declared in the file (Java: class paths
    /// `Outer.Inner`; C#: fully qualified).
    pub types: Vec<String>,
    /// Constants by key: Python / JS / Go / C name; Java `Class.NAME`;
    /// C# `Ns.Class.NAME`; C++ `ns::NAME` / `Class::NAME`.
    pub defs: HashMap<String, Vec<Def>>,
    pub imports: Vec<Import>,
    pub exports: HashMap<String, Export>,
    /// `export * from spec`.
    pub star_exports: Vec<String>,
    /// More than [`MAX_DEFS_PER_FILE`] constants: some were dropped.
    pub truncated: bool,
}

impl FileSymbols {
    /// Entries, for the project-wide memory budget.
    pub fn size(&self) -> usize {
        self.defs.values().map(Vec::len).sum::<usize>()
            + self.imports.len()
            + self.exports.len()
            + self.star_exports.len()
            + self.types.len()
            + 1
    }

    /// The local name an import binds, if any.
    pub fn binds(&self, name: &str) -> bool {
        self.imports.iter().any(|i| match i {
            Import::PyFrom { alias, .. } => alias == name,
            Import::PyModule { alias: Some(a), .. } => a == name,
            Import::PyModule {
                module,
                alias: None,
            } => module.split('.').next() == Some(name),
            Import::JsNamed { alias, .. } | Import::JsNamespace { alias, .. } => alias == name,
            Import::JavaStatic { member, .. } => member == name,
            Import::JavaType { fqn } => fqn.rsplit('.').next() == Some(name),
            Import::GoImport { path, alias } => match alias {
                Some(a) => a == name,
                None => path.rsplit('/').next() == Some(name),
            },
            Import::CsAlias { alias, .. } => alias == name,
            _ => false,
        })
    }
}

/// Dotted / scoped reference made only of identifiers: `KEY_SIZE`,
/// `settings.KEY_SIZE`, `Constants.KEY_SIZE`, `cfg::BITS`.
pub fn ref_path(n: Node, src: &[u8]) -> Option<Vec<String>> {
    match n.kind() {
        "identifier"
        | "type_identifier"
        | "field_identifier"
        | "property_identifier"
        | "package_identifier"
        | "namespace_identifier" => Some(vec![n.utf8_text(src).ok()?.to_string()]),
        "attribute"
        | "member_expression"
        | "field_access"
        | "selector_expression"
        | "member_access_expression"
        | "qualified_identifier"
        | "qualified_name"
        | "scoped_identifier" => {
            let kids = named_children(n);
            if kids.is_empty() {
                return None;
            }
            let mut out = Vec::new();
            for k in kids {
                out.extend(ref_path(k, src)?);
            }
            Some(out)
        }
        _ => None,
    }
}

/// Classify a definition's value expression.
pub fn value_of(n: Node, src: &[u8]) -> Value {
    if let Some(l) = literal_of(n, src) {
        return Value::Lit(l);
    }
    match n.kind() {
        // `(1024)`, TS `1024 as const` / `x satisfies T` / `x!`, C# `= 1024`.
        "parenthesized_expression"
        | "as_expression"
        | "satisfies_expression"
        | "non_null_expression"
        | "equals_value_clause" => {
            if let Some(first) = named_children(n).first() {
                return value_of(*first, src);
            }
        }
        "cast_expression" => {
            if let Some(v) = n.child_by_field_name("value") {
                return value_of(v, src);
            }
        }
        _ => {}
    }
    match ref_path(n, src) {
        Some(p) => Value::Ref(p),
        None => Value::Opaque,
    }
}

/// A `#define` body: an integer, a string, or another macro name.
pub fn value_of_macro(raw: &str) -> Value {
    let mut t = raw.trim();
    if let Some(i) = t.find("//") {
        t = t[..i].trim();
    }
    if let Some(i) = t.find("/*") {
        t = t[..i].trim();
    }
    while t.len() >= 2 && t.starts_with('(') && t.ends_with(')') {
        t = t[1..t.len() - 1].trim();
    }
    if t.is_empty() {
        return Value::Opaque;
    }
    if let Some(i) = parse_int(t) {
        return Value::Lit(Lit::Int(i));
    }
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') && !t[1..t.len() - 1].contains('"') {
        return Value::Lit(Lit::Str(t[1..t.len() - 1].to_string()));
    }
    let ident = |s: &str| {
        !s.is_empty()
            && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !s.starts_with(|c: char| c.is_ascii_digit())
    };
    let segs: Vec<&str> = t.trim_start_matches("::").split("::").collect();
    if segs.iter().all(|s| ident(s)) {
        return Value::Ref(segs.into_iter().map(str::to_string).collect());
    }
    Value::Opaque
}

fn line(n: Node) -> u32 {
    n.start_position().row as u32 + 1
}

/// Build the symbol table of a parsed file.
pub fn extract(lang: Lang, root: Node, src: &[u8]) -> FileSymbols {
    let mut x = Extractor {
        src,
        out: FileSymbols::default(),
    };
    match lang {
        Lang::Python => x.python(root),
        Lang::JavaScript | Lang::TypeScript | Lang::Tsx => x.js(root),
        Lang::Java => {
            for c in named_children(root) {
                x.java_top(c);
            }
        }
        Lang::Go => x.go(root),
        Lang::C | Lang::Cpp => x.c(root, ""),
        Lang::CSharp => {
            let mut ns = String::new();
            x.csharp(root, &mut ns, "");
        }
    }
    x.out
}

struct Extractor<'a> {
    src: &'a [u8],
    out: FileSymbols,
}

impl<'a> Extractor<'a> {
    fn text(&self, n: Node) -> &'a str {
        n.utf8_text(self.src).unwrap_or("")
    }

    fn tight(&self, n: Node) -> String {
        self.text(n)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect()
    }

    fn def(&mut self, key: String, value: Value, line: u32) {
        if key.is_empty() {
            return;
        }
        let full = self.out.defs.len() >= MAX_DEFS_PER_FILE;
        match self.out.defs.get_mut(&key) {
            Some(v) => {
                if v.len() < MAX_DEFS_PER_NAME {
                    v.push(Def { value, line });
                } else {
                    // Too many definitions to list: certainly not one value.
                    v[0] = Def {
                        value: Value::Opaque,
                        line,
                    };
                }
            }
            None if full => self.out.truncated = true,
            None => {
                self.out.defs.insert(key, vec![Def { value, line }]);
            }
        }
    }

    fn value(&self, n: Node) -> Value {
        value_of(n, self.src)
    }

    // ----- Python -------------------------------------------------------

    fn python(&mut self, root: Node) {
        // Imports anywhere (function-level imports included); assignments at
        // module scope only (inside `if` / `try` / `with` blocks too).
        walk(root, |n| {
            match n.kind() {
                "import_statement" => {
                    for c in named_children(n) {
                        match c.kind() {
                            "dotted_name" => self.out.imports.push(Import::PyModule {
                                module: self.tight(c),
                                alias: None,
                            }),
                            "aliased_import" => {
                                if let (Some(m), Some(a)) = (
                                    c.child_by_field_name("name"),
                                    c.child_by_field_name("alias"),
                                ) {
                                    self.out.imports.push(Import::PyModule {
                                        module: self.tight(m),
                                        alias: Some(self.text(a).to_string()),
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                "import_from_statement" => {
                    let Some(m) = n.child_by_field_name("module_name") else {
                        return false;
                    };
                    let module = self.tight(m);
                    if named_children(n)
                        .iter()
                        .any(|c| c.kind() == "wildcard_import")
                    {
                        self.out.imports.push(Import::PyStar { module });
                        return false;
                    }
                    let mut cur = n.walk();
                    let names: Vec<Node> = n.children_by_field_name("name", &mut cur).collect();
                    for c in names {
                        let (name, alias) = match c.kind() {
                            "aliased_import" => match (
                                c.child_by_field_name("name"),
                                c.child_by_field_name("alias"),
                            ) {
                                (Some(nm), Some(a)) => (self.tight(nm), self.text(a).to_string()),
                                _ => continue,
                            },
                            _ => (self.tight(c), self.tight(c)),
                        };
                        self.out.imports.push(Import::PyFrom {
                            module: module.clone(),
                            name,
                            alias,
                        });
                    }
                }
                "global_statement" => {
                    for c in named_children(n) {
                        if c.kind() == "identifier" {
                            let name = self.text(c).to_string();
                            self.def(name, Value::Opaque, line(c));
                        }
                    }
                }
                _ => {}
            }
            true
        });
        // Module-scope assignments: walk again without entering functions.
        walk(root, |n| {
            match n.kind() {
                "function_definition" | "class_definition" | "lambda" => return false,
                "assignment" => {
                    if let (Some(l), Some(r)) = (
                        n.child_by_field_name("left"),
                        n.child_by_field_name("right"),
                    ) {
                        if l.kind() == "identifier" {
                            let v = self.value(r);
                            self.def(self.text(l).to_string(), v, line(n));
                        } else {
                            for id in pattern_names(l, self.src) {
                                self.def(id, Value::Opaque, line(n));
                            }
                        }
                    }
                }
                "augmented_assignment" => {
                    if let Some(l) = n.child_by_field_name("left") {
                        if l.kind() == "identifier" {
                            self.def(self.text(l).to_string(), Value::Opaque, line(n));
                        }
                    }
                }
                "for_statement" => {
                    if let Some(l) = n.child_by_field_name("left") {
                        for id in pattern_names(l, self.src) {
                            self.def(id, Value::Opaque, line(n));
                        }
                    }
                }
                _ => {}
            }
            true
        });
    }

    // ----- JavaScript / TypeScript ----------------------------------------

    fn js(&mut self, root: Node) {
        for stmt in named_children(root) {
            match stmt.kind() {
                "import_statement" => self.js_import(stmt),
                "export_statement" => self.js_export(stmt),
                "lexical_declaration" | "variable_declaration" => self.js_decl(stmt, false),
                "expression_statement" => self.js_cjs(stmt),
                _ => {}
            }
        }
        // A module-level binding assigned anywhere is not a constant.
        walk(root, |n| {
            if matches!(
                n.kind(),
                "assignment_expression" | "augmented_assignment_expression"
            ) {
                if let Some(l) = n.child_by_field_name("left") {
                    let name = self.text(l).to_string();
                    if l.kind() == "identifier" && self.out.defs.contains_key(&name) {
                        self.def(name, Value::Opaque, line(n));
                    }
                }
            } else if n.kind() == "update_expression" {
                if let Some(a) = n.child_by_field_name("argument") {
                    let name = self.text(a).to_string();
                    if self.out.defs.contains_key(&name) {
                        self.def(name, Value::Opaque, line(n));
                    }
                }
            }
            true
        });
    }

    /// `require('spec')` -> spec.
    fn require_spec(&self, n: Node) -> Option<String> {
        if n.kind() != "call_expression" {
            return None;
        }
        let f = n.child_by_field_name("function")?;
        if self.text(f) != "require" {
            return None;
        }
        let a = n.child_by_field_name("arguments")?;
        let first = *named_children(a).first()?;
        matches!(first.kind(), "string" | "template_string").then(|| strip_quotes(self.text(first)))
    }

    fn js_decl(&mut self, decl: Node, exported: bool) {
        for d in named_children(decl) {
            if d.kind() != "variable_declarator" {
                continue;
            }
            let Some(name) = d.child_by_field_name("name") else {
                continue;
            };
            let value = d.child_by_field_name("value");
            // CommonJS imports.
            if let Some(v) = value {
                let (spec, member) = match v.kind() {
                    "member_expression" => (
                        v.child_by_field_name("object")
                            .and_then(|o| self.require_spec(o)),
                        v.child_by_field_name("property")
                            .map(|p| self.text(p).to_string()),
                    ),
                    _ => (self.require_spec(v), None),
                };
                if let Some(spec) = spec {
                    self.js_require_binding(name, spec, member);
                    continue;
                }
            }
            if name.kind() == "identifier" {
                let n = self.text(name).to_string();
                let v = value.map(|v| self.value(v)).unwrap_or(Value::Opaque);
                self.def(n.clone(), v, line(d));
                if exported {
                    self.out.exports.insert(n.clone(), Export::Local(n));
                }
            } else {
                for id in pattern_names(name, self.src) {
                    self.def(id, Value::Opaque, line(d));
                }
            }
        }
    }

    fn js_require_binding(&mut self, name: Node, spec: String, member: Option<String>) {
        match (name.kind(), member) {
            ("identifier", None) => self.out.imports.push(Import::JsNamespace {
                spec,
                alias: self.text(name).to_string(),
            }),
            ("identifier", Some(m)) => self.out.imports.push(Import::JsNamed {
                spec,
                name: m,
                alias: self.text(name).to_string(),
            }),
            ("object_pattern", None) => {
                for c in named_children(name) {
                    let (imported, local) = match c.kind() {
                        "shorthand_property_identifier_pattern" => {
                            (self.text(c).to_string(), self.text(c).to_string())
                        }
                        "pair_pattern" => {
                            match (c.child_by_field_name("key"), c.child_by_field_name("value")) {
                                (Some(k), Some(v)) if v.kind() == "identifier" => {
                                    (strip_quotes(self.text(k)), self.text(v).to_string())
                                }
                                _ => continue,
                            }
                        }
                        _ => continue,
                    };
                    self.out.imports.push(Import::JsNamed {
                        spec: spec.clone(),
                        name: imported,
                        alias: local,
                    });
                }
            }
            _ => {}
        }
    }

    fn js_import(&mut self, stmt: Node) {
        let source = stmt
            .child_by_field_name("source")
            .map(|s| strip_quotes(self.text(s)));
        for c in named_children(stmt) {
            match c.kind() {
                "import_clause" => {
                    let Some(spec) = source.clone() else { continue };
                    for k in named_children(c) {
                        match k.kind() {
                            "identifier" => self.out.imports.push(Import::JsNamed {
                                spec: spec.clone(),
                                name: "default".into(),
                                alias: self.text(k).to_string(),
                            }),
                            "namespace_import" => {
                                if let Some(id) = named_children(k)
                                    .into_iter()
                                    .find(|x| x.kind() == "identifier")
                                {
                                    self.out.imports.push(Import::JsNamespace {
                                        spec: spec.clone(),
                                        alias: self.text(id).to_string(),
                                    });
                                }
                            }
                            "named_imports" => {
                                for s in named_children(k) {
                                    if s.kind() != "import_specifier" {
                                        continue;
                                    }
                                    let Some(nm) = s.child_by_field_name("name") else {
                                        continue;
                                    };
                                    let name = strip_quotes(self.text(nm));
                                    let alias = s
                                        .child_by_field_name("alias")
                                        .map(|a| self.text(a).to_string())
                                        .unwrap_or_else(|| name.clone());
                                    self.out.imports.push(Import::JsNamed {
                                        spec: spec.clone(),
                                        name,
                                        alias,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                // TS `import x = require('./x')`.
                "import_require_clause" => {
                    let id = named_children(c)
                        .into_iter()
                        .find(|x| x.kind() == "identifier");
                    let spec = c
                        .child_by_field_name("source")
                        .map(|s| strip_quotes(self.text(s)));
                    if let (Some(id), Some(spec)) = (id, spec) {
                        self.out.imports.push(Import::JsNamespace {
                            spec,
                            alias: self.text(id).to_string(),
                        });
                    }
                }
                _ => {}
            }
        }
    }

    fn js_export(&mut self, stmt: Node) {
        if let Some(decl) = stmt.child_by_field_name("declaration") {
            if matches!(decl.kind(), "lexical_declaration" | "variable_declaration") {
                self.js_decl(decl, true);
            }
            return;
        }
        if let Some(v) = stmt.child_by_field_name("value") {
            let e = if v.kind() == "identifier" {
                Export::Local(self.text(v).to_string())
            } else {
                Export::Value(Def {
                    value: self.value(v),
                    line: line(stmt),
                })
            };
            self.out.exports.insert("default".into(), e);
            return;
        }
        let source = stmt
            .child_by_field_name("source")
            .map(|s| strip_quotes(self.text(s)));
        let clause = named_children(stmt)
            .into_iter()
            .find(|c| c.kind() == "export_clause");
        match clause {
            Some(cl) => {
                for s in named_children(cl) {
                    if s.kind() != "export_specifier" {
                        continue;
                    }
                    let Some(nm) = s.child_by_field_name("name") else {
                        continue;
                    };
                    let name = strip_quotes(self.text(nm));
                    let exported = s
                        .child_by_field_name("alias")
                        .map(|a| strip_quotes(self.text(a)))
                        .unwrap_or_else(|| name.clone());
                    let e = match &source {
                        Some(spec) => Export::From {
                            spec: spec.clone(),
                            name,
                        },
                        None => Export::Local(name),
                    };
                    self.out.exports.insert(exported, e);
                }
            }
            None => {
                let namespaced = named_children(stmt)
                    .iter()
                    .any(|c| c.kind() == "namespace_export");
                if let (Some(spec), false) = (source, namespaced) {
                    self.out.star_exports.push(spec);
                }
            }
        }
    }

    /// CommonJS `module.exports = {...}`, `module.exports.X = v`, `exports.X = v`.
    fn js_cjs(&mut self, stmt: Node) {
        let Some(a) = named_children(stmt).into_iter().next() else {
            return;
        };
        if a.kind() != "assignment_expression" {
            return;
        }
        let (Some(l), Some(r)) = (
            a.child_by_field_name("left"),
            a.child_by_field_name("right"),
        ) else {
            return;
        };
        let target = self.tight(l);
        if target == "module.exports" {
            if r.kind() != "object" {
                return;
            }
            for p in named_children(r) {
                match p.kind() {
                    "shorthand_property_identifier" => {
                        let n = self.text(p).to_string();
                        self.out.exports.insert(n.clone(), Export::Local(n));
                    }
                    "pair" => {
                        let (Some(k), Some(v)) =
                            (p.child_by_field_name("key"), p.child_by_field_name("value"))
                        else {
                            continue;
                        };
                        let key = strip_quotes(self.text(k));
                        let e = if v.kind() == "identifier" {
                            Export::Local(self.text(v).to_string())
                        } else {
                            Export::Value(Def {
                                value: self.value(v),
                                line: line(p),
                            })
                        };
                        self.out.exports.insert(key, e);
                    }
                    _ => {}
                }
            }
            return;
        }
        let name = target
            .strip_prefix("module.exports.")
            .or_else(|| target.strip_prefix("exports."));
        if let Some(name) = name.filter(|n| !n.contains('.')) {
            let e = if r.kind() == "identifier" {
                Export::Local(self.text(r).to_string())
            } else {
                Export::Value(Def {
                    value: self.value(r),
                    line: line(a),
                })
            };
            self.out.exports.insert(name.to_string(), e);
        }
    }

    // ----- Java ---------------------------------------------------------

    fn java_top(&mut self, n: Node) {
        match n.kind() {
            "package_declaration" => {
                if let Some(id) = named_children(n)
                    .into_iter()
                    .find(|c| matches!(c.kind(), "scoped_identifier" | "identifier"))
                {
                    self.out.package = Some(self.tight(id));
                }
            }
            "import_declaration" => {
                let mut cur = n.walk();
                let kids: Vec<Node> = n.children(&mut cur).collect();
                let is_static = kids.iter().any(|c| c.kind() == "static");
                let all = kids.iter().any(|c| c.kind() == "asterisk");
                let Some(p) = kids
                    .iter()
                    .find(|c| matches!(c.kind(), "scoped_identifier" | "identifier"))
                else {
                    return;
                };
                let path = self.tight(*p);
                let imp = match (is_static, all) {
                    (false, false) => Import::JavaType { fqn: path },
                    (false, true) => Import::JavaPackage { pkg: path },
                    (true, true) => Import::JavaStaticAll { class: path },
                    (true, false) => match path.rsplit_once('.') {
                        Some((c, m)) => Import::JavaStatic {
                            class: c.to_string(),
                            member: m.to_string(),
                        },
                        None => return,
                    },
                };
                self.out.imports.push(imp);
            }
            k if is_java_type(k) => self.java_type(n, ""),
            _ => {}
        }
    }

    fn java_type(&mut self, n: Node, outer: &str) {
        let Some(name) = n.child_by_field_name("name") else {
            return;
        };
        let path = if outer.is_empty() {
            self.text(name).to_string()
        } else {
            format!("{outer}.{}", self.text(name))
        };
        self.out.types.push(path.clone());
        let interface = matches!(
            n.kind(),
            "interface_declaration" | "annotation_type_declaration"
        );
        let Some(body) = n.child_by_field_name("body") else {
            return;
        };
        self.java_members(body, &path, interface);
    }

    fn java_members(&mut self, body: Node, path: &str, interface: bool) {
        for m in named_children(body) {
            match m.kind() {
                "field_declaration" | "constant_declaration" => {
                    let mods = named_children(m)
                        .into_iter()
                        .find(|c| c.kind() == "modifiers")
                        .map(|c| self.text(c).to_string())
                        .unwrap_or_default();
                    let words: Vec<&str> = mods.split_whitespace().collect();
                    let constant = interface
                        || m.kind() == "constant_declaration"
                        || (words.contains(&"static") && words.contains(&"final"));
                    let mut cur = m.walk();
                    let decls: Vec<Node> =
                        m.children_by_field_name("declarator", &mut cur).collect();
                    for d in decls {
                        let Some(nm) = d.child_by_field_name("name") else {
                            continue;
                        };
                        let v = match (constant, d.child_by_field_name("value")) {
                            (true, Some(v)) => self.value(v),
                            _ => Value::Opaque,
                        };
                        self.def(format!("{path}.{}", self.text(nm)), v, line(d));
                    }
                }
                "enum_body_declarations" => self.java_members(m, path, interface),
                k if is_java_type(k) => self.java_type(m, path),
                _ => {}
            }
        }
    }

    // ----- Go -------------------------------------------------------------

    fn go(&mut self, root: Node) {
        for c in named_children(root) {
            match c.kind() {
                "package_clause" => {
                    if let Some(p) = named_children(c).first() {
                        self.out.package = Some(self.text(*p).to_string());
                    }
                }
                "import_declaration" => {
                    walk(c, |n| {
                        if n.kind() == "import_spec" {
                            if let Some(p) = n.child_by_field_name("path") {
                                self.out.imports.push(Import::GoImport {
                                    path: strip_quotes(self.text(p)),
                                    alias: n
                                        .child_by_field_name("name")
                                        .map(|a| self.text(a).to_string()),
                                });
                            }
                            return false;
                        }
                        true
                    });
                }
                "const_declaration" | "var_declaration" => {
                    let constant = c.kind() == "const_declaration";
                    let mut stack = named_children(c);
                    while let Some(spec) = stack.pop() {
                        if spec.kind() == "var_spec_list" {
                            stack.extend(named_children(spec));
                            continue;
                        }
                        if !matches!(spec.kind(), "const_spec" | "var_spec") {
                            continue;
                        }
                        let mut cur = spec.walk();
                        let names: Vec<Node> =
                            spec.children_by_field_name("name", &mut cur).collect();
                        let vals = spec
                            .child_by_field_name("value")
                            .map(named_children)
                            .unwrap_or_default();
                        for (i, nm) in names.iter().enumerate() {
                            let v = if constant && names.len() == vals.len() {
                                self.value(vals[i])
                            } else {
                                Value::Opaque
                            };
                            self.def(self.text(*nm).to_string(), v, line(*nm));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // ----- C / C++ --------------------------------------------------------

    fn c(&mut self, n: Node, scope: &str) {
        for ch in named_children(n) {
            match ch.kind() {
                "preproc_def" => {
                    let Some(name) = ch.child_by_field_name("name") else {
                        continue;
                    };
                    let v = ch
                        .child_by_field_name("value")
                        .map(|v| value_of_macro(self.text(v)))
                        .unwrap_or(Value::Opaque);
                    self.def(self.text(name).to_string(), v, line(ch));
                }
                "preproc_include" => {
                    if let Some(p) = ch.child_by_field_name("path") {
                        if p.kind() == "string_literal" {
                            self.out.imports.push(Import::Include {
                                path: strip_quotes(self.text(p)),
                            });
                        }
                    }
                }
                "preproc_if" | "preproc_ifdef" | "preproc_else" | "preproc_elif"
                | "preproc_elifdef" | "declaration_list" => self.c(ch, scope),
                "linkage_specification" => {
                    if let Some(b) = ch.child_by_field_name("body") {
                        if b.kind() == "declaration_list" {
                            self.c(b, scope);
                        } else {
                            self.c(ch, scope);
                        }
                    }
                }
                "namespace_definition" => {
                    let name = ch
                        .child_by_field_name("name")
                        .map(|x| self.tight(x))
                        .unwrap_or_default();
                    let inner = if name.is_empty() {
                        scope.to_string()
                    } else {
                        format!("{scope}{name}::")
                    };
                    if let Some(b) = ch.child_by_field_name("body") {
                        self.c(b, &inner);
                    }
                }
                "declaration" => self.c_declaration(ch, scope),
                "struct_specifier" | "class_specifier" | "union_specifier" => {
                    self.c_class(ch, scope)
                }
                "enum_specifier" => self.c_enum(ch, scope),
                _ => {}
            }
        }
    }

    fn qualifiers(&self, n: Node) -> (bool, bool) {
        let mut constant = false;
        let mut stat = false;
        for c in named_children(n) {
            match c.kind() {
                "type_qualifier" => {
                    let t = self.text(c);
                    constant |= t == "const" || t == "constexpr" || t == "constinit";
                }
                "storage_class_specifier" => stat |= self.text(c) == "static",
                _ => {}
            }
        }
        (constant, stat)
    }

    /// The declared name inside a (possibly pointer / array) declarator, and
    /// whether the object itself is const (`const char *const p`, `char a[]`).
    fn declarator_name(&self, d: Node) -> Option<(String, bool)> {
        match d.kind() {
            "identifier" | "field_identifier" => Some((self.text(d).to_string(), true)),
            "array_declarator" => self
                .declarator_name(d.child_by_field_name("declarator")?)
                .map(|(n, _)| (n, true)),
            "pointer_declarator" | "reference_declarator" => {
                let own_const = named_children(d)
                    .iter()
                    .any(|c| c.kind() == "type_qualifier" && self.text(*c) == "const");
                let inner = d
                    .child_by_field_name("declarator")
                    .or_else(|| named_children(d).into_iter().last())?;
                self.declarator_name(inner)
                    .map(|(n, c)| (n, c && own_const))
            }
            "parenthesized_declarator" => self.declarator_name(*named_children(d).first()?),
            _ => None,
        }
    }

    fn c_declaration(&mut self, d: Node, scope: &str) {
        let (constant, _) = self.qualifiers(d);
        let constexpr = named_children(d)
            .iter()
            .any(|c| c.kind() == "type_qualifier" && self.text(*c) == "constexpr");
        if let Some(t) = d.child_by_field_name("type") {
            match t.kind() {
                "struct_specifier" | "class_specifier" | "union_specifier" => {
                    self.c_class(t, scope)
                }
                "enum_specifier" => self.c_enum(t, scope),
                _ => {}
            }
        }
        let mut cur = d.walk();
        let decls: Vec<Node> = d.children_by_field_name("declarator", &mut cur).collect();
        for decl in decls {
            match decl.kind() {
                "init_declarator" => {
                    let Some((name, obj_const)) = decl
                        .child_by_field_name("declarator")
                        .and_then(|x| self.declarator_name(x))
                    else {
                        continue;
                    };
                    let v = match decl.child_by_field_name("value") {
                        Some(v) if constant && (obj_const || constexpr) => self.value(v),
                        _ => Value::Opaque,
                    };
                    self.def(format!("{scope}{name}"), v, line(decl));
                }
                "function_declarator" => {}
                _ => {
                    if let Some((name, _)) = self.declarator_name(decl) {
                        self.def(format!("{scope}{name}"), Value::Opaque, line(decl));
                    }
                }
            }
        }
    }

    fn c_class(&mut self, spec: Node, scope: &str) {
        let (Some(name), Some(body)) = (
            spec.child_by_field_name("name"),
            spec.child_by_field_name("body"),
        ) else {
            return;
        };
        let path = format!("{scope}{}", self.tight(name));
        self.out.types.push(path.clone());
        let inner = format!("{path}::");
        for f in named_children(body) {
            match f.kind() {
                "field_declaration" | "declaration" => {
                    let (constant, stat) = self.qualifiers(f);
                    let constexpr = named_children(f)
                        .iter()
                        .any(|c| c.kind() == "type_qualifier" && self.text(*c) == "constexpr");
                    if let Some(t) = f.child_by_field_name("type") {
                        match t.kind() {
                            "struct_specifier" | "class_specifier" => self.c_class(t, &inner),
                            "enum_specifier" => self.c_enum(t, &inner),
                            _ => {}
                        }
                    }
                    if !stat {
                        continue;
                    }
                    let Some(decl) = f.child_by_field_name("declarator") else {
                        continue;
                    };
                    let (decl, value) = match decl.kind() {
                        "init_declarator" => (
                            decl.child_by_field_name("declarator"),
                            decl.child_by_field_name("value"),
                        ),
                        _ => (Some(decl), f.child_by_field_name("default_value")),
                    };
                    let Some((n, obj_const)) = decl.and_then(|x| self.declarator_name(x)) else {
                        continue;
                    };
                    let v = match value {
                        Some(v) if constant && (obj_const || constexpr) => self.value(v),
                        _ => Value::Opaque,
                    };
                    self.def(format!("{inner}{n}"), v, line(f));
                }
                "struct_specifier" | "class_specifier" => self.c_class(f, &inner),
                "enum_specifier" => self.c_enum(f, &inner),
                _ => {}
            }
        }
    }

    fn c_enum(&mut self, spec: Node, scope: &str) {
        let Some(body) = spec.child_by_field_name("body") else {
            return;
        };
        let mut cur = spec.walk();
        let scoped = spec
            .children(&mut cur)
            .any(|c| matches!(c.kind(), "class" | "struct"));
        let prefix = match (scoped, spec.child_by_field_name("name")) {
            (true, Some(n)) => format!("{scope}{}::", self.tight(n)),
            _ => scope.to_string(),
        };
        for e in named_children(body) {
            if e.kind() != "enumerator" {
                continue;
            }
            let Some(n) = e.child_by_field_name("name") else {
                continue;
            };
            let v = e
                .child_by_field_name("value")
                .map(|v| self.value(v))
                .unwrap_or(Value::Opaque);
            self.def(format!("{prefix}{}", self.text(n)), v, line(e));
        }
    }

    // ----- C# -------------------------------------------------------------

    fn csharp(&mut self, n: Node, ns: &mut String, ty: &str) {
        for ch in named_children(n) {
            match ch.kind() {
                "using_directive" => self.cs_using(ch),
                "namespace_declaration" => {
                    let name = ch
                        .child_by_field_name("name")
                        .map(|x| self.tight(x))
                        .unwrap_or_default();
                    let mut inner = if ns.is_empty() {
                        name
                    } else {
                        format!("{ns}.{name}")
                    };
                    self.out.namespaces.push(inner.clone());
                    if let Some(b) = ch.child_by_field_name("body") {
                        self.csharp(b, &mut inner, "");
                    }
                }
                // `namespace X;` applies to the declarations that follow it.
                "file_scoped_namespace_declaration" => {
                    let name = ch
                        .child_by_field_name("name")
                        .map(|x| self.tight(x))
                        .unwrap_or_default();
                    *ns = if ns.is_empty() {
                        name
                    } else {
                        format!("{ns}.{name}")
                    };
                    self.out.namespaces.push(ns.clone());
                    // Older grammars nest the declarations under the node.
                    self.csharp(ch, ns, ty);
                }
                "class_declaration"
                | "struct_declaration"
                | "interface_declaration"
                | "record_declaration"
                | "record_struct_declaration" => {
                    let Some(name) = ch.child_by_field_name("name") else {
                        continue;
                    };
                    let tpath = if ty.is_empty() {
                        self.text(name).to_string()
                    } else {
                        format!("{ty}.{}", self.text(name))
                    };
                    let full = if ns.is_empty() {
                        tpath.clone()
                    } else {
                        format!("{ns}.{tpath}")
                    };
                    self.out.types.push(full.clone());
                    if let Some(b) = ch.child_by_field_name("body") {
                        self.cs_members(b, &tpath, &full);
                    }
                }
                "declaration_list" => self.csharp(ch, ns, ty),
                _ => {}
            }
        }
    }

    fn cs_members(&mut self, body: Node, tpath: &str, full: &str) {
        for m in named_children(body) {
            match m.kind() {
                "field_declaration" => {
                    let mods: Vec<&str> = named_children(m)
                        .into_iter()
                        .filter(|c| c.kind() == "modifier")
                        .map(|c| self.text(c))
                        .collect();
                    let constant = mods.contains(&"const")
                        || (mods.contains(&"static") && mods.contains(&"readonly"));
                    let Some(vd) = named_children(m)
                        .into_iter()
                        .find(|c| c.kind() == "variable_declaration")
                    else {
                        continue;
                    };
                    for d in named_children(vd) {
                        if d.kind() != "variable_declarator" {
                            continue;
                        }
                        let Some(nm) = d.child_by_field_name("name") else {
                            continue;
                        };
                        let value = d.child_by_field_name("value").or_else(|| {
                            named_children(d).into_iter().rfind(|c| {
                                c.id() != nm.id() && c.kind() != "bracketed_argument_list"
                            })
                        });
                        let v = match (constant, value) {
                            (true, Some(v)) => self.value(v),
                            _ => Value::Opaque,
                        };
                        self.def(format!("{full}.{}", self.text(nm)), v, line(d));
                    }
                }
                "class_declaration"
                | "struct_declaration"
                | "interface_declaration"
                | "record_declaration" => {
                    let Some(name) = m.child_by_field_name("name") else {
                        continue;
                    };
                    let inner_t = format!("{tpath}.{}", self.text(name));
                    let inner_f = format!("{full}.{}", self.text(name));
                    self.out.types.push(inner_f.clone());
                    if let Some(b) = m.child_by_field_name("body") {
                        self.cs_members(b, &inner_t, &inner_f);
                    }
                }
                _ => {}
            }
        }
    }

    fn cs_using(&mut self, u: Node) {
        let mut cur = u.walk();
        let kids: Vec<Node> = u.children(&mut cur).collect();
        let is_static = kids.iter().any(|c| c.kind() == "static");
        let alias = u.child_by_field_name("name");
        let Some(target) = kids.iter().rev().find(|c| {
            c.is_named()
                && matches!(
                    c.kind(),
                    "identifier" | "qualified_name" | "alias_qualified_name"
                )
                && Some(c.id()) != alias.map(|a| a.id())
        }) else {
            return;
        };
        let t = self.tight(*target);
        let imp = match (alias, is_static) {
            (Some(a), _) => Import::CsAlias {
                alias: self.text(a).to_string(),
                target: t,
            },
            (None, true) => Import::CsUsingStatic { ty: t },
            (None, false) => Import::CsUsing { ns: t },
        };
        self.out.imports.push(imp);
    }
}

fn is_java_type(k: &str) -> bool {
    matches!(
        k,
        "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration"
    )
}

/// Names bound by a binding pattern (Python targets, JS / TS parameter and
/// destructuring patterns). Default values are not bindings.
pub fn pattern_names(n: Node, src: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![n];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                if let Ok(t) = n.utf8_text(src) {
                    out.push(t.to_string());
                }
            }
            "assignment_pattern" | "object_assignment_pattern" => {
                if let Some(l) = n.child_by_field_name("left") {
                    stack.push(l);
                }
            }
            "pair_pattern" => {
                if let Some(v) = n.child_by_field_name("value") {
                    stack.push(v);
                }
            }
            "required_parameter" | "optional_parameter" => {
                if let Some(p) = n.child_by_field_name("pattern") {
                    stack.push(p);
                }
            }
            "default_parameter" | "typed_default_parameter" => {
                if let Some(p) = n.child_by_field_name("name") {
                    stack.push(p);
                }
            }
            "typed_parameter" => {
                if let Some(p) = named_children(n).first() {
                    stack.push(*p);
                }
            }
            "object_pattern"
            | "array_pattern"
            | "rest_pattern"
            | "pattern_list"
            | "tuple_pattern"
            | "list_pattern"
            | "list_splat_pattern"
            | "dictionary_splat_pattern"
            | "parameters"
            | "lambda_parameters"
            | "formal_parameters"
            | "parenthesized_expression"
            | "expression_list"
            | "tuple"
            | "list"
            | "as_pattern_target" => stack.extend(named_children(n)),
            _ => {}
        }
    }
    out
}
