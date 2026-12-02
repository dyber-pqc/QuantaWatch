//! CBOM profiles and their validator.
//!
//! A *profile* is a versioned rules file saying which facts a CBOM must state
//! for one use. QuantaWatch implements the **DRAFT** profiles of the PKI
//! Consortium CBOM Profiles Working Group (<https://pkic.org/wg/cbom/>,
//! drafts in <https://github.com/pkic/cbom>): the rules files are vendored
//! unchanged from `pkic/cbom@6938d23` (`docs/methodology/*.rules.json`, MIT,
//! see `profiles/pkic/LICENSE`) and evaluated by this module, which is a Rust
//! port of the WG's reference validator (`docs/methodology/validate_cbom.py`)
//! for CycloneDX 1.6 / 1.7 (legacy carriers in the WG's terms) and 2.0.
//!
//! | name                          | rules file                                           | what it is |
//! |-------------------------------|------------------------------------------------------|------------|
//! | `baseline`                    | `pkic/profile-interface-disclosure.rules.json` v0.10 | the WG's Interface Disclosure Baseline, unchanged |
//! | `pqc-migration`               | `quantawatch/profile-pqc-migration.rules.json`       | the WG's PQC Migration v0.8 rules, unchanged, with the scope widened to deployment records (the WG draft accepts products at `implemented` only) |
//! | `procurement`                 | `pkic/profile-procurement.rules.json` v0.2           | WG draft, unchanged |
//! | `deployment-disclosure`       | `pkic/profile-deployment-disclosure.rules.json` v0.3 | WG draft, unchanged |
//! | `pkic-pqc-migration`          | `pkic/profile-pqc-migration.rules.json` v0.8         | WG draft, unchanged (products at `implemented`) |
//! | `pkic-pqc-migration-extended` | `pkic/profile-pqc-migration-extended.rules.json` v0.3| WG draft, unchanged |
//!
//! Every rule is reported by its WG id, qualified by the profile tag that
//! introduced it (`interface-disclosure#I3`, `pqc-migration#G1.2[key-establishment]`),
//! as one of the WG's outcomes: a value checked against the constraint, a
//! `withheld` or `unknown` disclosure marker (`pkic:profile:disclosure:<attr>`),
//! silent omission (`undeclared`), or not applicable. `unknown` never
//! satisfies a MUST rule. A document *conforms* when every MUST rule holds;
//! a carrier version below the profile's minimum is *refused*, which is not
//! a failure.
//!
//! Validation is structural, by rule, on any CycloneDX document: it reads the
//! JSON the way the WG mapping (`mapping-cyclonedx-spdx.md`) locates each fact,
//! so third-party CBOMs are validated exactly like QuantaWatch's own.
//!
//! Three refinements over `validate_cbom.py`, all applying the WG's own
//! principle that "one omission is reported once": an undeclared subject type
//! fails `P5` only (the identifier form `P3` checks is keyed by it, so `P3` is
//! not evaluated); an undeclared document stage fails `P6` only (the
//! per-interface stage `I8` inherits it, so `I8` is not evaluated); and `P2`'s
//! absence conditions on the stage or coverage are not evaluated when those
//! are themselves undeclared. See `docs/CBOM-PROFILES.md`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Property namespace of the WG mapping.
pub const PROP: &str = "pkic:profile:";
/// The `pkic/cbom` commit the vendored rules files were taken from.
pub const WG_SOURCE_COMMIT: &str = "6938d230d8ca15eefcb9c30e6ca13ffbf209eb81";
/// `metadata.properties` entry naming the profile a document claims to
/// conform to: `<profileId>@<version>`. Set by `qw cbom export --profile`
/// only after the document validated. The WG draft (decision 0015) carries a
/// claim as a separate artifact bound by digest; a property naming the claim
/// inside the document is QuantaWatch's.
pub const CLAIM_PROPERTY: &str = "quantawatch:profileClaim";
/// Companion of [`CLAIM_PROPERTY`]: the WG draft the profile implements and
/// the date the claim was checked.
pub const CLAIM_BASIS_PROPERTY: &str = "quantawatch:profileClaim:basis";

/// One built-in profile.
pub struct BuiltinProfile {
    /// The name `qw cbom validate --profile` takes.
    pub name: &'static str,
    /// Path under `crates/qw-cbom/profiles/`.
    pub file: &'static str,
    pub text: &'static str,
    pub summary: &'static str,
}

/// The built-in profiles (see the module docs).
pub const BUILTIN: &[BuiltinProfile] = &[
    BuiltinProfile {
        name: "baseline",
        file: "pkic/profile-interface-disclosure.rules.json",
        text: include_str!("../profiles/pkic/profile-interface-disclosure.rules.json"),
        summary: "Interface Disclosure Baseline v0.10 (PKIC WG draft, unchanged)",
    },
    BuiltinProfile {
        name: "pqc-migration",
        file: "quantawatch/profile-pqc-migration.rules.json",
        text: include_str!("../profiles/quantawatch/profile-pqc-migration.rules.json"),
        summary: "PQC Migration v0.8 rules (PKIC WG draft) for deployment and product records",
    },
    BuiltinProfile {
        name: "procurement",
        file: "pkic/profile-procurement.rules.json",
        text: include_str!("../profiles/pkic/profile-procurement.rules.json"),
        summary: "Procurement v0.2 (PKIC WG draft, unchanged; products only)",
    },
    BuiltinProfile {
        name: "deployment-disclosure",
        file: "pkic/profile-deployment-disclosure.rules.json",
        text: include_str!("../profiles/pkic/profile-deployment-disclosure.rules.json"),
        summary: "Deployment Disclosure v0.3 (PKIC WG draft, unchanged)",
    },
    BuiltinProfile {
        name: "pkic-pqc-migration",
        file: "pkic/profile-pqc-migration.rules.json",
        text: include_str!("../profiles/pkic/profile-pqc-migration.rules.json"),
        summary: "PQC Migration v0.8 (PKIC WG draft, unchanged; products at implemented)",
    },
    BuiltinProfile {
        name: "pkic-pqc-migration-extended",
        file: "pkic/profile-pqc-migration-extended.rules.json",
        text: include_str!("../profiles/pkic/profile-pqc-migration-extended.rules.json"),
        summary: "PQC Migration, Extended Depth v0.3 (PKIC WG draft, unchanged)",
    },
];

/// The profile itself is invalid (as distinct from a CBOM failing it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileError(pub String);

impl std::fmt::Display for ProfileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProfileError {}

fn perr<T>(msg: impl Into<String>) -> Result<T, ProfileError> {
    Err(ProfileError(msg.into()))
}

/// A resolved profile: its `extends` chain applied, overrides merged, every
/// rule stamped with its qualified id (`_qid`).
#[derive(Debug, Clone)]
pub struct Profile {
    doc: Map<String, Value>,
    /// Profile tags from the base outwards.
    pub chain: Vec<String>,
    /// Composition notes (members added, rules tightened).
    pub notes: Vec<String>,
}

impl Profile {
    pub fn id(&self) -> &str {
        self.doc
            .get("profileId")
            .and_then(Value::as_str)
            .unwrap_or("")
    }
    pub fn tag(&self) -> &str {
        self.doc
            .get("profileTag")
            .and_then(Value::as_str)
            .unwrap_or("")
    }
    pub fn version(&self) -> String {
        match self.doc.get("version") {
            Some(Value::String(s)) => s.clone(),
            Some(v) => v.to_string(),
            None => String::new(),
        }
    }
    pub fn title(&self) -> &str {
        self.doc.get("title").and_then(Value::as_str).unwrap_or("")
    }
    /// The WG draft this profile implements, when it is not itself a WG file.
    pub fn implements(&self) -> Option<&Value> {
        self.doc.get("implements")
    }
    /// `<profileId>@<version>`: the value of a claim.
    pub fn claim_value(&self) -> String {
        format!("{}@{}", self.id(), self.version())
    }
    fn get(&self, k: &str) -> Option<&Value> {
        self.doc.get(k)
    }
    fn vocab(&self, name: &str) -> Vec<String> {
        strings(self.doc.get(name))
    }
    fn rules(&self, section: &str) -> Vec<&Value> {
        self.doc
            .get(section)
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default()
    }
    fn scope_list(&self, key: &str) -> Vec<String> {
        strings(self.doc.get("scope").and_then(|s| s.get(key)))
    }
    fn subject_types(&self) -> Vec<String> {
        let s = self.doc.get("scope");
        let v = s
            .and_then(|s| s.get("subjectTypes"))
            .or_else(|| s.and_then(|s| s.get("subjectType")));
        match v {
            Some(Value::String(x)) => vec![x.clone()],
            other => strings(other),
        }
    }
    /// Every qualified rule id this profile evaluates (members included).
    pub fn rule_ids(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in ["productRules", "interfaceRules", "referenceRules"] {
            for r in self.rules(s) {
                out.push(qid(r));
            }
        }
        for g in self.rules("groupRules") {
            out.push(qid(g));
            for m in g
                .get("members")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                out.push(qid(m));
            }
        }
        out
    }
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn qid(r: &Value) -> String {
    r.get("_qid")
        .and_then(Value::as_str)
        .or_else(|| r.get("id").and_then(Value::as_str))
        .unwrap_or("?")
        .to_string()
}

fn sget<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// Names of the built-in profiles.
pub fn builtin_names() -> Vec<&'static str> {
    BUILTIN.iter().map(|b| b.name).collect()
}

/// Load a built-in profile by name (`baseline`, `pqc-migration`, ...), or by
/// its `profileId`.
pub fn load_builtin(name: &str) -> Result<Profile, ProfileError> {
    let b = BUILTIN
        .iter()
        .find(|b| b.name == name)
        .or_else(|| {
            BUILTIN.iter().find(|b| {
                serde_json::from_str::<Value>(b.text)
                    .ok()
                    .and_then(|v| sget(&v, "profileId").map(|s| s == name))
                    .unwrap_or(false)
            })
        })
        .ok_or_else(|| {
            ProfileError(format!(
                "unknown profile {name:?}; built-in profiles: {}",
                builtin_names().join(", ")
            ))
        })?;
    load_text(b.text, &Origin::Builtin(b.file))
}

/// Load a rules file from disk. Its `extends` base is resolved next to it, or
/// else among the built-in profiles by `profileId` and `version`.
pub fn load_file(path: &std::path::Path) -> Result<Profile, ProfileError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ProfileError(format!("{}: {e}", path.display())))?;
    load_text(
        text.trim_start_matches('\u{feff}'),
        &Origin::File(path.to_path_buf()),
    )
}

/// Load `name` as a built-in profile, else as a path to a rules file.
pub fn load(name_or_path: &str) -> Result<Profile, ProfileError> {
    if BUILTIN.iter().any(|b| b.name == name_or_path) {
        return load_builtin(name_or_path);
    }
    let p = std::path::Path::new(name_or_path);
    if p.exists() {
        return load_file(p);
    }
    load_builtin(name_or_path)
}

enum Origin {
    Builtin(&'static str),
    File(std::path::PathBuf),
}

fn join_rel(base_file: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = base_file.split('/').collect();
    parts.pop();
    for seg in rel.split('/') {
        match seg {
            "." | "" => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

fn resolve_base(origin: &Origin, ext: &Value) -> Result<Profile, ProfileError> {
    let hint = sget(ext, "file").unwrap_or("");
    let want_id = sget(ext, "profileId").unwrap_or("");
    match origin {
        Origin::Builtin(f) => {
            let path = join_rel(f, hint);
            if let Some(b) = BUILTIN.iter().find(|b| b.file == path) {
                return load_text(b.text, &Origin::Builtin(b.file));
            }
        }
        Origin::File(p) => {
            if !hint.is_empty() {
                let cand = p.parent().unwrap_or(std::path::Path::new(".")).join(hint);
                if cand.exists() {
                    return load_file(&cand);
                }
            }
        }
    }
    // Fall back to a built-in profile with that identity.
    for b in BUILTIN {
        if let Ok(v) = serde_json::from_str::<Value>(b.text) {
            if sget(&v, "profileId") == Some(want_id)
                && version_str(v.get("version")) == version_str(ext.get("version"))
            {
                return load_text(b.text, &Origin::Builtin(b.file));
            }
        }
    }
    perr(format!(
        "extends: cannot resolve base profile {want_id} (file hint {hint:?})"
    ))
}

fn version_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(v) => v.to_string(),
    }
}

fn profile_tag(p: &Map<String, Value>) -> String {
    p.get("profileTag")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| {
            p.get("profileId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .rsplit('.')
                .next()
                .unwrap_or("")
                .to_string()
        })
}

fn stamp_qids(p: &mut Map<String, Value>, tag: &str) {
    for s in ["productRules", "interfaceRules", "referenceRules"] {
        if let Some(Value::Array(rules)) = p.get_mut(s) {
            for r in rules.iter_mut() {
                let id = sget(r, "id").unwrap_or("?").to_string();
                if let Some(o) = r.as_object_mut() {
                    o.insert("_qid".into(), Value::String(format!("{tag}#{id}")));
                }
            }
        }
    }
    if let Some(Value::Array(groups)) = p.get_mut("groupRules") {
        for g in groups.iter_mut() {
            let id = sget(g, "id").unwrap_or("?").to_string();
            if let Some(o) = g.as_object_mut() {
                o.insert("_qid".into(), Value::String(format!("{tag}#{id}")));
                if let Some(Value::Array(ms)) = o.get_mut("members") {
                    for m in ms.iter_mut() {
                        let mid = sget(m, "id").unwrap_or("?").to_string();
                        if let Some(mo) = m.as_object_mut() {
                            mo.insert("_qid".into(), Value::String(format!("{tag}#{mid}")));
                        }
                    }
                }
            }
        }
    }
}

const LEVEL_ORDER: &[&str] = &["MAY", "SHOULD", "MUST"];

fn level_rank(l: &str) -> usize {
    LEVEL_ORDER.iter().position(|x| *x == l).unwrap_or(0)
}

/// An override may only tighten: a lower level, or making a rule
/// withholdable that was not, relaxes it and is refused (WG decision 0004).
fn check_override_tightens(
    target: &Value,
    ov: &Value,
    notes: &mut Vec<String>,
) -> Result<(), ProfileError> {
    let id = sget(ov, "id").unwrap_or("?");
    if let Some(l) = sget(ov, "level") {
        let old = sget(target, "level").unwrap_or("MAY");
        if level_rank(l) < level_rank(old) {
            return perr(format!("override {id} relaxes the level {old} -> {l}"));
        }
        if l != old {
            notes.push(format!("{id}: level {old} -> {l}"));
        }
    }
    if let Some(w) = ov.get("withholdable").and_then(Value::as_bool) {
        let old = target
            .get("withholdable")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if w && !old {
            return perr(format!("override {id} makes a rule withholdable"));
        }
        if w != old {
            notes.push(format!("{id}: no longer withholdable"));
        }
    }
    Ok(())
}

fn load_text(text: &str, origin: &Origin) -> Result<Profile, ProfileError> {
    let v: Value =
        serde_json::from_str(text).map_err(|e| ProfileError(format!("rules file: {e}")))?;
    let Value::Object(mut prof) = v else {
        return perr("rules file is not a JSON object");
    };
    let tag = profile_tag(&prof);
    stamp_qids(&mut prof, &tag);
    let mut notes = Vec::new();

    let Some(ext) = prof.get("extends").cloned().filter(|e| !e.is_null()) else {
        prof.insert("profileTag".into(), Value::String(tag.clone()));
        let mut p = Profile {
            doc: prof,
            chain: vec![tag],
            notes,
        };
        apply_scope(&mut p);
        check_evaluable(&p)?;
        return Ok(p);
    };

    let base = resolve_base(origin, &ext)?;
    notes.extend(base.notes.iter().cloned());
    if base.id() != sget(&ext, "profileId").unwrap_or("") {
        return perr(format!(
            "extends: resolved base {:?} does not match declared {:?}",
            base.id(),
            sget(&ext, "profileId").unwrap_or("")
        ));
    }
    if base.version() != version_str(ext.get("version")) {
        return perr(format!(
            "extends: base is version {}, profile pins {}",
            base.version(),
            version_str(ext.get("version"))
        ));
    }
    if base.chain.contains(&tag) {
        return perr(format!(
            "profile tag {tag:?} is already used in this family ({})",
            base.chain.join(" -> ")
        ));
    }
    // Scope and carrier range may only narrow.
    let (bs, ds) = (base.subject_types(), {
        let tmp = Profile {
            doc: prof.clone(),
            chain: vec![],
            notes: vec![],
        };
        tmp.subject_types()
    });
    if !bs.is_empty() && !ds.is_empty() && !ds.iter().all(|d| bs.contains(d)) {
        return perr(format!(
            "derived profile {tag} describes subject types {ds:?} outside the base's {bs:?}"
        ));
    }
    let base_stages = base.scope_list("lifecycleStages");
    let derived_stages = strings(prof.get("scope").and_then(|s| s.get("lifecycleStages")));
    if !base_stages.is_empty()
        && !derived_stages.is_empty()
        && !derived_stages.iter().all(|d| base_stages.contains(d))
    {
        return perr(format!(
            "derived profile {tag} widens the lifecycle stages {base_stages:?} to {derived_stages:?}"
        ));
    }

    let mut merged = base.doc.clone();
    for (k, v) in prof.iter() {
        if matches!(
            k.as_str(),
            "productRules"
                | "interfaceRules"
                | "groupRules"
                | "referenceRules"
                | "overrides"
                | "extends"
                | "contextKinds"
        ) {
            continue;
        }
        merged.insert(k.clone(), v.clone());
    }
    let mut kinds = base
        .doc
        .get("contextKinds")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(Value::Object(dk)) = prof.get("contextKinds") {
        for (name, def) in dk {
            if kinds.get(name).is_some_and(|old| old != def) {
                return perr(format!("context kind {name:?} is redefined by {tag}"));
            }
            kinds.insert(name.clone(), def.clone());
        }
    }
    if !kinds.is_empty() {
        merged.insert("contextKinds".into(), Value::Object(kinds));
    }
    merged.insert("profileTag".into(), Value::String(tag.clone()));
    merged.insert("extends".into(), ext.clone());

    let overrides: Vec<Value> = prof
        .get("overrides")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for ov in &overrides {
        if !sget(ov, "id").unwrap_or("").contains('#') {
            return perr(format!(
                "override {:?} is not qualified as '<profileTag>#<ruleId>'",
                sget(ov, "id").unwrap_or("")
            ));
        }
    }
    let mut matched: BTreeSet<String> = BTreeSet::new();
    for section in ["productRules", "interfaceRules", "referenceRules"] {
        let mut inherited: Vec<Value> = base
            .doc
            .get(section)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for ov in &overrides {
            let oid = sget(ov, "id").unwrap_or("");
            if let Some(target) = inherited.iter_mut().find(|r| qid(r) == oid) {
                check_override_tightens(target, ov, &mut notes)?;
                if let (Some(t), Some(o)) = (target.as_object_mut(), ov.as_object()) {
                    for (k, v) in o {
                        if k != "note" && k != "id" {
                            t.insert(k.clone(), v.clone());
                        }
                    }
                }
                matched.insert(oid.to_string());
            }
        }
        let added: Vec<Value> = prof
            .get(section)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        for r in &added {
            if inherited.iter().any(|x| qid(x) == qid(r)) {
                return perr(format!("rule id {} is declared twice in {tag}", qid(r)));
            }
        }
        inherited.extend(added);
        merged.insert(section.into(), Value::Array(inherited));
    }
    let mut groups: Vec<Value> = base
        .doc
        .get("groupRules")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for ov in &overrides {
        let oid = sget(ov, "id").unwrap_or("");
        if let Some(g) = groups.iter_mut().find(|g| qid(g) == oid) {
            if let (Some(go), Some(o)) = (g.as_object_mut(), ov.as_object()) {
                for (k, v) in o {
                    if !matches!(k.as_str(), "note" | "id" | "members" | "addMembers") {
                        go.insert(k.clone(), v.clone());
                    }
                }
                if let Some(Value::Array(add)) = o.get("addMembers") {
                    let members = go.entry("members").or_insert_with(|| Value::Array(vec![]));
                    if let Value::Array(ms) = members {
                        for m in add {
                            let mut m = m.clone();
                            let mid = sget(&m, "id").unwrap_or("?").to_string();
                            if let Some(mo) = m.as_object_mut() {
                                mo.insert("_qid".into(), Value::String(format!("{tag}#{mid}")));
                            }
                            notes.push(format!("{oid} adds member {tag}#{mid}"));
                            ms.push(m);
                        }
                    }
                }
            }
            matched.insert(oid.to_string());
            continue;
        }
        for g in groups.iter_mut() {
            if let Some(Value::Array(ms)) = g.get_mut("members") {
                if let Some(m) = ms.iter_mut().find(|m| qid(m) == oid) {
                    check_override_tightens(m, ov, &mut notes)?;
                    if let (Some(mo), Some(o)) = (m.as_object_mut(), ov.as_object()) {
                        for (k, v) in o {
                            if k != "note" && k != "id" {
                                mo.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    matched.insert(oid.to_string());
                }
            }
        }
    }
    groups.extend(
        prof.get("groupRules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default(),
    );
    merged.insert("groupRules".into(), Value::Array(groups));
    let unmatched: Vec<&str> = overrides
        .iter()
        .filter_map(|o| sget(o, "id"))
        .filter(|id| !matched.contains(*id))
        .collect();
    if !unmatched.is_empty() {
        return perr(format!(
            "overrides reference unknown rule(s): {}",
            unmatched.join(", ")
        ));
    }
    let mut chain = base.chain.clone();
    chain.push(tag);
    let mut p = Profile {
        doc: merged,
        chain,
        notes,
    };
    apply_scope(&mut p);
    check_evaluable(&p)?;
    Ok(p)
}

/// Narrow the `lifecycleStage` rule's enum to the stages the scope accepts,
/// keeping the full vocabulary as `enumFull` (WG `apply_scope`).
fn apply_scope(p: &mut Profile) {
    let stages = p.scope_list("lifecycleStages");
    if stages.is_empty() {
        return;
    }
    if let Some(Value::Array(rules)) = p.doc.get_mut("interfaceRules") {
        for r in rules.iter_mut() {
            if sget(r, "attribute") != Some("lifecycleStage") {
                continue;
            }
            let Some(c) = r.get_mut("constraint").and_then(Value::as_object_mut) else {
                continue;
            };
            let Some(full) = c
                .get("enumFull")
                .or_else(|| c.get("enum"))
                .map(|v| strings(Some(v)))
            else {
                continue;
            };
            c.insert(
                "enumFull".into(),
                Value::Array(full.iter().cloned().map(Value::String).collect()),
            );
            c.insert(
                "enum".into(),
                Value::Array(
                    full.into_iter()
                        .filter(|s| stages.contains(s))
                        .map(Value::String)
                        .collect(),
                ),
            );
        }
    }
}

const ATTRIBUTE_CONSTRAINTS: &[&str] = &[
    "present",
    "minCount",
    "enum",
    "enumFull",
    "enumRef",
    "startsWith",
    "literals",
    "literalStages",
    "refersToCited",
    "refersToLocal",
    "inSubjectList",
];
const PRODUCT_CONSTRAINTS: &[&str] = &[
    "minInterfaces",
    "minInterfacesOfType",
    "minProviders",
    "subjectIdentified",
    "productAttribute",
    "enumRef",
    "orDeclaredAbsent",
    "absenceEnumRef",
    "absenceConditions",
    "orCitedDeclares",
    "subjectDeclared",
    "singleStage",
    "citesDocuments",
];

/// Every rule must be able to pass and fail a document: no unknown
/// constraint keys, no missing vocabularies (WG `check_evaluable`).
fn check_evaluable(p: &Profile) -> Result<(), ProfileError> {
    let mut problems = Vec::new();
    let one = |r: &Value, allowed: &[&str], problems: &mut Vec<String>| {
        let label = qid(r);
        let Some(c) = r.get("constraint").and_then(Value::as_object) else {
            problems.push(format!("{label} has no constraint"));
            return;
        };
        if c.is_empty() {
            problems.push(format!("{label} has no constraint"));
        }
        for k in c.keys() {
            if !allowed.contains(&k.as_str()) {
                problems.push(format!(
                    "{label} constrains {k:?}, which this evaluator does not implement"
                ));
            }
        }
        for k in ["enumRef", "absenceEnumRef"] {
            if let Some(name) = c.get(k).and_then(Value::as_str) {
                if p.get(name).is_none() {
                    problems.push(format!(
                        "{label} references the vocabulary {name:?}, which the profile does not declare"
                    ));
                }
            }
        }
    };
    for r in p.rules("productRules") {
        one(r, PRODUCT_CONSTRAINTS, &mut problems);
    }
    for r in p.rules("interfaceRules") {
        one(r, ATTRIBUTE_CONSTRAINTS, &mut problems);
    }
    for g in p.rules("groupRules") {
        if let Some(name) = sget(g, "keyVocabularyRef") {
            if p.get(name).is_none() {
                problems.push(format!(
                    "{} is keyed by the undeclared vocabulary {name:?}",
                    qid(g)
                ));
            }
        }
        for m in g
            .get("members")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            one(m, ATTRIBUTE_CONSTRAINTS, &mut problems);
        }
    }
    let kinds = p.get("contextKinds").and_then(Value::as_object);
    for r in p.rules("referenceRules") {
        let ctx = sget(r, "context").unwrap_or("");
        if !kinds.is_some_and(|k| k.contains_key(ctx)) {
            problems.push(format!(
                "{} names the undefined context kind {ctx:?}",
                qid(r)
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        perr(problems.join("; "))
    }
}

// ---------------------------------------------------------------------------
// Reading a CycloneDX document (WG mapping, legacy 1.x and 2.0 columns)
// ---------------------------------------------------------------------------

/// An attribute value: one value, or a list (repeated property / several
/// algorithms).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Val {
    One(String),
    Many(Vec<String>),
}

impl Val {
    pub fn list(&self) -> Vec<String> {
        match self {
            Val::One(s) => vec![s.clone()],
            Val::Many(v) => v.clone(),
        }
    }
    fn present(&self) -> bool {
        match self {
            Val::One(s) => !s.is_empty(),
            Val::Many(v) => !v.is_empty(),
        }
    }
    fn repr(&self) -> String {
        match self {
            Val::One(s) => format!("'{s}'"),
            Val::Many(v) => format!(
                "[{}]",
                v.iter()
                    .map(|s| format!("'{s}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }
    /// The display form: values joined with `, `.
    pub fn joined(&self) -> String {
        self.list().join(", ")
    }
}

fn collapse(v: Vec<String>) -> Option<Val> {
    let mut out: Vec<String> = Vec::new();
    for x in v {
        if !x.is_empty() && !out.contains(&x) {
            out.push(x);
        }
    }
    match out.len() {
        0 => None,
        1 => Some(Val::One(out.remove(0))),
        _ => Some(Val::Many(out)),
    }
}

fn present(v: Option<&Val>) -> bool {
    v.is_some_and(Val::present)
}

type Groups = BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>;

#[derive(Default)]
struct Props {
    single: BTreeMap<String, String>,
    multi: BTreeMap<String, Vec<String>>,
    markers: BTreeMap<String, String>,
    groups: Groups,
    group_markers: Groups,
}

fn split_properties(el: &Value) -> Props {
    let mut p = Props::default();
    for prop in el
        .get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = sget(prop, "name").unwrap_or("");
        let value = match prop.get("value") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Null) | None => String::new(),
            Some(v) => v.to_string(),
        };
        let Some(mut rest) = name.strip_prefix(PROP) else {
            continue;
        };
        let withheld = rest.starts_with("disclosure:");
        if withheld {
            rest = &rest["disclosure:".len()..];
        }
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() == 3 && parts[0] != "context" {
            let target = if withheld {
                &mut p.group_markers
            } else {
                &mut p.groups
            };
            target
                .entry(parts[0].into())
                .or_default()
                .entry(parts[1].into())
                .or_default()
                .insert(parts[2].into(), value);
            continue;
        }
        if withheld {
            p.markers
                .insert(parts.last().copied().unwrap_or("").into(), value);
            continue;
        }
        p.single.insert(rest.into(), value.clone());
        p.multi.entry(rest.into()).or_default().push(value);
    }
    p
}

fn is_v2(bom: &Value) -> bool {
    match bom.get("specVersion") {
        Some(Value::String(s)) => s.starts_with("2."),
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x >= 2.0),
        _ => false,
    }
}

fn flatten(items: Option<&Value>, out: &mut Vec<Value>) {
    for c in items.and_then(Value::as_array).into_iter().flatten() {
        let Some(o) = c.as_object() else { continue };
        if o.contains_key("ref") && o.len() <= 2 {
            continue;
        }
        out.push(c.clone());
        flatten(c.get("components"), out);
    }
}

/// (subject, entries, inventory count).
fn document_parts(bom: &Value) -> (Value, Vec<Value>, usize) {
    if is_v2(bom) {
        let invs = bom.get("inventories").and_then(Value::as_array);
        let first = invs.and_then(|a| a.first()).cloned().unwrap_or(Value::Null);
        let mut entries = Vec::new();
        flatten(first.get("components"), &mut entries);
        return (
            first.get("subject").cloned().unwrap_or(Value::Null),
            entries,
            invs.map(Vec::len).unwrap_or(0),
        );
    }
    let mut entries = Vec::new();
    flatten(bom.get("components"), &mut entries);
    let mut services = Vec::new();
    flatten(bom.get("services"), &mut services);
    for mut s in services {
        if let Some(o) = s.as_object_mut() {
            o.insert("type".into(), Value::String("service".into()));
        }
        entries.push(s);
    }
    (
        bom.get("metadata")
            .and_then(|m| m.get("component"))
            .cloned()
            .unwrap_or(Value::Null),
        entries,
        1,
    )
}

fn identities(el: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(p) = sget(el, "purl") {
        out.push(("purl".into(), p.into()));
    }
    for ident in el
        .get("identifiers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        for i in ident
            .get("identities")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let scheme = match i.get("scheme") {
                Some(Value::String(s)) => s.clone(),
                Some(o) => sget(o, "name").unwrap_or("").to_string(),
                None => String::new(),
            };
            out.push((scheme, sget(i, "value").unwrap_or("").to_string()));
        }
    }
    out
}

fn purl_of(el: &Value) -> Option<String> {
    identities(el)
        .into_iter()
        .find(|(s, _)| s == "purl")
        .map(|(_, v)| v)
}

fn ref_props(r: &Value) -> BTreeMap<String, String> {
    r.get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let n = sget(p, "name")?;
            Some((
                n.strip_prefix(PROP)?.to_string(),
                sget(p, "value").unwrap_or("").to_string(),
            ))
        })
        .collect()
}

fn refs_of(el: &Value) -> Vec<Value> {
    el.get("externalReferences")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn split_bomlink(url: &str) -> (Option<String>, Option<String>) {
    if !url.starts_with("urn:cdx:") {
        return (None, None);
    }
    match url.split_once('#') {
        Some((d, r)) if !r.is_empty() => (Some(d.into()), Some(r.into())),
        Some((d, _)) => (Some(d.into()), None),
        None => (Some(url.into()), None),
    }
}

fn related_refs(props: &Value) -> Vec<String> {
    let mut out = strings(props.get("cryptoRefArray"));
    for r in props
        .get("relatedCryptographicAssets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(x) = sget(r, "ref") {
            out.push(x.into());
        }
    }
    out
}

fn asset_type(el: Option<&Value>) -> Option<&str> {
    el?.get("cryptoProperties")?.get("assetType")?.as_str()
}

const ENC_PRIMS: &[&str] = &["ae", "aead", "block-cipher", "stream-cipher"];
const KEX_PRIMS: &[&str] = &["key-agree", "key-agreement", "kem"];
const SIG_PRIMS: &[&str] = &["signature"];

fn algorithms(refs: &[String], comps: &BTreeMap<String, Value>, prims: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for r in refs {
        let c = comps.get(r);
        if asset_type(c) == Some("algorithm") {
            let prim = c
                .and_then(|c| c.pointer("/cryptoProperties/algorithmProperties/primitive"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if prims.contains(&prim) {
                out.push(c.and_then(|c| sget(c, "name")).unwrap_or("").to_string());
            }
        }
    }
    out
}

fn signature_algorithms(refs: &[String], comps: &BTreeMap<String, Value>) -> Vec<String> {
    let mut names = Vec::new();
    for r in refs {
        let Some(c) = comps.get(r) else { continue };
        if asset_type(Some(c)) == Some("certificate") {
            let cert = c
                .pointer("/cryptoProperties/certificateProperties")
                .cloned()
                .unwrap_or(Value::Null);
            let mut sigs: Vec<String> = sget(&cert, "signatureAlgorithmRef")
                .map(|s| vec![s.to_string()])
                .unwrap_or_default();
            sigs.extend(related_refs(&cert));
            for s in sigs {
                if let Some(a) = comps.get(&s) {
                    if asset_type(Some(a)) == Some("algorithm") {
                        names.push(sget(a, "name").unwrap_or("").to_string());
                    }
                }
            }
        }
    }
    names.extend(algorithms(refs, comps, SIG_PRIMS));
    names
}

fn materials<'a>(refs: &[String], comps: &'a BTreeMap<String, Value>) -> Vec<&'a Value> {
    refs.iter()
        .filter_map(|r| comps.get(r))
        .filter(|c| asset_type(Some(c)) == Some("related-crypto-material"))
        .collect()
}

fn material_algorithm(m: &Value, comps: &BTreeMap<String, Value>) -> Option<String> {
    let rm = m.pointer("/cryptoProperties/relatedCryptoMaterialProperties")?;
    let mut targets: Vec<String> = sget(rm, "algorithmRef")
        .map(|s| vec![s.to_string()])
        .unwrap_or_default();
    targets.extend(related_refs(rm));
    targets
        .into_iter()
        .filter_map(|t| comps.get(&t))
        .find(|c| asset_type(Some(c)) == Some("algorithm"))
        .and_then(|c| sget(c, "name").map(str::to_string))
}

fn key_wrapping(mats: &[&Value], comps: &BTreeMap<String, Value>) -> Option<Val> {
    let mut out = Vec::new();
    for m in mats {
        let Some(sb) = m.pointer("/cryptoProperties/relatedCryptoMaterialProperties/securedBy")
        else {
            continue;
        };
        if sget(sb, "mechanism").is_some_and(|x| x.eq_ignore_ascii_case("none")) {
            out.push("none".to_string());
            continue;
        }
        let refs = match sb.get("algorithmRef") {
            Some(Value::String(s)) => vec![s.clone()],
            other => strings(other),
        };
        for r in refs {
            if let Some(c) = comps.get(&r) {
                out.push(sget(c, "name").unwrap_or("").to_string());
            }
        }
    }
    collapse(out)
}

const INHERITABLE: &[&str] = &[
    "moduleValidationScheme",
    "moduleValidationRef",
    "providerLocation",
    "enablementMethod",
    "minimumProductVersion",
    "coexistence",
];
const LIST_ATTRS: &[&str] = &[
    "protocolVersionsSupported",
    "keyExchangeSupported",
    "authenticationSupported",
    "keyOperations",
    "keyTypesSupported",
    "keyStoreFormatsSupported",
    "keyStoreFormats",
    "keyTypes",
    "externalDependencies",
    "keyWrappingSupported",
    "observationMethod",
];

fn phase_to_stage(p: &str) -> Option<&'static str> {
    Some(match p {
        "design" => "intended",
        "pre-build" | "build" | "post-build" => "implemented",
        "operations" => "configured",
        "discovery" => "observed",
        _ => return None,
    })
}

fn execution_to_location(e: &str) -> Option<&'static str> {
    Some(match e {
        "software-plain-ram" | "software-encrypted-ram" => "software",
        "software-tee" => "tee",
        "hardware" => "hsm",
        _ => return None,
    })
}

fn validation_standard(std: &str) -> String {
    match std.trim().to_lowercase().as_str() {
        "fips 140-3" => "fips-140-3".into(),
        "fips 140-2" => "fips-140-2".into(),
        "iso/iec 19790" => "iso-19790".into(),
        "cavp" => "cavp".into(),
        _ => std.trim().to_string(),
    }
}

/// What the document says about its subject (WG `extract_product`).
#[derive(Debug, Clone, Default)]
struct Product {
    attrs: BTreeMap<String, String>,
    markers: BTreeMap<String, String>,
    subject_type: Option<String>,
    provider_count: usize,
    identifier: Option<String>,
    identifier_fallback: Option<String>,
    phases: Vec<String>,
    doc_stage: Option<String>,
    cited: Vec<Value>,
    inventories: usize,
}

fn extract_product(bom: &Value) -> Product {
    let (subject, entries, inventories) = document_parts(bom);
    let props = split_properties(&subject);
    let mut attrs = props.single.clone();
    if !attrs.contains_key("coverage") {
        for comp in bom
            .get("compositions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            match sget(comp, "aggregate") {
                Some("complete") => {
                    attrs.insert("coverage".into(), "all".into());
                    break;
                }
                Some(a) if a.starts_with("incomplete") => {
                    attrs.insert("coverage".into(), "partial".into());
                    break;
                }
                _ => {}
            }
        }
    }
    if !attrs.contains_key("productCertificationScheme") {
        if let Some(std) = subject
            .get("certifications")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(|c| sget(c, "standard"))
        {
            let s = std.trim().to_lowercase();
            let mapped = match s.as_str() {
                "common criteria" | "common criteria (iso/iec 15408)" | "iso/iec 15408" => {
                    "common-criteria".to_string()
                }
                "eucc" => "eucc".to_string(),
                _ => s,
            };
            attrs.insert("productCertificationScheme".into(), mapped);
        }
    }
    let mut ident = purl_of(&subject);
    if ident.is_none() {
        for (scheme, value) in identities(&subject) {
            if scheme == "tag-uri" {
                ident = Some(value);
            }
        }
        ident = ident.or_else(|| props.single.get("subjectIdentifier").cloned());
    }
    let phases: Vec<String> = bom
        .pointer("/metadata/lifecycles")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|l| sget(l, "phase").map(str::to_string))
        .collect();
    let stages: BTreeSet<&str> = phases.iter().filter_map(|p| phase_to_stage(p)).collect();
    let cited = refs_of(bom)
        .into_iter()
        .filter(|r| {
            sget(r, "type") == Some("bom")
                && ref_props(r).get("context").map(String::as_str) == Some("cited-document")
        })
        .collect();
    Product {
        subject_type: props.single.get("subjectType").cloned(),
        attrs,
        markers: props.markers,
        provider_count: entries
            .iter()
            .filter(|c| sget(c, "type") == Some("library") && purl_of(c).is_some())
            .count(),
        identifier: ident,
        identifier_fallback: match (sget(&subject, "name"), sget(&subject, "version")) {
            (Some(n), Some(v)) => Some(format!("{n}@{v}")),
            _ => None,
        },
        doc_stage: (stages.len() == 1).then(|| stages.iter().next().unwrap().to_string()),
        phases,
        cited,
        inventories,
    }
}

/// One cryptographic interface as a profile reads it: every attribute the
/// document states for it, from native fields or `pkic:profile:` properties.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtractedInterface {
    /// `bom-ref` (the WG mapping has no `interfaceId` property).
    pub id: String,
    pub name: String,
    pub attrs: BTreeMap<String, Val>,
    /// `pkic:profile:disclosure:<attr>` markers (`unknown` / `withheld`).
    pub markers: BTreeMap<String, String>,
    /// Where a derived attribute came from (e.g. `inherited from lib:x`).
    pub sources: BTreeMap<String, String>,
    /// `capabilityByPurpose` and other repeated groups: group -> key -> attr -> value.
    pub groups: Groups,
    pub group_markers: Groups,
    #[serde(skip)]
    stage_own: Option<String>,
    #[serde(skip)]
    unresolved: BTreeMap<String, String>,
    #[serde(skip)]
    element: Value,
}

impl ExtractedInterface {
    pub fn get(&self, attr: &str) -> Option<&Val> {
        self.attrs.get(attr)
    }
    /// A single-valued attribute as text.
    pub fn text(&self, attr: &str) -> Option<String> {
        self.attrs.get(attr).map(Val::joined)
    }
    /// The disclosure marker of an attribute, if any.
    pub fn marker(&self, attr: &str) -> Option<&str> {
        self.markers.get(attr).map(String::as_str)
    }
    /// One member of a group entry (e.g. `capabilityByPurpose`,
    /// `key-establishment`, `capabilityStatus`), or its marker as `Err`.
    pub fn group_value(&self, group: &str, key: &str, attr: &str) -> Result<Option<&str>, &str> {
        if let Some(v) = self
            .groups
            .get(group)
            .and_then(|g| g.get(key))
            .and_then(|e| e.get(attr))
        {
            return Ok(Some(v.as_str()));
        }
        match self
            .group_markers
            .get(group)
            .and_then(|g| g.get(key))
            .and_then(|e| e.get(attr))
        {
            Some(m) => Err(m.as_str()),
            None => Ok(None),
        }
    }
    /// The element's own CycloneDX JSON.
    pub fn element(&self) -> &Value {
        &self.element
    }
}

/// Every cryptographic interface a document declares (the elements carrying
/// `pkic:profile:interfaceType`), read as the WG mapping locates each fact.
pub fn extract_interfaces(bom: &Value) -> Vec<ExtractedInterface> {
    let (_subject, entries, _n) = document_parts(bom);
    let product = extract_product(bom);
    let comps: BTreeMap<String, Value> = entries
        .iter()
        .filter_map(|c| sget(c, "bom-ref").map(|r| (r.to_string(), c.clone())))
        .collect();
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut provider: BTreeMap<String, String> = BTreeMap::new();
    for d in bom
        .get("dependencies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let r = sget(d, "ref").unwrap_or("").to_string();
        deps.entry(r.clone())
            .or_default()
            .extend(strings(d.get("dependsOn")));
        for p in strings(d.get("provides")) {
            provider.insert(p, r.clone());
        }
    }

    let mut out = Vec::new();
    for el in &entries {
        let props = split_properties(el);
        if !props.single.contains_key("interfaceType") {
            continue;
        }
        let r = sget(el, "bom-ref").unwrap_or("").to_string();
        let pp = (asset_type(Some(el)) == Some("protocol"))
            .then(|| el.pointer("/cryptoProperties/protocolProperties").cloned())
            .flatten();
        let (arefs, protocol, version) = match &pp {
            Some(pp) => (
                related_refs(pp),
                sget(pp, "type").map(|t| t.to_uppercase()),
                sget(pp, "version").map(str::to_string),
            ),
            None => (deps.get(&r).cloned().unwrap_or_default(), None, None),
        };
        let mut i = ExtractedInterface {
            id: r.clone(),
            name: sget(el, "name").unwrap_or("").to_string(),
            markers: props.markers.clone(),
            element: el.clone(),
            stage_own: props.single.get("lifecycleStage").cloned(),
            ..Default::default()
        };
        for (k, v) in &props.single {
            let all = props.multi.get(k).cloned().unwrap_or_default();
            let val = if all.len() > 1 {
                collapse(all)
            } else {
                collapse(vec![v.clone()])
            };
            if let Some(val) = val {
                i.attrs.insert(k.clone(), val);
            }
        }
        let set = |i: &mut ExtractedInterface, k: &str, v: Option<Val>| match v {
            Some(v) => {
                i.attrs.insert(k.into(), v);
            }
            None => {
                i.attrs.remove(k);
            }
        };
        let proto = props.single.get("protocol").cloned().or(protocol);
        set(&mut i, "protocol", proto.and_then(|p| collapse(vec![p])));
        let pv = props.single.get("protocolVersion").cloned().or(version);
        set(
            &mut i,
            "protocolVersion",
            pv.and_then(|p| collapse(vec![p])),
        );
        let roles: Vec<String> = props
            .single
            .keys()
            .filter_map(|k| k.strip_prefix("endpointRole:").map(str::to_string))
            .collect();
        set(
            &mut i,
            "endpointRoles",
            (!roles.is_empty()).then_some(Val::Many(roles)),
        );
        let stage = props
            .single
            .get("lifecycleStage")
            .cloned()
            .or(product.doc_stage.clone());
        set(
            &mut i,
            "lifecycleStage",
            stage.and_then(|s| collapse(vec![s])),
        );
        for (attr, prims) in [("keyExchange", KEX_PRIMS), ("encryption", ENC_PRIMS)] {
            let v = match props.multi.get(attr) {
                Some(m) => collapse(m.clone()),
                None => collapse(algorithms(&arefs, &comps, prims)),
            };
            set(&mut i, attr, v);
        }
        let auth = match props.multi.get("authentication") {
            Some(m) => collapse(m.clone()),
            None => collapse(signature_algorithms(&arefs, &comps)),
        };
        set(&mut i, "authentication", auth);
        let mats = materials(&arefs, &comps);
        if !props.single.contains_key("keyWrapping") {
            let kw = key_wrapping(&mats, &comps);
            set(&mut i, "keyWrapping", kw);
        }
        if !props.multi.contains_key("keyTypes") && !mats.is_empty() {
            let kt: Vec<String> = mats
                .iter()
                .filter_map(|m| material_algorithm(m, &comps))
                .collect();
            set(
                &mut i,
                "keyTypes",
                collapse(kt).map(|v| Val::Many(v.list())),
            );
        }
        if !props.multi.contains_key("keyStoreFormats") && !mats.is_empty() {
            let f: Vec<String> = mats
                .iter()
                .filter_map(|m| {
                    m.pointer("/cryptoProperties/relatedCryptoMaterialProperties/format")
                        .and_then(Value::as_str)
                        .map(str::to_lowercase)
                })
                .collect();
            set(
                &mut i,
                "keyStoreFormats",
                collapse(f).map(|v| Val::Many(v.list())),
            );
        }
        if let Some(pp) = &pp {
            let mut suites: Vec<Value> = pp
                .get("cipherSuites")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for rr in pp
                .get("relatedCryptographicAssets")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(t) = sget(rr, "ref").and_then(|x| comps.get(x)) {
                    if asset_type(Some(t)) == Some("protocol") {
                        suites.extend(
                            t.pointer("/cryptoProperties/protocolProperties/cipherSuites")
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_default(),
                        );
                    }
                }
            }
            let mut groups = Vec::new();
            let mut schemes = Vec::new();
            for s in &suites {
                groups.extend(strings(s.get("tlsGroups")));
                schemes.extend(strings(s.get("tlsSignatureSchemes")));
            }
            if !props.multi.contains_key("keyExchangeSupported") {
                if let Some(v) = collapse(groups) {
                    i.attrs
                        .insert("keyExchangeSupported".into(), Val::Many(v.list()));
                    i.sources.insert(
                        "keyExchangeSupported".into(),
                        "cipherSuites.tlsGroups".into(),
                    );
                }
            }
            if !props.multi.contains_key("authenticationSupported") {
                if let Some(v) = collapse(schemes) {
                    i.attrs
                        .insert("authenticationSupported".into(), Val::Many(v.list()));
                    i.sources.insert(
                        "authenticationSupported".into(),
                        "cipherSuites.tlsSignatureSchemes".into(),
                    );
                }
            }
        }
        for k in LIST_ATTRS {
            if let Some(m) = props.multi.get(*k) {
                i.attrs.insert((*k).into(), Val::Many(m.clone()));
            }
        }
        if !props.single.contains_key("providerLocation") {
            let envs: BTreeSet<&str> = arefs
                .iter()
                .filter_map(|x| comps.get(x))
                .filter(|c| asset_type(Some(c)) == Some("algorithm"))
                .filter_map(|c| {
                    c.pointer("/cryptoProperties/algorithmProperties/executionEnvironment")
                        .and_then(Value::as_str)
                })
                .filter_map(execution_to_location)
                .collect();
            if envs.len() == 1 {
                i.attrs.insert(
                    "providerLocation".into(),
                    Val::One(envs.into_iter().next().unwrap().into()),
                );
                i.sources.insert(
                    "providerLocation".into(),
                    "algorithm executionEnvironment".into(),
                );
            }
        }
        // K9: implementation facts inherited from the providing library.
        let mut lib_groups = Groups::new();
        let mut lib_gm = Groups::new();
        if let Some(lib) = provider.get(&r).and_then(|l| comps.get(l)) {
            let lib_ref = sget(lib, "bom-ref").unwrap_or("").to_string();
            if !props.single.contains_key("implementationPurl") {
                if let Some(p) = purl_of(lib) {
                    i.attrs.insert("implementationPurl".into(), Val::One(p));
                    i.sources.insert(
                        "implementationPurl".into(),
                        format!("provided by {lib_ref}"),
                    );
                }
            }
            let lp = split_properties(lib);
            let mut facts: BTreeMap<String, String> = INHERITABLE
                .iter()
                .filter_map(|k| lp.single.get(*k).map(|v| (k.to_string(), v.clone())))
                .collect();
            if let Some(cert) = lib
                .get("certifications")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
            {
                facts
                    .entry("moduleValidationScheme".into())
                    .or_insert_with(|| validation_standard(sget(cert, "standard").unwrap_or("")));
                if let Some(u) = sget(cert, "url").or_else(|| sget(cert, "identifier")) {
                    facts
                        .entry("moduleValidationRef".into())
                        .or_insert_with(|| u.to_string());
                }
            }
            for er in refs_of(lib) {
                if sget(&er, "type") == Some("certification-report") {
                    if let Some(u) = sget(&er, "url") {
                        facts
                            .entry("moduleValidationRef".into())
                            .or_insert_with(|| u.to_string());
                    }
                }
            }
            for (k, v) in facts {
                if !present(i.attrs.get(&k)) && !i.markers.contains_key(&k) {
                    i.attrs.insert(k.clone(), Val::One(v));
                    i.sources.insert(k, format!("inherited from {lib_ref}"));
                }
            }
            lib_groups = lp.groups;
            lib_gm = lp.group_markers;
        }
        let names: BTreeSet<String> = lib_groups
            .keys()
            .chain(props.groups.keys())
            .cloned()
            .collect();
        for name in names {
            let mut merged = lib_groups.get(&name).cloned().unwrap_or_default();
            merged.extend(props.groups.get(&name).cloned().unwrap_or_default());
            i.groups.insert(name.clone(), merged);
            let mut gm = lib_gm.get(&name).cloned().unwrap_or_default();
            gm.extend(props.group_markers.get(&name).cloned().unwrap_or_default());
            i.group_markers.insert(name, gm);
        }
        // A marker-only group still counts as a declared group.
        for (name, gm) in &props.group_markers {
            i.group_markers
                .entry(name.clone())
                .or_insert_with(|| gm.clone());
        }
        // An implementation fact that lives in a cited document the evaluator
        // was not given is unresolved, not failed.
        if let Some(Val::One(link)) = i.attrs.get("correspondsTo").cloned() {
            if let (Some(_), Some(_)) = split_bomlink(&link) {
                if !present(i.attrs.get("implementationPurl"))
                    && !i.markers.contains_key("implementationPurl")
                {
                    i.unresolved.insert("implementationPurl".into(), link);
                }
            }
        }
        out.push(i);
    }
    out
}

// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

/// The WG's three verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    /// Every MUST rule holds at an accepted carrier version.
    Conforms,
    /// Evaluated, and at least one MUST rule failed.
    DoesNotConform,
    /// The carrier version is below the profile's minimum: not evaluated.
    Refused,
}

impl Verdict {
    pub fn label(&self) -> &'static str {
        match self {
            Verdict::Conforms => "CONFORMS",
            Verdict::DoesNotConform => "DOES NOT CONFORM",
            Verdict::Refused => "REFUSED",
        }
    }
}

/// One rule's result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleRow {
    /// Qualified id, e.g. `interface-disclosure#I3` or
    /// `pqc-migration#G1.2[key-establishment]`.
    pub id: String,
    /// MUST / SHOULD / MAY.
    pub level: String,
    pub attribute: String,
    pub ok: bool,
    /// `value` | `withheld` | `unknown` | `undeclared` | `unresolved` | `absent` | `n/a`.
    pub state: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl RuleRow {
    /// The WG report's status column.
    pub fn icon(&self) -> &'static str {
        if self.ok {
            return match self.state.as_str() {
                "withheld" => "HELD",
                "n/a" => " -- ",
                "unresolved" => "OPEN",
                _ => "PASS",
            };
        }
        if self.level == "MUST" {
            if self.state == "unknown" {
                "UNKN"
            } else {
                "FAIL"
            }
        } else {
            "warn"
        }
    }
}

/// One interface's results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InterfaceReport {
    pub interface_id: String,
    pub name: String,
    pub interface_type: Option<String>,
    pub conforms: bool,
    pub rows: Vec<RuleRow>,
}

/// The carrier check.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormatCheck {
    pub ok: bool,
    /// `target` | `legacy` | `newer` | `unsupported-format` | `unsupported-version`.
    pub status: String,
    pub detail: String,
}

/// A validation report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub profile_id: String,
    pub profile_tag: String,
    pub profile_version: String,
    pub title: String,
    pub chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub implements: Option<Value>,
    pub verdict: Verdict,
    pub conforms: bool,
    pub format: FormatCheck,
    pub product: Vec<RuleRow>,
    pub references: Vec<RuleRow>,
    pub interfaces: Vec<InterfaceReport>,
}

impl Report {
    /// `<interface>/<rule>` (or `<rule>` for document rules) of every failed
    /// MUST rule.
    pub fn failed_must(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .product
            .iter()
            .chain(&self.references)
            .filter(|r| !r.ok && r.level == "MUST")
            .map(|r| r.id.clone())
            .collect();
        for i in &self.interfaces {
            for r in &i.rows {
                if !r.ok && r.level == "MUST" {
                    out.push(format!("{}/{}", i.interface_id, r.id));
                }
            }
        }
        out
    }

    /// The distinct named rules that do not hold, at any level (a SHOULD or
    /// MAY rule that does not hold is a warning).
    pub fn failing_rules(&self) -> BTreeSet<String> {
        self.product
            .iter()
            .chain(&self.references)
            .chain(self.interfaces.iter().flat_map(|i| i.rows.iter()))
            .filter(|r| !r.ok)
            .map(|r| r.id.clone())
            .collect()
    }

    /// `qw cbom validate` exit code: 0 conforms, 1 does not conform, 4 refused
    /// (the WG validator's codes).
    pub fn exit_code(&self) -> i32 {
        match self.verdict {
            Verdict::Conforms => 0,
            Verdict::DoesNotConform => 1,
            Verdict::Refused => 4,
        }
    }

    /// The report as text, one `[PASS]` / `[FAIL]` line per named rule (the
    /// WG validator's layout).
    pub fn render_text(&self, cbom_label: &str) -> String {
        let mut s = String::new();
        let line = "=".repeat(70);
        let thin = "-".repeat(70);
        s.push_str(&format!(
            "Profile : {} v{}  (tag: {})\n",
            self.title, self.profile_version, self.profile_tag
        ));
        if let Some(imp) = &self.implements {
            s.push_str(&format!(
                "          implements {} v{} (PKIC CBOM WG DRAFT, not an official release)\n",
                sget(imp, "profileId").unwrap_or("?"),
                version_str(imp.get("version"))
            ));
        } else if self.profile_id.starts_with("pkic.") {
            s.push_str(&format!(
                "          PKIC CBOM WG DRAFT rules, vendored unchanged from pkic/cbom@{}\n",
                &WG_SOURCE_COMMIT[..7]
            ));
        }
        if self.chain.len() > 1 {
            s.push_str(&format!("          chain   {}\n", self.chain.join(" -> ")));
        }
        s.push_str(&format!("CBOM    : {cbom_label}\n{line}\n"));
        let gate = match self.format.status.as_str() {
            "legacy" | "newer" => "warn",
            _ if self.format.ok => "PASS",
            _ => "STOP",
        };
        s.push_str(&format!("FORMAT  [{gate}] {}\n", self.format.detail));
        if self.verdict == Verdict::Refused {
            s.push_str(&format!(
                "{line}\nVERDICT : REFUSED  (not evaluated: {})\n",
                self.format.detail
            ));
            return s;
        }
        s.push_str(&format!("{line}\nDOCUMENT-LEVEL RULES\n"));
        let w = self
            .product
            .iter()
            .chain(&self.references)
            .map(|r| r.id.len())
            .max()
            .unwrap_or(4);
        for r in &self.product {
            s.push_str(&format!(
                "  [{}] {:<w$} {:<6} {}\n         -> {}\n",
                r.icon(),
                r.id,
                r.level,
                r.description.as_deref().unwrap_or(&r.attribute),
                r.detail
            ));
        }
        if !self.references.is_empty() {
            s.push_str(&format!(
                "{thin}\nREFERENCE RULES (context the document points to and does not carry)\n"
            ));
            for r in &self.references {
                s.push_str(&format!(
                    "  [{}] {:<w$} {:<6} {:<24} {}\n",
                    r.icon(),
                    r.id,
                    r.level,
                    r.attribute,
                    r.detail
                ));
            }
        }
        for i in &self.interfaces {
            s.push_str(&format!(
                "{thin}\nINTERFACE  {}  (type={})  ==>  {}\n",
                i.interface_id,
                i.interface_type.as_deref().unwrap_or("?"),
                if i.conforms { "conforms" } else { "FAILS" }
            ));
            let idw = i.rows.iter().map(|r| r.id.len()).max().unwrap_or(4);
            let aw = i
                .rows
                .iter()
                .map(|r| r.attribute.len())
                .max()
                .unwrap_or(18)
                .max(18);
            for r in &i.rows {
                s.push_str(&format!(
                    "  [{}] {:<idw$} {:<6} {:<aw$} {}\n",
                    r.icon(),
                    r.id,
                    r.level,
                    r.attribute,
                    r.detail
                ));
            }
        }
        let fails = self.failed_must();
        let tail = if fails.is_empty() {
            String::new()
        } else {
            format!("  (failed MUST: {})", fails.join(", "))
        };
        s.push_str(&format!(
            "{line}\nVERDICT : {}{tail}  [carrier: {}]\n",
            self.verdict.label(),
            self.format.status
        ));
        s
    }
}

fn ver_tuple(s: &str) -> Vec<u64> {
    s.split('.')
        .map(|p| {
            p.chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
        })
        .filter(|p| !p.is_empty())
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

fn check_format(bom: &Value, p: &Profile) -> FormatCheck {
    let fmt = sget(bom, "bomFormat").or_else(|| sget(bom, "specFormat"));
    let spec = version_str(bom.get("specVersion"));
    let range = p.get("appliesTo").and_then(|a| a.get("cyclonedx"));
    let (Some("CycloneDX"), Some(range)) = (fmt, range) else {
        return FormatCheck {
            ok: false,
            status: "unsupported-format".into(),
            detail: format!(
                "bomFormat={:?} not supported by this profile",
                fmt.unwrap_or("")
            ),
        };
    };
    let min = version_str(range.get("min"));
    let tested = version_str(range.get("tested"));
    let (v, vmin, vt) = (ver_tuple(&spec), ver_tuple(&min), ver_tuple(&tested));
    if v < vmin {
        FormatCheck {
            ok: false,
            status: "unsupported-version".into(),
            detail: format!(
                "CycloneDX {spec} is older than min supported {min} -- refuse; upgrade the CBOM first"
            ),
        }
    } else if v < vt {
        FormatCheck {
            ok: true,
            status: "legacy".into(),
            detail: format!(
                "CycloneDX {spec} accepted, profile tested against {tested} (legacy -- warn)"
            ),
        }
    } else if v > vt {
        FormatCheck {
            ok: true,
            status: "newer".into(),
            detail: format!(
                "CycloneDX {spec} is newer than tested {tested} -- accepted, review advised"
            ),
        }
    } else {
        FormatCheck {
            ok: true,
            status: "target".into(),
            detail: format!("CycloneDX {spec} (target)"),
        }
    }
}

/// What a rule is evaluated against: an interface, or one group entry.
trait Subject {
    fn value(&self, attr: &str) -> Option<Val>;
    fn marker(&self, attr: &str) -> Option<String>;
    fn source(&self, _attr: &str) -> Option<String> {
        None
    }
    fn unresolved(&self, _attr: &str) -> Option<String> {
        None
    }
}

impl Subject for ExtractedInterface {
    fn value(&self, attr: &str) -> Option<Val> {
        self.attrs.get(attr).cloned()
    }
    fn marker(&self, attr: &str) -> Option<String> {
        self.markers.get(attr).cloned()
    }
    fn source(&self, attr: &str) -> Option<String> {
        self.sources.get(attr).cloned()
    }
    fn unresolved(&self, attr: &str) -> Option<String> {
        self.unresolved.get(attr).cloned()
    }
}

struct Entry<'a> {
    values: Option<&'a BTreeMap<String, String>>,
    markers: Option<&'a BTreeMap<String, String>>,
}

impl Subject for Entry<'_> {
    fn value(&self, attr: &str) -> Option<Val> {
        self.values?.get(attr).map(|v| Val::One(v.clone()))
    }
    fn marker(&self, attr: &str) -> Option<String> {
        self.markers?.get(attr).cloned()
    }
}

/// Document-wide context some constraints need.
struct Ctx {
    local_refs: BTreeSet<String>,
    cited: Vec<String>,
    doc_stage: Option<String>,
}

fn condition_holds(rule: &Value, s: &dyn Subject) -> (bool, Option<String>) {
    let Some(cond) = rule.get("requiredWhen").filter(|c| c.is_object()) else {
        return (true, None);
    };
    let attr = sget(cond, "attribute").unwrap_or("");
    let actual = s.value(attr);
    if !present(actual.as_ref()) {
        return (false, Some(format!("{attr} not stated")));
    }
    let actual = actual.unwrap();
    let shown = format!("{attr}={}", actual.repr());
    let one = match &actual {
        Val::One(x) => Some(x.as_str()),
        Val::Many(_) => None,
    };
    if let Some(eq) = sget(cond, "equals") {
        return (one == Some(eq), Some(shown));
    }
    if let Some(ne) = sget(cond, "notEquals") {
        return (one != Some(ne), Some(shown));
    }
    if let Some(list) = cond.get("in") {
        let l = strings(Some(list));
        return (one.is_some_and(|x| l.iter().any(|y| y == x)), Some(shown));
    }
    (true, None)
}

fn check_attr(v: &Val, c: &Map<String, Value>, p: &Profile) -> (bool, String) {
    if let Some(want) = c.get("present").and_then(Value::as_bool) {
        let is = v.present();
        return (is == want, if is { "present" } else { "absent" }.into());
    }
    if let Some(min) = c.get("minCount").and_then(Value::as_u64) {
        let n = v.list().len() as u64;
        return (n >= min, format!("count={n} (min {min})"));
    }
    if !v.present() {
        return (false, "absent".into());
    }
    let one = match v {
        Val::One(s) => s.clone(),
        Val::Many(l) => l.join(", "),
    };
    if let Some(e) = c.get("enum") {
        let e = strings(Some(e));
        if e.contains(&one) {
            return (true, format!("= {}", v.repr()));
        }
        if strings(c.get("enumFull")).contains(&one) {
            return (
                false,
                format!(
                    "= {}, outside the stages this profile accepts ({})",
                    v.repr(),
                    e.join(", ")
                ),
            );
        }
        return (false, format!("= {}", v.repr()));
    }
    if let Some(r) = c.get("enumRef").and_then(Value::as_str) {
        return (p.vocab(r).contains(&one), format!("= {}", v.repr()));
    }
    if let Some(sw) = c.get("startsWith").and_then(Value::as_str) {
        return (one.starts_with(sw), format!("= {}", v.repr()));
    }
    (false, "no evaluable constraint".into())
}

fn refers_to_cited(value: &str, spec: &Value, ctx: &Ctx) -> (bool, String) {
    if strings(spec.get("literals")).iter().any(|l| l == value) {
        return (true, format!("= '{value}'"));
    }
    let (doc, r) = split_bomlink(value);
    let (Some(doc), Some(_)) = (doc, r) else {
        return (
            false,
            format!("= '{value}', not a BOM-Link to an interface"),
        );
    };
    if !ctx.cited.iter().any(|c| *c == doc) {
        return (
            false,
            format!("points into {doc}, which the document does not cite"),
        );
    }
    (
        true,
        format!("-> {value} (cited document not supplied, so not resolved)"),
    )
}

fn check_value(s: &dyn Subject, v: &Val, rule: &Value, p: &Profile, ctx: &Ctx) -> (bool, String) {
    let Some(c0) = rule.get("constraint").and_then(Value::as_object) else {
        return (false, "no constraint".into());
    };
    let mut c = c0.clone();
    if let Some(lits) = c0.get("literals").map(|l| strings(Some(l))) {
        let values = v.list();
        let used: Vec<&String> = values.iter().filter(|x| lits.contains(x)).collect();
        if !used.is_empty() && values.len() > 1 {
            return (
                false,
                format!(
                    "the literal '{}' stands alone and cannot be listed with values",
                    used[0]
                ),
            );
        }
        if let Some(u) = used.first() {
            let allowed = c0
                .get("literalStages")
                .and_then(|ls| ls.get(u.as_str()))
                .map(|a| strings(Some(a)));
            let stage = s.value("lifecycleStage").map(|x| x.joined());
            if let Some(allowed) = allowed {
                if !stage.as_ref().is_some_and(|st| allowed.contains(st)) {
                    return (
                        false,
                        format!(
                            "= '{u}', accepted only at {}; at '{}' the producer holds the answer",
                            allowed.join(", "),
                            stage.unwrap_or_default()
                        ),
                    );
                }
            }
            return (true, format!("= '{u}'"));
        }
        c.remove("literals");
        c.remove("literalStages");
    }
    if let Some(spec) = c.get("refersToCited") {
        let results: Vec<(bool, String)> = v
            .list()
            .iter()
            .map(|x| refers_to_cited(x, spec, ctx))
            .collect();
        let bad: Vec<&String> = results.iter().filter(|r| !r.0).map(|r| &r.1).collect();
        return if bad.is_empty() {
            (
                true,
                results
                    .iter()
                    .map(|r| r.1.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        } else {
            (
                false,
                bad.iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join("; "),
            )
        };
    }
    if let Some(spec) = c.get("refersToLocal") {
        let lits = strings(spec.get("literals"));
        let or_cited = spec
            .get("orCited")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut bad = Vec::new();
        for x in v.list() {
            if lits.contains(&x) || ctx.local_refs.contains(&x) {
                continue;
            }
            if or_cited && x.starts_with("urn:cdx:") {
                let (ok, d) = refers_to_cited(&x, &Value::Null, ctx);
                if ok {
                    continue;
                }
                return (false, d);
            }
            bad.push(x);
        }
        if !bad.is_empty() {
            return (
                false,
                format!("'{}' names no element of this record", bad.join("', '")),
            );
        }
        return (true, format!("-> {}", v.joined()));
    }
    if c.contains_key("inSubjectList") {
        // Not used by the vendored profiles; a value is checked for presence.
        return (v.present(), format!("= {}", v.repr()));
    }
    if rule.get("list").and_then(Value::as_bool).unwrap_or(false) {
        if let Some(r) = c.get("enumRef").and_then(Value::as_str) {
            let vocab = p.vocab(r);
            let bad: Vec<String> = v
                .list()
                .into_iter()
                .filter(|x| !vocab.contains(x))
                .collect();
            return if bad.is_empty() {
                (true, format!("= {}", v.repr()))
            } else {
                (false, format!("{bad:?} not in the vocabulary"))
            };
        }
    }
    check_attr(v, &c, p)
}

/// Evaluate one attribute rule against an interface or group entry.
fn check_rule(s: &dyn Subject, rule: &Value, p: &Profile, ctx: &Ctx) -> (bool, String, String) {
    let attr = sget(rule, "attribute").unwrap_or("");
    // One omission is reported once: an interface's stage is the document's
    // stage unless it states its own, so an undeclared document stage is
    // reported under P6 and not again here.
    if attr == "lifecycleStage" && s.value(attr).is_none() && ctx.doc_stage.is_none() {
        return (
            true,
            "n/a".into(),
            "not evaluated: the document stage is not stated (reported under P6)".into(),
        );
    }
    let (applies, why) = condition_holds(rule, s);
    if !applies {
        return (
            true,
            "n/a".into(),
            format!("not applicable ({})", why.unwrap_or_default()),
        );
    }
    if let Some(v) = s.value(attr).filter(Val::present) {
        let (ok, mut detail) = check_value(s, &v, rule, p, ctx);
        if let Some(src) = s.source(attr) {
            detail = format!("{detail} [{src}]");
        }
        return (ok, "value".into(), detail);
    }
    if let Some(u) = s.unresolved(attr) {
        return (
            true,
            "unresolved".into(),
            format!("inherited from {u}, which was not supplied"),
        );
    }
    let withholdable = rule
        .get("withholdable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match s.marker(attr).as_deref() {
        Some("withheld") if withholdable => (
            true,
            "withheld".into(),
            "withheld by producer (permitted)".into(),
        ),
        Some("withheld") => (
            false,
            "withheld".into(),
            "withheld by producer (not permitted here)".into(),
        ),
        Some("unknown") => (
            false,
            "unknown".into(),
            "declared unknown to producer".into(),
        ),
        _ => (
            false,
            "undeclared".into(),
            "absent, with no disclosure marker".into(),
        ),
    }
}

fn check_group_rule(i: &ExtractedInterface, g: &Value, p: &Profile, ctx: &Ctx) -> Vec<RuleRow> {
    let mut rows = Vec::new();
    let group = sget(g, "group").unwrap_or("");
    let keyed_by = sget(g, "keyedBy").unwrap_or("key");
    let vocab = p.vocab(sget(g, "keyVocabularyRef").unwrap_or(""));
    let scope_key = sget(g, "scopeRef").unwrap_or("cryptographicPurposes");
    let scoped: BTreeSet<String> = p.scope_list(scope_key).into_iter().collect();
    let keys: Vec<String> = if sget(g, "keyCoverage") == Some("in-scope") {
        vocab.into_iter().filter(|k| scoped.contains(k)).collect()
    } else {
        vocab
    };
    let entries = i.groups.get(group);
    let markers = i.group_markers.get(group);
    for key in keys {
        let depth = if scoped.is_empty() || scoped.contains(&key) {
            "in scope"
        } else {
            "status only"
        };
        let values = entries.and_then(|e| e.get(&key)).filter(|v| !v.is_empty());
        let entry_markers = markers.and_then(|m| m.get(&key));
        if values.is_none() && entry_markers.is_none_or(|m| m.is_empty()) {
            rows.push(RuleRow {
                id: qid(g),
                level: sget(g, "level").unwrap_or("MUST").into(),
                attribute: format!("{keyed_by}[{key}]"),
                ok: false,
                state: "undeclared".into(),
                detail: format!("no entry for this {keyed_by} ({depth})"),
                description: None,
            });
            continue;
        }
        let entry = Entry {
            values,
            markers: entry_markers,
        };
        for m in g
            .get("members")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let level = sget(m, "level").unwrap_or("MUST");
            if !scoped.is_empty() && !scoped.contains(&key) && level == "MAY" {
                continue;
            }
            if let Some(fk) = m.get("forKeys") {
                if !strings(Some(fk)).contains(&key) {
                    continue;
                }
            }
            let (ok, state, detail) = check_rule(&entry, m, p, ctx);
            rows.push(RuleRow {
                id: format!("{}[{key}]", qid(m)),
                level: level.into(),
                attribute: sget(m, "attribute").unwrap_or("").into(),
                ok,
                state,
                detail,
                description: None,
            });
        }
    }
    rows
}

fn check_product(
    product: &Product,
    ifaces: &[ExtractedInterface],
    rule: &Value,
    p: &Profile,
) -> (bool, String, String) {
    let empty = Map::new();
    let c = rule
        .get("constraint")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    let val = |s: &str| ("value".to_string(), s.to_string());
    if c.contains_key("subjectDeclared") {
        let allowed = p.subject_types();
        let Some(declared) = &product.subject_type else {
            let (st, d) = val("the document does not declare the type of subject it describes");
            return (false, st, d);
        };
        if !allowed.is_empty() && !allowed.contains(declared) {
            let (st, d) = val(&format!(
                "= '{declared}', outside the subject types this profile accepts ({})",
                allowed.join(", ")
            ));
            return (false, st, d);
        }
        let (st, d) = val(&format!("= '{declared}'"));
        return (true, st, d);
    }
    if c.contains_key("singleStage") {
        if product.phases.is_empty() {
            return (
                false,
                "value".into(),
                "no metadata.lifecycles phase, so the document's stage is undeclared".into(),
            );
        }
        let Some(stage) = &product.doc_stage else {
            return (
                false,
                "value".into(),
                format!(
                    "metadata.lifecycles names {:?}, which map to more than one stage",
                    product.phases
                ),
            );
        };
        let clash: Vec<&str> = ifaces
            .iter()
            .filter(|i| i.stage_own.as_ref().is_some_and(|s| s != stage))
            .map(|i| i.id.as_str())
            .collect();
        if !clash.is_empty() {
            return (
                false,
                "value".into(),
                format!(
                    "the document's stage is '{stage}', and {} interface(s) report another: {}",
                    clash.len(),
                    clash.join(", ")
                ),
            );
        }
        if product.inventories > 1 {
            return (
                false,
                "value".into(),
                format!(
                    "the document carries {} inventories; one document describes one subject",
                    product.inventories
                ),
            );
        }
        return (
            true,
            "value".into(),
            format!(
                "= '{stage}' (lifecycle phase '{}')",
                product.phases.first().cloned().unwrap_or_default()
            ),
        );
    }
    if let Some(min) = c.get("minInterfaces").and_then(Value::as_u64) {
        let n = ifaces.len() as u64;
        return (
            n >= min,
            "value".into(),
            format!("{n} interface(s) declared"),
        );
    }
    if let Some(spec) = c.get("subjectIdentified") {
        let prefix = match spec.get("startsWith") {
            Some(Value::String(s)) => Some(s.clone()),
            Some(Value::Object(m)) => {
                let Some(st) = &product.subject_type else {
                    // One omission is reported once: the identifier form is
                    // keyed by the subject type, which P5 reports as missing.
                    return (
                        true,
                        "n/a".into(),
                        "not evaluated: the subject type is not stated (reported under P5)".into(),
                    );
                };
                match m.get(st).and_then(Value::as_str) {
                    Some(x) => Some(x.to_string()),
                    None => {
                        return (
                            false,
                            "value".into(),
                            format!("no identifier form is defined for a subject of type '{st}'"),
                        )
                    }
                }
            }
            _ => None,
        };
        if let Some(v) = product.identifier.as_ref().filter(|v| !v.is_empty()) {
            if let Some(px) = prefix.filter(|px| !v.starts_with(px.as_str())) {
                return (
                    false,
                    "value".into(),
                    format!("subject identified as '{v}', which is not a {px} identifier"),
                );
            }
            return (true, "value".into(), format!("= '{v}'"));
        }
        if let Some(fb) = &product.identifier_fallback {
            return (
                false,
                "value".into(),
                format!(
                    "subject named as '{fb}' but carries no identifier in the required form; a name and a version are not a stable identifier"
                ),
            );
        }
        return (
            false,
            "value".into(),
            "the document does not say what it describes".into(),
        );
    }
    if let Some(spec) = c.get("citesDocuments") {
        let min = spec.get("min").and_then(Value::as_u64).unwrap_or(1) as usize;
        if product.cited.len() < min {
            return (
                false,
                "value".into(),
                format!(
                    "{} cited document(s), at least {min} required",
                    product.cited.len()
                ),
            );
        }
        let need_hash = spec
            .get("hashRequired")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let mut ok = true;
        let mut notes = Vec::new();
        for r in &product.cited {
            let url = sget(r, "url").unwrap_or("");
            if split_bomlink(url).0.is_none() {
                ok = false;
                notes.push(format!("{url} is not a BOM-Link"));
                continue;
            }
            let has = r
                .get("hashes")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .any(|h| sget(h, "alg") == Some("SHA-256"));
            if need_hash && !has {
                ok = false;
                notes.push(format!("{url} carries no SHA-256"));
                continue;
            }
            notes.push(format!("{url} (not supplied, so not resolved)"));
        }
        return (ok, "value".into(), notes.join("; "));
    }
    if let Some(spec) = c.get("minInterfacesOfType") {
        let ty = sget(spec, "interfaceType").unwrap_or("");
        let min = spec.get("min").and_then(Value::as_u64).unwrap_or(1) as usize;
        let n = ifaces
            .iter()
            .filter(|i| i.text("interfaceType").as_deref() == Some(ty))
            .count();
        if n >= min {
            return (
                true,
                "value".into(),
                format!("{n} of type '{ty}' (min {min})"),
            );
        }
        if let Some(absent) = c.get("orDeclaredAbsent").and_then(Value::as_str) {
            if let Some(reason) = product.attrs.get(absent).filter(|r| !r.is_empty()) {
                let vocab = c
                    .get("absenceEnumRef")
                    .and_then(Value::as_str)
                    .map(|r| p.vocab(r))
                    .unwrap_or_default();
                if !vocab.is_empty() && !vocab.contains(reason) {
                    return (
                        false,
                        "value".into(),
                        format!("declared absent as '{reason}', which is not a permitted reason"),
                    );
                }
                if let Some(cond) = c.get("absenceConditions").and_then(|a| a.get(reason)) {
                    // One omission is reported once: an undeclared stage is
                    // P6's finding and undeclared coverage P4's, so a
                    // condition on them is not evaluated here.
                    if let Some(stages) = cond
                        .get("documentStage")
                        .filter(|_| product.doc_stage.is_some())
                    {
                        let st = strings(Some(stages));
                        if !product.doc_stage.as_ref().is_some_and(|d| st.contains(d)) {
                            return (
                                false,
                                "value".into(),
                                format!(
                                    "declared absent as '{reason}', which is accepted only at {}",
                                    st.join(", ")
                                ),
                            );
                        }
                    }
                    if let Some(cov) = cond
                        .get("coverage")
                        .filter(|_| product.attrs.contains_key("coverage"))
                    {
                        let cv = strings(Some(cov));
                        if !product
                            .attrs
                            .get("coverage")
                            .is_some_and(|x| cv.contains(x))
                        {
                            return (
                                false,
                                "value".into(),
                                format!(
                                    "declared absent as '{reason}', which is accepted only with coverage {}",
                                    cv.join(" or ")
                                ),
                            );
                        }
                    }
                }
                return (
                    true,
                    "value".into(),
                    format!("none declared, stated as '{reason}'"),
                );
            }
            if let Some(m) = product.markers.get(absent) {
                return (
                    false,
                    m.clone(),
                    format!(
                        "no interface of type '{ty}', and its absence is declared {m} rather than explained"
                    ),
                );
            }
            return (
                false,
                "undeclared".into(),
                format!("{n} of type '{ty}' (min {min}), and no declared reason for the absence"),
            );
        }
        return (
            false,
            "value".into(),
            format!("{n} of type '{ty}' (min {min})"),
        );
    }
    if let Some(min) = c.get("minProviders").and_then(Value::as_u64) {
        let n = product.provider_count as u64;
        return (
            n >= min,
            "value".into(),
            format!("{n} provider component(s) with a purl"),
        );
    }
    if let Some(attr) = c.get("productAttribute").and_then(Value::as_str) {
        let Some(v) = product.attrs.get(attr).filter(|v| !v.is_empty()) else {
            if let Some(m) = product.markers.get(attr) {
                return (false, m.clone(), format!("declared {m}"));
            }
            return (false, "undeclared".into(), format!("{attr} absent"));
        };
        if let Some(r) = c.get("enumRef").and_then(Value::as_str) {
            return (p.vocab(r).contains(v), "value".into(), format!("= '{v}'"));
        }
        return (true, "value".into(), format!("= '{v}'"));
    }
    (false, "value".into(), "no evaluable constraint".into())
}

fn reference_applies(
    rule: &Value,
    product: &Product,
    iface: Option<&ExtractedInterface>,
) -> (bool, String) {
    let Some(cond) = rule.get("requiredWhen") else {
        return (true, String::new());
    };
    if let Some(st) = sget(cond, "subjectType") {
        if product.subject_type.as_deref() != Some(st) {
            return (
                false,
                format!(
                    "subjectType={}",
                    product.subject_type.as_deref().unwrap_or("None")
                ),
            );
        }
    }
    if let Some(ds) = sget(cond, "documentStage") {
        if product.doc_stage.as_deref() != Some(ds) {
            return (
                false,
                format!(
                    "document stage={}",
                    product.doc_stage.as_deref().unwrap_or("None")
                ),
            );
        }
    }
    if let Some(spec) = cond.get("anyAttributeEquals") {
        let want = sget(spec, "value").unwrap_or("");
        let hit = iface.is_some_and(|i| {
            strings(spec.get("attributes"))
                .iter()
                .any(|a| i.get(a) == Some(&Val::One(want.to_string())))
        });
        if !hit {
            return (false, format!("no attribute is '{want}'"));
        }
    }
    (true, String::new())
}

fn check_reference(
    rule: &Value,
    p: &Profile,
    element_refs: &[Value],
    markers: &BTreeMap<String, String>,
    absence: &BTreeMap<String, String>,
) -> (bool, String, String) {
    let ctx_kind = sget(rule, "context").unwrap_or("");
    let kind = p
        .get("contextKinds")
        .and_then(|k| k.get(ctx_kind))
        .cloned()
        .unwrap_or(Value::Null);
    let vocab = p.vocab("accessProtocolVocabulary");
    let found: Vec<&Value> = element_refs
        .iter()
        .filter(|r| ref_props(r).get("context").map(String::as_str) == Some(ctx_kind))
        .collect();
    let withholdable = rule
        .get("withholdable")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if found.is_empty() {
        if markers.get(ctx_kind).map(String::as_str) == Some("withheld") {
            return (
                withholdable,
                "withheld".into(),
                format!(
                    "withheld by producer ({})",
                    if withholdable {
                        "permitted"
                    } else {
                        "not permitted here"
                    }
                ),
            );
        }
        if let Some(reason) = absence.get(&format!("contextAbsent:{ctx_kind}")) {
            let allowed = sget(rule, "orDeclaredAbsent")
                .map(|v| p.vocab(v))
                .unwrap_or_default();
            if sget(rule, "orDeclaredAbsent").is_some() && allowed.contains(reason) {
                return (true, "absent".into(), format!("stated absent: '{reason}'"));
            }
            return (
                false,
                "absent".into(),
                format!("stated absent as '{reason}', which this rule does not accept"),
            );
        }
        return (
            false,
            "undeclared".into(),
            format!("no pointer to {ctx_kind}, and no statement of absence"),
        );
    }
    let carriers = strings(kind.get("carrier"));
    let mut problems = Vec::new();
    let mut details = Vec::new();
    for r in found {
        let rp = ref_props(r);
        let proto = rp.get("accessProtocol").cloned().unwrap_or_default();
        let ty = sget(r, "type").unwrap_or("");
        if !carriers.iter().any(|c| c == ty) {
            problems.push(format!(
                "type '{ty}' is not a carrier for {ctx_kind} ({})",
                carriers.join(", ")
            ));
        }
        let endpoint = !proto.is_empty() && proto != "vex-document";
        if sget(&kind, "form") == Some("document") && endpoint {
            problems.push(format!(
                "{ctx_kind} must be a fixed document, not an endpoint"
            ));
        }
        if endpoint && !vocab.is_empty() && !vocab.contains(&proto) {
            problems.push(format!(
                "access protocol '{proto}' is not in the vocabulary"
            ));
        }
        let need_hash = match rule.get("hashRequired") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) if s == "when-document" => !endpoint,
            _ => false,
        };
        let has_hash = r
            .get("hashes")
            .and_then(Value::as_array)
            .is_some_and(|h| !h.is_empty());
        let url = sget(r, "url").unwrap_or("");
        if need_hash && !has_hash {
            problems.push(format!(
                "{url} needs a hash, because it is a fixed document"
            ));
        }
        details.push(if proto.is_empty() {
            url.to_string()
        } else {
            format!("{url} ({proto})")
        });
    }
    if problems.is_empty() {
        (true, "value".into(), details.join("; "))
    } else {
        (false, "value".into(), problems.join("; "))
    }
}

const KIND_ORDER: &[char] = &['P', 'I', 'G', 'R'];

fn rule_sort_key(row: &RuleRow, chain: &[String]) -> (usize, usize, Vec<u64>, String) {
    let (tag, local) = row.id.rsplit_once('#').unwrap_or(("", row.id.as_str()));
    let depth = chain.iter().position(|t| t == tag).unwrap_or(chain.len());
    let kind = local
        .chars()
        .next()
        .and_then(|c| KIND_ORDER.iter().position(|k| *k == c))
        .unwrap_or(KIND_ORDER.len());
    let digits = local.get(1..).unwrap_or("").split('[').next().unwrap_or("");
    let parts: Vec<u64> = digits.split('.').filter_map(|p| p.parse().ok()).collect();
    (depth, kind, parts, row.id.clone())
}

fn collect_local_refs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) => {
            if let Some(Value::String(r)) = o.get("bom-ref") {
                out.insert(r.clone());
            }
            for x in o.values() {
                collect_local_refs(x, out);
            }
        }
        Value::Array(a) => {
            for x in a {
                collect_local_refs(x, out);
            }
        }
        _ => {}
    }
}

/// Evaluate a CycloneDX document (any producer) against a profile.
pub fn validate(bom: &Value, p: &Profile) -> Report {
    let format = check_format(bom, p);
    let mut report = Report {
        profile_id: p.id().into(),
        profile_tag: p.tag().into(),
        profile_version: p.version(),
        title: p.title().into(),
        chain: p.chain.clone(),
        implements: p.implements().cloned(),
        verdict: Verdict::Refused,
        conforms: false,
        format,
        product: Vec::new(),
        references: Vec::new(),
        interfaces: Vec::new(),
    };
    if !report.format.ok {
        return report;
    }
    let product = extract_product(bom);
    let ifaces = extract_interfaces(bom);
    let mut local_refs = BTreeSet::new();
    collect_local_refs(bom, &mut local_refs);
    let ctx = Ctx {
        local_refs,
        cited: product
            .cited
            .iter()
            .filter_map(|r| split_bomlink(sget(r, "url").unwrap_or("")).0)
            .collect(),
        doc_stage: product.doc_stage.clone(),
    };

    for r in p.rules("productRules") {
        let (ok, state, detail) = check_product(&product, &ifaces, r, p);
        report.product.push(RuleRow {
            id: qid(r),
            level: sget(r, "level").unwrap_or("MUST").into(),
            attribute: sget(r, "attribute")
                .or_else(|| sget(r, "id"))
                .unwrap_or("")
                .into(),
            ok,
            state,
            detail,
            description: sget(r, "description").map(str::to_string),
        });
    }
    let doc_refs = refs_of(bom);
    for r in p.rules("referenceRules") {
        if sget(r, "at") != Some("document") {
            continue;
        }
        let (applies, why) = reference_applies(r, &product, None);
        let (ok, state, detail) = if applies {
            check_reference(r, p, &doc_refs, &product.markers, &product.attrs)
        } else {
            (true, "n/a".into(), format!("not applicable ({why})"))
        };
        report.references.push(RuleRow {
            id: qid(r),
            level: sget(r, "level").unwrap_or("MUST").into(),
            attribute: sget(r, "context").unwrap_or("").into(),
            ok,
            state,
            detail,
            description: None,
        });
    }
    for i in &ifaces {
        let mut rows = Vec::new();
        for r in p.rules("interfaceRules") {
            let (ok, state, detail) = check_rule(i, r, p, &ctx);
            rows.push(RuleRow {
                id: qid(r),
                level: sget(r, "level").unwrap_or("MUST").into(),
                attribute: sget(r, "attribute").unwrap_or("").into(),
                ok,
                state,
                detail,
                description: None,
            });
        }
        for g in p.rules("groupRules") {
            rows.extend(check_group_rule(i, g, p, &ctx));
        }
        for r in p.rules("referenceRules") {
            if sget(r, "at") != Some("interface") {
                continue;
            }
            let (applies, why) = reference_applies(r, &product, Some(i));
            let (ok, state, detail) = if applies {
                check_reference(r, p, &refs_of(&i.element), &i.markers, &BTreeMap::new())
            } else {
                (true, "n/a".into(), format!("not applicable ({why})"))
            };
            rows.push(RuleRow {
                id: qid(r),
                level: sget(r, "level").unwrap_or("MUST").into(),
                attribute: sget(r, "context").unwrap_or("").into(),
                ok,
                state,
                detail,
                description: None,
            });
        }
        rows.sort_by_key(|r| rule_sort_key(r, &p.chain));
        let conforms = rows.iter().all(|r| r.ok || r.level != "MUST");
        report.interfaces.push(InterfaceReport {
            interface_id: i.id.clone(),
            name: i.name.clone(),
            interface_type: i.text("interfaceType"),
            conforms,
            rows,
        });
    }
    let doc_ok = report
        .product
        .iter()
        .chain(&report.references)
        .all(|r| r.ok || r.level != "MUST");
    let ifaces_ok = report.interfaces.iter().all(|i| i.conforms);
    report.conforms = doc_ok && ifaces_ok;
    report.verdict = if report.conforms {
        Verdict::Conforms
    } else {
        Verdict::DoesNotConform
    };
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_builtin_profile_loads_and_is_evaluable() {
        for b in BUILTIN {
            let p = load_builtin(b.name).unwrap_or_else(|e| panic!("{}: {e}", b.name));
            assert!(!p.rule_ids().is_empty(), "{}", b.name);
        }
        let pqc = load_builtin("pqc-migration").unwrap();
        assert_eq!(pqc.chain, vec!["interface-disclosure", "pqc-migration"]);
        // The WG override tightens the baseline's I9.
        let i9 = pqc
            .rules("interfaceRules")
            .into_iter()
            .find(|r| qid(r) == "interface-disclosure#I9")
            .unwrap();
        assert_eq!(sget(i9, "level"), Some("MUST"));
        assert_eq!(i9.get("withholdable"), Some(&Value::Bool(false)));
        let ext = load_builtin("pkic-pqc-migration-extended").unwrap();
        assert_eq!(
            ext.chain,
            vec![
                "interface-disclosure",
                "pqc-migration",
                "pqc-migration-extended"
            ]
        );
        assert!(ext
            .rule_ids()
            .contains(&"pqc-migration-extended#G1.5".to_string()));
    }

    #[test]
    fn our_pqc_migration_restates_the_wg_rules_unchanged() {
        let ours: Value = serde_json::from_str(
            BUILTIN
                .iter()
                .find(|b| b.name == "pqc-migration")
                .unwrap()
                .text,
        )
        .unwrap();
        let wg: Value = serde_json::from_str(
            BUILTIN
                .iter()
                .find(|b| b.name == "pkic-pqc-migration")
                .unwrap()
                .text,
        )
        .unwrap();
        for k in [
            "productRules",
            "interfaceRules",
            "groupRules",
            "referenceRules",
            "overrides",
            "cryptographicPurposeVocabulary",
            "capabilityStatusVocabulary",
            "blockedByVocabulary",
            "enablementMethodVocabulary",
            "coexistenceVocabulary",
            "moduleValidationSchemeVocabulary",
            "contextKinds",
        ] {
            assert_eq!(ours.get(k), wg.get(k), "{k} differs from the WG draft");
        }
        assert_eq!(
            ours.pointer("/scope/cryptographicPurposes"),
            wg.pointer("/scope/cryptographicPurposes")
        );
    }

    #[test]
    fn a_relaxing_override_is_refused() {
        let text = serde_json::json!({
            "profileId": "x.relax", "profileTag": "relax", "version": "1",
            "extends": {"profileId": "pkic.example.interface-disclosure", "version": "0.10"},
            "overrides": [{"id": "interface-disclosure#I1", "level": "SHOULD"}]
        })
        .to_string();
        let e = load_text(&text, &Origin::File("x.rules.json".into())).unwrap_err();
        assert!(e.0.contains("relaxes"), "{e}");
    }
}
