//! Hugging Face repository context next to a model file: `config.json`
//! (`architectures`, `model_type`, `_name_or_path`) and the YAML front matter
//! of `README.md` (`license`, `base_model`), read with a simple line parser.
//! Also the Keras v3 `config.json` walker used for `.keras` archives.

use std::path::Path;

const MAX_CONFIG: u64 = 4 * 1024 * 1024;
const MAX_README: u64 = 1024 * 1024;

#[derive(Debug, Default, Clone)]
pub struct HfContext {
    pub name_or_path: Option<String>,
    pub architecture: Option<String>,
    pub model_type: Option<String>,
    pub license: Option<String>,
    pub base_model: Option<String>,
}

fn read_small(p: &Path, cap: u64) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(p).ok()?;
    if !meta.is_file() || meta.len() > cap {
        return None;
    }
    std::fs::read(p).ok()
}

fn non_empty(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Context for models in `dir`; `None` when neither file yields anything.
pub fn load(dir: &Path) -> Option<HfContext> {
    let mut ctx = HfContext::default();
    let mut any = false;
    if let Some(b) = read_small(&dir.join("config.json"), MAX_CONFIG) {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b) {
            ctx.architecture = non_empty(v.pointer("/architectures/0").and_then(|a| a.as_str()));
            ctx.model_type = non_empty(v.get("model_type").and_then(|a| a.as_str()));
            ctx.name_or_path = non_empty(v.get("_name_or_path").and_then(|a| a.as_str()));
            any |= ctx.architecture.is_some()
                || ctx.model_type.is_some()
                || ctx.name_or_path.is_some();
        }
    }
    let readme = read_small(&dir.join("README.md"), MAX_README)
        .or_else(|| read_small(&dir.join("readme.md"), MAX_README));
    if let Some(b) = readme {
        let text = String::from_utf8_lossy(&b);
        let (license, base) = front_matter(&text);
        ctx.license = license;
        ctx.base_model = base;
        any |= ctx.license.is_some() || ctx.base_model.is_some();
    }
    any.then_some(ctx)
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    for q in ['"', '\''] {
        if t.len() >= 2 && t.starts_with(q) && t.ends_with(q) {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

/// First scalar of a `key: value`, `key: [a, b]` or `key:\n  - a` entry.
fn scalar_or_first(value: &str, following: &mut dyn Iterator<Item = &str>) -> Option<String> {
    let v = value.trim();
    let v = v.split(" #").next().unwrap_or(v).trim();
    if v.is_empty() {
        let item = following.next()?.trim_start();
        let item = item.strip_prefix('-')?;
        let s = unquote(item);
        return (!s.is_empty()).then_some(s);
    }
    if let Some(inner) = v.strip_prefix('[') {
        let inner = inner.trim_end_matches(']');
        let s = unquote(inner.split(',').next().unwrap_or(""));
        return (!s.is_empty()).then_some(s);
    }
    let s = unquote(v);
    (!s.is_empty()).then_some(s)
}

/// `(license, base_model)` from a `---` delimited YAML front matter block.
pub fn front_matter(text: &str) -> (Option<String>, Option<String>) {
    let mut lines = text.lines();
    if lines.next().map(str::trim_end) != Some("---") {
        return (None, None);
    }
    let block: Vec<&str> = lines
        .take_while(|l| l.trim_end() != "---" && l.trim_end() != "...")
        .collect();
    let mut license = None;
    let mut base = None;
    for (i, line) in block.iter().enumerate() {
        // Top-level keys only (no indentation).
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let mut rest = block[i + 1..].iter().copied();
        match k.trim() {
            "license" if license.is_none() => license = scalar_or_first(v, &mut rest),
            "base_model" if base.is_none() => base = scalar_or_first(v, &mut rest),
            _ => {}
        }
    }
    (license, base)
}

/// What a Keras v3 `config.json` reveals.
#[derive(Debug, Default)]
pub struct KerasConfig {
    pub class_name: Option<String>,
    pub name: Option<String>,
    pub lambda_layers: usize,
}

pub fn keras_config(v: &serde_json::Value) -> KerasConfig {
    fn count(v: &serde_json::Value, depth: u32) -> usize {
        if depth > 128 {
            return 0;
        }
        match v {
            serde_json::Value::Object(m) => {
                let own =
                    usize::from(m.get("class_name").and_then(|c| c.as_str()) == Some("Lambda"));
                own + m.values().map(|x| count(x, depth + 1)).sum::<usize>()
            }
            serde_json::Value::Array(a) => a.iter().map(|x| count(x, depth + 1)).sum(),
            _ => 0,
        }
    }
    KerasConfig {
        class_name: non_empty(v.get("class_name").and_then(|c| c.as_str())),
        name: non_empty(v.pointer("/config/name").and_then(|c| c.as_str())),
        lambda_layers: count(v, 0),
    }
}
