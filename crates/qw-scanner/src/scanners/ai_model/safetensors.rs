//! safetensors: `u64` little-endian header length, then a JSON header mapping
//! tensor names to `{dtype, shape, data_offsets}` plus optional
//! `__metadata__`. Only the header is read.

use std::collections::BTreeSet;
use std::fs::File;

use super::zip::read_at;

/// Largest JSON header read (the format's own reference limit is 100 MB).
pub const MAX_HEADER: u64 = 100 * 1024 * 1024;

#[derive(Debug, Default)]
pub struct Info {
    pub tensors: u64,
    pub dtypes: Vec<String>,
    pub parameters: Option<u64>,
    /// `__metadata__.format` (pt / tf / flax / mlx ...).
    pub framework: Option<String>,
}

/// Does `head` look like a safetensors header start?
pub fn sniff(head: &[u8]) -> bool {
    if head.len() < 9 {
        return false;
    }
    let n = u64::from_le_bytes(head[..8].try_into().unwrap_or([0xFF; 8]));
    (2..=MAX_HEADER).contains(&n) && head[8] == b'{'
}

pub fn inspect(f: &mut File, len: u64) -> Result<Info, String> {
    if len < 8 {
        return Err("file shorter than the safetensors length prefix".into());
    }
    let pre = read_at(f, 0, 8).ok_or("unreadable header length")?;
    let n = u64::from_le_bytes(pre[..8].try_into().map_err(|_| "bad prefix")?);
    if n > MAX_HEADER {
        return Err(format!(
            "declared header length {n} exceeds the {MAX_HEADER}-byte cap"
        ));
    }
    if n.checked_add(8).is_none_or(|end| end > len) {
        return Err(format!("declared header length {n} exceeds the file size"));
    }
    let hdr = read_at(f, 8, n as usize).ok_or("unreadable header")?;
    let v: serde_json::Value =
        serde_json::from_slice(&hdr).map_err(|e| format!("header is not JSON: {e}"))?;
    let obj = v.as_object().ok_or("header is not a JSON object")?;
    let mut info = Info::default();
    let mut dtypes = BTreeSet::new();
    let mut params: Option<u64> = Some(0);
    for (k, t) in obj {
        if k == "__metadata__" {
            info.framework = t.get("format").and_then(|f| f.as_str()).map(str::to_string);
            continue;
        }
        info.tensors += 1;
        if let Some(d) = t.get("dtype").and_then(|d| d.as_str()) {
            dtypes.insert(d.to_string());
        }
        let count = t.get("shape").and_then(|s| s.as_array()).and_then(|dims| {
            dims.iter()
                .try_fold(1u64, |acc, d| d.as_u64().and_then(|d| acc.checked_mul(d)))
        });
        params = match (params, count) {
            (Some(p), Some(c)) => p.checked_add(c),
            _ => None,
        };
    }
    info.dtypes = dtypes.into_iter().collect();
    info.parameters = params.filter(|_| info.tensors > 0);
    Ok(info)
}
