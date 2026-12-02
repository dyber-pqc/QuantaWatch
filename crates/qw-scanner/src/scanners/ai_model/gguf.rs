//! GGUF (llama.cpp): magic `GGUF`, version, tensor / KV counts, the KV
//! metadata table and the tensor-info table. Tensor data is never read; large
//! arrays (tokenizer vocabularies) are seeked past.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};

const MAX_KV: u64 = 1_000_000;
const MAX_TENSORS: u64 = 1_000_000;
const MAX_KEY: u64 = 64 * 1024;
const MAX_STRING_VALUE: u64 = 4096;
const MAX_ARRAY_DEPTH: u32 = 4;
const MAX_DIMS: u32 = 8;

#[derive(Debug, Default)]
pub struct Info {
    pub version: u32,
    pub tensors: u64,
    pub architecture: Option<String>,
    pub name: Option<String>,
    pub license: Option<String>,
    pub base_model: Option<String>,
    /// `general.file_type`, named when it is a known llama.cpp ftype.
    pub file_type: Option<String>,
    pub dtypes: Vec<String>,
    pub parameters: Option<u64>,
}

/// llama.cpp `llama_ftype` values with stable, well-known names.
fn ftype_name(v: u64) -> Option<&'static str> {
    Some(match v {
        0 => "F32",
        1 => "F16",
        2 => "Q4_0",
        3 => "Q4_1",
        7 => "Q8_0",
        8 => "Q5_0",
        9 => "Q5_1",
        10 => "Q2_K",
        11 => "Q3_K_S",
        12 => "Q3_K_M",
        13 => "Q3_K_L",
        14 => "Q4_K_S",
        15 => "Q4_K_M",
        16 => "Q5_K_S",
        17 => "Q5_K_M",
        18 => "Q6_K",
        32 => "BF16",
        _ => return None,
    })
}

/// `ggml_type` of a tensor.
fn ggml_type_name(t: u32) -> String {
    let n = match t {
        0 => "F32",
        1 => "F16",
        2 => "Q4_0",
        3 => "Q4_1",
        6 => "Q5_0",
        7 => "Q5_1",
        8 => "Q8_0",
        9 => "Q8_1",
        10 => "Q2_K",
        11 => "Q3_K",
        12 => "Q4_K",
        13 => "Q5_K",
        14 => "Q6_K",
        15 => "Q8_K",
        24 => "I8",
        25 => "I16",
        26 => "I32",
        27 => "I64",
        28 => "F64",
        30 => "BF16",
        _ => return format!("ggml_type_{t}"),
    };
    n.to_string()
}

enum Val {
    U(u64),
    S(String),
    Other,
}

struct R {
    r: BufReader<File>,
    pos: u64,
    len: u64,
    v: u32,
}

impl R {
    fn bytes<const N: usize>(&mut self) -> Option<[u8; N]> {
        let mut b = [0u8; N];
        self.r.read_exact(&mut b).ok()?;
        self.pos += N as u64;
        Some(b)
    }
    fn u32(&mut self) -> Option<u32> {
        self.bytes::<4>().map(u32::from_le_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.bytes::<8>().map(u64::from_le_bytes)
    }
    /// Lengths and counts are u32 in GGUF v1, u64 afterwards.
    fn count(&mut self) -> Option<u64> {
        if self.v == 1 {
            self.u32().map(u64::from)
        } else {
            self.u64()
        }
    }
    fn skip(&mut self, n: u64) -> Option<()> {
        let end = self.pos.checked_add(n)?;
        if end > self.len {
            return None;
        }
        self.r.seek_relative(i64::try_from(n).ok()?).ok()?;
        self.pos = end;
        Some(())
    }
    /// A string, kept only when at most `keep` bytes long.
    fn string(&mut self, keep: u64) -> Option<Option<String>> {
        let n = self.count()?;
        if n <= keep {
            if self.pos.checked_add(n)? > self.len {
                return None;
            }
            let mut b = vec![0u8; n as usize];
            self.r.read_exact(&mut b).ok()?;
            self.pos += n;
            Some(Some(String::from_utf8_lossy(&b).into_owned()))
        } else {
            self.skip(n)?;
            Some(None)
        }
    }
    fn value(&mut self, t: u32) -> Option<Val> {
        Some(match t {
            0 => Val::U(u64::from(self.bytes::<1>()?[0])),
            1 | 7 => {
                self.skip(1)?;
                Val::Other
            }
            2 => Val::U(u64::from(u16::from_le_bytes(self.bytes::<2>()?))),
            3 => {
                self.skip(2)?;
                Val::Other
            }
            4 => Val::U(u64::from(self.u32()?)),
            5 | 6 => {
                self.skip(4)?;
                Val::Other
            }
            8 => match self.string(MAX_STRING_VALUE)? {
                Some(s) => Val::S(s),
                None => Val::Other,
            },
            9 => {
                let et = self.u32()?;
                let n = self.count()?;
                self.skip_array(et, n, 0)?;
                Val::Other
            }
            10 => Val::U(self.u64()?),
            11 | 12 => {
                self.skip(8)?;
                Val::Other
            }
            _ => return None,
        })
    }
    fn skip_array(&mut self, et: u32, n: u64, depth: u32) -> Option<()> {
        if n > self.len {
            return None;
        }
        let fixed = match et {
            0 | 1 | 7 => Some(1u64),
            2 | 3 => Some(2),
            4..=6 => Some(4),
            10..=12 => Some(8),
            _ => None,
        };
        if let Some(sz) = fixed {
            return self.skip(n.checked_mul(sz)?);
        }
        match et {
            8 => {
                for _ in 0..n {
                    let l = self.count()?;
                    self.skip(l)?;
                }
                Some(())
            }
            9 if depth < MAX_ARRAY_DEPTH => {
                for _ in 0..n {
                    let et2 = self.u32()?;
                    let n2 = self.count()?;
                    self.skip_array(et2, n2, depth + 1)?;
                }
                Some(())
            }
            _ => None,
        }
    }
}

pub fn inspect(f: File, len: u64) -> Result<Info, String> {
    let mut f = f;
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut r = R {
        r: BufReader::with_capacity(64 * 1024, f),
        pos: 0,
        len,
        v: 0,
    };
    let magic = r.bytes::<4>().ok_or("truncated GGUF header")?;
    if &magic != b"GGUF" {
        return Err("missing GGUF magic".into());
    }
    let v = r.u32().ok_or("truncated GGUF header")?;
    if !(1..=3).contains(&v) {
        return Err(format!("unsupported GGUF version {v}"));
    }
    r.v = v;
    let tensor_count = r.count().ok_or("truncated GGUF header")?;
    let kv_count = r.count().ok_or("truncated GGUF header")?;
    let mut info = Info {
        version: v,
        tensors: tensor_count,
        ..Default::default()
    };
    if kv_count > MAX_KV {
        return Err(format!("implausible GGUF KV count {kv_count}"));
    }
    for _ in 0..kv_count {
        let key = r.string(MAX_KEY).ok_or("truncated GGUF metadata")?;
        let t = r.u32().ok_or("truncated GGUF metadata")?;
        let val = r.value(t).ok_or("malformed GGUF metadata value")?;
        let Some(key) = key else { continue };
        match (key.as_str(), val) {
            ("general.architecture", Val::S(s)) => info.architecture = Some(s),
            ("general.name", Val::S(s)) => info.name = Some(s),
            ("general.license", Val::S(s)) => info.license = Some(s),
            ("general.base_model.0.repo_url", Val::S(s)) if info.base_model.is_none() => {
                info.base_model = Some(s)
            }
            ("general.base_model.0.name", Val::S(s)) => info.base_model = Some(s),
            ("general.file_type", Val::U(n)) => {
                info.file_type = Some(ftype_name(n).map_or_else(|| n.to_string(), str::to_string))
            }
            _ => {}
        }
    }
    // Tensor infos: best effort; a failure only loses the parameter count.
    if tensor_count <= MAX_TENSORS {
        let mut types = BTreeSet::new();
        let mut params = Some(0u64);
        for _ in 0..tensor_count {
            let ok = (|| {
                r.string(0)?;
                let nd = r.u32()?;
                if nd > MAX_DIMS {
                    return None;
                }
                let mut c = 1u64;
                for _ in 0..nd {
                    c = c.checked_mul(r.count()?)?;
                }
                let ty = r.u32()?;
                r.u64()?;
                Some((c, ty))
            })();
            match ok {
                Some((c, ty)) => {
                    params = params.and_then(|p| p.checked_add(c));
                    types.insert(ggml_type_name(ty));
                }
                None => {
                    params = None;
                    break;
                }
            }
        }
        info.parameters = params.filter(|_| tensor_count > 0);
        info.dtypes = types.into_iter().collect();
    }
    Ok(info)
}
