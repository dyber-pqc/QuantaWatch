//! ONNX: walks the top-level `ModelProto` protobuf fields. The graph (field 7)
//! and any other large length-delimited field are seeked past, never read.

use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};

/// Small fields we decode; anything larger is skipped.
const MAX_SMALL_FIELD: u64 = 64 * 1024;
const MAX_OPSETS: usize = 32;
const MAX_FIELDS: usize = 100_000;

#[derive(Debug, Default)]
pub struct Info {
    pub ir_version: Option<u64>,
    pub producer_name: Option<String>,
    pub producer_version: Option<String>,
    pub domain: Option<String>,
    pub model_version: Option<u64>,
    /// `domain:version`, `ai.onnx` for the default domain.
    pub opsets: Vec<String>,
    pub metadata: Vec<(String, String)>,
}

struct R {
    r: BufReader<File>,
    pos: u64,
    len: u64,
}

impl R {
    fn byte(&mut self) -> Option<u8> {
        let mut b = [0u8; 1];
        self.r.read_exact(&mut b).ok()?;
        self.pos += 1;
        Some(b[0])
    }
    fn varint(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for i in 0..10 {
            let b = self.byte()?;
            v |= u64::from(b & 0x7f) << (7 * i);
            if b & 0x80 == 0 {
                return Some(v);
            }
        }
        None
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
    fn take(&mut self, n: u64) -> Option<Vec<u8>> {
        if self.pos.checked_add(n)? > self.len {
            return None;
        }
        let mut b = vec![0u8; n as usize];
        self.r.read_exact(&mut b).ok()?;
        self.pos += n;
        Some(b)
    }
}

fn varint_slice(b: &[u8], p: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for i in 0..10 {
        let x = *b.get(*p)?;
        *p += 1;
        v |= u64::from(x & 0x7f) << (7 * i);
        if x & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Fields of a small embedded message: (field number, varint or bytes).
fn sub_fields(b: &[u8]) -> Vec<(u64, Result<u64, Vec<u8>>)> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < b.len() {
        let Some(key) = varint_slice(b, &mut p) else {
            break;
        };
        let (field, wt) = (key >> 3, key & 7);
        match wt {
            0 => match varint_slice(b, &mut p) {
                Some(v) => out.push((field, Ok(v))),
                None => break,
            },
            1 => p += 8,
            5 => p += 4,
            2 => {
                let Some(n) = varint_slice(b, &mut p) else {
                    break;
                };
                let Some(end) = usize::try_from(n).ok().and_then(|n| p.checked_add(n)) else {
                    break;
                };
                let Some(s) = b.get(p..end) else { break };
                out.push((field, Err(s.to_vec())));
                p = end;
            }
            _ => break,
        }
    }
    out
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn bad(recognised: usize) -> Result<(), String> {
    if recognised == 0 {
        Err("not a protobuf ModelProto".to_string())
    } else {
        Ok(())
    }
}

/// Parse the top-level fields. `Err` when the file is not a plausible
/// `ModelProto` (no recognised field before a protobuf error).
pub fn inspect(f: File, len: u64) -> Result<Info, String> {
    let mut f = f;
    f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut r = R {
        r: BufReader::with_capacity(64 * 1024, f),
        pos: 0,
        len,
    };
    let mut info = Info::default();
    let mut recognised = 0usize;
    for _ in 0..MAX_FIELDS {
        if r.pos >= r.len {
            break;
        }
        let Some(key) = r.varint() else {
            bad(recognised)?;
            break;
        };
        let (field, wt) = (key >> 3, key & 7);
        if field == 0 {
            bad(recognised)?;
            break;
        }
        let step = match wt {
            0 => r.varint().map(|v| match field {
                1 => {
                    info.ir_version = Some(v);
                    recognised += 1;
                }
                5 => {
                    info.model_version = Some(v);
                    recognised += 1;
                }
                _ => {}
            }),
            1 => r.skip(8),
            5 => r.skip(4),
            2 => r.varint().and_then(|n| {
                let wanted = matches!(field, 2 | 3 | 4 | 8 | 14);
                if !wanted || n > MAX_SMALL_FIELD {
                    return r.skip(n);
                }
                let b = r.take(n)?;
                recognised += 1;
                match field {
                    2 => info.producer_name = Some(text(&b)),
                    3 => info.producer_version = Some(text(&b)),
                    4 => info.domain = Some(text(&b)),
                    8 if info.opsets.len() < MAX_OPSETS => {
                        let mut domain = String::new();
                        let mut version = None;
                        for (fno, v) in sub_fields(&b) {
                            match (fno, v) {
                                (1, Err(s)) => domain = text(&s),
                                (2, Ok(v)) => version = Some(v),
                                _ => {}
                            }
                        }
                        if domain.is_empty() {
                            domain = "ai.onnx".to_string();
                        }
                        if let Some(v) = version {
                            info.opsets.push(format!("{domain}:{v}"));
                        }
                    }
                    14 => {
                        let mut k = None;
                        let mut val = None;
                        for (fno, v) in sub_fields(&b) {
                            match (fno, v) {
                                (1, Err(s)) => k = Some(text(&s)),
                                (2, Err(s)) => val = Some(text(&s)),
                                _ => {}
                            }
                        }
                        if let (Some(k), Some(v)) = (k, val) {
                            info.metadata.push((k, v));
                        }
                    }
                    _ => {}
                }
                Some(())
            }),
            _ => None,
        };
        if step.is_none() {
            bad(recognised)?;
            break;
        }
    }
    if recognised == 0 {
        return Err("no ModelProto fields found".into());
    }
    Ok(info)
}
