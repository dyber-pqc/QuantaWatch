//! Static pickle opcode walker (protocols 0-5).
//!
//! Reads the opcode stream and records every global the pickle would import
//! (`GLOBAL`, `INST`, `STACK_GLOBAL`, `EXT*`). Nothing is ever unpickled or
//! executed: the walker only tracks enough of the stack and memo to resolve
//! the module / name strings that `STACK_GLOBAL` consumes. Large byte and
//! string payloads are skipped (seeked past when the source allows it) rather
//! than buffered.

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

/// Upper bound on opcodes walked across all pickles in one stream.
const MAX_OPS: u64 = 50_000_000;
const MAX_STACK: usize = 1_000_000;
const MAX_MEMO: usize = 1_000_000;
/// Strings longer than this are never module / class names; they are skipped.
const MAX_STR: usize = 512;
/// Longest text-protocol argument line accepted.
const MAX_LINE: usize = 64 * 1024;
const MAX_IMPORTS: usize = 2_000;
/// Legacy `torch.save` files hold several pickles back to back.
const MAX_PICKLES: usize = 16;

/// Result of walking one pickle stream (or several merged).
#[derive(Debug, Default, Clone)]
pub struct PickleScan {
    /// `(module, name)` in first-seen order, deduplicated.
    pub imports: Vec<(String, String)>,
    /// Highest `PROTO` seen.
    pub protocol: Option<u8>,
    /// Pickles that reached `STOP`.
    pub pickles: usize,
    /// `STACK_GLOBAL`s whose operands were not plain strings.
    pub unresolved: usize,
    /// Why the walk stopped early, if it did.
    pub error: Option<String>,
}

impl PickleScan {
    /// Merge another scan (e.g. a second `.pkl` entry of the same archive).
    pub fn merge(&mut self, other: PickleScan) {
        let mut seen: HashSet<(String, String)> = self.imports.iter().cloned().collect();
        for i in other.imports {
            if self.imports.len() < MAX_IMPORTS && seen.insert(i.clone()) {
                self.imports.push(i);
            }
        }
        self.protocol = match (self.protocol, other.protocol) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        self.pickles += other.pickles;
        self.unresolved += other.unresolved;
        if self.error.is_none() {
            self.error = other.error;
        }
    }
}

/// Import classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportClass {
    /// Executes commands, touches files/network, or evaluates code.
    Dangerous,
    /// Normal PyTorch / numpy / scikit-learn checkpoint content.
    Allowed,
    Unknown,
}

const DANGEROUS_MODULES: &[&str] = &[
    "os",
    "posix",
    "nt",
    "subprocess",
    "_posixsubprocess",
    "sys",
    "socket",
    "shutil",
    "runpy",
    "pty",
    "webbrowser",
    "importlib",
    "ctypes",
    "code",
    "commands",
    "pickle",
    "_pickle",
    "cPickle",
    "marshal",
    "requests",
    "asyncio",
];

const DANGEROUS_BUILTINS: &[&str] = &[
    "eval",
    "exec",
    "execfile",
    "compile",
    "open",
    "getattr",
    "__import__",
    "breakpoint",
    "input",
    "apply",
];

const SAFE_BUILTINS: &[&str] = &["set", "slice", "bytearray", "complex", "frozenset"];

const TORCH_NAMES: &[&str] = &[
    "device",
    "Size",
    "Tensor",
    "dtype",
    "float",
    "float16",
    "float32",
    "float64",
    "double",
    "half",
    "bfloat16",
    "complex32",
    "complex64",
    "complex128",
    "cfloat",
    "cdouble",
    "chalf",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
    "int8",
    "int16",
    "int32",
    "int64",
    "short",
    "int",
    "long",
    "bool",
    "qint8",
    "quint8",
    "qint32",
    "quint4x2",
    "float8_e4m3fn",
    "float8_e5m2",
];

/// Classify one imported global.
pub fn classify(module: &str, name: &str) -> ImportClass {
    let root = module.split('.').next().unwrap_or(module);
    if DANGEROUS_MODULES.contains(&root) || root.starts_with("urllib") || root.starts_with("http") {
        return ImportClass::Dangerous;
    }
    let builtins = matches!(module, "builtins" | "__builtin__");
    if builtins && DANGEROUS_BUILTINS.contains(&name) {
        return ImportClass::Dangerous;
    }
    if matches!(module, "operator" | "_operator") && matches!(name, "attrgetter" | "methodcaller") {
        return ImportClass::Dangerous;
    }
    let allowed = (module == "torch._utils" && name.starts_with("_rebuild_"))
        || (module == "torch._tensor" && name == "_rebuild_from_type_v2")
        || (matches!(module, "torch" | "torch.storage" | "torch.cuda")
            && name.ends_with("Storage"))
        || (module == "torch.storage" && name == "_load_from_bytes")
        || (module == "torch.serialization" && name == "_get_layout")
        || (module == "torch" && TORCH_NAMES.contains(&name))
        || module == "torch.nn"
        || module.starts_with("torch.nn.")
        || (module == "collections" && name == "OrderedDict")
        || (matches!(module, "numpy.core.multiarray" | "numpy._core.multiarray")
            && matches!(name, "_reconstruct" | "scalar"))
        || (module == "numpy" && matches!(name, "ndarray" | "dtype"))
        || (module == "_codecs" && name == "encode")
        || (builtins && SAFE_BUILTINS.contains(&name))
        || module == "sklearn"
        || module.starts_with("sklearn.")
        || (module == "joblib.numpy_pickle" && name == "NumpyArrayWrapper");
    if allowed {
        ImportClass::Allowed
    } else {
        ImportClass::Unknown
    }
}

/// Does `head` start like a binary pickle (`PROTO` 2-5)?
pub fn looks_like_pickle(head: &[u8]) -> bool {
    head.len() >= 2 && head[0] == 0x80 && (2..=5).contains(&head[1])
}

/// A byte source for the walker.
pub trait Source {
    fn byte(&mut self) -> Option<u8>;
    fn peek(&mut self) -> Option<u8>;
    /// Read exactly `n` bytes; callers keep `n` small.
    fn bytes(&mut self, n: usize) -> Option<Vec<u8>>;
    /// Discard `n` bytes; fails when fewer remain.
    fn skip(&mut self, n: u64) -> Option<()>;
    /// One `\n`-terminated line, without the terminator.
    fn line(&mut self) -> Option<Vec<u8>>;
}

fn read_byte(r: &mut impl BufRead) -> Option<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).ok()?;
    Some(b[0])
}

fn peek_byte(r: &mut impl BufRead) -> Option<u8> {
    r.fill_buf().ok()?.first().copied()
}

fn read_n(r: &mut impl BufRead, n: usize) -> Option<Vec<u8>> {
    let mut v = vec![0u8; n];
    r.read_exact(&mut v).ok()?;
    Some(v)
}

fn read_line(r: &mut impl BufRead) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    r.take(MAX_LINE as u64 + 1).read_until(b'\n', &mut v).ok()?;
    if v.last() != Some(&b'\n') {
        return None;
    }
    v.pop();
    if v.last() == Some(&b'\r') {
        v.pop();
    }
    Some(v)
}

/// Any buffered reader (e.g. a deflate stream); skips by reading through.
pub struct StreamSource<R: BufRead>(pub R);

impl<R: BufRead> Source for StreamSource<R> {
    fn byte(&mut self) -> Option<u8> {
        read_byte(&mut self.0)
    }
    fn peek(&mut self) -> Option<u8> {
        peek_byte(&mut self.0)
    }
    fn bytes(&mut self, n: usize) -> Option<Vec<u8>> {
        read_n(&mut self.0, n)
    }
    fn skip(&mut self, n: u64) -> Option<()> {
        let copied = std::io::copy(&mut (&mut self.0).take(n), &mut std::io::sink()).ok()?;
        (copied == n).then_some(())
    }
    fn line(&mut self) -> Option<Vec<u8>> {
        read_line(&mut self.0)
    }
}

/// A file read from `start`; large payloads are seeked past.
pub struct FileSource {
    r: BufReader<File>,
    pos: u64,
    len: u64,
}

impl FileSource {
    pub fn new(mut f: File, start: u64, len: u64) -> Option<Self> {
        f.seek(SeekFrom::Start(start)).ok()?;
        Some(Self {
            r: BufReader::with_capacity(64 * 1024, f),
            pos: start,
            len,
        })
    }
    fn advance(&mut self, n: usize) {
        self.pos += n as u64;
    }
}

impl Source for FileSource {
    fn byte(&mut self) -> Option<u8> {
        let b = read_byte(&mut self.r)?;
        self.advance(1);
        Some(b)
    }
    fn peek(&mut self) -> Option<u8> {
        peek_byte(&mut self.r)
    }
    fn bytes(&mut self, n: usize) -> Option<Vec<u8>> {
        if self.pos.checked_add(n as u64)? > self.len {
            return None;
        }
        let v = read_n(&mut self.r, n)?;
        self.advance(n);
        Some(v)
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
    fn line(&mut self) -> Option<Vec<u8>> {
        let mut v = Vec::new();
        let n = (&mut self.r)
            .take(MAX_LINE as u64 + 1)
            .read_until(b'\n', &mut v)
            .ok()?;
        self.advance(n);
        if v.last() != Some(&b'\n') {
            return None;
        }
        v.pop();
        if v.last() == Some(&b'\r') {
            v.pop();
        }
        Some(v)
    }
}

#[derive(Clone)]
enum Val {
    Mark,
    Str(String),
    Other,
}

/// Walk every pickle in `src` (one, or several concatenated).
pub fn walk(src: &mut dyn Source) -> PickleScan {
    let mut out = PickleScan::default();
    let mut seen = HashSet::new();
    let mut ops = 0u64;
    for idx in 0..MAX_PICKLES {
        if idx > 0 {
            // Only continue into a following pickle that starts with PROTO.
            match src.peek() {
                Some(0x80) => {}
                _ => break,
            }
        }
        match walk_one(src, &mut out, &mut seen, &mut ops) {
            Ok(()) => out.pickles += 1,
            Err(e) => {
                // Bytes after a complete pickle that are not another pickle
                // (e.g. legacy torch storage data) are not an error.
                if out.pickles == 0 {
                    out.error = Some(e);
                }
                break;
            }
        }
    }
    out
}

fn record(out: &mut PickleScan, seen: &mut HashSet<(String, String)>, module: &str, name: &str) {
    let key = (module.to_string(), name.to_string());
    if out.imports.len() < MAX_IMPORTS && seen.insert(key.clone()) {
        out.imports.push(key);
    }
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn le_u64(b: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[..8]);
    u64::from_le_bytes(a)
}

fn pop_mark(stack: &mut Vec<Val>) {
    while let Some(v) = stack.pop() {
        if matches!(v, Val::Mark) {
            return;
        }
    }
}

fn pop_n(stack: &mut Vec<Val>, n: usize) {
    for _ in 0..n {
        stack.pop();
    }
}

/// Text protocol `S` argument: a Python repr of a byte string.
fn unquote(line: &[u8]) -> String {
    let s = lossy(line);
    let t = s.trim();
    for q in ['\'', '"'] {
        if t.len() >= 2 && t.starts_with(q) && t.ends_with(q) {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

const TRUNC: &str = "truncated pickle";

fn walk_one(
    src: &mut dyn Source,
    out: &mut PickleScan,
    seen: &mut HashSet<(String, String)>,
    ops: &mut u64,
) -> Result<(), String> {
    let mut stack: Vec<Val> = Vec::new();
    let mut memo: HashMap<u64, Val> = HashMap::new();

    // Push a length-prefixed string payload: kept when short, skipped otherwise.
    fn string_payload(
        src: &mut dyn Source,
        stack: &mut Vec<Val>,
        n: u64,
        keep: bool,
    ) -> Result<(), String> {
        if keep && n <= MAX_STR as u64 {
            let b = src.bytes(n as usize).ok_or(TRUNC)?;
            stack.push(Val::Str(lossy(&b)));
        } else {
            src.skip(n).ok_or(TRUNC)?;
            stack.push(Val::Other);
        }
        Ok(())
    }
    fn memo_put(memo: &mut HashMap<u64, Val>, idx: u64, v: Option<&Val>) {
        if memo.len() < MAX_MEMO || memo.contains_key(&idx) {
            memo.insert(idx, v.cloned().unwrap_or(Val::Other));
        }
    }
    fn get(memo: &HashMap<u64, Val>, idx: u64) -> Val {
        memo.get(&idx).cloned().unwrap_or(Val::Other)
    }

    loop {
        *ops += 1;
        if *ops > MAX_OPS {
            return Err("opcode budget exhausted".into());
        }
        if stack.len() > MAX_STACK {
            return Err("pickle stack too deep".into());
        }
        let op = src.byte().ok_or(TRUNC)?;
        match op {
            // MARK
            b'(' => stack.push(Val::Mark),
            // STOP
            b'.' => return Ok(()),
            // POP
            b'0' => {
                stack.pop();
            }
            // POP_MARK
            b'1' => pop_mark(&mut stack),
            // DUP
            b'2' => {
                let t = stack.last().cloned().unwrap_or(Val::Other);
                stack.push(t);
            }
            // FLOAT, INT, LONG (text), PERSID
            b'F' | b'I' | b'L' | b'P' => {
                src.line().ok_or(TRUNC)?;
                stack.push(Val::Other);
            }
            // BININT
            b'J' => {
                src.skip(4).ok_or(TRUNC)?;
                stack.push(Val::Other);
            }
            // BININT1
            b'K' => {
                src.skip(1).ok_or(TRUNC)?;
                stack.push(Val::Other);
            }
            // BININT2
            b'M' => {
                src.skip(2).ok_or(TRUNC)?;
                stack.push(Val::Other);
            }
            // BINFLOAT
            b'G' => {
                src.skip(8).ok_or(TRUNC)?;
                stack.push(Val::Other);
            }
            // NONE, NEWTRUE, NEWFALSE, EMPTY_DICT, EMPTY_LIST, EMPTY_TUPLE,
            // EMPTY_SET, NEXT_BUFFER
            b'N' | 0x88 | 0x89 | b'}' | b']' | b')' | 0x8f | 0x97 => stack.push(Val::Other),
            // BINPERSID, TUPLE1: pop 1, push 1
            b'Q' | 0x85 => {
                pop_n(&mut stack, 1);
                stack.push(Val::Other);
            }
            // REDUCE, NEWOBJ, TUPLE2: pop 2, push 1
            b'R' | 0x81 | 0x86 => {
                pop_n(&mut stack, 2);
                stack.push(Val::Other);
            }
            // NEWOBJ_EX, TUPLE3: pop 3, push 1
            0x92 | 0x87 => {
                pop_n(&mut stack, 3);
                stack.push(Val::Other);
            }
            // STRING (text, quoted)
            b'S' => {
                let l = src.line().ok_or(TRUNC)?;
                stack.push(Val::Str(unquote(&l)));
            }
            // UNICODE (text, raw-unicode-escape)
            b'V' => {
                let l = src.line().ok_or(TRUNC)?;
                stack.push(Val::Str(lossy(&l)));
            }
            // BINSTRING (signed 4-byte length)
            b'T' => {
                let b = src.bytes(4).ok_or(TRUNC)?;
                let n = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if n < 0 {
                    return Err("negative BINSTRING length".into());
                }
                string_payload(src, &mut stack, n as u64, true)?;
            }
            // SHORT_BINSTRING, SHORT_BINUNICODE
            b'U' | 0x8c => {
                let n = src.byte().ok_or(TRUNC)?;
                string_payload(src, &mut stack, u64::from(n), true)?;
            }
            // BINUNICODE
            b'X' => {
                let b = src.bytes(4).ok_or(TRUNC)?;
                string_payload(src, &mut stack, u64::from(le_u32(&b)), true)?;
            }
            // BINUNICODE8
            0x8d => {
                let b = src.bytes(8).ok_or(TRUNC)?;
                string_payload(src, &mut stack, le_u64(&b), true)?;
            }
            // BINBYTES
            b'B' => {
                let b = src.bytes(4).ok_or(TRUNC)?;
                string_payload(src, &mut stack, u64::from(le_u32(&b)), false)?;
            }
            // SHORT_BINBYTES
            b'C' => {
                let n = src.byte().ok_or(TRUNC)?;
                string_payload(src, &mut stack, u64::from(n), false)?;
            }
            // BINBYTES8, BYTEARRAY8
            0x8e | 0x96 => {
                let b = src.bytes(8).ok_or(TRUNC)?;
                string_payload(src, &mut stack, le_u64(&b), false)?;
            }
            // LONG1
            0x8a => {
                let n = src.byte().ok_or(TRUNC)?;
                src.skip(u64::from(n)).ok_or(TRUNC)?;
                stack.push(Val::Other);
            }
            // LONG4 (signed length)
            0x8b => {
                let b = src.bytes(4).ok_or(TRUNC)?;
                let n = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if n < 0 {
                    return Err("negative LONG4 length".into());
                }
                src.skip(n as u64).ok_or(TRUNC)?;
                stack.push(Val::Other);
            }
            // APPEND, BUILD: pop 1 (the target stays)
            b'a' | b'b' => pop_n(&mut stack, 1),
            // SETITEM: pop 2
            b's' => pop_n(&mut stack, 2),
            // APPENDS, SETITEMS, ADDITEMS: pop to mark (the target stays)
            b'e' | b'u' | 0x90 => pop_mark(&mut stack),
            // DICT, LIST, TUPLE, FROZENSET, OBJ: pop to mark, push 1
            b'd' | b'l' | b't' | 0x91 | b'o' => {
                pop_mark(&mut stack);
                stack.push(Val::Other);
            }
            // GLOBAL: module\nname\n
            b'c' => {
                let m = src.line().ok_or(TRUNC)?;
                let n = src.line().ok_or(TRUNC)?;
                record(out, seen, &lossy(&m), &lossy(&n));
                stack.push(Val::Other);
            }
            // INST: module\nname\n, then instantiates with args up to MARK
            b'i' => {
                let m = src.line().ok_or(TRUNC)?;
                let n = src.line().ok_or(TRUNC)?;
                record(out, seen, &lossy(&m), &lossy(&n));
                pop_mark(&mut stack);
                stack.push(Val::Other);
            }
            // STACK_GLOBAL
            0x93 => {
                let name = stack.pop();
                let module = stack.pop();
                match (module, name) {
                    (Some(Val::Str(m)), Some(Val::Str(n))) => record(out, seen, &m, &n),
                    _ => {
                        out.unresolved += 1;
                        record(out, seen, "<unresolved>", "STACK_GLOBAL");
                    }
                }
                stack.push(Val::Other);
            }
            // EXT1 / EXT2 / EXT4: copyreg extension registry
            0x82..=0x84 => {
                let n = match op {
                    0x82 => 1,
                    0x83 => 2,
                    _ => 4,
                };
                let b = src.bytes(n).ok_or(TRUNC)?;
                let mut code = 0u32;
                for (i, x) in b.iter().enumerate() {
                    code |= u32::from(*x) << (8 * i);
                }
                record(out, seen, "copyreg", &format!("extension_{code}"));
                stack.push(Val::Other);
            }
            // GET (text index)
            b'g' => {
                let l = src.line().ok_or(TRUNC)?;
                let idx = lossy(&l).trim().parse::<u64>().unwrap_or(u64::MAX);
                stack.push(get(&memo, idx));
            }
            // BINGET
            b'h' => {
                let i = src.byte().ok_or(TRUNC)?;
                stack.push(get(&memo, u64::from(i)));
            }
            // LONG_BINGET
            b'j' => {
                let b = src.bytes(4).ok_or(TRUNC)?;
                stack.push(get(&memo, u64::from(le_u32(&b))));
            }
            // PUT (text index)
            b'p' => {
                let l = src.line().ok_or(TRUNC)?;
                let idx = lossy(&l).trim().parse::<u64>().unwrap_or(u64::MAX);
                memo_put(&mut memo, idx, stack.last());
            }
            // BINPUT
            b'q' => {
                let i = src.byte().ok_or(TRUNC)?;
                memo_put(&mut memo, u64::from(i), stack.last());
            }
            // LONG_BINPUT
            b'r' => {
                let b = src.bytes(4).ok_or(TRUNC)?;
                memo_put(&mut memo, u64::from(le_u32(&b)), stack.last());
            }
            // MEMOIZE
            0x94 => {
                let idx = memo.len() as u64;
                memo_put(&mut memo, idx, stack.last());
            }
            // PROTO
            0x80 => {
                let p = src.byte().ok_or(TRUNC)?;
                if p > 5 {
                    return Err(format!("unsupported pickle protocol {p}"));
                }
                out.protocol = Some(out.protocol.map_or(p, |q| q.max(p)));
            }
            // FRAME: 8-byte frame length; the stream is read through regardless.
            0x95 => {
                src.skip(8).ok_or(TRUNC)?;
            }
            // READONLY_BUFFER
            0x98 => {}
            _ => return Err(format!("unknown pickle opcode 0x{op:02x}")),
        }
    }
}
