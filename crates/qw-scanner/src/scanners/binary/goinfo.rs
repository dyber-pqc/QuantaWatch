//! Go build information (`runtime/debug.BuildInfo`) embedded in every Go
//! binary since Go 1.13: toolchain version, main module, dependency module
//! list (incl. `golang.org/x/crypto`, CIRCL ...) and build settings such as
//! `DefaultGODEBUG` (where `tlsmlkem=0` disables the hybrid PQ default).
//!
//! Format reference: `src/debug/buildinfo/buildinfo.go` in the Go tree.

use object::{Object, ObjectSection};

const MAGIC: &[u8] = b"\xff Go buildinf:";

#[derive(Debug, Clone, Default)]
pub struct GoBuildInfo {
    /// "go1.22.5"
    pub go_version: String,
    pub main_path: Option<String>,
    pub main_module: Option<(String, String)>,
    /// (module path, version) — replacements applied.
    pub deps: Vec<(String, String)>,
    /// build settings, e.g. ("DefaultGODEBUG", "tlsmlkem=0").
    pub settings: Vec<(String, String)>,
}

fn read_uvarint(d: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &b) in d.iter().enumerate().take(10) {
        if b < 0x80 {
            return Some((x | (b as u64) << s, i + 1));
        }
        x |= ((b & 0x7f) as u64) << s;
        s += 7;
    }
    None
}

fn varint_string(d: &[u8]) -> Option<(&[u8], usize)> {
    let (n, k) = read_uvarint(d)?;
    let n = usize::try_from(n).ok()?;
    let s = d.get(k..k.checked_add(n)?)?;
    Some((s, k + n))
}

/// Parse the build info from a Go binary, if present.
pub fn parse(data: &[u8]) -> Option<GoBuildInfo> {
    let pos = memchr::memmem::find(data, MAGIC)?;
    let hdr = data.get(pos..pos + 32)?;
    let ptr_size = hdr[14] as usize;
    let flags = hdr[15];
    let (version, modinfo) = if flags & 0x2 != 0 {
        // Go 1.18+: strings inlined after the 32-byte header.
        let rest = data.get(pos + 32..)?;
        let (v, n) = varint_string(rest)?;
        let (m, _) = varint_string(rest.get(n..)?)?;
        (v.to_vec(), m.to_vec())
    } else {
        // Pre-1.18: two pointers to Go string headers; resolve via sections.
        let big = flags & 0x1 != 0;
        let file = object::File::parse(data).ok()?;
        let rd = |addr: u64, len: usize| -> Option<Vec<u8>> {
            for s in file.sections() {
                let (a, sz) = (s.address(), s.size());
                if addr >= a && addr + len as u64 <= a + sz {
                    let d = s.data().ok()?;
                    let off = (addr - a) as usize;
                    return d.get(off..off + len).map(|b| b.to_vec());
                }
            }
            None
        };
        let ptr = |b: &[u8]| -> u64 {
            match (ptr_size, big) {
                (4, false) => u32::from_le_bytes(b[..4].try_into().unwrap()) as u64,
                (4, true) => u32::from_be_bytes(b[..4].try_into().unwrap()) as u64,
                (_, false) => u64::from_le_bytes(b[..8].try_into().unwrap()),
                (_, true) => u64::from_be_bytes(b[..8].try_into().unwrap()),
            }
        };
        if ptr_size != 4 && ptr_size != 8 {
            return None;
        }
        let read_str = |hdr_addr: u64| -> Option<Vec<u8>> {
            let h = rd(hdr_addr, 2 * ptr_size)?;
            let (p, l) = (ptr(&h[..ptr_size]), ptr(&h[ptr_size..]) as usize);
            if l > 1 << 20 {
                return None;
            }
            rd(p, l)
        };
        let v_addr = ptr(data.get(pos + 16..pos + 16 + ptr_size)?);
        let m_addr = ptr(data.get(pos + 16 + ptr_size..pos + 16 + 2 * ptr_size)?);
        (read_str(v_addr)?, read_str(m_addr).unwrap_or_default())
    };
    let go_version = String::from_utf8_lossy(&version).to_string();
    if !go_version.starts_with("go") && !go_version.starts_with("devel") {
        return None;
    }
    let mut info = GoBuildInfo {
        go_version,
        ..Default::default()
    };
    // Strip the 16-byte sentinels around the module info.
    let mut m = modinfo.as_slice();
    if m.len() >= 33 && m[m.len() - 17] == b'\n' {
        m = &m[16..m.len() - 16];
    }
    let text = String::from_utf8_lossy(m);
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["path", p, ..] => info.main_path = Some(p.to_string()),
            ["mod", p, v, ..] => info.main_module = Some((p.to_string(), v.to_string())),
            ["dep", p, v, ..] => info.deps.push((p.to_string(), v.to_string())),
            ["=>", p, v, ..] => {
                // Replacement applies to the preceding dep.
                if let Some(last) = info.deps.last_mut() {
                    *last = (p.to_string(), v.to_string());
                }
            }
            ["build", kv] => {
                if let Some((k, v)) = kv.split_once('=') {
                    info.settings.push((k.to_string(), v.to_string()));
                }
            }
            _ => {}
        }
    }
    Some(info)
}

/// Standard-library crypto packages whose code is linked into a Go binary,
/// read from the function names in the pclntab (present even in stripped
/// binaries).
pub fn linked_crypto_packages(data: &[u8]) -> Vec<&'static str> {
    const PKGS: &[(&str, &str)] = &[
        ("crypto/tls.", "crypto/tls"),
        ("crypto/x509.", "crypto/x509"),
        ("crypto/rsa.", "crypto/rsa"),
        ("crypto/ecdsa.", "crypto/ecdsa"),
        ("crypto/ecdh.", "crypto/ecdh"),
        ("crypto/ed25519.", "crypto/ed25519"),
        ("crypto/dsa.", "crypto/dsa"),
        ("crypto/des.", "crypto/des"),
        ("crypto/rc4.", "crypto/rc4"),
        ("crypto/md5.", "crypto/md5"),
        ("crypto/sha1.", "crypto/sha1"),
        ("crypto/mlkem.", "crypto/mlkem"),
        ("crypto/internal/fips140/mlkem.", "crypto/mlkem"),
        ("crypto/mldsa.", "crypto/mldsa"),
        ("golang.org/x/crypto/ssh.", "golang.org/x/crypto/ssh"),
        ("github.com/cloudflare/circl/kem/mlkem", "circl/kem/mlkem"),
        ("github.com/cloudflare/circl/sign/mldsa", "circl/sign/mldsa"),
    ];
    let mut out: Vec<&'static str> = Vec::new();
    for (needle, name) in PKGS {
        if !out.contains(name) && memchr::memmem::find(data, needle.as_bytes()).is_some() {
            out.push(name);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod testutil {
    /// Build a minimal Go 1.18+ inline build-info blob.
    pub fn build_buildinfo(version: &str, modinfo_lines: &str) -> Vec<u8> {
        let mut out = vec![0u8; 64];
        out.extend_from_slice(super::MAGIC);
        out.push(8); // ptr size
        out.push(0x2); // inline strings, little endian
        out.extend_from_slice(&[0u8; 16]);
        let push = |out: &mut Vec<u8>, s: &[u8]| {
            let mut n = s.len();
            loop {
                let b = (n & 0x7f) as u8;
                n >>= 7;
                if n == 0 {
                    out.push(b);
                    break;
                }
                out.push(b | 0x80);
            }
            out.extend_from_slice(s);
        };
        push(&mut out, version.as_bytes());
        let mut m = b"0123456789abcdef".to_vec();
        m.extend_from_slice(modinfo_lines.as_bytes());
        m.extend_from_slice(b"\nfedcba9876543210");
        push(&mut out, &m);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_inline_buildinfo() {
        let mut blob = testutil::build_buildinfo(
            "go1.24.2",
            "path\texample.com/app\nmod\texample.com/app\t(devel)\t\ndep\tgolang.org/x/crypto\tv0.36.0\th1:abc=\ndep\tgithub.com/cloudflare/circl\tv1.6.0\th1:def=\n=>\tgithub.com/fork/circl\tv1.6.1\th1:x=\nbuild\tDefaultGODEBUG=tlsmlkem=0\nbuild\tGOOS=linux",
        );
        blob.extend_from_slice(b"....crypto/tls.(*Conn).Handshake....crypto/md5.New...");
        let info = parse(&blob).unwrap();
        assert_eq!(info.go_version, "go1.24.2");
        assert_eq!(info.main_path.as_deref(), Some("example.com/app"));
        assert!(info
            .deps
            .contains(&("golang.org/x/crypto".into(), "v0.36.0".into())));
        assert!(info
            .deps
            .contains(&("github.com/fork/circl".into(), "v1.6.1".into())));
        assert!(info
            .settings
            .contains(&("DefaultGODEBUG".into(), "tlsmlkem=0".into())));
        let pk = linked_crypto_packages(&blob);
        assert!(pk.contains(&"crypto/tls"));
        assert!(pk.contains(&"crypto/md5"));
        assert!(!pk.contains(&"crypto/des"));
    }

    #[test]
    fn non_go_bytes_yield_none() {
        assert!(parse(b"\x7fELF just some bytes").is_none());
        // Magic present but truncated.
        assert!(parse(b"\xff Go buildinf:\x08\x02").is_none());
    }
}
