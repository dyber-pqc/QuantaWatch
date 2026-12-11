//! Flattened device trees (DTB / U-Boot FIT): the verified-boot signature
//! nodes of a FIT image and the public-key nodes of U-Boot's control FDT.
//!
//! FIT: `/images/<img>/signature-N` and `/configurations/<cfg>/signature-N`
//! carry `algo = "sha256,rsa2048"` and `key-name-hint`; `hash-N` nodes carry
//! the image digests. U-Boot control FDT: `/signature/key-<name>` carries the
//! trusted key (`algo`, `rsa,num-bits`, `required`). See U-Boot's
//! doc/usage/fit/signature.rst.

const MAGIC: u32 = 0xd00d_feed;
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FdtItemKind {
    /// A FIT signature node (image or configuration signature).
    FitSignature,
    /// A FIT hash node (integrity digest, not a signature).
    FitHash,
    /// A U-Boot verified-boot public key (`/signature/key-*`).
    VerifiedBootKey,
}

#[derive(Debug, Clone)]
pub struct FdtItem {
    pub kind: FdtItemKind,
    /// Node path, e.g. `/configurations/conf-1/signature-1`.
    pub path: String,
    /// `algo` property, e.g. "sha256,rsa2048" or "sha256".
    pub algo: String,
    pub key_name: Option<String>,
    /// `rsa,num-bits` for keys.
    pub key_bits: Option<u32>,
    /// `required` property of a key ("conf" / "image").
    pub required: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Fdt {
    pub total_size: usize,
    /// FIT image (has `/images`) rather than a plain device tree.
    pub is_fit: bool,
    pub items: Vec<FdtItem>,
}

fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).to_string()
}

/// Parse a device tree at the start of `b`.
pub fn parse(b: &[u8]) -> Option<Fdt> {
    if be32(b, 0)? != MAGIC {
        return None;
    }
    let total = be32(b, 4)? as usize;
    let off_struct = be32(b, 8)? as usize;
    let off_strings = be32(b, 12)? as usize;
    let version = be32(b, 20)?;
    let size_strings = be32(b, 32)? as usize;
    let size_struct = be32(b, 36).unwrap_or(0) as usize;
    if total < 40 || total > b.len() || !(16..=17).contains(&version) {
        return None;
    }
    if off_struct >= total || off_strings > total || off_strings + size_strings > total {
        return None;
    }
    let tree = &b[..total];
    let strings = &tree[off_strings..off_strings + size_strings];
    let struct_end = if size_struct > 0 {
        (off_struct + size_struct).min(total)
    } else {
        total
    };

    let mut fdt = Fdt {
        total_size: total,
        ..Default::default()
    };
    let mut path: Vec<String> = Vec::new();
    // Properties of the node currently open at each depth.
    let mut props: Vec<Vec<(String, Vec<u8>)>> = Vec::new();
    let mut o = off_struct;
    let mut steps = 0usize;
    while o + 4 <= struct_end {
        steps += 1;
        if steps > 2_000_000 {
            return None;
        }
        let tok = be32(tree, o)?;
        o += 4;
        match tok {
            BEGIN_NODE => {
                let name = cstr(tree.get(o..struct_end)?);
                o += (name.len() + 1 + 3) & !3;
                path.push(name);
                props.push(Vec::new());
            }
            END_NODE => {
                let node_props = props.pop()?;
                let node_path = format!("/{}", path[1.min(path.len())..].join("/"));
                classify(&node_path, &node_props, &mut fdt);
                path.pop();
            }
            PROP => {
                let len = be32(tree, o)? as usize;
                let nameoff = be32(tree, o + 4)? as usize;
                o += 8;
                let val = tree.get(o..o + len)?.to_vec();
                o += (len + 3) & !3;
                let name = cstr(strings.get(nameoff..)?);
                props.last_mut()?.push((name, val));
            }
            NOP => {}
            END => break,
            _ => return None,
        }
    }
    Some(fdt)
}

fn prop<'a>(props: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
    props
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_slice())
}

fn classify(path: &str, props: &[(String, Vec<u8>)], fdt: &mut Fdt) {
    if path == "/images" || path.starts_with("/images/") {
        fdt.is_fit = true;
    }
    let leaf = path.rsplit('/').next().unwrap_or("");
    let algo = prop(props, "algo").map(cstr).unwrap_or_default();
    let key_name = prop(props, "key-name-hint").map(cstr);
    let kind = if path.starts_with("/signature/") && leaf.starts_with("key") {
        FdtItemKind::VerifiedBootKey
    } else if leaf.starts_with("signature") && !algo.is_empty() {
        FdtItemKind::FitSignature
    } else if leaf.starts_with("hash") && !algo.is_empty() && path.starts_with("/images/") {
        FdtItemKind::FitHash
    } else {
        return;
    };
    let key_bits = prop(props, "rsa,num-bits")
        .and_then(|v| be32(v, 0))
        .or_else(|| {
            // ECDSA keys: "ecdsa,curve" = "prime256v1" / "secp384r1".
            prop(props, "ecdsa,curve").map(cstr).map(|c| {
                if c.contains("384") {
                    384
                } else if c.contains("521") {
                    521
                } else {
                    256
                }
            })
        });
    fdt.items.push(FdtItem {
        kind,
        path: path.to_string(),
        algo,
        key_name,
        key_bits,
        required: prop(props, "required").map(cstr),
    });
}

/// Every device tree in a blob (non-overlapping), by magic.
pub fn find_all(b: &[u8]) -> Vec<(usize, Fdt)> {
    let mut out = Vec::new();
    let mut covered = 0usize;
    for o in memchr::memmem::find_iter(b, &MAGIC.to_be_bytes()) {
        if o < covered {
            continue;
        }
        if let Some(f) = parse(&b[o..]) {
            covered = o + f.total_size;
            out.push((o, f));
        }
    }
    out
}

/// "sha256,rsa2048" -> ("SHA-256", "RSA-2048", Some(2048)); "sha384,ecdsa384"
/// -> ("SHA-384", "ECDSA-P384", Some(384)); unknown parts are kept verbatim.
pub fn split_algo(algo: &str) -> (String, String, Option<u32>) {
    let mut parts = algo.split(',');
    let hash = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let sig = parts.next().unwrap_or("").trim().to_ascii_lowercase();
    let hash_name = match hash.as_str() {
        "sha1" => "SHA-1".to_string(),
        "sha256" => "SHA-256".to_string(),
        "sha384" => "SHA-384".to_string(),
        "sha512" => "SHA-512".to_string(),
        "crc32" => "CRC32".to_string(),
        "md5" => "MD5".to_string(),
        other => other.to_uppercase(),
    };
    let digits: String = sig.chars().filter(|c| c.is_ascii_digit()).collect();
    let bits = digits.parse::<u32>().ok();
    let sig_name = if let Some(n) = sig.strip_prefix("rsa") {
        format!("RSA-{n}")
    } else if sig.starts_with("ecdsa") {
        format!("ECDSA-P{}", bits.unwrap_or(256))
    } else {
        sig.to_uppercase()
    };
    (hash_name, sig_name, bits)
}

#[cfg(test)]
pub mod build {
    //! A minimal FDT writer for tests.
    pub struct Node {
        pub name: String,
        pub props: Vec<(String, Vec<u8>)>,
        pub children: Vec<Node>,
    }

    impl Node {
        pub fn new(name: &str) -> Self {
            Self {
                name: name.into(),
                props: vec![],
                children: vec![],
            }
        }
        pub fn s(mut self, k: &str, v: &str) -> Self {
            let mut b = v.as_bytes().to_vec();
            b.push(0);
            self.props.push((k.into(), b));
            self
        }
        pub fn u(mut self, k: &str, v: u32) -> Self {
            self.props.push((k.into(), v.to_be_bytes().to_vec()));
            self
        }
        pub fn child(mut self, c: Node) -> Self {
            self.children.push(c);
            self
        }
    }

    pub fn dtb(root: &Node) -> Vec<u8> {
        let mut st = Vec::new();
        let mut strings: Vec<u8> = Vec::new();
        fn emit(n: &Node, st: &mut Vec<u8>, strings: &mut Vec<u8>) {
            st.extend(1u32.to_be_bytes());
            st.extend(n.name.as_bytes());
            st.push(0);
            while !st.len().is_multiple_of(4) {
                st.push(0);
            }
            for (k, v) in &n.props {
                let off = strings.len() as u32;
                strings.extend(k.as_bytes());
                strings.push(0);
                st.extend(3u32.to_be_bytes());
                st.extend((v.len() as u32).to_be_bytes());
                st.extend(off.to_be_bytes());
                st.extend(v);
                while !st.len().is_multiple_of(4) {
                    st.push(0);
                }
            }
            for c in &n.children {
                emit(c, st, strings);
            }
            st.extend(2u32.to_be_bytes());
        }
        emit(root, &mut st, &mut strings);
        st.extend(9u32.to_be_bytes());
        let hdr = 40u32;
        let rsv = 16u32; // one empty reserve-map entry
        let off_struct = hdr + rsv;
        let off_strings = off_struct + st.len() as u32;
        let total = off_strings + strings.len() as u32;
        let mut b = Vec::new();
        for v in [
            super::MAGIC,
            total,
            off_struct,
            off_strings,
            hdr,
            17,
            16,
            0,
            strings.len() as u32,
            st.len() as u32,
        ] {
            b.extend(v.to_be_bytes());
        }
        b.extend([0u8; 16]);
        b.extend(st);
        b.extend(strings);
        b
    }
}

#[cfg(test)]
mod tests {
    use super::build::{dtb, Node};
    use super::*;

    #[test]
    fn fit_signatures_hashes_and_uboot_keys() {
        let fit = Node::new("")
            .child(
                Node::new("images").child(
                    Node::new("kernel-1")
                        .child(Node::new("hash-1").s("algo", "sha1"))
                        .child(
                            Node::new("signature-1")
                                .s("algo", "sha256,rsa2048")
                                .s("key-name-hint", "dev"),
                        ),
                ),
            )
            .child(
                Node::new("configurations").child(
                    Node::new("conf-1").child(
                        Node::new("signature-1")
                            .s("algo", "sha384,ecdsa384")
                            .s("key-name-hint", "prod"),
                    ),
                ),
            );
        let f = parse(&dtb(&fit)).expect("fit parses");
        assert!(f.is_fit);
        assert_eq!(f.items.len(), 3);
        let hash = f
            .items
            .iter()
            .find(|i| i.kind == FdtItemKind::FitHash)
            .unwrap();
        assert_eq!(hash.algo, "sha1");
        assert_eq!(hash.path, "/images/kernel-1/hash-1");
        let conf = f
            .items
            .iter()
            .find(|i| i.path == "/configurations/conf-1/signature-1")
            .unwrap();
        assert_eq!(conf.key_name.as_deref(), Some("prod"));

        let ctl = Node::new("").child(
            Node::new("signature").child(
                Node::new("key-dev")
                    .s("algo", "sha256,rsa4096")
                    .u("rsa,num-bits", 4096)
                    .s("required", "conf")
                    .s("key-name-hint", "dev"),
            ),
        );
        let mut blob = vec![0u8; 33];
        blob.extend(dtb(&ctl));
        blob.extend([0u8; 9]);
        let all = find_all(&blob);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, 33);
        let k = &all[0].1.items[0];
        assert_eq!(k.kind, FdtItemKind::VerifiedBootKey);
        assert_eq!(k.key_bits, Some(4096));
        assert_eq!(k.required.as_deref(), Some("conf"));
        assert!(!all[0].1.is_fit);
    }

    #[test]
    fn algo_strings() {
        assert_eq!(
            split_algo("sha256,rsa2048"),
            ("SHA-256".into(), "RSA-2048".into(), Some(2048))
        );
        assert_eq!(
            split_algo("sha384,ecdsa384"),
            ("SHA-384".into(), "ECDSA-P384".into(), Some(384))
        );
        assert_eq!(split_algo("sha1").0, "SHA-1");
    }

    #[test]
    fn truncated_trees_are_rejected() {
        let t = dtb(&Node::new("").child(Node::new("images")));
        assert!(parse(&t[..t.len() - 3]).is_none());
        assert!(parse(&[0xd0, 0x0d, 0xfe, 0xed, 0, 0, 0, 1]).is_none());
    }
}
