//! Stateful hash-based signatures for Secure Boot probes: LMS (RFC 8554,
//! as a one-level HSS key) and XMSS (RFC 8391), the algorithms CNSA 2.0
//! names for software and firmware signing (NIST SP 800-208).
//!
//! Keys are generated for one emulation run and never stored; each
//! signature uses the next one-time key, so a key signs at most 2^h
//! messages. Encodings follow RFC 9708 and RFC 9802: the raw HSS / XMSS
//! public key and signature, no extra wrapping.

use anyhow::{anyhow, bail, Result};
use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::sync::atomic::{AtomicU32, Ordering};

type N = [u8; 32];

fn sha256(parts: &[&[u8]]) -> N {
    let mut c = digest::Context::new(&digest::SHA256);
    for p in parts {
        c.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

fn random<const L: usize>() -> Result<[u8; L]> {
    let mut b = [0u8; L];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow!("random bytes"))?;
    Ok(b)
}

// ------------------------------------------------------------------- LMS

/// LMS_SHA256_M32_H5 (SP 800-208): 32 one-time keys.
pub const LMS_SHA256_M32_H5: u32 = 5;
/// LMOTS_SHA256_N32_W8.
pub const LMOTS_SHA256_N32_W8: u32 = 4;
const LMS_H: u32 = 5;
/// Winternitz chains for n = 32, w = 8: 32 message bytes and a 2-byte
/// checksum.
const LMOTS_P: usize = 34;
const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];

/// A one-level HSS / LMS key pair.
pub struct Lms {
    id: [u8; 16],
    seed: N,
    /// Merkle tree nodes T[1..2^(h+1)), T[1] the root.
    tree: Vec<N>,
    next: AtomicU32,
}

impl Lms {
    pub fn generate() -> Result<Lms> {
        let mut k = Lms {
            id: random()?,
            seed: random()?,
            tree: Vec::new(),
            next: AtomicU32::new(0),
        };
        let leaves = 1usize << LMS_H;
        let mut tree = vec![[0u8; 32]; 2 * leaves];
        for q in 0..leaves {
            let r = (leaves + q) as u32;
            let pk = k.ots_public(q as u32);
            tree[r as usize] = sha256(&[&k.id, &r.to_be_bytes(), &D_LEAF, &pk]);
        }
        for r in (1..leaves).rev() {
            tree[r] = sha256(&[
                &k.id,
                &(r as u32).to_be_bytes(),
                &D_INTR,
                &tree[2 * r],
                &tree[2 * r + 1],
            ]);
        }
        k.tree = tree;
        Ok(k)
    }

    /// One-time private value x[q][i] (RFC 8554 Appendix A).
    fn x(&self, q: u32, i: u16) -> N {
        sha256(&[
            &self.id,
            &q.to_be_bytes(),
            &i.to_be_bytes(),
            &[0xff],
            &self.seed,
        ])
    }

    fn chain(&self, q: u32, i: u16, steps: u32, mut tmp: N) -> N {
        for j in 0..steps {
            tmp = sha256(&[
                &self.id,
                &q.to_be_bytes(),
                &i.to_be_bytes(),
                &[j as u8],
                &tmp,
            ]);
        }
        tmp
    }

    fn ots_public(&self, q: u32) -> N {
        let mut c = digest::Context::new(&digest::SHA256);
        c.update(&self.id);
        c.update(&q.to_be_bytes());
        c.update(&D_PBLC);
        for i in 0..LMOTS_P as u16 {
            c.update(&self.chain(q, i, 255, self.x(q, i)));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(c.finish().as_ref());
        out
    }

    /// HSS public key: L = 1, then the LMS public key.
    pub fn public_key(&self) -> Vec<u8> {
        let mut v = 1u32.to_be_bytes().to_vec();
        v.extend(LMS_SHA256_M32_H5.to_be_bytes());
        v.extend(LMOTS_SHA256_N32_W8.to_be_bytes());
        v.extend(self.id);
        v.extend(self.tree[1]);
        v
    }

    /// HSS signature (Nspk = 0) over `msg`.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let q = self.next.fetch_add(1, Ordering::SeqCst);
        if q >= 1 << LMS_H {
            bail!("LMS key exhausted");
        }
        let c: N = random()?;
        let qh = sha256(&[&self.id, &q.to_be_bytes(), &D_MESG, &c, msg]);
        let mut coef = qh.to_vec();
        let cksm: u16 = qh.iter().map(|&b| 255 - b as u16).sum();
        coef.extend(cksm.to_be_bytes());
        let mut sig = 0u32.to_be_bytes().to_vec(); // Nspk
        sig.extend(q.to_be_bytes());
        sig.extend(LMOTS_SHA256_N32_W8.to_be_bytes());
        sig.extend(c);
        for (i, &a) in coef.iter().enumerate() {
            sig.extend(self.chain(q, i as u16, a as u32, self.x(q, i as u16)));
        }
        sig.extend(LMS_SHA256_M32_H5.to_be_bytes());
        let r = (1usize << LMS_H) + q as usize;
        for h in 0..LMS_H {
            sig.extend(self.tree[(r >> h) ^ 1]);
        }
        Ok(sig)
    }
}

// ------------------------------------------------------------------ XMSS

/// XMSS-SHA2_10_256 (RFC 8391): 1024 one-time keys.
pub const XMSS_SHA2_10_256: u32 = 1;
const XMSS_H: usize = 10;
const WOTS_LEN1: usize = 64;
const WOTS_LEN: usize = 67;

#[derive(Clone, Copy, Default)]
struct Adrs([u8; 32]);

impl Adrs {
    fn of_type(t: u32) -> Adrs {
        let mut a = Adrs::default();
        a.set(3, t);
        a
    }
    /// Words: 0 layer, 1-2 tree, 3 type, 4-6 type-specific, 7 keyAndMask.
    fn set(&mut self, word: usize, v: u32) {
        self.0[word * 4..word * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
}

fn to_byte32(x: u32) -> N {
    let mut b = [0u8; 32];
    b[28..].copy_from_slice(&x.to_be_bytes());
    b
}

fn xor(a: &N, b: &N) -> N {
    let mut o = [0u8; 32];
    for i in 0..32 {
        o[i] = a[i] ^ b[i];
    }
    o
}

fn prf(key: &N, m: &[u8; 32]) -> N {
    sha256(&[&to_byte32(3), key, m])
}

/// An XMSS key pair.
pub struct Xmss {
    sk_seed: N,
    sk_prf: N,
    pub_seed: N,
    /// levels[k][i]: node i at height k; levels[h][0] is the root.
    levels: Vec<Vec<N>>,
    next: AtomicU32,
}

impl Xmss {
    pub fn generate() -> Result<Xmss> {
        let mut k = Xmss {
            sk_seed: random()?,
            sk_prf: random()?,
            pub_seed: random()?,
            levels: Vec::new(),
            next: AtomicU32::new(0),
        };
        let mut levels = vec![(0..1u32 << XMSS_H).map(|s| k.leaf(s)).collect::<Vec<N>>()];
        for height in 0..XMSS_H {
            let below = &levels[height];
            let mut adrs = Adrs::of_type(2);
            adrs.set(5, height as u32);
            let up: Vec<N> = (0..below.len() / 2)
                .map(|i| {
                    adrs.set(6, i as u32);
                    k.rand_hash(&below[2 * i], &below[2 * i + 1], &mut adrs)
                })
                .collect();
            levels.push(up);
        }
        k.levels = levels;
        Ok(k)
    }

    fn root(&self) -> N {
        self.levels[XMSS_H][0]
    }

    fn chain(&self, mut x: N, start: u32, steps: u32, adrs: &mut Adrs) -> N {
        for j in start..start + steps {
            adrs.set(6, j);
            adrs.set(7, 0);
            let key = prf(&self.pub_seed, &adrs.0);
            adrs.set(7, 1);
            let bm = prf(&self.pub_seed, &adrs.0);
            x = sha256(&[&to_byte32(0), &key, &xor(&x, &bm)]);
        }
        x
    }

    /// WOTS+ secret chain start for one-time key `s`, chain `i`.
    fn wots_sk(&self, s: u32, i: u32) -> N {
        let mut a = Adrs::of_type(0);
        a.set(4, s);
        a.set(5, i);
        prf(&self.sk_seed, &a.0)
    }

    fn rand_hash(&self, left: &N, right: &N, adrs: &mut Adrs) -> N {
        adrs.set(7, 0);
        let key = prf(&self.pub_seed, &adrs.0);
        adrs.set(7, 1);
        let bm0 = prf(&self.pub_seed, &adrs.0);
        adrs.set(7, 2);
        let bm1 = prf(&self.pub_seed, &adrs.0);
        sha256(&[&to_byte32(1), &key, &xor(left, &bm0), &xor(right, &bm1)])
    }

    fn leaf(&self, s: u32) -> N {
        let mut pk: Vec<N> = (0..WOTS_LEN as u32)
            .map(|i| {
                let mut a = Adrs::of_type(0);
                a.set(4, s);
                a.set(5, i);
                self.chain(self.wots_sk(s, i), 0, 15, &mut a)
            })
            .collect();
        // L-tree
        let mut a = Adrs::of_type(1);
        a.set(4, s);
        let mut len = WOTS_LEN;
        let mut height = 0u32;
        while len > 1 {
            a.set(5, height);
            for i in 0..len / 2 {
                a.set(6, i as u32);
                pk[i] = self.rand_hash(&pk[2 * i], &pk[2 * i + 1], &mut a);
            }
            if len % 2 == 1 {
                pk[len / 2] = pk[len - 1];
            }
            len = len.div_ceil(2);
            height += 1;
        }
        pk[0]
    }

    /// OID, root, public seed.
    pub fn public_key(&self) -> Vec<u8> {
        let mut v = XMSS_SHA2_10_256.to_be_bytes().to_vec();
        v.extend(self.root());
        v.extend(self.pub_seed);
        v
    }

    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        let idx = self.next.fetch_add(1, Ordering::SeqCst);
        if idx >= 1 << XMSS_H {
            bail!("XMSS key exhausted");
        }
        let r = prf(&self.sk_prf, &to_byte32(idx));
        let m = sha256(&[&to_byte32(2), &r, &self.root(), &to_byte32(idx), msg]);
        let mut digits: Vec<u32> = m
            .iter()
            .flat_map(|&b| [(b >> 4) as u32, (b & 15) as u32])
            .collect();
        debug_assert_eq!(digits.len(), WOTS_LEN1);
        let csum: u32 = digits.iter().map(|d| 15 - d).sum::<u32>() << 4;
        let cb = (csum as u16).to_be_bytes();
        digits.extend([
            (cb[0] >> 4) as u32,
            (cb[0] & 15) as u32,
            (cb[1] >> 4) as u32,
        ]);
        let mut sig = idx.to_be_bytes().to_vec();
        sig.extend(r);
        for (i, &d) in digits.iter().enumerate() {
            let mut a = Adrs::of_type(0);
            a.set(4, idx);
            a.set(5, i as u32);
            sig.extend(self.chain(self.wots_sk(idx, i as u32), 0, d, &mut a));
        }
        for j in 0..XMSS_H {
            sig.extend(self.levels[j][((idx as usize) >> j) ^ 1]);
        }
        Ok(sig)
    }
}

// ------------------------------------------------------------ verifiers
//
// Used by the tests; CI also checks the signatures with independent
// implementations (pyhsslms, the XMSS reference code).

#[cfg(test)]
pub(crate) fn lms_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let rd = |b: &[u8], o: usize| u32::from_be_bytes(b[o..o + 4].try_into().unwrap());
    if rd(pk, 0) != 1 || rd(sig, 0) != 0 {
        return false;
    }
    let (id, root) = (&pk[12..28], &pk[28..60]);
    let s = &sig[4..];
    let q = rd(s, 0);
    let c = &s[8..40];
    let ys = &s[40..40 + 32 * LMOTS_P];
    let path = &s[44 + 32 * LMOTS_P..];
    let qh = sha256(&[id, &q.to_be_bytes(), &D_MESG, c, msg]);
    let mut coef = qh.to_vec();
    let cksm: u16 = qh.iter().map(|&b| 255 - b as u16).sum();
    coef.extend(cksm.to_be_bytes());
    let mut kc = digest::Context::new(&digest::SHA256);
    kc.update(id);
    kc.update(&q.to_be_bytes());
    kc.update(&D_PBLC);
    for (i, &a) in coef.iter().enumerate() {
        let mut tmp: N = ys[i * 32..i * 32 + 32].try_into().unwrap();
        for j in a as u32..255 {
            tmp = sha256(&[
                id,
                &q.to_be_bytes(),
                &(i as u16).to_be_bytes(),
                &[j as u8],
                &tmp,
            ]);
        }
        kc.update(&tmp);
    }
    let k = kc.finish();
    let mut node = (1u32 << LMS_H) + q;
    let mut t = sha256(&[id, &node.to_be_bytes(), &D_LEAF, k.as_ref()]);
    for h in 0..LMS_H as usize {
        let p = &path[h * 32..h * 32 + 32];
        t = if node % 2 == 1 {
            sha256(&[id, &(node / 2).to_be_bytes(), &D_INTR, p, &t])
        } else {
            sha256(&[id, &(node / 2).to_be_bytes(), &D_INTR, &t, p])
        };
        node /= 2;
    }
    t == root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lms_signatures_verify_and_keys_run_out() {
        let k = Lms::generate().unwrap();
        let pk = k.public_key();
        assert_eq!(pk.len(), 60);
        for m in [&b"first"[..], b"second"] {
            let s = k.sign(m).unwrap();
            assert_eq!(
                s.len(),
                4 + 4 + 4 + 32 + 32 * LMOTS_P + 4 + 32 * LMS_H as usize
            );
            assert!(lms_verify(&pk, m, &s));
            assert!(!lms_verify(&pk, b"other", &s));
        }
        for _ in 2..32 {
            k.sign(b"x").unwrap();
        }
        assert!(k.sign(b"x").is_err());
    }

    #[test]
    fn xmss_signature_shape() {
        let k = Xmss::generate().unwrap();
        assert_eq!(k.public_key().len(), 68);
        let s = k.sign(b"m").unwrap();
        assert_eq!(s.len(), 4 + 32 + 67 * 32 + 10 * 32);
        assert_eq!(&s[..4], &[0, 0, 0, 0]);
        assert_eq!(&k.sign(b"m").unwrap()[..4], &[0, 0, 0, 1]);
    }

    /// With QW_HBS_VECTORS=<dir>, writes a public key, message and signature
    /// per algorithm for CI's independent verifiers.
    #[test]
    fn write_vectors_for_independent_verifiers() {
        let Ok(dir) = std::env::var("QW_HBS_VECTORS") else {
            return;
        };
        let dir = std::path::Path::new(&dir);
        std::fs::create_dir_all(dir).unwrap();
        let msg = b"QuantaWatch hash-based signature vector";
        let l = Lms::generate().unwrap();
        l.sign(b"burn one key").unwrap();
        std::fs::write(dir.join("lms.pub"), l.public_key()).unwrap();
        std::fs::write(dir.join("lms.sig"), l.sign(msg).unwrap()).unwrap();
        let x = Xmss::generate().unwrap();
        x.sign(b"burn one key").unwrap();
        std::fs::write(dir.join("xmss.pub"), x.public_key()).unwrap();
        std::fs::write(dir.join("xmss.sig"), x.sign(msg).unwrap()).unwrap();
        std::fs::write(dir.join("msg"), msg).unwrap();
    }
}
